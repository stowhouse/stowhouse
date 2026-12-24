package provenance

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/pgp"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// Maven OpenPGP signatures (ADR 0115). A Maven publisher signs every file
// of a version, the POM included, and puts the detached signature beside
// it as <file>.asc. OpenPGP says nothing about which key may sign which
// artifact, so the rule does: its pgp block gives the trusted keys of each
// groupId.
//
// The signature is over the file's bytes and not over a digest of them, so
// the rule reads the file from the blob store, and is asked once it is
// there (policy.ContentRule).

// PGPSuffix is the file name suffix of a detached OpenPGP signature.
const PGPSuffix = ".asc"

// MaxPGPSignatureBytes bounds a detached signature. One is under 2 KiB,
// even by an RSA 8192 key; a file may hold several.
const MaxPGPSignatureBytes = 64 << 10

// signatureSuffixes end the names of files that are signatures themselves.
// Nothing signs them, and they hold nothing a build uses.
var signatureSuffixes = []string{PGPSuffix, ".sigstore", ".sigstore.json"}

// IsSignatureFile reports whether a Maven file named name is a signature
// of another file, which a pgp block does not ask a signature of.
func IsSignatureFile(name string) bool {
	return slices.ContainsFunc(signatureSuffixes, func(s string) bool { return strings.HasSuffix(name, s) })
}

// PGPParams is the pgp block of a signature rule. It applies to Maven
// repositories only.
type PGPParams struct {
	// TrustedKeys say which keys sign the artifacts of which groupIds.
	// Required. The entry with the most specific pattern for a groupId
	// decides alone: a key trusted for "*" does not sign for a groupId
	// another entry names.
	TrustedKeys []PGPTrustedKeys `yaml:"trusted_keys"`
	// Missing is what happens to a file without a signature: Refuse (the
	// default) or Allow. A signature that is there and is not good, or not
	// by a trusted key, is refused whatever it says.
	Missing string `yaml:"missing,omitempty"`
	// UnlistedGroups is what happens to an artifact whose groupId no entry
	// of TrustedKeys names: Refuse (the default) or Allow, unchecked.
	UnlistedGroups string `yaml:"unlisted_groups,omitempty"`
}

// PGPTrustedKeys is one entry of PGPParams.TrustedKeys.
type PGPTrustedKeys struct {
	// Groups are groupId patterns: a groupId ("com.acme"), every groupId
	// below one ("com.acme.*", which does not match com.acme itself) or
	// every groupId ("*").
	Groups []string `yaml:"groups"`
	// Keys are the trusted OpenPGP public keys, ASCII-armored.
	Keys []string `yaml:"keys"`
}

// validate reports the problems of p at path.
func (p *PGPParams) validate(path string, add func(path, msg string)) {
	policyChoice(p.Missing, path+".missing", add)
	policyChoice(p.UnlistedGroups, path+".unlisted_groups", add)
	if len(p.TrustedKeys) == 0 {
		add(path+".trusted_keys", "required: the OpenPGP keys trusted for each groupId")
	}
	seen := map[string]string{}
	for i, t := range p.TrustedKeys {
		at := fmt.Sprintf("%s.trusted_keys[%d]", path, i)
		if len(t.Groups) == 0 {
			add(at+".groups", "required: groupId patterns (com.acme, com.acme.* or *)")
		}
		for j, g := range t.Groups {
			gat := fmt.Sprintf("%s.groups[%d]", at, j)
			if !validGroupPattern(g) {
				add(gat, fmt.Sprintf("%q is not a groupId (com.acme), every groupId below one (com.acme.*) or *", g))
			} else if first, dup := seen[g]; dup {
				add(gat, fmt.Sprintf("%q is also %s; put the keys of a pattern in one entry", g, first))
			} else {
				seen[g] = gat
			}
		}
		if len(t.Keys) == 0 {
			add(at+".keys", "required: ASCII-armored OpenPGP public keys")
		}
		for j, k := range t.Keys {
			if _, err := pgp.ParseKeyring([]byte(k)); err != nil {
				add(fmt.Sprintf("%s.keys[%d]", at, j), err.Error())
			}
		}
	}
}

// validGroupPattern reports whether p is a groupId pattern.
func validGroupPattern(p string) bool {
	if p == "*" {
		return true
	}
	for part := range strings.SplitSeq(strings.TrimSuffix(p, ".*"), ".") {
		if part == "" || strings.ContainsFunc(part, func(c rune) bool {
			return (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_'
		}) {
			return false
		}
	}
	return true
}

// ContentStore gives a rule the bytes of an artifact it judges. Facts
// implements it.
type ContentStore interface {
	// OpenContent opens the stored content with digest ("sha256:<hex>").
	OpenContent(ctx context.Context, digest string) (io.ReadCloser, error)
}

// OpenContent implements ContentStore.
func (f *Facts) OpenContent(ctx context.Context, digest string) (io.ReadCloser, error) {
	d, err := blob.ParseDigest(digest)
	if err != nil {
		return nil, fmt.Errorf("provenance: content %q: %w", digest, err)
	}
	rc, _, err := f.blobs.Get(ctx, d)
	if err != nil {
		return nil, fmt.Errorf("provenance: content %s: %w", digest, err)
	}
	return rc, nil
}

// pgpTrust is a rule's pgp block, ready to judge with.
type pgpTrust struct {
	// rings are the keyrings by groupId pattern.
	rings          map[string]*pgp.Keyring
	missing        string
	unlistedGroups string
	content        ContentStore
}

// newPGPTrust builds p, which passed validate.
func newPGPTrust(p *PGPParams, content ContentStore) (*pgpTrust, error) {
	t := &pgpTrust{rings: map[string]*pgp.Keyring{}, missing: p.Missing, unlistedGroups: p.UnlistedGroups, content: content}
	for i, e := range p.TrustedKeys {
		var rings []*pgp.Keyring
		for j, k := range e.Keys {
			ring, err := pgp.ParseKeyring([]byte(k))
			if err != nil {
				return nil, fmt.Errorf("pgp.trusted_keys[%d].keys[%d]: %w", i, j, err)
			}
			rings = append(rings, ring)
		}
		merged := pgp.Merge(rings...)
		for _, g := range e.Groups {
			t.rings[g] = merged
		}
	}
	return t, nil
}

// keyring is the keyring of the most specific pattern that matches
// groupId: the groupId itself, then the longest "<prefix>.*", then "*". It
// is nil when none does.
func (t *pgpTrust) keyring(groupID string) *pgp.Keyring {
	if k := t.rings[groupID]; k != nil {
		return k
	}
	for p := groupID; ; {
		i := strings.LastIndexByte(p, '.')
		if i < 0 {
			return t.rings["*"]
		}
		p = p[:i]
		if k := t.rings[p+".*"]; k != nil {
			return k
		}
	}
}

// PGPSignature is the detached signature published beside a Maven file.
// Both are in the blob store.
type PGPSignature struct {
	// Signature is the digest of the .asc file ("sha256:<hex>"), or "" when
	// the file has none.
	Signature string
	// Subject is the digest of the file it signs.
	Subject string
	// Hosted marks a hosted repository's answer: the signature is deployed
	// after the file and may arrive at any moment, so a refusal is never
	// remembered (refusal_ttl).
	Hosted bool
}

// pgpLookup finds the signature of the artifact being judged.
type pgpLookup func(ctx context.Context) (PGPSignature, error)

// WithPGPSignature returns ctx carrying lookup, which finds the signature
// published beside the artifact with digest of Maven version c. A rule
// with a pgp block calls it when it judges that artifact in ctx, and not
// when a cached decision answers. An error means that nobody could say
// whether there is a signature, which on_error decides; one that wraps
// ErrEvidenceUnreadable, that there is one and it could not be read, which
// refuses.
//
// A .asc file being deployed is judged by it too: digest is then the .asc
// file's own, and the lookup answers with that file and the file it signs.
func WithPGPSignature(ctx context.Context, c coord.Coordinates, digest string, lookup func(ctx context.Context) (PGPSignature, error)) context.Context {
	return withPublished(ctx, c, digest, pgpLookup(lookup))
}

// NeedsContent implements policy.ContentRule.
func (r *rule) NeedsContent(ecosystem string) bool { return r.readsPGP(ecosystem) }

func (r *rule) readsPGP(ecosystem string) bool {
	return r.pgp != nil && ecosystem == config.FormatMaven
}

// judgePGP judges the Maven file info describes by the signature beside
// it.
//
// A publish is judged where it can be. mvn deploy uploads a file before its
// signature, so a file is let in without one and judged when it is read or
// promoted, and the signature is checked when it arrives.
func (r *rule) judgePGP(ctx context.Context, in *policy.Input, info policy.VersionInfo) published {
	publish := in.Stage == policy.StagePublish
	signatureFile := IsSignatureFile(info.ArtifactName)
	if signatureFile && !publish {
		return passed("a signature file, which nothing signs")
	}
	if info.ContentPending {
		return passed("OpenPGP signatures are checked for each file")
	}
	group, _, _ := strings.Cut(in.Coordinates.Name, ":")
	ring := r.pgp.keyring(group)
	if ring == nil {
		reason := "the rule names no OpenPGP key for groupId " + oneLine(group)
		switch {
		case r.pgp.unlistedGroups == Allow:
			return passed("%s", reason+" (unlisted_groups: allow)")
		case publish && (signatureFile || r.namesBundleSigners()):
			return passed("%s", reason+"; judged when it is read")
		}
		return refusedBy("%s", reason)
	}
	lookup, ok := publishedFor[pgpLookup](ctx, in.Coordinates, info.ArtifactDigest)
	if !ok {
		if publish {
			return passed("an OpenPGP signature is deployed after the file it signs; judged when it is read")
		}
		return published{state: publishedFailed, err: fmt.Errorf("provenance: the OpenPGP signature of %s %s was not looked up", in.Coordinates, info.ArtifactName)}
	}
	sig, err := lookup(ctx)
	switch {
	case errors.Is(err, ErrEvidenceUnreadable):
		p := refusedBy("the OpenPGP signature of %s could not be read: %v", info.ArtifactName, err)
		p.volatile = true
		return p
	case err != nil:
		return published{state: publishedFailed, err: err}
	case sig.Signature == "":
		p := missing(r.pgp.missing, "no OpenPGP signature ("+info.ArtifactName+PGPSuffix+")")
		p.volatile = sig.Hosted
		return p
	case !signatureFile && sig.Subject != info.ArtifactDigest:
		return refusedBy("the OpenPGP signature was looked up for %s, not for %s", sig.Subject, info.ArtifactDigest)
	case r.signers.requirement() == RequirePresent:
		return accepted("OpenPGP signature present, not verified (require: present)")
	}
	type key struct {
		rule *rule
		sig  PGPSignature
	}
	p := policy.Memoize(ctx, key{r, sig}, func() published { return r.verifyPGP(ctx, in, ring, sig) })
	p.volatile = p.volatile || sig.Hosted
	return p
}

// verifyPGP verifies sig with ring. A signature that is there and cannot be
// checked, whatever the reason, is refused.
func (r *rule) verifyPGP(ctx context.Context, in *policy.Input, ring *pgp.Keyring, sig PGPSignature) published {
	unreadable := func(err error) published {
		p := refusedBy("the OpenPGP signature could not be checked: %v", err)
		p.volatile = true
		return p
	}
	rc, err := r.pgp.content.OpenContent(ctx, sig.Signature)
	if err != nil {
		return unreadable(err)
	}
	asc, err := io.ReadAll(io.LimitReader(rc, MaxPGPSignatureBytes+1))
	_ = rc.Close()
	switch {
	case err != nil:
		return unreadable(err)
	case len(asc) > MaxPGPSignatureBytes:
		return refusedBy("the OpenPGP signature file is larger than %d bytes", MaxPGPSignatureBytes)
	}
	file, err := r.pgp.content.OpenContent(ctx, sig.Subject)
	if err != nil {
		return unreadable(err)
	}
	defer file.Close()
	s, err := ring.VerifyDetachedReader(file, asc, in.Now)
	switch {
	case err == nil:
		return accepted("verified OpenPGP signature by key %s", s.Fingerprint)
	case errors.Is(err, pgp.ErrUnknownKey):
		return refusedBy("the OpenPGP signature is by no key the rule trusts for this groupId")
	case errors.Is(err, pgp.ErrBadSignature), errors.Is(err, pgp.ErrMalformed), errors.Is(err, pgp.ErrUnsigned):
		return refusedBy("the OpenPGP signature is not good: %s", clip(err.Error(), maxBundleReason))
	}
	return unreadable(err)
}
