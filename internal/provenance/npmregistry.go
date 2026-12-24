package provenance

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// npm registry signatures (ADR 0115). An npm registry signs each version
// it publishes, "<name>@<version>:<dist.integrity>", with ECDSA P-256, and
// lists the signatures in the version's dist.signatures and its public
// keys at /-/npm/v1/keys. It is what `npm audit signatures` checks. The
// signature says that the registry holding the key published these bytes
// under this name and version. It says nothing about who wrote them.

// NPMKeyScheme is the one signature scheme npm registries use, the "scheme"
// (and "keytype") of a key.
const NPMKeyScheme = "ecdsa-sha2-nistp256"

// maxNPMSignatures bounds the signatures of one version that are checked:
// a registry signs once, or twice while it changes its key.
const maxNPMSignatures = 16

// NPMRegistryParams is the npm_registry block of a signature rule. It
// applies to npm repositories only. Exactly one of Keys and FetchKeys is
// set.
type NPMRegistryParams struct {
	// Keys are the registry's signing keys, pinned: what its
	// /-/npm/v1/keys lists.
	Keys []NPMRegistryKey `yaml:"keys,omitempty"`
	// FetchKeys trusts the keys the repository's upstream lists. The keys
	// then come from where the signatures come from: whoever controls the
	// upstream, or the connection to it, can replace both.
	FetchKeys bool `yaml:"fetch_keys,omitempty"`
	// Missing is what happens to a version without a signature, or from a
	// registry that lists no keys: Refuse (the default) or Allow. A
	// signature that is wrong, or by an unknown or expired key, is refused
	// whatever it says.
	Missing string `yaml:"missing,omitempty"`
}

// NPMRegistryKey is one signing key, with the field names of
// /-/npm/v1/keys.
type NPMRegistryKey struct {
	// Key is the public key: base64 of its DER SubjectPublicKeyInfo.
	Key string `yaml:"key" json:"key"`
	// KeyID is the name signatures give the key. Default: npm's form, the
	// key's OpenSSH fingerprint ("SHA256:" and unpadded base64).
	KeyID string `yaml:"keyid,omitempty" json:"keyid"`
	// Expires, when set, is an RFC 3339 time: the key signs no version
	// published at or after it. Versions published before stay valid.
	Expires string `yaml:"expires,omitempty" json:"expires"`
}

// npmKey is a parsed NPMRegistryKey.
type npmKey struct {
	pub     *ecdsa.PublicKey
	expires time.Time
}

// parse returns k's name and key.
func (k NPMRegistryKey) parse() (id string, key npmKey, err error) {
	der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(k.Key))
	if err != nil {
		return "", npmKey{}, errors.New("key is not base64")
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return "", npmKey{}, errors.New("key is not a DER public key")
	}
	ec, ok := pub.(*ecdsa.PublicKey)
	if !ok || ec.Curve != elliptic.P256() {
		return "", npmKey{}, errors.New("key is not an ECDSA P-256 key (" + NPMKeyScheme + ")")
	}
	key.pub = ec
	if k.Expires != "" {
		if key.expires, err = time.Parse(time.RFC3339, k.Expires); err != nil {
			return "", npmKey{}, fmt.Errorf("expires %s is not an RFC 3339 time", oneLine(k.Expires))
		}
	}
	id = k.KeyID
	if id == "" {
		if id, err = sshFingerprint(ec); err != nil {
			return "", npmKey{}, err
		}
	}
	return id, key, nil
}

// sshFingerprint is the OpenSSH SHA-256 fingerprint of pub, a P-256 key:
// the hash of its SSH wire encoding (RFC 5656, section 3.1).
func sshFingerprint(pub *ecdsa.PublicKey) (string, error) {
	point, err := pub.Bytes()
	if err != nil {
		return "", fmt.Errorf("key: %w", err)
	}
	var b []byte
	for _, f := range [][]byte{[]byte(NPMKeyScheme), []byte("nistp256"), point} {
		b = binary.BigEndian.AppendUint32(b, uint32(len(f))) //nolint:gosec // three short fields
		b = append(b, f...)
	}
	sum := sha256.Sum256(b)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]), nil
}

// validate reports the problems of p at path.
func (p *NPMRegistryParams) validate(path string, add func(path, msg string)) {
	policyChoice(p.Missing, path+".missing", add)
	switch {
	case len(p.Keys) == 0 && !p.FetchKeys:
		add(path, "needs keys (the registry's signing keys, pinned) or fetch_keys: true (trust the keys the upstream lists)")
	case len(p.Keys) > 0 && p.FetchKeys:
		add(path+".fetch_keys", "cannot be combined with keys: a fetched key would undo the pin")
	}
	seen := map[string]int{}
	for i, k := range p.Keys {
		at := fmt.Sprintf("%s.keys[%d]", path, i)
		id, _, err := k.parse()
		if err != nil {
			add(at, err.Error())
			continue
		}
		if j, dup := seen[id]; dup {
			add(at, fmt.Sprintf("has the keyid of keys[%d]", j))
			continue
		}
		seen[id] = i
	}
}

// npmTrust is a rule's npm_registry block, ready to judge with.
type npmTrust struct {
	// keys are the pinned keys by keyid; nil to fetch them.
	keys    map[string]npmKey
	missing string
}

// newNPMTrust builds p, which passed validate.
func newNPMTrust(p *NPMRegistryParams) (*npmTrust, error) {
	t := &npmTrust{missing: p.Missing}
	if p.FetchKeys {
		return t, nil
	}
	t.keys = map[string]npmKey{}
	for i, k := range p.Keys {
		id, key, err := k.parse()
		if err != nil {
			return nil, fmt.Errorf("npm_registry.keys[%d]: %w", i, err)
		}
		t.keys[id] = key
	}
	return t, nil
}

// NPMSignature is one entry of a version's dist.signatures.
type NPMSignature struct {
	KeyID string `json:"keyid"`
	// Sig is the base64 of an ASN.1 DER ECDSA signature.
	Sig string `json:"sig"`
}

// NPMSignatures are the registry signatures an upstream's packument gives a
// version.
type NPMSignatures struct {
	// Integrity is dist.integrity as sent, which is what is signed.
	Integrity string
	// Signatures are dist.signatures; none when it is absent or empty.
	Signatures []NPMSignature
	// Malformed marks a dist.signatures that is not a list of signatures.
	Malformed bool
	// Published is the version's publish time, which a key's expiry is
	// compared with, or zero when the packument gives none.
	Published time.Time
	// Stale marks a packument served past its TTL because upstream failed: a
	// refusal it leads to is not remembered (refusal_ttl).
	Stale bool
	// Keys fetches the keys the upstream lists, or none when it lists none.
	// It is called for a rule with fetch_keys, and only for a version with
	// a signature. An error that wraps ErrEvidenceStale comes with the keys
	// and means what Stale does.
	Keys func(ctx context.Context) ([]NPMRegistryKey, error)
}

// WithNPMSignatures returns ctx carrying s, the registry signatures of the
// tarball with digest of npm version c, for a rule with an npm_registry
// block that judges it in ctx. An npm version judged without any is one
// that has none, as every version of a hosted repository is.
func WithNPMSignatures(ctx context.Context, c coord.Coordinates, digest string, s NPMSignatures) context.Context {
	return withPublished(ctx, c, digest, s)
}

func (r *rule) readsNPMRegistry(ecosystem string) bool {
	return r.npm != nil && ecosystem == config.FormatNPM
}

// judgeNPMRegistry judges the npm version info describes by its registry
// signatures. Every signature by a key that is trusted must be good, and
// there must be one. A signature by any other key is passed over, so that a
// registry can sign with its next key before a pin is updated.
func (r *rule) judgeNPMRegistry(ctx context.Context, in *policy.Input, info policy.VersionInfo) published {
	s, _ := publishedFor[NPMSignatures](ctx, in.Coordinates, info.ArtifactDigest)
	p := r.judgeNPMSignatures(ctx, in, info, &s)
	p.volatile = p.volatile || s.Stale
	return p
}

func (r *rule) judgeNPMSignatures(ctx context.Context, in *policy.Input, info policy.VersionInfo, s *NPMSignatures) published {
	switch {
	case s.Malformed:
		return refusedBy("dist.signatures is malformed")
	case len(s.Signatures) == 0:
		return missing(r.npm.missing, "no npm registry signature (dist.signatures)")
	case len(s.Signatures) > maxNPMSignatures:
		return refusedBy("more than %d npm registry signatures", maxNPMSignatures)
	case !integrityNames(s.Integrity, info.ArtifactDigest):
		// The signature is worth what ties it to the bytes served.
		return refusedBy("the npm registry signature is over dist.integrity, which gives no SHA-512 of the tarball")
	case r.signers.requirement() == RequirePresent:
		return accepted("npm registry signature present, not verified (require: present)")
	}
	keys := r.npm.keys
	if keys == nil {
		if s.Keys == nil {
			return published{state: publishedFailed, err: errors.New("provenance: no upstream to fetch npm signing keys from")}
		}
		listed, err := s.Keys(ctx)
		if errors.Is(err, ErrEvidenceStale) {
			s.Stale, err = true, nil
		}
		if err != nil {
			return published{state: publishedFailed, err: fmt.Errorf("provenance: npm signing keys: %w", err)}
		}
		if len(listed) == 0 {
			return missing(r.npm.missing, "the upstream lists no npm signing keys, so its signature cannot be checked")
		}
		keys = map[string]npmKey{}
		for _, k := range listed {
			// One that cannot be used (another scheme) is as good as not
			// listed: a signature by it is by an unknown key.
			if id, key, err := k.parse(); err == nil {
				keys[id] = key
			}
		}
	}
	return verifyNPM(in.Coordinates, s, keys)
}

// verifyNPM verifies s, the signatures of version c, with keys.
func verifyNPM(c coord.Coordinates, s *NPMSignatures, keys map[string]npmKey) published {
	sum := sha256.Sum256([]byte(c.Name + "@" + c.Version + ":" + s.Integrity))
	by := ""
	for _, sig := range s.Signatures {
		key, ok := keys[sig.KeyID]
		if !ok {
			continue
		}
		der, err := base64.StdEncoding.DecodeString(sig.Sig)
		if err != nil || !ecdsa.VerifyASN1(key.pub, sum[:], der) {
			return refusedBy("the npm registry signature by key %s does not verify", oneLine(sig.KeyID))
		}
		if !key.expires.IsZero() {
			switch {
			case s.Published.IsZero():
				return refusedBy("the npm registry signature is by key %s, which expires, and the version has no publish time", oneLine(sig.KeyID))
			case !s.Published.Before(key.expires):
				return refusedBy("the npm registry signature is by key %s, which expired %s, before the version was published",
					oneLine(sig.KeyID), key.expires.UTC().Format(time.RFC3339))
			}
		}
		by = sig.KeyID
	}
	if by == "" {
		return refusedBy("the npm registry signature is by no key the rule trusts (%s)", oneLine(s.Signatures[0].KeyID))
	}
	return accepted("verified npm registry signature by key %s", oneLine(by))
}

// integrityNames reports whether sri, a Subresource Integrity string, has
// digest, "sha512:<hex>".
func integrityNames(sri, digest string) bool {
	h, ok := strings.CutPrefix(digest, "sha512:")
	if !ok {
		return false
	}
	want, err := hex.DecodeString(h)
	if err != nil || len(want) == 0 {
		return false
	}
	return slices.ContainsFunc(strings.Fields(sri), func(f string) bool {
		b64, ok := strings.CutPrefix(f, "sha512-")
		b64, _, _ = strings.Cut(b64, "?")
		got, err := base64.StdEncoding.DecodeString(b64)
		return ok && err == nil && slices.Equal(got, want)
	})
}
