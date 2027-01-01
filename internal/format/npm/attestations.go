package npm

// npm provenance (ADR 0034, npm section). The npm registry publishes a
// version's sigstore bundles (the provenance attestation npm publish
// --provenance signs in CI, and the registry's own publish attestation) at
// GET /-/npm/v1/attestations/<pkg>@<version>, and lists them in the
// version manifest's dist.attestations ({"url": ..., "provenance":
// {"predicateType": ...}}). Stowhouse serves that endpoint for proxy,
// hosted and group repositories, rewrites dist.attestations.url to it, and
// feeds the bundles to the provenance and signature rules:
//
//   - A proxy reads the upstream document, cached like a packument, when a
//     rule asks for the bundles of a tarball (attestationSource) or a
//     client asks for them. Bundles that are genuine sigstore signatures
//     over the tarball are recorded as attestations of the version.
//   - A hosted repository stores the "<pkg>-<version>.sigstore" attachment
//     npm publish --provenance and --provenance-file send, after checking
//     that it is a genuine sigstore signature over the tarball's SHA-512,
//     and writes dist.attestations into the stored manifest.
//   - A group answers from its first member that has the version.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/inquiry"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/provenance"
	"github.com/stowhouse/stowhouse/internal/sigstore"
	"github.com/stowhouse/stowhouse/internal/upstream"
	"github.com/stowhouse/stowhouse/internal/urlguard"
)

// maxAttestationsDocBytes bounds an upstream attestations document: a
// version carries a handful of bundles of a few kilobytes each.
const maxAttestationsDocBytes = 8 << 20

// attestation is one entry of an attestations document.
type attestation struct {
	// predicateType is the entry's "predicateType".
	predicateType string
	// bundle is its "bundle", a JSON object as sent.
	bundle jsontext.Value
}

// parseAttestations reads an attestations document: an object whose
// "attestations" is an array of at most meta.MaxAttestationsPerArtifact
// objects, each with a string "predicateType" and an object "bundle" of at
// most sigstore.MaxBundleBytes. Other members are ignored. Like every
// packument pass it refuses duplicate member names and invalid UTF-8.
// Errors wrap errMalformed, except an error reading r.
func parseAttestations(r io.Reader) ([]attestation, error) {
	dec := newDecoder(r)
	var out []attestation
	seen := false
	err := members(dec, func(name string) error {
		if name != "attestations" {
			return dec.SkipValue()
		}
		seen = true
		if dec.PeekKind() != '[' {
			return fmt.Errorf("%w: attestations is not an array", errMalformed)
		}
		if _, err := dec.ReadToken(); err != nil {
			return err
		}
		for dec.PeekKind() != ']' {
			if len(out) == meta.MaxAttestationsPerArtifact {
				return fmt.Errorf("%w: more than %d attestations", errMalformed, meta.MaxAttestationsPerArtifact)
			}
			a, err := readAttestation(dec, len(out))
			if err != nil {
				return err
			}
			out = append(out, a)
		}
		_, err := dec.ReadToken()
		return err
	})
	if err == nil {
		err = end(dec)
	}
	if err != nil {
		return nil, wrapSyntax(err)
	}
	if !seen {
		return nil, fmt.Errorf("%w: no attestations member", errMalformed)
	}
	return out, nil
}

// readAttestation reads entry i of the attestations array.
func readAttestation(dec *jsontext.Decoder, i int) (attestation, error) {
	if dec.PeekKind() != '{' {
		return attestation{}, fmt.Errorf("%w: attestations[%d] is not an object", errMalformed, i)
	}
	var a attestation
	err := members(dec, func(field string) error {
		switch field {
		case "predicateType":
			if dec.PeekKind() != '"' {
				return fmt.Errorf("%w: attestations[%d].predicateType is not a string", errMalformed, i)
			}
			tok, err := dec.ReadToken()
			a.predicateType = tok.String()
			return err
		case "bundle":
			if dec.PeekKind() != '{' {
				return fmt.Errorf("%w: attestations[%d].bundle is not an object", errMalformed, i)
			}
			v, err := dec.ReadValue()
			if err != nil {
				return err
			}
			if len(v) > sigstore.MaxBundleBytes {
				return fmt.Errorf("%w: attestations[%d].bundle is larger than %d bytes", errMalformed, i, sigstore.MaxBundleBytes)
			}
			a.bundle = bytes.Clone(v)
			return nil
		}
		return dec.SkipValue()
	})
	switch {
	case err != nil:
		return attestation{}, err
	case a.predicateType == "":
		return attestation{}, fmt.Errorf("%w: attestations[%d] has no predicateType", errMalformed, i)
	case a.bundle == nil:
		return attestation{}, fmt.Errorf("%w: attestations[%d] has no bundle", errMalformed, i)
	}
	return a, nil
}

// writeAttestations writes the attestations document of as.
func writeAttestations(w io.Writer, as []attestation) error {
	enc := jsontext.NewEncoder(w)
	toks := []jsontext.Token{jsontext.BeginObject, jsontext.String("attestations"), jsontext.BeginArray}
	for _, t := range toks {
		if err := enc.WriteToken(t); err != nil {
			return err
		}
	}
	for _, a := range as {
		if err := enc.WriteToken(jsontext.BeginObject); err != nil {
			return err
		}
		if err := writeMember(enc, "predicateType", jsontext.String(a.predicateType)); err != nil {
			return err
		}
		if err := enc.WriteToken(jsontext.String("bundle")); err != nil {
			return err
		}
		if err := enc.WriteValue(a.bundle); err != nil {
			return err
		}
		if err := enc.WriteToken(jsontext.EndObject); err != nil {
			return err
		}
	}
	if err := enc.WriteToken(jsontext.EndArray); err != nil {
		return err
	}
	return enc.WriteToken(jsontext.EndObject)
}

// serveAttestationsDoc answers an attestations request with as.
func serveAttestationsDoc(w http.ResponseWriter, r *http.Request, as []attestation) {
	var body bytes.Buffer
	if err := writeAttestations(&body, as); err != nil {
		format.WriteJSONError(w, http.StatusInternalServerError, "internal error")
		return
	}
	body.WriteByte('\n')
	hdr := w.Header()
	hdr.Set("Content-Type", contentTypeJSON)
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("Content-Length", fmt.Sprint(body.Len()))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body.Bytes())
	}
}

// attestationsKey is the upstream cache key of a version's attestations.
func attestationsKey(name, version string) string { return "attestations/" + name + "@" + version }

// errNoAttestations is returned by upstreamAttestations for a version
// whose manifest lists no attestations.
var errNoAttestations = errors.New("npm: the version lists no attestations")

// upstreamVersion reads name@version's facts from the cached packument;
// facts.found is false for a version it does not have (or whose manifest
// names another version). A packument naming another package wraps
// errMalformed.
func upstreamVersion(ctx context.Context, up *upstream.Client, docs *format.DocumentCache, name, version string) (versionFacts, error) {
	doc, err := fetchPackument(ctx, up, name)
	if err != nil {
		return versionFacts{}, err
	}
	facts, err := documentFacts(docs, doc, version)
	_ = doc.Body.Close()
	switch {
	case err != nil:
		return versionFacts{}, err
	case facts.name != name:
		return versionFacts{}, fmt.Errorf("%w: packument names %q, not %q", errMalformed, facts.name, name)
	}
	facts.found = facts.found && !facts.mismatched
	facts.stale = doc.Stale
	return facts, nil
}

// upstreamAttestations returns the attestations upstream publishes for
// name@version, whose manifest's dist is d: read from the cached document
// at d's attestations url when that is on the upstream's origin, else at
// the conventional path under the upstream base URL. A dist that lists
// none fails with errNoAttestations without asking upstream, and a
// document upstream does not have with upstream.ErrNotFound. stale
// reports a document served past its TTL because upstream failed.
func upstreamAttestations(ctx context.Context, up *upstream.Client, name, version string, d dist) (as []attestation, stale bool, err error) {
	ref, listed := d.attestationsURL()
	if !listed {
		return nil, false, errNoAttestations
	}
	u := attestationsPath(name, version)
	if abs, err := up.ResolveURL(ref); ref != "" && err == nil {
		if root, err := up.ResolveURL("/"); err == nil && urlguard.SameOrigin(abs, root) {
			u = abs
		}
	}
	doc, err := up.Document(ctx, upstream.DocumentRequest{
		Key: attestationsKey(name, version), URL: u,
		Header: http.Header{"Accept": {contentTypeJSON}}, MaxBytes: maxAttestationsDocBytes,
	})
	if err != nil {
		return nil, false, err
	}
	defer doc.Body.Close()
	as, err = parseAttestations(doc.Body)
	return as, doc.Stale, err
}

// fetchPackument returns the cached full packument for name.
func fetchPackument(ctx context.Context, up *upstream.Client, name string) (*upstream.Document, error) {
	return up.Document(ctx, upstream.DocumentRequest{
		Key:    packumentKey(name),
		URL:    "/" + escapedName(name),
		Header: http.Header{"Accept": {contentTypeJSON}},
	})
}

// serveAttestations answers GET /-/npm/v1/attestations/<pkg>@<version> on
// a proxy: upstream's document for a version the packument lists
// attestations for, parsed and written again (so a client never gets
// bytes stowhouse did not read), 404 for one it lists none for. The
// version is judged by the repository's policy first, as a tarball
// download is: a refused version's bundles are not fetched or served.
func (h *Handler) serveAttestations(w http.ResponseWriter, r *http.Request, name, version string) {
	ctx := r.Context()
	c := coord.Coordinates{Ecosystem: config.FormatNPM, Name: name, Version: version}
	notFound := func() {
		format.WriteJSONError(w, http.StatusNotFound, fmt.Sprintf("no attestations of %s@%s", name, version))
	}
	if c.Validate() != nil {
		notFound()
		return
	}
	malformed := func(err error) {
		if ctx.Err() == nil {
			h.log.WarnContext(ctx, "npm: malformed upstream attestations", "repo", h.repo, "name", name, "version", version, "err", err)
			format.WriteJSONError(w, http.StatusBadGateway, fmt.Sprintf("upstream attestations of %s@%s are malformed", name, version))
		}
	}
	facts, err := upstreamVersion(ctx, h.deps.Upstream, h.deps.Documents, name, version)
	switch {
	case errors.Is(err, errMalformed):
		malformed(err)
		return
	case err != nil:
		h.upstreamFailed(ctx, w, name+"@"+version+" attestations", err)
		return
	case !facts.found:
		notFound()
		return
	}
	if _, listed := facts.dist.attestationsURL(); !listed {
		notFound()
		return
	}
	integrity := parseIntegrity(facts.dist.Integrity, facts.dist.Shasum)
	digest := integrityDigest(integrity)
	judged := r.WithContext(h.withSignatures(ctx, c, digest, facts))
	if !h.allowed(w, judged, c, versionInfo(facts.published, facts.licences, digest, distHint(facts.dist))) {
		return
	}
	as, _, err := upstreamAttestations(ctx, h.deps.Upstream, name, version, facts.dist)
	switch {
	case errors.Is(err, errMalformed):
		malformed(err)
		return
	case errors.Is(err, upstream.ErrNotFound):
		notFound()
		return
	case err != nil:
		h.upstreamFailed(ctx, w, name+"@"+version+" attestations", err)
		return
	}
	serveAttestationsDoc(w, r, as)
	if r.Method != http.MethodHead {
		// A client verifying what it installed uses the version, as a
		// tarball download does (retention, ADR 0040).
		h.deps.Touch(h.repo, c)
	}
}

// allowed evaluates the repository's policy for version c with p, as a
// download does, and answers the request itself when the version is
// refused (403 naming the rule, audited), invalid (404) or the evaluation
// fails (500).
func (h *Handler) allowed(w http.ResponseWriter, r *http.Request, c coord.Coordinates, p policy.Provider) bool {
	ctx := r.Context()
	res, err := h.deps.Policy.Evaluate(ctx, c, p)
	switch {
	case errors.Is(err, policy.ErrInvalid):
		format.WriteJSONError(w, http.StatusNotFound, "not found: "+c.String())
		return false
	case err != nil:
		if ctx.Err() == nil {
			h.log.ErrorContext(ctx, "npm: policy evaluation failed", "repo", h.repo, "coords", c.String(), "err", err)
			format.WriteJSONError(w, http.StatusInternalServerError, "internal error")
		}
		return false
	case res.Refused():
		if err := h.deps.Audit.Decision(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies), res); err != nil {
			h.log.ErrorContext(ctx, "npm: audit decision", "repo", h.repo, "coords", c.String(), "err", err)
		}
		format.WriteJSONError(w, http.StatusForbidden,
			fmt.Sprintf("%s@%s is refused by stowhouse policy rule %s", c.Name, c.Version, format.RefusalText(res)))
		return false
	}
	return true
}

// attestationSource is the provenance.Source of an npm proxy: the bundles
// upstream publishes for a version (upstreamAttestations). Those that are
// genuine sigstore signatures over the artifact are recorded as
// attestations of the version (provenance.SourceUpstream) on the way, so
// they are kept for audit and promotion; recording is best effort and
// never hides a bundle from the rules, which verify each one themselves.
type attestationSource struct {
	up   *upstream.Client
	docs *format.DocumentCache
	rec  *provenance.Recorder
	log  *slog.Logger
}

// Fetch implements provenance.Source.
func (s *attestationSource) Fetch(ctx context.Context, c coord.Coordinates, digest string) ([]provenance.Bundle, error) {
	if c.Ecosystem != config.FormatNPM || c.Version == "" {
		return nil, nil
	}
	facts, err := upstreamVersion(ctx, s.up, s.docs, c.Name, c.Version)
	if err != nil {
		return nil, fmt.Errorf("npm: attestations of %s from upstream: %w", c, err)
	}
	// An answer read from a stale packument or attestations document is
	// still the answer, marked so that a refusal built on it is not
	// remembered (provenance.ErrEvidenceStale).
	var staleErr error
	if facts.stale {
		staleErr = fmt.Errorf("npm: attestations of %s: %w", c, provenance.ErrEvidenceStale)
	}
	if !facts.found {
		return nil, staleErr
	}
	as, stale, err := upstreamAttestations(ctx, s.up, c.Name, c.Version, facts.dist)
	switch {
	case errors.Is(err, errNoAttestations), errors.Is(err, upstream.ErrNotFound):
		return nil, staleErr
	case err != nil:
		return nil, fmt.Errorf("npm: attestations of %s from upstream: %w", c, err)
	}
	if stale && staleErr == nil {
		staleErr = fmt.Errorf("npm: attestations of %s: %w", c, provenance.ErrEvidenceStale)
	}
	known, upstreamRows := s.recorded(ctx, c, digest)
	out := make([]provenance.Bundle, 0, len(as))
	for _, a := range as {
		data := []byte(a.bundle)
		out = append(out, provenance.Bundle{Data: data, Source: provenance.SourceUpstream})
		if s.rec == nil || known == nil || inquiry.Active(ctx) || known[blob.Digest(sha256.Sum256(data))] || upstreamRows >= maxRecordedUpstream {
			continue
		}
		chk, err := s.rec.Check(data, digest)
		if err != nil {
			// Not a genuine signature over these bytes: the rules refuse
			// it on its merits; nothing to keep.
			continue
		}
		if _, err := s.rec.Save(ctx, c, chk, provenance.SourceUpstream); err != nil {
			s.log.WarnContext(ctx, "npm: recording an upstream attestation failed", "coords", c.String(), "err", err)
			continue
		}
		upstreamRows++
	}
	return out, staleErr
}

// maxRecordedUpstream bounds the upstream bundles recorded for one
// artifact, across every document upstream ever served for it: the npm
// registry publishes two (provenance and publish), and a hostile or
// broken upstream must not use up the artifact's
// meta.MaxAttestationsPerArtifact, which a publish or upload of the same
// bytes elsewhere needs. Bundles beyond it still reach the rules.
const maxRecordedUpstream = 8

// recorded is the set of bundle digests already stored for c's artifact
// with digest and how many of them came from an upstream, or a nil set
// when nothing should be recorded (no recorder, or the store cannot say).
func (s *attestationSource) recorded(ctx context.Context, c coord.Coordinates, digest string) (map[blob.Digest]bool, int) {
	if s.rec == nil {
		return nil, 0
	}
	rows, err := s.rec.Store.ListAttestations(ctx, c)
	if err != nil {
		s.log.WarnContext(ctx, "npm: listing attestations failed", "coords", c.String(), "err", err)
		return nil, 0
	}
	known, upstreamRows := map[blob.Digest]bool{}, 0
	for _, a := range rows {
		if a.ArtifactDigest == digest {
			known[a.BundleDigest] = true
			if a.Source == provenance.SourceUpstream {
				upstreamRows++
			}
		}
	}
	return known, upstreamRows
}

// AttestationSource implements format.AttestationFormat: the bundles an
// npm proxy's upstream publishes, recorded through deps.Provenance.
func (Format) AttestationSource(repo config.Repository, deps format.Deps) (provenance.Source, error) {
	if deps.Upstream == nil {
		return nil, errors.New("npm: Deps.Upstream is required")
	}
	log := deps.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &attestationSource{up: deps.Upstream, docs: deps.Documents, rec: deps.Provenance, log: log.With("repo", repo.Name)}, nil
}

// serveAttestations answers GET /-/npm/v1/attestations/<pkg>@<version> on
// a hosted repository: the stored DSSE attestations of the version's
// tarball (a message signature has no predicate type, and npm reads every
// entry as a DSSE envelope), 404 when there are none (an empty list for a
// group's read). The version is judged by the repository's policy first,
// as a tarball download is.
func (h *HostedHandler) serveAttestations(w http.ResponseWriter, r *http.Request, name, version string) {
	ctx := r.Context()
	c := coords(name, version)
	notFound := func() {
		format.WriteJSONError(w, http.StatusNotFound, fmt.Sprintf("no attestations of %s@%s", name, version))
	}
	if c.Validate() != nil {
		notFound()
		return
	}
	if err := h.hosted.Authorize(r, auth.ActionRead, name); err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	f, err := h.store.GetHostedFile(ctx, h.p.repo, tarballPath(name, version))
	switch {
	case errors.Is(err, meta.ErrNotFound) || (err == nil && f.Version != version):
		notFound()
		return
	case err != nil:
		h.hosted.Fail(w, r, c, err)
		return
	}
	hv, err := h.store.GetHostedVersion(ctx, h.p.repo, name, version)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		notFound()
		return
	case err != nil:
		h.hosted.Fail(w, r, c, err)
		return
	}
	digest := provenance.ArtifactDigest(config.FormatNPM, f)
	if !h.p.allowed(w, r, c, hostedInfo(hv, f)) {
		return
	}
	var stored []provenance.StoredBundle
	if digest != "" && h.p.deps.Provenance != nil {
		stored, err = h.p.deps.Provenance.Bundles(ctx, c, digest)
	}
	if err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	var as []attestation
	for _, b := range stored {
		if b.Attestation.PredicateType == "" {
			continue
		}
		as = append(as, attestation{predicateType: b.Attestation.PredicateType, bundle: b.Data})
	}
	if len(as) == 0 && !format.GroupRead(r, h.p.repo) {
		notFound()
		return
	}
	// A group's read of a version this repository holds is answered here
	// even without bundles (an empty list), so the group never serves
	// another member's bundles for this repository's bytes.
	serveAttestationsDoc(w, r, as)
	if r.Method != http.MethodHead && len(as) > 0 {
		h.p.deps.Touch(h.p.repo, coords(name, f.Version))
	}
}

// attestationsURLFunc returns the view's attestationsURL for package name
// in the repository at base.
func attestationsURLFunc(base, name string) func(string) string {
	return func(ver string) string { return base + attestationsPath(name, ver) }
}

// DistAttestations is the metadata set that records an attestation of
// predicateType uploaded through the API for version of name in hosted
// repository repo: the version's dist.attestations, as a publish with
// provenance writes it (storedManifest), so that the packument lists the
// bundle. A version that names one already keeps it.
func DistAttestations(repo, name, version, predicateType string) *meta.MetadataSet {
	v, err := json.Marshal(distAttestations(name, version, predicateType))
	if err != nil {
		return nil
	}
	return &meta.MetadataSet{Repo: repo, Path: []string{"dist", "attestations"}, Value: v}
}

// distAttestations is the dist.attestations a hosted repository stores
// with a version published with a provenance bundle of predicateType. Its
// url is relative; the packument rewrite replaces it with this
// repository's URL (attestationsURLFunc).
func distAttestations(name, version, predicateType string) map[string]any {
	return map[string]any{
		"url":        attestationsPath(name, version),
		"provenance": map[string]string{"predicateType": predicateType},
	}
}
