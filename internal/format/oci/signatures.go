package oci

import (
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/inquiry"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/notation"
	"github.com/stowhouse/stowhouse/internal/provenance"
	"github.com/stowhouse/stowhouse/internal/sigstore"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// Signatures and attestations (M4-SIG-5, ADR 0034's OCI section). cosign
// stores them as manifests of the image they sign, found in two ways:
//
//   - as referrers of the image's manifest (its subject), each a sigstore
//     bundle as the one layer of a manifest of artifactType
//     application/vnd.dev.sigstore.bundle.v0.3+json (cosign v3, or v2
//     with --new-bundle-format; registries without the referrers API get
//     them through the referrers tag schema, an index tagged
//     sha256-<hex>);
//   - under cosign's legacy tags sha256-<hex>.sig and .att, one layer per
//     signature or attestation, the signed bytes as the layer and the
//     rest in its annotations (sigstore.CosignLayer converts them).
//
// The repository's attestation Source reads both for the manifest digest
// the rules judge, from the hosted store or from the upstream registry
// (same origin, through the repository's upstream client, so bounded and
// cached like the image itself), and also for up to maxParentIndexes
// indexes listing the manifest: cosign signs what it is given, so
// `cosign sign` of a multi-platform tag signs the index alone, whose bytes
// name each platform manifest's digest. The rules count an index's bundle
// for a platform manifest pulled by digest unless the rule says
// index_covers_children: false.
//
// A signature or attestation manifest is itself judged by its subject's
// verdict, not its own: one is an "evidence manifest" when its content,
// not only its labels, shows that no runtime can run it (provenEvidence:
// every layer parses as a sigstore bundle, and its config starts no
// process), and its subject is its subject field or the manifest its
// cosign tag names. So cosign verify reads the signatures of
// an image the rules allow, and of no other. Fetched by digest without a
// subject field (a legacy signature found other than through its tag) it
// is judged as itself.
//
// Notary Project signatures (SIG-8, ADR 0056) are evidence of a third
// shape: `notation sign` pushes a referrer of artifact type
// application/vnd.cncf.notary.signature (or, for a registry without OCI
// 1.1, a manifest whose config has that media type) whose one layer is a
// JWS or COSE signature envelope. The Source hands each to the rules as a
// provenance.NotationSignature, with the media type and size of the
// manifest it was found attached to, which the signed payload must name
// beside the digest. Such a manifest is evidence by its content like
// cosign's: its layer parses as a signature envelope, and its config is
// the empty JSON object.

// Evidence media types.
const (
	// sigstoreBundlePrefix starts every sigstore bundle media type (v0.3:
	// application/vnd.dev.sigstore.bundle.v0.3+json; earlier ones carry a
	// version parameter).
	sigstoreBundlePrefix = "application/vnd.dev.sigstore.bundle"
	// cosign's artifact types for legacy signatures and attestations
	// stored as referrers (--registry-referrers-mode=oci-1-1).
	cosignSigArtifact = "application/vnd.dev.cosign.artifact.sig.v1+json"
	cosignAttArtifact = "application/vnd.dev.cosign.artifact.att.v1+json"
)

// Bounds on what one manifest's evidence costs to read.
const (
	// maxEvidenceManifests bounds the referrers read per manifest.
	maxEvidenceManifests = 16
	// maxEvidenceLayers bounds the layers read per evidence manifest.
	maxEvidenceLayers = 8
	// maxEvidenceBundles bounds the bundles one manifest's evidence
	// yields, its indexes' included.
	maxEvidenceBundles = 32
	// maxParentIndexes bounds the indexes listing a manifest whose
	// evidence is read for it: the first ones (in byte order) that have
	// any, so that indexes without signatures pushed to list the
	// manifest cannot crowd out the one cosign signed.
	maxParentIndexes = 4
	// maxParentCandidates bounds the indexes listing a manifest that are
	// looked at for evidence (listings only, no content read) to find
	// maxParentIndexes with some.
	maxParentCandidates = 16
	// maxEvidenceBytes bounds the bytes of manifests and layers one
	// manifest's evidence reads, its indexes' included. More is evidence
	// listed and not read: provenance.ErrEvidenceUnreadable.
	maxEvidenceBytes = 32 << 20
	// maxRecordedUpstream bounds the upstream bundles recorded for one
	// manifest, as the npm proxy's: a hostile upstream must not use up
	// the manifest's meta.MaxAttestationsPerArtifact. Bundles beyond it
	// still reach the rules.
	maxRecordedUpstream = 8
)

// errNoEvidence is an evidenceStore's answer for a tag that does not
// exist.
var errNoEvidence = errors.New("oci: no such signature tag")

// isBundleType reports whether t is a sigstore bundle media type.
func isBundleType(t string) bool { return strings.HasPrefix(t, sigstoreBundlePrefix) }

// evidenceArtifact reports whether a referrer of artifact type t may hold
// signatures or attestations.
func evidenceArtifact(t string) bool {
	return isBundleType(t) || t == cosignSigArtifact || t == cosignAttArtifact || t == notation.ArtifactType
}

// evidenceLayerType reports whether a layer of media type t is a
// signature or an attestation.
func evidenceLayerType(t string) bool {
	return isBundleType(t) || t == sigstore.CosignSimpleSigningMediaType || t == sigstore.DSSEEnvelopeMediaType || notation.EnvelopeType(t)
}

// evidenceLayer is one layer of an evidence manifest.
type evidenceLayer struct {
	MediaType   string
	Digest      blob.Digest
	Size        int64
	Annotations map[string]string
}

// parseEvidence parses body as an evidence manifest: an image manifest
// with at least one layer, every one a signature or attestation. ok is
// false for anything else.
func parseEvidence(body []byte) ([]evidenceLayer, bool) {
	m, err := parseUpstreamManifest(body)
	if err != nil || m.IsIndex() || len(m.Layers) == 0 {
		return nil, false
	}
	for _, l := range m.Layers {
		if !evidenceLayerType(l.MediaType) {
			return nil, false
		}
	}
	var raw struct {
		Layers []struct {
			Annotations map[string]string `json:"annotations"`
		} `json:"layers"`
	}
	if json.Unmarshal(body, &raw) != nil || len(raw.Layers) != len(m.Layers) {
		return nil, false
	}
	out := make([]evidenceLayer, len(m.Layers))
	for i, l := range m.Layers {
		out[i] = evidenceLayer{MediaType: l.MediaType, Digest: l.Digest, Size: l.Size, Annotations: raw.Layers[i].Annotations}
	}
	return out, true
}

// Config media types an evidence manifest may have.
const (
	mediaTypeEmpty       = "application/vnd.oci.empty.v1+json"
	mediaTypeOCIConfig   = "application/vnd.oci.image.config.v1+json"
	mediaTypeDockerImage = "application/vnd.docker.container.image.v1+json"
	// maxEvidenceConfigBytes bounds the config of an evidence manifest;
	// cosign's is a few hundred bytes.
	maxEvidenceConfigBytes = 64 << 10
)

// provenEvidence reports whether body, a manifest of image name, is an
// evidence manifest by its content and not only its labels, so that it
// may be served on its subject's verdict: parseEvidence accepts it, it
// has at most maxEvidenceLayers layers, each at most
// sigstore.MaxBundleBytes and all within maxEvidenceBytes, each read
// from st parses as a sigstore bundle (a tar does not), and its config
// cannot start a process (the OCI empty config, or an image config with
// no os, architecture or command, as cosign writes). A manifest that
// fails any of these, or whose content cannot be read, is judged as
// itself.
func provenEvidence(ctx context.Context, st evidenceStore, name string, body []byte) bool {
	layers, ok := parseEvidence(body)
	if !ok || len(layers) > maxEvidenceLayers {
		return false
	}
	var total int64
	for _, l := range layers {
		if l.Size <= 0 || l.Size > sigstore.MaxBundleBytes {
			return false
		}
		total += l.Size
	}
	if total > maxEvidenceBytes {
		return false
	}
	m, err := parseUpstreamManifest(body)
	if err != nil || m.Config == nil || !inertConfig(ctx, st, name, *m.Config) {
		return false
	}
	for _, l := range layers {
		data, err := st.layer(ctx, name, l.Digest, l.Size)
		if err != nil {
			return false
		}
		if !evidenceBytes(l, data) {
			return false
		}
	}
	return true
}

// tagSchemaSubject returns the manifest the referrers tag schema's tag
// names: "sha256-<hex>", with no suffix, is the tag of the index listing
// the referrers of sha256:<hex> (OCI distribution spec, "Referrers Tag
// Schema"). ok is false for any other tag, cosign's ".sig" and ".att"
// included.
func tagSchemaSubject(tag string) (blob.Digest, bool) {
	if strings.Contains(tag, ".") {
		return blob.Digest{}, false
	}
	return meta.FallbackTagSubject(tag)
}

// provenReferrersIndex reports whether body, a manifest of image name, is
// a referrers tag schema index by its content, so that under that
// schema's tag it may be served on the verdict of the manifest the tag
// names: an index without a subject of at most maxEvidenceManifests
// entries, each a manifest the image holds that provenEvidence accepts,
// their layers within maxEvidenceBytes together. Nothing signs such an
// index, and a client reads it only to find the evidence it lists. An
// index that lists anything a container runtime could run, or more than
// the evidence reader reads, is judged as itself.
func provenReferrersIndex(ctx context.Context, st evidenceStore, name string, body []byte) bool {
	m, err := parseUpstreamManifest(body)
	if err != nil || !m.IsIndex() || !m.Subject.IsZero() || len(m.Manifests) > maxEvidenceManifests {
		return false
	}
	var total int64
	bodies := make([][]byte, 0, len(m.Manifests))
	for _, d := range m.Manifests {
		b, err := st.manifest(ctx, name, d.Digest)
		if err != nil {
			return false
		}
		layers, ok := parseEvidence(b)
		if !ok {
			return false
		}
		for _, l := range layers {
			total += max(l.Size, 0)
		}
		if total > maxEvidenceBytes {
			return false
		}
		bodies = append(bodies, b)
	}
	for _, b := range bodies {
		if !provenEvidence(ctx, st, name, b) {
			return false
		}
	}
	return true
}

// inertConfig reports whether config c of an evidence manifest of image
// name cannot start a process.
func inertConfig(ctx context.Context, st evidenceStore, name string, c Descriptor) bool {
	if c.Size <= 0 || c.Size > maxEvidenceConfigBytes {
		return false
	}
	switch c.MediaType {
	case mediaTypeEmpty, mediaTypeOCIConfig, mediaTypeDockerImage, notation.ArtifactType:
	default:
		return false
	}
	data, err := st.layer(ctx, name, c.Digest, c.Size)
	if err != nil {
		return false
	}
	// notation's config, under either media type, is the empty object.
	if c.MediaType == mediaTypeEmpty || c.MediaType == notation.ArtifactType {
		return string(data) == "{}"
	}
	var cfg struct {
		OS           string `json:"os"`
		Architecture string `json:"architecture"`
		Config       struct {
			Entrypoint []string `json:"Entrypoint"`
			Cmd        []string `json:"Cmd"`
		} `json:"config"`
	}
	// Docker and containerd read configs with encoding/json v1, which
	// matches names case-insensitively: {"OS": "linux"} is an os.
	if json.Unmarshal(data, &cfg, json.MatchCaseInsensitiveNames(true)) != nil {
		return false
	}
	return cfg.OS == "" && cfg.Architecture == "" && len(cfg.Config.Entrypoint) == 0 && len(cfg.Config.Cmd) == 0
}

// evidenceBytes reports whether data, the bytes of evidence layer l, are
// what the layer's media type says: a Notary Project signature envelope,
// or something that parses as a sigstore bundle (layerBundle).
func evidenceBytes(l evidenceLayer, data []byte) bool {
	if notation.EnvelopeType(l.MediaType) {
		_, err := notation.Parse(l.MediaType, data)
		return err == nil
	}
	b, err := layerBundle(l, data)
	if err != nil {
		return false
	}
	_, err = sigstore.ParseBundle(b)
	return err == nil
}

// layerBundle is the bundle JSON of an evidence layer with bytes data:
// the bytes of a sigstore bundle layer, the converted form of a legacy
// cosign layer (sigstore.CosignLayer.Bundle).
func layerBundle(l evidenceLayer, data []byte) ([]byte, error) {
	if isBundleType(l.MediaType) {
		return data, nil
	}
	return sigstore.CosignLayer{MediaType: l.MediaType, Data: data, Annotations: l.Annotations}.Bundle()
}

// evidenceSubject returns the manifest an evidence manifest is about: its
// subject, or the digest its cosign tag names. ok is false for a manifest
// with neither.
func evidenceSubject(m Manifest, tag string) (blob.Digest, bool) {
	if !m.Subject.IsZero() {
		return m.Subject, true
	}
	return meta.FallbackTagSubject(tag)
}

// evidenceStore is where a repository's evidence is read: its hosted
// store, or its upstream registry.
type evidenceStore interface {
	// referrers returns the digests of the referrers of subject in image
	// name whose artifact type may hold evidence, at most
	// maxEvidenceManifests.
	referrers(ctx context.Context, name string, subject blob.Digest) ([]blob.Digest, error)
	// tagged returns the manifest tag of image name, or an error wrapping
	// errNoEvidence when there is none.
	tagged(ctx context.Context, name, tag string) ([]byte, error)
	// manifest returns manifest d of image name.
	manifest(ctx context.Context, name string, d blob.Digest) ([]byte, error)
	// layer returns blob d of image name, of size bytes (at most
	// sigstore.MaxBundleBytes).
	layer(ctx context.Context, name string, d blob.Digest, size int64) ([]byte, error)
	// indexes returns the digests of indexes of image name that list
	// manifest child, in byte order, at most maxParentCandidates.
	indexes(ctx context.Context, name string, child blob.Digest) ([]blob.Digest, error)
}

// errEvidenceBudget is why evidence beyond maxEvidenceBytes is not read.
var errEvidenceBudget = fmt.Errorf("over the %d bytes one manifest's signatures may read", maxEvidenceBytes)

// evidenceReader reads one manifest's evidence within the bounds: at
// most maxEvidenceBundles bundles and maxEvidenceBytes bytes, each blob
// and manifest read once, each bundle kept once.
type evidenceReader struct {
	st      evidenceStore
	name    string
	left    int64
	bundles int
	seen    map[blob.Digest]bool
	blobs   map[blob.Digest][]byte
	// subjects are the manifests Notary Project signatures were found
	// attached to (subject); nil for one that could not be read.
	subjects map[blob.Digest]*notation.Descriptor
	errs     []error
}

// subject returns manifest d as a signature's payload must name it: its
// digest, media type and size as the repository holds it, read once. ok
// is false when it cannot be read, which is reported as unreadable
// evidence: a signature was found and cannot be judged.
func (r *evidenceReader) subject(ctx context.Context, d blob.Digest) (notation.Descriptor, bool) {
	if s, read := r.subjects[d]; read {
		if s == nil {
			return notation.Descriptor{}, false
		}
		return *s, true
	}
	if r.subjects == nil {
		r.subjects = map[blob.Digest]*notation.Descriptor{}
	}
	r.subjects[d] = nil
	body, err := r.st.manifest(ctx, r.name, d)
	if err != nil {
		r.unreadable("manifest "+d.String(), err)
		return notation.Descriptor{}, false
	}
	m, err := parseUpstreamManifest(body)
	if err != nil {
		r.unreadable("manifest "+d.String(), err)
		return notation.Descriptor{}, false
	}
	s := notation.Descriptor{MediaType: m.MediaType, Digest: d.String(), Size: int64(len(body))}
	r.subjects[d] = &s
	return s, true
}

// full reports whether the reader holds maxEvidenceBundles bundles, after
// which it reads nothing more.
func (r *evidenceReader) full() bool { return r.bundles >= maxEvidenceBundles }

func (r *evidenceReader) unreadable(what string, err error) {
	r.errs = append(r.errs, fmt.Errorf("%w: %s: %w", provenance.ErrEvidenceUnreadable, what, err))
}

// charge takes n bytes from the budget, or reports that they are not
// there (an unreadable error is recorded).
func (r *evidenceReader) charge(what string, n int64) bool {
	if n > r.left {
		r.left = 0
		r.unreadable(what, errEvidenceBudget)
		return false
	}
	r.left -= n
	return true
}

// collectEvidence reads the bundles of manifest subject of image name
// from st, then those of the indexes listing it (with Bundle.Digest set
// to the index's digest): the first maxParentIndexes of them that have
// any. It reads at most maxEvidenceBundles bundles and maxEvidenceBytes
// bytes, each blob read once and each bundle kept once. A failure to list is returned as it is (the
// source could not say whether evidence exists); a failure to read what
// was listed, a layer over sigstore.MaxBundleBytes and evidence over the
// byte budget wrap provenance.ErrEvidenceUnreadable. Either comes with
// what was read.
func collectEvidence(ctx context.Context, st evidenceStore, name string, subject blob.Digest) ([]provenance.Bundle, error) {
	r := &evidenceReader{st: st, name: name, left: maxEvidenceBytes, seen: map[blob.Digest]bool{}, blobs: map[blob.Digest][]byte{}}
	out := r.collectOne(ctx, subject)
	parents, err := st.indexes(ctx, name, subject)
	if err != nil {
		r.errs = append(r.errs, fmt.Errorf("indexes listing %s: %w", subject, err))
	}
	read := 0
	for _, p := range parents[:min(len(parents), maxParentCandidates)] {
		if read == maxParentIndexes || r.full() {
			break
		}
		bs := r.collectOne(ctx, p)
		if len(bs) > 0 {
			read++
		}
		for _, b := range bs {
			b.Digest = p.String()
			out = append(out, b)
		}
	}
	if len(r.errs) > 0 {
		return out, fmt.Errorf("oci: signatures of %s@%s: %w", name, subject, errors.Join(r.errs...))
	}
	return out, nil
}

// collectOne reads the bundles of manifest d: its evidence referrers,
// then its cosign .sig and .att tags.
func (r *evidenceReader) collectOne(ctx context.Context, d blob.Digest) []provenance.Bundle {
	type found struct {
		body   []byte
		source string
	}
	var manifests []found
	st, name := r.st, r.name
	add := func(body []byte, source string) {
		if k := blob.Sum(body); !r.seen[k] {
			r.seen[k] = true
			manifests = append(manifests, found{body, source})
		}
	}
	refs, err := st.referrers(ctx, name, d)
	if err != nil {
		r.errs = append(r.errs, fmt.Errorf("referrers of %s: %w", d, err))
	}
	// The referrers tag schema: an index tagged sha256-<hex> listing the
	// referrers a client could not attach through the API (or copied
	// without it), or an evidence manifest a copy left under that tag.
	tag := "sha256-" + d.Hex()
	switch body, err := st.tagged(ctx, name, tag); {
	case errors.Is(err, errNoEvidence):
	case err != nil:
		r.errs = append(r.errs, fmt.Errorf("tag %s: %w", tag, err))
	case !r.charge("tag "+tag, int64(len(body))):
	default:
		if m, err := parseUpstreamManifest(body); err == nil && m.IsIndex() {
			for _, desc := range m.Manifests {
				if evidenceArtifact(desc.ArtifactType) && !slices.Contains(refs, desc.Digest) {
					refs = append(refs, desc.Digest)
				}
			}
		} else {
			add(body, provenance.SourceCosignTag)
		}
	}
	for _, ref := range refs[:min(len(refs), maxEvidenceManifests)] {
		if r.seen[ref] {
			continue
		}
		body, err := st.manifest(ctx, name, ref)
		if err != nil {
			r.unreadable("referrer "+ref.String(), err)
			continue
		}
		if !r.charge("referrer "+ref.String(), int64(len(body))) {
			break
		}
		add(body, provenance.SourceReferrer)
	}
	for _, suffix := range []string{".sig", ".att"} {
		tag := "sha256-" + d.Hex() + suffix
		body, err := st.tagged(ctx, name, tag)
		switch {
		case errors.Is(err, errNoEvidence):
			continue
		case err != nil:
			r.errs = append(r.errs, fmt.Errorf("tag %s: %w", tag, err))
			continue
		case !r.charge("tag "+tag, int64(len(body))):
			continue
		}
		add(body, provenance.SourceCosignTag)
	}
	var out []provenance.Bundle
	for _, m := range manifests {
		layers, ok := parseEvidence(m.body)
		if !ok {
			continue
		}
		for _, l := range layers[:min(len(layers), maxEvidenceLayers)] {
			if r.full() {
				return out
			}
			// A blob is read (and charged) once, but every layer naming it
			// is converted: a legacy layer's bundle is its bytes and its
			// annotations, and two signers of one image sign the same
			// simple signing payload. Bundles are deduplicated instead.
			data, read := r.blobs[l.Digest]
			if !read {
				r.blobs[l.Digest] = nil // tried: a failure is reported once
				if l.Size > sigstore.MaxBundleBytes {
					r.unreadable("layer "+l.Digest.String(), fmt.Errorf("%d bytes, over the %d a bundle may have", l.Size, sigstore.MaxBundleBytes))
					continue
				}
				if !r.charge("layer "+l.Digest.String(), l.Size) {
					return out
				}
				var err error
				if data, err = st.layer(ctx, name, l.Digest, l.Size); err != nil {
					r.unreadable("layer "+l.Digest.String(), err)
					continue
				}
				r.blobs[l.Digest] = data
			}
			if data == nil {
				continue
			}
			found := provenance.Bundle{Source: m.source}
			if notation.EnvelopeType(l.MediaType) {
				subject, ok := r.subject(ctx, d)
				if !ok {
					continue
				}
				found = provenance.NotationSignature{MediaType: l.MediaType, Envelope: data, Subject: subject}.Bundle()
			} else if found.Data, err = layerBundle(l, data); err != nil {
				continue // malformed: nothing to verify
			}
			k := blob.Sum(found.Data)
			if r.seen[k] {
				continue
			}
			r.seen[k] = true
			out = append(out, found)
			r.bundles++
		}
	}
	return out
}

// readBlob reads blob d of at most limit bytes from bs and checks its
// digest.
func readBlob(ctx context.Context, bs blob.Store, d blob.Digest, limit int64) ([]byte, error) {
	rc, _, err := bs.Get(ctx, d)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	b, err := io.ReadAll(io.LimitReader(rc, limit+1))
	switch {
	case err != nil:
		return nil, err
	case int64(len(b)) > limit:
		return nil, fmt.Errorf("blob %s is larger than %d bytes", d, limit)
	case blob.Digest(sha256.Sum256(b)) != d:
		return nil, fmt.Errorf("blob %s does not match its digest", d)
	}
	return b, nil
}

// hostedEvidence reads a hosted repository's evidence from its store.
type hostedEvidence struct {
	repo  string
	store meta.OCI
	blobs blob.Store
}

func (e hostedEvidence) referrers(ctx context.Context, name string, subject blob.Digest) ([]blob.Digest, error) {
	ms, err := e.store.ListOCIReferrers(ctx, meta.OCIReferrerFilter{Repo: e.repo, Name: name, Subject: subject, Limit: maxReferrers})
	if err != nil {
		return nil, err
	}
	var out []blob.Digest
	for _, m := range ms {
		if evidenceArtifact(m.ArtifactType) && len(out) < maxEvidenceManifests {
			out = append(out, m.Digest)
		}
	}
	return out, nil
}

func (e hostedEvidence) tagged(ctx context.Context, name, tag string) ([]byte, error) {
	d, err := e.store.GetOCITag(ctx, e.repo, name, tag)
	if errors.Is(err, meta.ErrNotFound) {
		return nil, fmt.Errorf("%w: %w", errNoEvidence, err)
	}
	if err != nil {
		return nil, err
	}
	return e.manifest(ctx, name, d)
}

func (e hostedEvidence) manifest(ctx context.Context, name string, d blob.Digest) ([]byte, error) {
	if _, err := e.store.GetOCIManifest(ctx, e.repo, name, d); err != nil {
		return nil, err
	}
	return readBlob(ctx, e.blobs, d, MaxManifestBytes)
}

func (e hostedEvidence) layer(ctx context.Context, name string, d blob.Digest, size int64) ([]byte, error) {
	if _, err := e.store.GetOCIBlobLink(ctx, e.repo, name, d); err != nil {
		return nil, err
	}
	return readBlob(ctx, e.blobs, d, size)
}

func (e hostedEvidence) indexes(ctx context.Context, name string, child blob.Digest) ([]blob.Digest, error) {
	return e.store.ListOCIIndexes(ctx, e.repo, name, child, maxParentCandidates)
}

// proxyEvidence reads a proxy repository's evidence from its upstream
// registry, through the handler's fetches: cached as the handler caches
// them, so a signature the rules read is the one a client then pulls.
type proxyEvidence struct{ h *ProxyHandler }

func (e proxyEvidence) referrers(ctx context.Context, name string, subject blob.Digest) ([]blob.Digest, error) {
	doc, err := e.h.up.Document(ctx, upstream.DocumentRequest{
		Key:      "referrers/" + name + "@" + subject.String(),
		URL:      apiPath(name, "referrers", subject.String()),
		Header:   http.Header{"Accept": {MediaTypeImageIndex}},
		MaxBytes: MaxManifestBytes,
		Scope:    scope(name),
	})
	switch {
	case errors.Is(err, upstream.ErrNotFound):
		return nil, nil // no referrers API: the tag schema is read instead
	case err != nil:
		return nil, err
	}
	body, err := io.ReadAll(doc.Body)
	_ = doc.Body.Close()
	if err != nil {
		return nil, err
	}
	m, err := parseUpstreamManifest(body)
	if err != nil || !m.IsIndex() {
		return nil, fmt.Errorf("the upstream's referrers of %s are not an index", subject)
	}
	var out []blob.Digest
	for _, d := range m.Manifests {
		if evidenceArtifact(d.ArtifactType) && len(out) < maxEvidenceManifests {
			out = append(out, d.Digest)
		}
	}
	return out, nil
}

func (e proxyEvidence) tagged(ctx context.Context, name, tag string) ([]byte, error) {
	f, err := e.h.manifestByTag(ctx, name, tag)
	if errors.Is(err, upstream.ErrNotFound) {
		return nil, fmt.Errorf("%w: %w", errNoEvidence, err)
	}
	if err != nil {
		return nil, err
	}
	return f.body, nil
}

func (e proxyEvidence) manifest(ctx context.Context, name string, d blob.Digest) ([]byte, error) {
	f, err := e.h.manifestByDigest(ctx, name, d)
	if err != nil {
		return nil, err
	}
	return f.body, nil
}

func (e proxyEvidence) layer(ctx context.Context, name string, d blob.Digest, size int64) ([]byte, error) {
	art, err := e.h.up.Artifact(ctx, upstream.ArtifactRequest{
		Key:      meta.ArtifactKey{Coordinates: coords(name, d), Filename: blobFile},
		URL:      apiPath(name, "blobs", d.String()),
		Expect:   d,
		MaxBytes: max(size, 1),
		Scope:    scope(name),
	})
	if err != nil {
		return nil, err
	}
	defer art.Body.Close()
	b, err := io.ReadAll(io.LimitReader(art.Body, size+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) != size {
		return nil, fmt.Errorf("blob %s is %d bytes, not the %d its manifest says", d, len(b), size)
	}
	return b, nil
}

// indexes is the first index seen listing child (the proxy records it
// when the index passes policy), if any.
func (e proxyEvidence) indexes(ctx context.Context, name string, child blob.Digest) ([]blob.Digest, error) {
	p, ok, err := e.h.up.Linked(ctx, viaKey(name, child))
	if err != nil || !ok {
		return nil, err
	}
	return []blob.Digest{p}, nil
}

// evidenceSource is an oci repository's provenance.Source.
type evidenceSource struct {
	st  evidenceStore
	rec *provenance.Recorder
	// record records the genuine keyless bundles it reads (a proxy's,
	// whose upstream may forget them); a hosted repository recorded them
	// when they were pushed.
	record bool
	log    *slog.Logger
}

// Fetch implements provenance.Source: the bundles of the manifest with
// digest in image c.Name.
func (s *evidenceSource) Fetch(ctx context.Context, c coord.Coordinates, digest string) ([]provenance.Bundle, error) {
	if c.Ecosystem != config.FormatOCI {
		return nil, nil
	}
	d, err := blob.ParseDigest(digest)
	if err != nil {
		return nil, fmt.Errorf("oci: artifact digest %q: %w", digest, err)
	}
	bundles, err := collectEvidence(ctx, s.st, c.Name, d)
	if s.record {
		s.recordUpstream(ctx, c, digest, bundles)
	}
	return bundles, err
}

// recordUpstream records the bundles of the manifest with digest itself
// (not its indexes') that are genuine keyless signatures over it, up to
// maxRecordedUpstream per manifest. Failures are logged: the bundles
// reach the rules either way.
func (s *evidenceSource) recordUpstream(ctx context.Context, c coord.Coordinates, digest string, bundles []provenance.Bundle) {
	if s.rec == nil || len(bundles) == 0 || inquiry.Active(ctx) {
		return
	}
	rows, err := s.rec.Store.ListAttestations(ctx, c)
	if err != nil {
		s.log.WarnContext(ctx, "oci: listing attestations failed", "coords", c.String(), "err", err)
		return
	}
	known, n := map[blob.Digest]bool{}, 0
	for _, a := range rows {
		if a.ArtifactDigest == digest {
			known[a.BundleDigest] = true
			if a.Source == provenance.SourceUpstream {
				n++
			}
		}
	}
	for _, b := range bundles {
		// A Notary Project signature has no anchor without a rule's trust
		// store, as a key-signed bundle has none without a rule's key.
		if b.Digest != "" || b.Source == provenance.SourceNotation || known[blob.Digest(sha256.Sum256(b.Data))] || n >= maxRecordedUpstream {
			continue
		}
		chk, err := s.rec.Check(b.Data, digest)
		if err != nil {
			continue // not a genuine keyless signature over it: nothing to keep
		}
		if _, err := s.rec.Save(ctx, c, chk, provenance.SourceUpstream); err != nil {
			s.log.WarnContext(ctx, "oci: recording an upstream signature failed", "coords", c.String(), "err", err)
			continue
		}
		n++
	}
}

var (
	_ format.AttestationFormat       = Format{}
	_ format.HostedAttestationFormat = Format{}
)

// AttestationSource implements format.AttestationFormat: the signatures
// and attestations an oci proxy's upstream holds, recorded through
// deps.Provenance.
func (Format) AttestationSource(repo config.Repository, deps format.Deps) (provenance.Source, error) {
	if deps.Upstream == nil {
		return nil, errors.New("oci: Deps.Upstream is required")
	}
	h := &ProxyHandler{repo: repo.Name, up: deps.Upstream, log: logger(deps.Logger), repairTimeout: repairTimeoutFor(repo)}
	return &evidenceSource{st: proxyEvidence{h: h}, rec: deps.Provenance, record: true, log: h.log.With("repo", repo.Name)}, nil
}

// HostedAttestationSource implements format.HostedAttestationFormat: the
// signatures and attestations an oci hosted repository holds.
func (Format) HostedAttestationSource(repo config.Repository, deps format.Deps) (provenance.Source, error) {
	if deps.OCI == nil || deps.Blobs == nil {
		return nil, errors.New("oci: Deps.OCI and Deps.Blobs are required")
	}
	log := logger(deps.Logger)
	return &evidenceSource{st: hostedEvidence{repo: repo.Name, store: deps.OCI, blobs: deps.Blobs}, log: log.With("repo", repo.Name)}, nil
}

func logger(l *slog.Logger) *slog.Logger {
	if l == nil {
		return slog.New(slog.DiscardHandler)
	}
	return l
}

// maxPushedSubjects bounds the subjects one push's signatures are checked
// against and recorded for (recordPushed).
const maxPushedSubjects = 4

// recordPushed records the bundles of m, an evidence manifest with bytes
// body just stored under image name (and the tags the push set, if any),
// as attestations of its subject: each that is a genuine keyless
// signature over the subject (provenance.Recorder.Check), so that the
// record serves audit, the UI and promotion. The subject is the
// manifest's own, or without one each that a legacy cosign tag among tags
// names; every layer is read once however many those are. A key-signed
// bundle has no anchor without a rule's key and is not recorded; the
// rules read every bundle from the repository either way. An SBOM a
// bundle attests is indexed whoever signed it (sboms.go), and so is a VEX
// document (vex.go). Failures are
// logged and fail nothing: the push stored what the client sent.
func (h *Handler) recordPushed(ctx context.Context, name string, tags []string, m Manifest, body []byte) {
	rec := h.deps.Provenance
	if rec == nil {
		return
	}
	var subjects []blob.Digest
	if !m.Subject.IsZero() {
		subjects = []blob.Digest{m.Subject}
	}
	for _, t := range tags {
		s, ok := evidenceSubject(m, t)
		if !ok || slices.Contains(subjects, s) {
			continue
		}
		// Each subject costs a verification of every layer. A legacy
		// signature manifest has one cosign tag; a push naming more
		// subjects than this is recorded for the first few only (the rules
		// read every bundle from the repository either way).
		if len(subjects) == maxPushedSubjects {
			h.log.WarnContext(ctx, "oci: a push names more legacy signature subjects than are recorded", "repo", h.repo, "image", name, "recorded", maxPushedSubjects)
			break
		}
		subjects = append(subjects, s)
	}
	if len(subjects) == 0 {
		return
	}
	layers, ok := parseEvidence(body)
	if !ok {
		return
	}
	for _, l := range layers[:min(len(layers), maxEvidenceLayers)] {
		// A Notary Project signature is not recorded, as a key-signed
		// bundle is not: it has no anchor without a rule's trust store.
		if l.Size > sigstore.MaxBundleBytes || notation.EnvelopeType(l.MediaType) {
			continue
		}
		data, err := readBlob(ctx, h.deps.Blobs, l.Digest, l.Size)
		if err != nil {
			h.log.WarnContext(ctx, "oci: reading a pushed signature failed", "repo", h.repo, "coords", coords(name, subjects[0]).String(), "err", err)
			continue
		}
		b, err := layerBundle(l, data)
		if err != nil {
			continue
		}
		for _, subject := range subjects {
			c := coords(name, subject)
			chk, err := rec.Check(b, subject.String())
			if err != nil {
				h.indexBundle(ctx, name, subject, b)
				continue
			}
			h.bundleVEX(ctx, name, subject, b) // Save indexes an SBOM.
			if _, err := rec.Save(ctx, c, chk, provenance.SourceOCIPush); err != nil {
				h.log.WarnContext(ctx, "oci: recording a pushed signature failed", "repo", h.repo, "coords", c.String(), "err", err)
			}
		}
	}
}

// hostedSubject returns the manifest row a manifest m (bytes of digest d,
// read by tag when tag is set) of image name is judged by, when the image
// holds it. That is the subject of an evidence manifest (provenEvidence):
// its subject field or, without one, the manifest its cosign tag names.
// It is also the manifest the referrers tag schema's tag (sha256-<hex>)
// names, for the index read by that tag (provenReferrersIndex). ok is
// false for any other manifest, which is judged as itself: among them an
// evidence manifest with no subject field read by digest, whatever lists
// it.
func (h *Handler) hostedSubject(ctx context.Context, name, tag string, m meta.OCIManifest) (meta.OCIManifest, bool, error) {
	none := meta.OCIManifest{}
	index := m.MediaType == MediaTypeImageIndex || m.MediaType == MediaTypeDockerManifestList
	subject := m.Subject
	if subject.IsZero() {
		var ok bool
		if subject, ok = meta.FallbackTagSubject(tag); !ok {
			return none, false, nil
		}
	}
	body, err := readBlob(ctx, h.deps.Blobs, m.Digest, MaxManifestBytes)
	if err != nil {
		return none, false, fmt.Errorf("oci: manifest %s of %s: %w", m.Digest, name, err)
	}
	st := hostedEvidence{repo: h.repo, store: h.store, blobs: h.deps.Blobs}
	if !provenEvidence(ctx, st, name, body) {
		// The referrers tag schema's index, read by its tag.
		if _, ok := tagSchemaSubject(tag); !ok || !index || !m.Subject.IsZero() || !provenReferrersIndex(ctx, st, name, body) {
			return none, false, nil
		}
	}
	s, err := h.store.GetOCIManifest(ctx, h.repo, name, subject)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		return none, false, nil
	case err != nil:
		return none, false, err
	}
	return s, true, nil
}

// proxySubject returns the subject an evidence manifest m (bytes body,
// fetched by tag when tag is set) of image name (upstream) is judged by,
// fetched from the upstream: ok is false for any other manifest, and for
// one whose subject cannot be fetched, which are judged as themselves.
func (h *ProxyHandler) proxySubject(ctx context.Context, name, tag string, m Manifest, body []byte) (fetched, bool) {
	subject, ok := evidenceSubject(m, tag)
	if !ok {
		return fetched{}, false
	}
	if !provenEvidence(ctx, proxyEvidence{h: h}, name, body) {
		return fetched{}, false
	}
	f, err := h.manifestByDigest(ctx, name, subject)
	if err != nil {
		return fetched{}, false
	}
	return f, true
}
