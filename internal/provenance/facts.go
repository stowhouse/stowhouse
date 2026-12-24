package provenance

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/sigstore"
)

// Bundle is one sigstore bundle a Source found for an artifact, not yet
// verified.
type Bundle struct {
	// Data is the bundle JSON.
	Data []byte
	// Source says where it came from ("upstream", "referrer"), as
	// meta.Attestation.Source does.
	Source string
	// Digest, when set and not the digest the bundle was fetched for, is
	// the digest of an OCI index that lists that manifest, and the bundle
	// is about the index: a Source sets it only for an index it found
	// listing the manifest (see IndexCoversChildren). The rules verify
	// such a bundle against the index's digest, and count it for the
	// manifest only when the rule lets an index's signature cover the
	// manifests it lists.
	Digest string
}

// Source fetches the attestation bundles an ecosystem publishes for an
// artifact, beyond those stowhouse stores: npm's attestations endpoint,
// PyPI's integrity API, OCI referrers. Each ecosystem's proxy implements
// one (M4-SIG-3 to SIG-5); hosted repositories need none, their bundles
// are stored. The metadata stage needs no Source: its hint is a
// policy.VersionInfo field the format handler fills from the document it
// already parsed.
type Source interface {
	// Fetch returns the bundles published for the artifact with digest
	// ("<algorithm>:<hex>", in the ecosystem's algorithm, see
	// DigestAlgorithm) of version c, or none. An error means the source
	// could not answer (upstream down); the rule's on_error then decides,
	// unless a stored bundle verifies. An error wrapping
	// ErrEvidenceUnreadable means the source knows bundles exist but could
	// not read them, which the rules refuse rather than leave to on_error.
	// An error wrapping ErrEvidenceStale, returned with the bundles, is
	// not a failure: the source answered from a document kept past its
	// TTL because upstream failed. The bundles count and the verdict is
	// as for a fresh answer, but a refusal built on it is not remembered
	// (refusal_ttl).
	Fetch(ctx context.Context, c coord.Coordinates, digest string) ([]Bundle, error)
}

// ErrEvidenceStale is wrapped by the error a Source returns beside its
// bundles when it answered from an upstream document kept past its TTL
// because upstream failed (upstream.Document.Stale, max_stale). It is not
// a failure: the rules judge the bundles as usual, and only leave a
// refusal built on them out of the decision cache.
var ErrEvidenceStale = errors.New("provenance: attestations read from a stale upstream document")

// Evidence is what the provenance and signature rules need from the policy
// engine's facts source (policy.Options.Facts): the attestation facts, and
// the trusted root to verify them against. Facts implements it; a rule of
// either type refuses to build on a facts source that does not.
type Evidence interface {
	policy.Facts
	// TrustedRoots gives the trusted root to verify against now.
	TrustedRoots() sigstore.RootSource
}

// Store is the part of the metadata store Facts reads.
type Store interface {
	ListAttestations(ctx context.Context, c coord.Coordinates) ([]meta.Attestation, error)
}

// Facts is the attestation evidence for policy rules: the bundles the
// metadata store holds for a version (meta.Attestations, their bytes in the
// blob store) and those its Sources fetch, as policy.Facts of kind
// policy.FactAttestation, together with the node's trusted root. It holds
// no other kind of fact. It is safe for concurrent use.
type Facts struct {
	store   Store
	blobs   blob.Store
	roots   sigstore.RootSource
	sources []Source
}

// NewFacts returns the evidence of store and blobs, verified against roots,
// with bundles fetched from sources besides.
func NewFacts(store Store, blobs blob.Store, roots sigstore.RootSource, sources ...Source) *Facts {
	return &Facts{store: store, blobs: blobs, roots: roots, sources: sources}
}

// TrustedRoots implements Evidence.
func (f *Facts) TrustedRoots() sigstore.RootSource { return f.roots }

// StoredFacts implements policy.Facts for policy.FactAttestation: the
// stored attestations of c whose artifact digest is digest (every artifact
// of c when digest is ""), oldest first, then the bundles each Source
// fetches for digest that are not stored already; for an artifact ctx
// carries the evidence of (WithBundles), that evidence in the Sources'
// place. Data is the bundle JSON.
//
// A Source that fails does not hide what the others found: the facts found
// are returned together with the error, so that a rule can still allow on
// a bundle that verifies and leave the decision to on_error otherwise. A
// store or blob failure returns only the error.
func (f *Facts) StoredFacts(ctx context.Context, kind policy.FactKind, c coord.Coordinates, digest string) ([]policy.Fact, error) {
	if kind != policy.FactAttestation {
		return nil, nil
	}
	rows, err := listAttestations(ctx, f.store, c)
	if err != nil {
		return nil, fmt.Errorf("provenance: attestations of %s: %w", c, err)
	}
	var (
		out  []policy.Fact
		seen = map[blob.Digest]bool{}
	)
	for _, a := range rows {
		if digest != "" && a.ArtifactDigest != digest {
			continue
		}
		data, err := readBundle(ctx, f.blobs, a)
		if err != nil {
			return nil, err
		}
		seen[a.BundleDigest] = true
		out = append(out, policy.Fact{Kind: policy.FactAttestation, Digest: a.ArtifactDigest, Source: a.Source, RecordedAt: a.CreatedAt, Data: data})
	}
	if digest == "" {
		return out, nil
	}
	for p, _ := ctx.Value(pendingKey{}).(*pending); p != nil; p = p.prev {
		if p.c != c || p.chk.Digest != digest {
			continue
		}
		if sum := blob.Digest(sha256.Sum256(p.chk.Bundle)); !seen[sum] {
			seen[sum] = true
			out = append(out, policy.Fact{Kind: policy.FactAttestation, Digest: digest, Source: p.source, Data: p.chk.Bundle})
		}
	}
	if cr := carriedFor(ctx, c, digest); cr != nil {
		// The request brought the artifact's evidence: the Sources are not
		// asked (WithBundles).
		for _, b := range cr.bundles {
			sum := blob.Digest(sha256.Sum256(b.Data))
			if seen[sum] {
				continue
			}
			seen[sum] = true
			about := digest
			if b.Digest != "" {
				about = b.Digest
			}
			out = append(out, policy.Fact{Kind: policy.FactAttestation, Digest: about, Source: b.Source, Data: b.Data})
		}
		if cr.err != nil {
			return out, fmt.Errorf("provenance: fetching attestations of %s: %w", c, cr.err)
		}
		return out, nil
	}
	var errs []error
	var stale error
	for _, s := range f.sources {
		bundles, err := s.Fetch(ctx, c, digest)
		switch {
		case errors.Is(err, ErrEvidenceStale):
			stale = err
		case err != nil:
			errs = append(errs, err)
		}
		for _, b := range bundles {
			sum := blob.Digest(sha256.Sum256(b.Data))
			if seen[sum] {
				continue
			}
			seen[sum] = true
			about := digest
			if b.Digest != "" {
				about = b.Digest
			}
			out = append(out, policy.Fact{Kind: policy.FactAttestation, Digest: about, Source: b.Source, Data: b.Data})
		}
	}
	if len(errs) > 0 {
		return out, fmt.Errorf("provenance: fetching attestations of %s: %w", c, errors.Join(errs...))
	}
	if stale != nil {
		// Reported only when every source answered: a failure already
		// keeps a refusal from being remembered.
		return out, stale
	}
	return out, nil
}

// readBundle reads a stored attestation's bundle from blobs, refusing one
// whose size is not the recorded size.
func readBundle(ctx context.Context, blobs blob.Store, a meta.Attestation) ([]byte, error) {
	rc, _, err := blobs.Get(ctx, a.BundleDigest)
	if err != nil {
		return nil, fmt.Errorf("provenance: attestation %d of %s: bundle %s: %w", a.ID, a.Coordinates, a.BundleDigest, err)
	}
	defer rc.Close()
	var buf bytes.Buffer
	if _, err := io.Copy(&buf, io.LimitReader(rc, a.BundleSize+1)); err != nil {
		return nil, fmt.Errorf("provenance: attestation %d of %s: bundle %s: %w", a.ID, a.Coordinates, a.BundleDigest, err)
	}
	if int64(buf.Len()) != a.BundleSize {
		return nil, fmt.Errorf("provenance: attestation %d of %s: bundle %s is not the %d bytes recorded", a.ID, a.Coordinates, a.BundleDigest, a.BundleSize)
	}
	return buf.Bytes(), nil
}

type pendingKey struct{}

// pending is a checked bundle a request carries as evidence for one
// artifact without it being stored.
type pending struct {
	c      coord.Coordinates
	chk    *Checked
	source string
	// prev is the bundle ctx carried before, or nil.
	prev *pending
}

// WithPending returns ctx carrying chk, a bundle Recorder.Check passed for
// the artifact of version c, as evidence the rules see beside the stored
// bundles (StoredFacts) while they judge that artifact in ctx, without
// storing it, together with any bundles ctx carries already (a PyPI
// upload carries several). A publish judges its own bundles this way and
// stores them (Recorder.Save) only once they are judged, so a refused
// publish leaves nothing behind.
func WithPending(ctx context.Context, c coord.Coordinates, chk *Checked, source string) context.Context {
	prev, _ := ctx.Value(pendingKey{}).(*pending)
	return context.WithValue(ctx, pendingKey{}, &pending{c: c, chk: chk, source: source, prev: prev})
}

type carriedKey struct{}

// carried is the evidence a request carries for one artifact.
type carried struct {
	c       coord.Coordinates
	digest  string
	bundles []Bundle
	err     error
	// prev is what ctx carried before, or nil.
	prev *carried
}

// WithBundles returns ctx carrying bundles and err as what the facts'
// Sources would answer for the artifact with digest of version c: while
// the rules judge that artifact in ctx, StoredFacts returns the stored
// bundles, then these, with err (nil, or what a Source returns beside its
// bundles, as provenance.ErrEvidenceUnreadable), and asks no Source.
// Nothing is stored. A bundle's Digest means what it means from a Source:
// the bundle is about an index listing the artifact. An OCI promotion
// carries this way the evidence its target will hold for an image once
// the promotion commits (ADR 0035, PROMO-3): the target's Sources read
// what it holds now, which lacks what the promotion brings and may
// include a signature it replaces. The rules verify carried bundles as
// they verify any other.
func WithBundles(ctx context.Context, c coord.Coordinates, digest string, bundles []Bundle, err error) context.Context {
	prev, _ := ctx.Value(carriedKey{}).(*carried)
	return context.WithValue(ctx, carriedKey{}, &carried{c: c, digest: digest, bundles: bundles, err: err, prev: prev})
}

// carriedFor returns what ctx carries for the artifact with digest of
// version c (the innermost WithBundles for it), or nil.
func carriedFor(ctx context.Context, c coord.Coordinates, digest string) *carried {
	for p, _ := ctx.Value(carriedKey{}).(*carried); p != nil; p = p.prev {
		if p.c == c && p.digest == digest {
			return p
		}
	}
	return nil
}
