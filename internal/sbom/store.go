package sbom

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/sigstore"
)

// Ingester stores SBOMs: the document in the blob store, the row and its
// components in the metadata store. It is safe for concurrent use.
type Ingester struct {
	store meta.SBOMs
	blobs blob.Store
	now   func() time.Time
}

// NewIngester returns an Ingester over store and blobs, both required. now
// is the clock; nil means time.Now.
func NewIngester(store meta.SBOMs, blobs blob.Store, now func() time.Time) *Ingester {
	if now == nil {
		now = time.Now
	}
	return &Ingester{store: store, blobs: blobs, now: now}
}

// Subject is what a document describes and where it came from.
type Subject struct {
	// Coordinates are the version (with Version set).
	Coordinates coord.Coordinates
	// ArtifactDigest is the sha256 of the bytes the document describes.
	ArtifactDigest blob.Digest
	// Source is a meta.SBOMSource* value, and Actor who sent the
	// document (a token name, or the subsystem).
	Source string
	Actor  string
}

// errAborted ends the blob write of a document that failed to parse.
var errAborted = errors.New("sbom: document refused")

// Ingest is IngestKind for a JSON document of format.
func (in *Ingester) Ingest(ctx context.Context, s Subject, format string, r io.Reader) (meta.SBOM, bool, error) {
	return in.IngestKind(ctx, s, Kind{Format: format}, r)
}

// IngestKind parses a document of kind k from r while streaming it into
// the blob store, then records it for s: the stored row and whether it is
// new (false when the version already had this document for the
// artifact). A refused document stores nothing; its error wraps ErrInvalid
// or ErrUnsupported, and a store's refusal (such as the per-version cap)
// wraps meta.ErrInvalid.
func (in *Ingester) IngestKind(ctx context.Context, s Subject, k Kind, r io.Reader) (meta.SBOM, bool, error) {
	if MediaType(k.Format, k.Encoding) == "" {
		return meta.SBOM{}, false, fmt.Errorf("%w: %q", ErrUnsupported, k.String())
	}
	pr, pw := io.Pipe()
	type put struct {
		info blob.Info
		err  error
	}
	done := make(chan put, 1)
	go func() {
		info, err := in.blobs.Put(ctx, pr, blob.Digest{})
		// Unblock the parser if the store stopped reading early.
		_ = pr.CloseWithError(cmpErr(err, io.ErrClosedPipe))
		done <- put{info, err}
	}()
	doc, perr := ParseKind(k, io.TeeReader(r, pw))
	if perr != nil {
		_ = pw.CloseWithError(fmt.Errorf("%w: %w", errAborted, perr))
	} else {
		_ = pw.Close()
	}
	p := <-done
	switch {
	case perr != nil && (p.err == nil || errors.Is(p.err, errAborted)):
		return meta.SBOM{}, false, perr
	case p.err != nil:
		return meta.SBOM{}, false, fmt.Errorf("sbom: store document for %s: %w", s.Coordinates, p.err)
	}
	row := meta.SBOM{
		Coordinates: s.Coordinates, ArtifactDigest: s.ArtifactDigest, Format: doc.Format, SpecVersion: doc.SpecVersion, Encoding: doc.Encoding,
		Name: doc.Name, Tool: doc.Tool, DocumentDigest: p.info.Digest, DocumentSize: p.info.Size, Pin: p.info.Pin,
		Components: len(doc.Components), Source: s.Source, CreatedAt: in.now(), CreatedBy: s.Actor,
	}
	if doc.Components == nil {
		doc.Components = []meta.SBOMComponent{}
	}
	stored, created, err := in.store.PutSBOM(ctx, row, doc.Components)
	if err != nil {
		return meta.SBOM{}, false, fmt.Errorf("sbom: record document for %s: %w", s.Coordinates, err)
	}
	return stored, created, nil
}

// cmpErr returns err, or def when err is nil.
func cmpErr(err, def error) error {
	if err == nil {
		return def
	}
	return err
}

// IngestStatement stores the SBOM an in-toto statement carries as its
// predicate (an SPDX or CycloneDX predicate type) for the artifact of
// version c with sha256 artifact, as Ingest does. The caller has checked
// that the statement is about that artifact; its other subjects are not
// recorded, since nothing here says which version they are. A statement of
// another predicate type is ErrUnsupported.
func (in *Ingester) IngestStatement(ctx context.Context, c coord.Coordinates, artifact blob.Digest, st *sigstore.Statement, actor string) (meta.SBOM, bool, error) {
	format, ok := FormatForPredicateType(st.PredicateType)
	if !ok {
		return meta.SBOM{}, false, fmt.Errorf("%w: predicate type %q", ErrUnsupported, st.PredicateType)
	}
	return in.Ingest(ctx, Subject{Coordinates: c, ArtifactDigest: artifact, Source: meta.SBOMSourceAttestation, Actor: actor},
		format, bytes.NewReader(st.Predicate))
}

// Facts gives policy rules the SBOMs stored for a version
// (policy.FactSBOM): each Fact's Data is the document as received.
type Facts struct {
	store meta.SBOMs
	blobs blob.Store
}

// NewFacts returns Facts over store and blobs, both required.
func NewFacts(store meta.SBOMs, blobs blob.Store) *Facts {
	return &Facts{store: store, blobs: blobs}
}

// StoredFacts implements policy.Facts for policy.FactSBOM; every other
// kind has none here. digest is "sha256:<hex>" or "" for every artifact
// of c; a digest of another algorithm matches nothing, since SBOMs are
// recorded by sha256.
func (f *Facts) StoredFacts(ctx context.Context, kind policy.FactKind, c coord.Coordinates, digest string) ([]policy.Fact, error) {
	if kind != policy.FactSBOM {
		return nil, nil
	}
	filter := meta.SBOMFilter{Coordinates: c}
	if digest != "" {
		d, err := blob.ParseDigest(digest)
		if err != nil {
			return nil, nil //nolint:nilerr // Another algorithm, or none: no SBOM is recorded under it.
		}
		filter.ArtifactDigest = d
	}
	rows, err := f.store.ListSBOMs(ctx, filter)
	if err != nil {
		return nil, fmt.Errorf("sbom: facts for %s: %w", c, err)
	}
	out := make([]policy.Fact, 0, len(rows))
	for _, r := range rows {
		if !r.Trusted() {
			continue
		}
		data, err := f.read(ctx, r.DocumentDigest)
		if err != nil {
			return nil, fmt.Errorf("sbom: facts for %s: %w", c, err)
		}
		out = append(out, policy.Fact{Kind: policy.FactSBOM, Digest: r.ArtifactDigest.String(), Source: r.Source,
			RecordedAt: r.CreatedAt, Data: data})
	}
	return out, nil
}

// read returns a stored document's bytes, verified against d.
func (f *Facts) read(ctx context.Context, d blob.Digest) ([]byte, error) {
	rc, _, err := f.blobs.Get(ctx, d)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(rc)
}
