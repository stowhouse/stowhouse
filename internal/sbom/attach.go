package sbom

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/sigstore"
)

// Attacher stores the SBOMs that arrive with something else: in an
// attestation of an artifact, or as an OCI artifact attached to an image
// (ADR 0036's ingest paths besides the upload API). What carried the SBOM
// has been stored by then and its client was not sending an SBOM to be
// checked, so a document that is refused, or that cannot be stored, is
// logged and fails nothing. It is safe for concurrent use.
type Attacher struct {
	in    *Ingester
	log   *slog.Logger
	slots chan struct{}
}

// NewAttacher returns an Attacher storing through in. log nil discards.
func NewAttacher(in *Ingester, log *slog.Logger) *Attacher {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Attacher{in: in, log: log, slots: make(chan struct{}, DefaultMaxInFlight)}
}

// AttachStatement stores the SBOM that st, an in-toto statement about the
// artifact of version c with sha256 artifact, carries as its predicate. A
// statement of any other predicate type is ignored. The caller has checked
// that the statement names the artifact (in whatever digest it signs).
func (a *Attacher) AttachStatement(ctx context.Context, c coord.Coordinates, artifact blob.Digest, st *sigstore.Statement, actor string) {
	if _, ok := FormatForPredicateType(st.PredicateType); !ok {
		return
	}
	_, _ = a.attach(ctx, Subject{Coordinates: c, ArtifactDigest: artifact, Source: meta.SBOMSourceAttestation, Actor: actor},
		func() (meta.SBOM, bool, error) { return a.in.IngestStatement(ctx, c, artifact, st, actor) })
}

// AttachDocument stores the document of media type mediaType
// (KindForMediaType) that open reads, an OCI artifact attached to the
// manifest artifact, for its version c.
func (a *Attacher) AttachDocument(ctx context.Context, c coord.Coordinates, artifact blob.Digest, mediaType string, open func() (io.ReadCloser, error), actor string) {
	s := Subject{Coordinates: c, ArtifactDigest: artifact, Source: meta.SBOMSourceReferrer, Actor: actor}
	_, _ = a.attach(ctx, s, func() (meta.SBOM, bool, error) {
		k, ok := KindForMediaType(mediaType)
		if !ok {
			return meta.SBOM{}, false, fmt.Errorf("%w: media type %q", ErrUnsupported, mediaType)
		}
		rc, err := open()
		if err != nil {
			return meta.SBOM{}, false, err
		}
		defer rc.Close()
		return a.in.IngestKind(ctx, s, k, rc)
	})
}

// AttachUpstream stores the SBOM that st carries as its predicate, an
// unsigned statement about the artifact of version c that an upstream sent
// along (ADR 0131), as one that nobody vouched for. The caller has checked
// that st names the artifact. A document that is refused is logged and is no
// error, since it will not become a better one; stored says whether one is
// there now.
func (a *Attacher) AttachUpstream(ctx context.Context, c coord.Coordinates, artifact blob.Digest, st *sigstore.Statement) (stored bool, err error) {
	format, ok := FormatForPredicateType(st.PredicateType)
	if !ok {
		return false, nil
	}
	s := Subject{Coordinates: c, ArtifactDigest: artifact, Source: meta.SBOMSourceUpstream, Actor: upstreamActor}
	return a.attach(ctx, s, func() (meta.SBOM, bool, error) { return a.in.Ingest(ctx, s, format, bytes.NewReader(st.Predicate)) })
}

// upstreamActor is who stores an SBOM an upstream sent: the name attestations
// from an upstream have (provenance.SourceUpstream).
const upstreamActor = "upstream"

// Attached says which SBOMs the artifact of version c has: one that counts as
// evidence (meta.SBOM.Trusted), and one that an upstream sent along.
func (a *Attacher) Attached(ctx context.Context, c coord.Coordinates, artifact blob.Digest) (trusted, upstream bool, err error) {
	rows, err := a.in.store.ListSBOMs(ctx, meta.SBOMFilter{Coordinates: c, ArtifactDigest: artifact, Limit: meta.MaxStoredSBOMsPerVersion})
	if err != nil {
		return false, false, fmt.Errorf("sbom: sboms of %s: %w", c, err)
	}
	for _, r := range rows {
		trusted, upstream = trusted || r.Trusted(), upstream || !r.Trusted()
	}
	return trusted, upstream, nil
}

// attach runs ingest in one of the slots, waiting for one while ctx lasts:
// a publish is worth the wait, where an upload is told to retry. It logs what
// comes of it; err is a failure that may pass, not a refused document.
func (a *Attacher) attach(ctx context.Context, s Subject, ingest func() (meta.SBOM, bool, error)) (stored bool, err error) {
	attrs := []any{"coords", s.Coordinates.String(), "artifact_digest", s.ArtifactDigest.String(), "source", s.Source}
	select {
	case a.slots <- struct{}{}:
		defer func() { <-a.slots }()
	case <-ctx.Done():
		a.log.WarnContext(ctx, "sbom: an attached SBOM was not indexed", append(attrs, "err", ctx.Err())...)
		return false, ctx.Err()
	}
	row, created, err := ingest()
	switch {
	case errors.Is(err, ErrInvalid), errors.Is(err, ErrUnsupported), errors.Is(err, meta.ErrInvalid):
		a.log.WarnContext(ctx, "sbom: an attached SBOM was refused and is not indexed", append(attrs, "err", err)...)
		return false, nil
	case err != nil:
		a.log.ErrorContext(ctx, "sbom: an attached SBOM was not indexed", append(attrs, "err", err)...)
		return false, err
	case created:
		a.log.InfoContext(ctx, "sbom: indexed an attached SBOM", append(attrs, "format", row.Format,
			"document_digest", row.DocumentDigest.String(), "components", row.Components)...)
	}
	return true, nil
}
