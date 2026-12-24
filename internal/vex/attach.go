package vex

import (
	"context"
	"errors"
	"log/slog"
	"strings"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/sigstore"
)

// PredicateType is the in-toto predicate type of an OpenVEX document (cosign
// attest --type openvex); its versions follow it after a "/".
const PredicateType = "https://openvex.dev/ns"

// IsPredicateType reports whether t is PredicateType in some version.
func IsPredicateType(t string) bool {
	return t == PredicateType || strings.HasPrefix(t, PredicateType+"/")
}

// Attacher stores the VEX documents attached to an image as OCI artifacts.
// The push that brought one was not sending a document to be checked, so one
// that is refused, or that cannot be stored, is logged and fails nothing. It
// is safe for concurrent use.
type Attacher struct {
	store meta.VEXDocuments
	log   *slog.Logger
}

// NewAttacher returns an Attacher storing in store. log nil discards.
func NewAttacher(store meta.VEXDocuments, log *slog.Logger) *Attacher {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Attacher{store: store, log: log}
}

// AttachStatement stores the document that st, an in-toto statement about the
// manifest artifact of version c, carries as its predicate; one of another
// predicate type is ignored. The caller has checked that the statement names
// the artifact.
func (a *Attacher) AttachStatement(ctx context.Context, c coord.Coordinates, artifact blob.Digest, st *sigstore.Statement, actor string) {
	if IsPredicateType(st.PredicateType) {
		a.AttachDocument(ctx, c, artifact, st.Predicate, actor)
	}
}

// AttachDocument stores the document data, attached to the manifest artifact
// of version c.
func (a *Attacher) AttachDocument(ctx context.Context, c coord.Coordinates, artifact blob.Digest, data []byte, actor string) {
	attrs := []any{"coords", c.String()}
	d, created, err := Ingest(ctx, a.store, Subject{Target: Target{Coordinates: c, Digest: artifact}, Source: meta.VEXSourceReferrer, Actor: actor}, data)
	switch {
	case errors.Is(err, ErrInvalid), errors.Is(err, ErrUnsupported), errors.Is(err, ErrTooLarge), errors.Is(err, meta.ErrInvalid):
		a.log.WarnContext(ctx, "vex: an attached VEX document was refused", append(attrs, "err", err)...)
	case err != nil:
		a.log.ErrorContext(ctx, "vex: an attached VEX document was not stored", append(attrs, "err", err)...)
	case created:
		a.log.InfoContext(ctx, "vex: stored an attached VEX document", append(attrs, "format", d.Format,
			"document_digest", d.DocumentDigest.String(), "statements", len(d.Statements))...)
	}
}
