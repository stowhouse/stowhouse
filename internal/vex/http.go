package vex

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/osv"
	"github.com/stowhouse/stowhouse/internal/sbom"
)

// UploadPattern is the route of the upload API (ADR 0101): a VEX document for
// a version of a hosted repository, sent by whoever may publish that package,
// as an SBOM is (sbom.UploadPattern).
const UploadPattern = "PUT /api/v1/hosted/{repo}/vex/{name}/{version}"

// Subject is what a document is ingested for.
type Subject struct {
	Target
	// Source is one of meta's VEXSource constants and Actor who sent it.
	Source, Actor string
}

// Ingest reads the document data and stores what it states about s. The
// request of ctx is the one that sent it.
func Ingest(ctx context.Context, store meta.VEXDocuments, s Subject, data []byte) (meta.VEXDocument, bool, error) {
	p, err := Parse(data, s.Target)
	if err != nil {
		return meta.VEXDocument{}, false, err
	}
	return store.PutVEX(ctx, meta.VEXDocument{Coordinates: s.Coordinates, ArtifactDigest: s.Digest, Format: p.Format, SpecVersion: p.SpecVersion,
		Author: p.Author, DocumentDigest: blob.Sum(data), DocumentSize: int64(len(data)), Statements: p.Statements, Source: s.Source,
		CreatedAt: time.Now(), CreatedBy: s.Actor, Personal: auth.IdentityFrom(ctx).OwnerUserID() != 0})
}

// Upload serves UploadPattern. Its fields are required, except Log.
type Upload struct {
	Store   meta.VEXDocuments
	Content sbom.Content
	// Repository finds a repository by name: the server's current routes,
	// file and runtime.
	Repository func(name string) (config.Repository, bool)
	Auth       sbom.Authorizer
	Audit      *audit.Recorder
	// TrustedProxies are believed for the audited client address.
	TrustedProxies []netip.Prefix
	// Log receives failures (never a credential); nil discards.
	Log *slog.Logger
}

// SummaryJSON is a stored document as the APIs return it, without its
// statements.
type SummaryJSON struct {
	ID          int64  `json:"id"`
	Package     string `json:"package"`
	Version     string `json:"version"`
	Format      string `json:"format"`
	SpecVersion string `json:"spec_version"`
	Author      string `json:"author,omitempty"`
	// File is the path of the file it is about, or "" for an OCI manifest.
	File           string    `json:"file,omitempty"`
	ArtifactDigest string    `json:"artifact_digest"`
	DocumentDigest string    `json:"document_digest"`
	DocumentSize   int64     `json:"document_size"`
	Statements     int       `json:"statement_count"`
	Source         string    `json:"source"`
	CreatedAt      time.Time `json:"created_at"`
	CreatedBy      string    `json:"created_by,omitempty"`
}

// Summary renders d, a document about the file at path.
func Summary(d meta.VEXDocument, path string) SummaryJSON {
	return SummaryJSON{ID: d.ID, Package: d.Coordinates.Name, Version: d.Coordinates.Version, Format: d.Format, SpecVersion: d.SpecVersion,
		Author: d.Author, File: path, ArtifactDigest: d.ArtifactDigest.String(), DocumentDigest: d.DocumentDigest.String(), DocumentSize: d.DocumentSize,
		Statements: len(d.Statements), Source: d.Source, CreatedAt: d.CreatedAt, CreatedBy: d.CreatedBy}
}

// ServeHTTP routes the request to the repository's guard, which
// authenticates it as a publish to that repository, then to upload. Only
// hosted repositories take documents; anything else is 404.
func (u *Upload) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("repo")
	repo, ok := u.Repository(name)
	if !ok || repo.Type != config.TypeHosted {
		writeError(w, http.StatusNotFound, fmt.Sprintf("no hosted repository %q", name))
		return
	}
	u.Auth.WritableMiddleware(name, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.upload(w, r, repo)
	})).ServeHTTP(w, r)
}

// upload stores what the body states about the version. The guard has let a
// token that may write somewhere in repo through; the package's own path is
// checked here, as an SBOM's is.
func (u *Upload) upload(w http.ResponseWriter, r *http.Request, repo config.Repository) {
	ctx := r.Context()
	name := osv.NormalizeName(config.OSVEcosystem(repo.Format), r.PathValue("name"))
	version := r.PathValue("version")
	if err := u.Auth.AuthorizeRequest(r, repo.Name, auth.ActionWrite, name); err != nil {
		u.Auth.Deny(w, r, repo.Name, err)
		return
	}
	c := coord.Coordinates{Ecosystem: repo.Ecosystem(), Name: name, Version: version}
	if err := c.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	art, err := sbom.Target(ctx, u.Content, repo, name, version, r.URL.Query().Get("file"))
	if err != nil {
		u.fail(w, r, err)
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, meta.MaxVEXDocumentBytes))
	if err != nil {
		if tooLarge := new(http.MaxBytesError); !errors.As(err, &tooLarge) {
			err = fmt.Errorf("%w: the body could not be read", ErrInvalid)
		} else {
			err = fmt.Errorf("%w: more than %d bytes", ErrTooLarge, meta.MaxVEXDocumentBytes)
		}
		u.fail(w, r, err)
		return
	}
	req := audit.Request{Repo: repo.Name, ClientIP: audit.ClientIP(r, u.TrustedProxies), Principal: auth.Principal(ctx)}
	d, created, err := Ingest(ctx, u.Store, Subject{Target: Target{Coordinates: c, Digest: art.Digest}, Source: meta.VEXSourceUpload, Actor: req.Principal}, data)
	if err != nil {
		u.fail(w, r, err)
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
		_ = u.Audit.Activity(ctx, req, audit.Activity{Action: meta.ActionVEXUpload, Coordinates: c,
			Reason: fmt.Sprintf("stored %s %s VEX document %s (%d statements) for %s", d.Format, d.SpecVersion, d.DocumentDigest, len(d.Statements), art.Digest),
			Attrs:  []slog.Attr{slog.String("artifact_digest", art.Digest.String()), slog.String("document_digest", d.DocumentDigest.String())}})
	}
	writeJSON(w, status, Summary(d, art.Path))
}

// fail answers an upload error with its status, logging a 500.
func (u *Upload) fail(w http.ResponseWriter, r *http.Request, err error) {
	var status int
	switch {
	case errors.Is(err, ErrTooLarge):
		status = http.StatusRequestEntityTooLarge
	case errors.Is(err, ErrUnsupported):
		status = http.StatusUnsupportedMediaType
	case errors.Is(err, sbom.ErrNoContent):
		status = http.StatusNotFound
	case errors.Is(err, ErrInvalid), errors.Is(err, meta.ErrInvalid):
		status = http.StatusBadRequest
	default:
		if u.Log != nil {
			u.Log.LogAttrs(r.Context(), slog.LevelError, "vex: upload failed", slog.String("path", r.URL.Path), slog.String("error", err.Error()))
		}
		writeError(w, http.StatusInternalServerError, "internal error; the server log has the details")
		return
	}
	writeError(w, status, err.Error())
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, struct {
		Error string `json:"error"`
		Code  string `json:"code"`
	}{msg, format.ErrorCode(status)})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
