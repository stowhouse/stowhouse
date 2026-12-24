package sbom

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/osv"
)

// UploadPattern is the route of the upload API (ADR 0036): an SBOM for a
// version of a hosted repository, sent by whoever may publish that
// package, as CI pipelines do. A package name is one path segment: the "/"
// of a scoped npm name or an image name is sent as %2F.
const UploadPattern = "PUT /api/v1/hosted/{repo}/sboms/{name}/{version}"

// Authorizer is the repository authentication Upload runs behind: the
// server's *auth.Authenticator.
type Authorizer interface {
	WritableMiddleware(repo string, next http.Handler) http.Handler
	AuthorizeRequest(r *http.Request, repo string, action auth.Action, path string) error
	Deny(w http.ResponseWriter, r *http.Request, repo string, err error)
}

// Upload serves UploadPattern. Its fields are required, except Log.
type Upload struct {
	Ingester *Ingester
	Content  Content
	// Repository finds a repository by name: the server's current routes,
	// file and runtime.
	Repository func(name string) (config.Repository, bool)
	Auth       Authorizer
	Audit      *audit.Recorder
	// TrustedProxies are believed for the audited client address.
	TrustedProxies []netip.Prefix
	// Log receives failures (never a credential); nil discards.
	Log *slog.Logger
	// MaxInFlight bounds the uploads this node parses at once; one more is
	// refused with 503 and Retry-After. Zero means DefaultMaxInFlight.
	MaxInFlight int

	once  sync.Once
	slots chan struct{}
}

// DefaultMaxInFlight is how many uploads a node parses at once unless
// Upload.MaxInFlight says otherwise. A parse holds little memory (the
// decoder's buffer and one component), but each holds a request body and
// a blob write open for up to meta.MaxSBOMDocumentBytes, so the bound
// keeps a burst of large uploads from tying up a node.
const DefaultMaxInFlight = 4

// acquire takes an upload slot, or reports that every slot is taken; the
// caller calls the returned release once done.
func (u *Upload) acquire() (release func(), ok bool) {
	u.once.Do(func() { u.slots = make(chan struct{}, cmp.Or(u.MaxInFlight, DefaultMaxInFlight)) })
	select {
	case u.slots <- struct{}{}:
		return func() { <-u.slots }, true
	default:
		return nil, false
	}
}

// SummaryJSON is an SBOM as the APIs return it, without its components.
type SummaryJSON struct {
	ID          int64  `json:"id"`
	Package     string `json:"package"`
	Version     string `json:"version"`
	Format      string `json:"format"`
	SpecVersion string `json:"spec_version"`
	Name        string `json:"name,omitempty"`
	Tool        string `json:"tool,omitempty"`
	// File is the path of the file the SBOM describes, or "" for an OCI
	// manifest.
	File           string    `json:"file,omitempty"`
	ArtifactDigest string    `json:"artifact_digest"`
	DocumentDigest string    `json:"document_digest"`
	DocumentSize   int64     `json:"document_size"`
	MediaType      string    `json:"media_type"`
	Components     int       `json:"component_count"`
	Source         string    `json:"source"`
	CreatedAt      time.Time `json:"created_at"`
	CreatedBy      string    `json:"created_by"`
}

// Summary renders s, an SBOM of the file at path.
func Summary(s meta.SBOM, path string) SummaryJSON {
	return SummaryJSON{ID: s.ID, Package: s.Coordinates.Name, Version: s.Coordinates.Version, Format: s.Format,
		SpecVersion: s.SpecVersion, Name: s.Name, Tool: s.Tool, File: path, ArtifactDigest: s.ArtifactDigest.String(),
		DocumentDigest: s.DocumentDigest.String(), DocumentSize: s.DocumentSize, MediaType: MediaType(s.Format, s.Encoding),
		Components: s.Components, Source: s.Source, CreatedAt: s.CreatedAt, CreatedBy: s.CreatedBy}
}

// ServeHTTP routes the request to the repository's guard, which
// authenticates it as a publish to that repository, then to upload.
// Only hosted repositories take SBOMs; anything else is 404.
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

// upload stores the body as an SBOM of the version: the guard has let a
// token that may write somewhere in repo through; the package's own path
// is checked here, as a publish's is, against the name in the canonical
// form the format's publish authorizes and stores (PyPI's PEP 503 form;
// npm, generic and oci names as given).
func (u *Upload) upload(w http.ResponseWriter, r *http.Request, repo config.Repository) {
	ctx := r.Context()
	name := osv.NormalizeName(config.OSVEcosystem(repo.Format), r.PathValue("name"))
	version := r.PathValue("version")
	if err := u.Auth.AuthorizeRequest(r, repo.Name, auth.ActionWrite, name); err != nil {
		u.Auth.Deny(w, r, repo.Name, err)
		return
	}
	release, ok := u.acquire()
	if !ok {
		w.Header().Set("Retry-After", "1")
		writeError(w, http.StatusServiceUnavailable, "too many SBOM uploads in progress on this node; retry shortly")
		return
	}
	defer release()
	kind, ok := KindForMediaType(r.Header.Get("Content-Type"))
	if !ok {
		writeError(w, http.StatusUnsupportedMediaType, "Content-Type must be one of "+strings.Join(MediaTypes(), ", "))
		return
	}
	c := coord.Coordinates{Ecosystem: repo.Ecosystem(), Name: name, Version: version}
	if err := c.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	art, err := Target(ctx, u.Content, repo, name, version, r.URL.Query().Get("file"))
	if err != nil {
		u.fail(w, r, err)
		return
	}
	req := audit.Request{Repo: repo.Name, ClientIP: audit.ClientIP(r, u.TrustedProxies), Principal: auth.Principal(ctx)}
	row, created, err := u.Ingester.IngestKind(ctx, Subject{Coordinates: c, ArtifactDigest: art.Digest, Source: meta.SBOMSourceUpload,
		Actor: req.Principal}, kind, r.Body)
	if err != nil {
		u.fail(w, r, err)
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
		_ = u.Audit.Activity(ctx, req, audit.Activity{Action: meta.ActionSBOMUpload, Coordinates: c,
			Reason: fmt.Sprintf("stored %s %s SBOM %s (%d components) for %s", row.Format, row.SpecVersion, row.DocumentDigest,
				row.Components, art.Digest),
			Attrs: []slog.Attr{slog.String("artifact_digest", art.Digest.String()), slog.String("document_digest", row.DocumentDigest.String())}})
	}
	writeJSON(w, status, Summary(row, art.Path))
}

// fail answers an upload error with its status, logging a 500.
func (u *Upload) fail(w http.ResponseWriter, r *http.Request, err error) {
	var status int
	switch {
	case errors.Is(err, ErrTooLarge):
		status = http.StatusRequestEntityTooLarge
	case errors.Is(err, ErrUnsupported):
		status = http.StatusUnsupportedMediaType
	case errors.Is(err, ErrNoContent):
		status = http.StatusNotFound
	case errors.Is(err, ErrInvalid), errors.Is(err, meta.ErrInvalid):
		status = http.StatusBadRequest
	case errors.Is(err, meta.ErrBlobUnpinned):
		// Garbage collection is deleting the document's blob; the retry
		// uploads it again.
		w.Header().Set("Retry-After", format.RetryAfterUnpinned)
		status = http.StatusServiceUnavailable
	default:
		if u.Log != nil {
			u.Log.LogAttrs(r.Context(), slog.LevelError, "sbom: upload failed",
				slog.String("path", r.URL.Path), slog.String("error", err.Error()))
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

// writeJSON writes v; encoding/json escapes markup in strings.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
