package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"

	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/format/npm"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/provenance"
	"github.com/stowhouse/stowhouse/internal/sigstore"
)

// attestationRoute is the hosted attestation upload (ADR 0034). It lives
// beside the admin API's hosted routes but is a repository write, not an
// admin operation: it needs a token that may write the package in the
// repository, as a publish does, and is served whether or not the UI and
// admin API are enabled. Go's mux prefers it to the admin API's catch-all.
const attestationRoute = "PUT " + api.Prefix + "hosted/{repo}/attestations/{name}/{version}"

// putAttestation answers attestationRoute: it stores a sigstore bundle for
// a version of a hosted npm or PyPI repository (provenance.Uploader), 201
// when it is new and 200 when the same bundle was stored already. The
// request is authenticated like a publish to the repository (401 without
// credentials, 403 for a token that may not write the package). Errors
// are JSON {"error": "..."}: 404 for a repository that is not hosted npm
// or PyPI or a version it does not hold, 400 for a malformed name, version
// or bundle, 413 for a bundle over the parser's bound, 422 for a bundle
// that covers none of the version's files or is no genuine keyless
// signature over one under the trusted root, or a version that holds as
// many attestations as it may, and 503 with Retry-After while garbage
// collection is deleting the same bundle's blob.
func (s *Server) putAttestation(w http.ResponseWriter, r *http.Request) {
	repo := r.PathValue("repo")
	route := s.router.snapshot()[repo]
	if route == nil || route.repo.Type != config.TypeHosted || !provenance.Uploads(route.repo.Format) {
		writeJSONError(w, http.StatusNotFound, fmt.Sprintf("no hosted npm or pypi repository %q takes attestations", repo))
		return
	}
	s.authn.WritableMiddleware(repo, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.storeAttestation(w, r, route.repo)
	})).ServeHTTP(w, r)
}

// storeAttestation is putAttestation for an authenticated request to a
// repository that takes attestations.
func (s *Server) storeAttestation(w http.ResponseWriter, r *http.Request, repo config.Repository) {
	ctx := r.Context()
	name := provenance.PackageName(repo.Format, r.PathValue("name"))
	if err := s.authn.AuthorizeRequest(r, repo.Name, auth.ActionWrite, name); err != nil {
		s.authn.Deny(w, r, repo.Name, err)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, sigstore.MaxBundleBytes))
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		writeJSONError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("bundle larger than %d bytes", sigstore.MaxBundleBytes))
		return
	case err != nil:
		writeJSONError(w, http.StatusBadRequest, "reading the bundle: "+err.Error())
		return
	}
	up := provenance.Uploader{Store: s.meta, Blobs: s.blobs, Roots: s.sigstore, SBOMs: s.sboms}
	upload := provenance.Upload{Repo: repo.Name, Ecosystem: repo.Format, Name: name, Version: r.PathValue("version"), Bundle: body}
	if repo.Format == config.FormatNPM {
		// The packument lists the bundle as a publish with provenance
		// would (SIG-6): dist.attestations, in the upload's transaction.
		upload.Metadata = func(predicateType string) *meta.MetadataSet {
			return npm.DistAttestations(repo.Name, name, upload.Version, predicateType)
		}
	}
	res, err := up.Upload(ctx, upload)
	if err != nil {
		status := http.StatusInternalServerError
		switch {
		case errors.Is(err, meta.ErrBlobUnpinned):
			// Garbage collection is deleting the bundle's blob; the retry
			// stores it again.
			w.Header().Set("Retry-After", format.RetryAfterUnpinned)
			status = http.StatusServiceUnavailable
		case errors.Is(err, coord.ErrInvalid), errors.Is(err, sigstore.ErrInvalidBundle):
			status = http.StatusBadRequest
		case errors.Is(err, meta.ErrNotFound):
			status = http.StatusNotFound
		case errors.Is(err, provenance.ErrNotCovered), errors.Is(err, sigstore.ErrUnverified), errors.Is(err, meta.ErrInvalid):
			status = http.StatusUnprocessableEntity
		}
		if status == http.StatusInternalServerError {
			s.log.ErrorContext(ctx, "hosted: attestation upload failed", "repo", repo.Name, "err", err)
			writeJSONError(w, status, "internal error; the server log has the details")
			return
		}
		writeJSONError(w, status, err.Error())
		return
	}
	first := res.Attestations[0]
	digests := make([]string, len(res.Attestations))
	for i, a := range res.Attestations {
		digests[i] = a.ArtifactDigest
	}
	if err := s.audit.Activity(ctx, format.AuditRequest(r, repo.Name, s.cfg.Server.TrustedProxyPrefixes()), audit.Activity{
		Action: meta.ActionHostedAttestation, Coordinates: res.Coordinates,
		Reason: fmt.Sprintf("attestation %s for %d file(s)", first.BundleDigest, len(digests)),
		Attrs: []slog.Attr{slog.String("bundle_digest", first.BundleDigest.String()), slog.String("predicate_type", first.PredicateType),
			slog.String("artifact_digests", strings.Join(digests, " "))},
	}); err != nil {
		s.log.ErrorContext(ctx, "hosted: audit", "repo", repo.Name, "action", meta.ActionHostedAttestation, "err", err)
	}
	status := http.StatusOK
	if res.Created {
		status = http.StatusCreated
	}
	writeJSON(w, status, struct {
		Repository      string   `json:"repository"`
		Coordinates     string   `json:"coordinates"`
		BundleDigest    string   `json:"bundle_digest"`
		PredicateType   string   `json:"predicate_type,omitempty"`
		ArtifactDigests []string `json:"artifact_digests"`
	}{repo.Name, res.Coordinates.String(), first.BundleDigest.String(), first.PredicateType, digests})
}

// writeJSON writes v as a JSON response that is never cached.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// writeJSONError writes {"error": msg}.
func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, struct {
		Error string `json:"error"`
		Code  string `json:"code"`
	}{msg, format.ErrorCode(status)})
}
