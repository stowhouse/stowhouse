package oci

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/url"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/inquiry"
)

// A repository with oci.redirect_downloads answers the GET of a blob with a
// redirect to a signed URL of the blob store (ADR 0126), once access is
// decided and the blob is known to be stored. Manifests are never redirected:
// they are small, and policy and download counts are theirs.

// redirectsKey is the context key of WithRedirects.
type redirectsKey struct{}

// WithRedirects marks a request of a client, which can follow a redirect.
// Without it blobs are always streamed, so that code that calls a handler
// itself gets the bytes.
func WithRedirects(ctx context.Context) context.Context {
	return context.WithValue(ctx, redirectsKey{}, true)
}

// redirector answers the blob requests of one repository with redirects. The
// zero value never does.
type redirector struct {
	repo   string
	signer blob.URLSigner // Nil when the repository does not redirect.
	deps   format.Deps
	log    *slog.Logger
}

func newRedirector(repo config.Repository, deps format.Deps, log *slog.Logger) redirector {
	x := redirector{repo: repo.Name, deps: deps, log: log}
	if repo.OCI != nil && repo.OCI.RedirectDownloads {
		x.signer, _ = deps.Blobs.(blob.URLSigner)
	}
	return x
}

// conditions are the headers whose meaning depends on stowhouse's ETag. The
// store has another one, so a request with any of them is not redirected.
var conditions = []string{"If-Match", "If-None-Match", "If-Modified-Since", "If-Unmodified-Since", "If-Range"}

// wants reports whether r may be answered with a redirect. The URL works from
// every address, so a token that does not gets none (ADR 0130).
func (x redirector) wants(r *http.Request) bool {
	if x.signer == nil || r.Method != http.MethodGet || r.Context().Value(redirectsKey{}) == nil || inquiry.Active(r.Context()) ||
		auth.IdentityFrom(r.Context()).AddressBound() {
		return false
	}
	for _, h := range conditions {
		if r.Header.Get(h) != "" {
			return false
		}
	}
	return true
}

// sign returns the URL to redirect r to for the blob d of size bytes, or nil
// when stowhouse is to serve it.
func (x redirector) sign(r *http.Request, d blob.Digest, size int64) *url.URL {
	ctx := r.Context()
	u, err := x.signer.SignURL(ctx, d, size)
	switch {
	case errors.Is(err, blob.ErrNotFound) || ctx.Err() != nil:
		return nil // Reading the blob says so better.
	case err != nil:
		x.log.WarnContext(ctx, "oci: signing a URL of the blob store failed, serving the blob", "repo", x.repo, "digest", d.String(), "err", err)
		if x.deps.Metrics != nil {
			x.deps.Metrics.BlobRedirect(x.repo, false)
		}
		return nil
	case u == nil:
		return nil
	}
	// Validation compares the store's host with server.base_url. A client
	// may have come by another name.
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if config.KeepsCredentials(host, u.Hostname()) {
		return nil
	}
	return u
}

// answer redirects r to u and records s. The URL lets anyone read the blob,
// so it goes nowhere but into the answer.
func (x redirector) answer(w http.ResponseWriter, r *http.Request, u *url.URL, s audit.Serve) {
	ctx := r.Context()
	hdr := w.Header()
	// What describes the blob is the store's to say.
	for _, k := range []string{"Content-Type", "ETag", "Accept-Ranges"} {
		hdr.Del(k)
	}
	hdr.Set("Docker-Content-Digest", s.Digest)
	hdr.Set("Location", u.String())
	hdr.Set("Cache-Control", "no-store")
	hdr.Set("Referrer-Policy", "no-referrer")
	hdr.Set("Content-Length", "0")
	// 307, which the distribution specification names for this.
	w.WriteHeader(http.StatusTemporaryRedirect)
	if x.deps.Metrics != nil {
		x.deps.Metrics.BlobRedirect(x.repo, true)
	}
	s.Redirected = true
	if err := x.deps.Audit.Serve(ctx, format.AuditRequest(r, x.repo, x.deps.TrustedProxies), s); err != nil {
		x.log.ErrorContext(ctx, "oci: audit serve", "repo", x.repo, "coords", s.Coordinates.String(), "err", err)
	}
}
