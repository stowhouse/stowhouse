package server

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format/oci"
)

// ociRouter serves /v2/, the root the OCI distribution spec fixes for a
// registry (ADR 0021). The first path segment after /v2/ picks an oci
// repository from the same route map /repository/ uses (router), and the
// rest of the path is that repository's image name and route:
// /v2/<repo>/<image...>/manifests/<ref> goes to <repo>'s handler (behind
// its authentication), which serves oci.MountPath(<repo>). Every
// response carries the Docker-Distribution-API-Version header, and every
// error the spec's JSON body, including the plain-text refusals of the
// authentication middleware (oci.TranslateErrors).
type ociRouter struct{ s *Server }

// ServeHTTP implements http.Handler for the "/v2/" subtree.
func (o ociRouter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set(oci.APIVersionHeader, oci.APIVersion)
	oci.TranslateErrors(http.HandlerFunc(o.route)).ServeHTTP(w, r)
}

// route dispatches a request below /v2/ as router dispatches /repository/:
// by the first escaped segment, unescaped on its own.
func (o ociRouter) route(w http.ResponseWriter, r *http.Request) {
	rest, ok := strings.CutPrefix(r.URL.EscapedPath(), config.OCIPrefix)
	if !ok {
		oci.WriteError(w, http.StatusNotFound, oci.CodeNameUnknown, "no such route")
		return
	}
	if rest == "" {
		// GET and HEAD of /v2/ itself are the base endpoint, mounted on
		// its own; anything else is not.
		w.Header().Set("Allow", "GET, HEAD")
		oci.WriteError(w, http.StatusMethodNotAllowed, oci.CodeUnsupported, "method not allowed")
		return
	}
	if r.URL.EscapedPath() == oci.CatalogPath {
		// GET and HEAD are mounted on their own (catalog).
		w.Header().Set("Allow", "GET, HEAD")
		oci.WriteError(w, http.StatusMethodNotAllowed, oci.CodeUnsupported, "method not allowed")
		return
	}
	segment, _, sub := strings.Cut(rest, "/")
	name, err := url.PathUnescape(segment)
	var route *repoRoute
	if err == nil {
		route = o.s.router.snapshot()[name]
	}
	if route == nil || route.repo.Format != config.FormatOCI || !sub {
		oci.WriteError(w, http.StatusNotFound, oci.CodeNameUnknown, "repository name not known to registry")
		return
	}
	// Only a client gets here: what calls a handler itself (promotion, an
	// inquiry) reads the bytes from the answer.
	route.handler.ServeHTTP(w, r.WithContext(oci.WithRedirects(r.Context())))
}

// catalog returns the handler of GET /v2/_catalog (ADR 0079), which lists
// the images of the repositories the router serves at the time.
func (o ociRouter) catalog() http.Handler {
	return &oci.Catalog{Store: o.s.meta, Auth: o.s.authn, Log: o.s.log, Repositories: func() map[string]config.Repository {
		routes := o.s.router.snapshot()
		out := make(map[string]config.Repository, len(routes))
		for name, route := range routes {
			out[name] = route.repo
		}
		return out
	}}
}

// base answers GET /v2/, which clients ask first to learn whether the
// registry speaks the spec and whether it needs credentials: 200 for a
// request that presents a valid token, or none while every oci repository is
// open to anonymous reads (anonymousBase);
// otherwise 401 with the Basic challenge clients answer with their stored
// credentials (a stowhouse token as the password), or 429 for a client
// that has failed too often.
//
// The anonymous 200 carries the Basic challenge too (RFC 9110 allows it
// on any response): containers/image (podman, skopeo, CRI-O) records the
// challenges of this one response and sends credentials only if there
// were any, so without it a push to a registry with anonymous read on
// never authenticates. docker, crane and oras ignore a challenge on a 200.
func (o ociRouter) base(w http.ResponseWriter, r *http.Request) {
	w.Header().Set(oci.APIVersionHeader, oci.APIVersion)
	_, err := o.s.authn.Identify(r)
	var rl *auth.RateLimitedError
	switch {
	case errors.Is(err, auth.ErrNoCredentials) && o.anonymousBase():
		w.Header().Set("WWW-Authenticate", `Basic realm="`+auth.Realm+`"`)
	case errors.As(err, &rl):
		w.Header().Set("Retry-After", rl.RetryAfter())
		oci.WriteError(w, http.StatusTooManyRequests, oci.CodeTooManyRequests, rl.Message("too many failed authentication attempts; retry later"))
		return
	case err != nil:
		w.Header().Set("WWW-Authenticate", `Basic realm="`+auth.Realm+`"`)
		msg := "authentication required: present a stowhouse token"
		if !errors.Is(err, auth.ErrNoCredentials) {
			msg = "invalid credentials"
		}
		oci.WriteError(w, http.StatusUnauthorized, oci.CodeUnauthorized, msg)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte("{}\n"))
}

// anonymousBase reports whether GET /v2/ answers 200 without credentials:
// every oci repository served is open to anonymous reads, or there is none
// and auth.anonymous_read is on. The request names no repository, so with
// open and closed ones side by side one answer has to do for both, and it is
// the challenge (ADR 0070): the docker daemon's own registry client sends a
// stored login only when this response is a 401, so a 200 would leave a
// closed repository unusable from it even after docker login. Clients that
// decide per request, or go on without credentials after a Basic challenge
// (containerd, containers/image, crane, oras), pull from the open ones
// anonymously all the same.
func (o ociRouter) anonymousBase() bool {
	found := false
	for name, route := range o.s.router.snapshot() {
		if route.repo.Format != config.FormatOCI {
			continue
		}
		if o.s.authn.Required(name) {
			return false
		}
		found = true
	}
	return found || o.s.cfg.Auth.AnonymousRead
}
