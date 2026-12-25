package server

import (
	"errors"
	"net/http"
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

// Kinds of endpoint under /v2/.
const (
	ociRepository = iota // everything below a repository
	ociBase              // GET /v2/
	ociCatalog           // GET /v2/_catalog
	ociToken             // GET /v2/token
)

// ServeHTTP implements http.Handler for the "/v2/" subtree.
func (o ociRouter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	o.endpoint(ociRepository).ServeHTTP(w, r)
}

// endpoint returns the handler of one kind of endpoint: it finds what the
// request addresses (the repository its host or its path names, ADR
// 0144), authenticates a registry token, and answers through an
// ociWriter.
func (o ociRouter) endpoint(kind int) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(oci.APIVersionHeader, oci.APIVersion)
		q := o.request(r, kind)
		oci.TranslateErrors(http.HandlerFunc(q.serve)).ServeHTTP(&ociWriter{ResponseWriter: w, q: q, r: r}, r)
	})
}

// serve answers the request q describes.
func (q *ociRequest) serve(w http.ResponseWriter, r *http.Request) {
	if q.kind == ociToken {
		q.token(w, r)
		return
	}
	if r, ok := q.bearer(w, r); ok {
		switch q.kind {
		case ociBase:
			q.base(w, r)
		case ociCatalog:
			q.catalog().ServeHTTP(w, r)
		default:
			q.route(w, r)
		}
	}
}

// route dispatches a request below /v2/ as router dispatches /repository/:
// by the first escaped segment, unescaped on its own, or to the repository
// the request's host names.
func (q *ociRequest) route(w http.ResponseWriter, r *http.Request) {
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
	if q.target == nil {
		oci.WriteError(w, http.StatusNotFound, oci.CodeNameUnknown, "repository name not known to registry")
		return
	}
	if q.mapped {
		r = q.rewritten(r)
	}
	// Only a client gets here: what calls a handler itself (promotion, an
	// inquiry) reads the bytes from the answer.
	q.target.handler.ServeHTTP(w, r.WithContext(oci.WithRedirects(r.Context())))
}

// catalog returns the handler of GET /v2/_catalog (ADR 0079), which lists
// the images of the repositories the router serves at the time, or on a
// hostname that names a repository the images of that one.
func (q *ociRequest) catalog() http.Handler {
	o := q.o
	only := ""
	if q.mapped {
		only = q.repo
	}
	return &oci.Catalog{Store: o.s.meta, Auth: o.s.authn, Log: o.s.log, Only: only, Repositories: func() map[string]config.Repository {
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
// otherwise 401 with the challenge clients answer with their stored
// credentials (a stowhouse token as the password; ociWriter adds the
// token endpoint's when oci.token_auth says so), or 429 for a client
// that has failed too often.
//
// The anonymous 200 carries the Basic challenge too (RFC 9110 allows it
// on any response): containers/image (podman, skopeo, CRI-O) records the
// challenges of this one response and sends credentials only if there
// were any, so without it a push to a registry with anonymous read on
// never authenticates. docker, crane and oras ignore a challenge on a 200.
func (q *ociRequest) base(w http.ResponseWriter, r *http.Request) {
	o := q.o
	var err error
	if id, ok := auth.Authenticated(r.Context()); !ok {
		_, err = o.s.authn.Identify(r)
	} else if id.IsAnonymous() {
		// A registry token issued to nobody.
		err = auth.ErrNoCredentials
	}
	var rl *auth.RateLimitedError
	switch {
	case errors.Is(err, auth.ErrNoCredentials) && q.anonymousBase():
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
//
// On a hostname that names a repository (ADR 0144) the request does name
// one, and the answer is that repository's.
func (q *ociRequest) anonymousBase() bool {
	o := q.o
	if q.mapped {
		route := o.s.router.snapshot()[q.repo]
		return route != nil && route.repo.Format == config.FormatOCI && !o.s.authn.Required(q.repo)
	}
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
