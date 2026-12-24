package server

import (
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// repoRoute is one served repository: its effective configuration and its
// complete handler (authentication, metrics and access-log notes
// included).
//
// Invariants: immutable once built; handler serves MountPath(repo.Name).
type repoRoute struct {
	repo    config.Repository
	source  string // admin.SourceFile or admin.SourceRuntime
	key     []byte // a runtime repository's routeKey, to spot changes
	version int64  // the stored version of a runtime repository
	handler http.Handler
	// member is handler without the access-log repository note: what a
	// group calls (see Server.mount).
	member http.Handler
	// raw is a proxy repository's format handler alone, without
	// authentication, metrics or access-log notes: what a promotion out of
	// the proxy's cache reads through (promote.Repository.Handler), having
	// authorized its caller itself. Nil for any other repository.
	raw http.Handler
	// policy is the repository's policy engine (nil for a group):
	// promotion into the repository asks it (ADR 0035), and the route
	// closes it when it stops serving (Server.closeRoute).
	policy *policy.Engine
}

// router dispatches /repository/<name>/ through a name-to-route map that is
// replaced whole through an atomic pointer, the way auth swaps its token
// set: a request loads the map once and runs to completion on the route it
// found, so a repository replaced or removed meanwhile finishes its
// in-flight requests on the old handler, and no request ever sees half a
// change. File and runtime repositories share the map, and so one path.
type router struct {
	routes atomic.Pointer[map[string]*repoRoute]
}

func newRouter(routes map[string]*repoRoute) *router {
	rt := &router{}
	rt.swap(routes)
	return rt
}

// swap installs routes, which the caller must not modify afterwards.
func (rt *router) swap(routes map[string]*repoRoute) { rt.routes.Store(&routes) }

// snapshot returns the current routes, which must not be modified.
func (rt *router) snapshot() map[string]*repoRoute { return *rt.routes.Load() }

// ServeHTTP implements http.Handler for the "/repository/" subtree.
//
// The router is mounted on the server's http.ServeMux, which has already
// cleaned the path (redirecting "//", "." and ".." to the clean path)
// before the request gets here, exactly as when each repository had its
// own ServeMux pattern. The repository is then picked the way such a
// pattern matched: by the first segment of the escaped path after
// /repository/, unescaped on its own, so an encoded slash ("npm%2Fx") is
// part of the name and matches no repository rather than reaching "npm".
func (rt *router) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rest, ok := strings.CutPrefix(r.URL.EscapedPath(), "/repository/")
	if !ok {
		http.NotFound(w, r)
		return
	}
	segment, _, sub := strings.Cut(rest, "/")
	name, err := url.PathUnescape(segment)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	route := rt.snapshot()[name]
	if route == nil {
		http.NotFound(w, r)
		return
	}
	if !sub {
		// "/repository/<name>" without the slash, as http.ServeMux
		// answers for a subtree pattern: 307, which keeps the method.
		u := *r.URL
		u.Path, u.RawPath = format.MountPath(name), ""
		http.Redirect(w, r, u.String(), http.StatusTemporaryRedirect) //nolint:gosec // A path on this server, for a repository it serves.
		return
	}
	route.handler.ServeHTTP(w, r)
}

// fileRoutes returns the file repositories among routes.
func fileRoutes(routes map[string]*repoRoute) map[string]*repoRoute {
	out := make(map[string]*repoRoute, len(routes))
	for name, r := range routes {
		if r.source == admin.SourceFile {
			out[name] = r
		}
	}
	return out
}
