package server

import (
	"net/http"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/promote"
)

// promoteRepos finds promotion's repositories through the router, so a
// promotion sees the repositories (and their rules) served at that moment,
// runtime ones included.
type promoteRepos struct{ s *Server }

func (p promoteRepos) Repository(name string) (promote.Repository, bool) {
	route := p.s.router.snapshot()[name]
	if route == nil {
		return promote.Repository{}, false
	}
	return promote.Repository{Config: route.repo, Policy: route.policy, Handler: route.raw}, true
}

// uploadTarget is ui.Repositories: the repository the web UI's upload form
// publishes to (ADR 0084), behind its own guard and metrics.
func (s *Server) uploadTarget(name string) (config.Repository, http.Handler, bool) {
	route := s.router.snapshot()[name]
	if route == nil {
		return config.Repository{}, nil, false
	}
	return route.repo, route.member, true
}

// rawHandler is repoRoute.raw for repo, whose format handler is h.
func rawHandler(repo config.Repository, h http.Handler) http.Handler {
	if repo.Type != config.TypeProxy {
		return nil
	}
	return h
}

// newPromotions builds the promotion service (ADR 0035).
func (s *Server) newPromotions() *promote.Service {
	return promote.New(promote.Options{Repositories: promoteRepos{s}, Store: s.meta, Blobs: s.blobs, Audit: s.audit, Logger: s.log, QuotaCap: s.quotaCap})
}

// mountPromotions mounts promote.Path. It authenticates with the
// repositories' credentials and, when the web UI is on, session cookies.
func (s *Server) mountPromotions(mux *http.ServeMux) {
	promote.NewHandler(promote.HandlerOptions{Service: s.promote, Auth: s.authn, Sessions: s.sessions,
		TrustedProxies: s.cfg.Server.TrustedProxyPrefixes(), Logger: s.log}).
		Mount(func(pattern string, h http.Handler) { s.endpoint(mux, pattern, h) })
}

// Promotions returns the promotion service.
func (s *Server) Promotions() *promote.Service { return s.promote }
