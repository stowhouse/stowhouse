package server

import (
	"net/http"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/query"
)

// mountQuery mounts the query language (ADR 0145) when query.enabled is
// set. Like the builds' routes it is the repositories' and not the admin
// API's: served whether or not that is enabled, with the credentials
// repositories take.
func (s *Server) mountQuery(mux *http.ServeMux) {
	if !s.cfg.Query.Enabled {
		return
	}
	svc := query.New(query.Options{Store: s.meta, Changer: s.admin, MaxConcurrent: s.cfg.Query.MaxConcurrent, Logger: s.log,
		Repositories: func() []config.Repository {
			routes := s.router.snapshot()
			out := make([]config.Repository, 0, len(routes))
			for _, route := range routes {
				out = append(out, route.repo)
			}
			return out
		}})
	query.NewHandler(query.HandlerOptions{Service: svc, Auth: s.authn, TrustedProxies: s.cfg.Server.TrustedProxyPrefixes(), Logger: s.log}).
		Mount(func(pattern string, h http.Handler) { s.endpoint(mux, pattern, h) })
}
