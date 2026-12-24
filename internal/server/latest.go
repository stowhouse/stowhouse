package server

import (
	"net/http"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/latest"
)

// mountLatest mounts latest.Path and latest.DownloadPath (ADR 0094). Like
// attestationRoute they are the repositories' and not the admin API's:
// served whether or not it is enabled.
func (s *Server) mountLatest(mux *http.ServeMux) {
	latest.NewHandler(latest.HandlerOptions{Store: s.meta, Auth: s.authn, BaseURL: s.cfg.Server.BaseURL,
		TrustedProxies: s.cfg.Server.TrustedProxyPrefixes(), Logger: s.log,
		Repository: func(name string) (config.Repository, bool) {
			route := s.router.snapshot()[name]
			if route == nil {
				return config.Repository{}, false
			}
			return route.repo, true
		}}).Mount(func(pattern string, h http.Handler) { s.endpoint(mux, pattern, h) })
}
