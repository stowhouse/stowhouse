package server

import (
	"net/http"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/properties"
)

// mountProperties mounts the custom properties of hosted versions and files
// (ADR 0098). Like mountLatest's routes they are the repositories' and not
// the admin API's: served whether or not it is enabled.
func (s *Server) mountProperties(mux *http.ServeMux) {
	properties.NewHandler(properties.HandlerOptions{Store: s.meta, Changer: s.admin, Auth: s.authn,
		TrustedProxies: s.cfg.Server.TrustedProxyPrefixes(), Logger: s.log,
		Repository: func(name string) (config.Repository, bool) {
			route := s.router.snapshot()[name]
			if route == nil {
				return config.Repository{}, false
			}
			return route.repo, true
		}}).Mount(func(pattern string, h http.Handler) { s.endpoint(mux, pattern, h) })
}
