package server

import (
	"net/http"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/profile"
)

// mountProfiles mounts profile.Path (ADR 0135). Like latest.Path it is the
// repositories' and not the admin API's: served whether or not it is
// enabled.
func (s *Server) mountProfiles(mux *http.ServeMux) {
	profile.NewHandler(profile.HandlerOptions{Profile: s.cfg.Profile, Auth: s.authn, BaseURL: s.cfg.Server.BaseURL,
		TrustedProxies: s.cfg.Server.TrustedProxyPrefixes(), Logger: s.log,
		Repository: func(name string) (config.Repository, bool) {
			route := s.router.snapshot()[name]
			if route == nil {
				return config.Repository{}, false
			}
			return route.repo, true
		}}).Mount(func(pattern string, h http.Handler) { s.endpoint(mux, pattern, h) })
}
