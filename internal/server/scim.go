package server

import (
	"net/http"

	"github.com/stowhouse/stowhouse/internal/scim"
)

// mountSCIM mounts the SCIM endpoint (ADR 0141) with scim.enabled. It
// takes a token, as the repositories do, and so is there whatever the web
// UI's session says; its writes are the admin service's.
func (s *Server) mountSCIM(mux *http.ServeMux) {
	if !s.cfg.SCIM.Enabled {
		return
	}
	scim.NewHandler(scim.Options{Config: s.cfg, Service: s.admin, Auth: s.authn, Note: noteLimited,
		TrustedProxies: s.cfg.Server.TrustedProxyPrefixes(), Metrics: scim.NewMetrics(s.registry), Logger: s.log}).
		Mount(func(pattern string, h http.Handler) { s.endpoint(mux, pattern, h) })
}
