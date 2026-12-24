package server

import (
	"net/http"
	"net/url"

	"github.com/stowhouse/stowhouse/internal/mcp"
)

// mountMCP mounts mcp.Path (ADR 0133) when mcp.enabled is set. Its tools ask
// mux, so that each has the rights, the limits and the audit record of the
// request it makes.
func (s *Server) mountMCP(mux *http.ServeMux) {
	if !s.cfg.MCP.Enabled {
		return
	}
	base := s.cfg.Server.BaseURL
	var hosts []string
	if u, err := url.Parse(base); err == nil && u.Host != "" {
		hosts = []string{u.Host}
	}
	mcp.NewHTTPHandler(mcp.HTTPOptions{Server: mcp.New(mcp.Options{Version: versionOrDev(s.version), Hosts: hosts, Logger: s.log}), API: mux,
		Auth: s.authn, BaseURL: base, TrustedProxies: s.cfg.Server.TrustedProxyPrefixes(), Logger: s.log}).
		Mount(func(pattern string, h http.Handler) { s.endpoint(mux, pattern, h) })
}
