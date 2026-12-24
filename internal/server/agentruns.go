package server

import (
	"net/http"

	"github.com/stowhouse/stowhouse/internal/agentrun"
)

// mountAgentRuns mounts the agent runs (ADR 0134) with auth.agent_runs. As
// the promotions, they take the credentials repositories take, so they are
// there without the web UI too.
func (s *Server) mountAgentRuns(mux *http.ServeMux) {
	if !s.authn.AgentRunsEnabled() {
		return
	}
	svc := agentrun.New(agentrun.Options{Config: s.cfg, Store: s.meta, Auth: s.authn, Audit: s.audit, Logger: s.log})
	agentrun.NewHandler(agentrun.HandlerOptions{Service: svc, Auth: s.authn, Sessions: s.sessions,
		RepositoryRoles: s.cfg.Auth.RepositoryRoles.Enabled, TrustedProxies: s.cfg.Server.TrustedProxyPrefixes(), Logger: s.log}).
		Mount(func(pattern string, h http.Handler) { s.endpoint(mux, pattern, h) })
}
