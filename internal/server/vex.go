package server

import (
	"net/http"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/vex"
)

// mountVEX registers the VEX upload API (ADR 0101) on mux, beside that of
// SBOMs (mountSBOM) and like it a publish.
func (s *Server) mountVEX(mux *http.ServeMux) {
	s.endpoint(mux, vex.UploadPattern, &vex.Upload{
		Store:   s.meta,
		Content: s.meta,
		Repository: func(name string) (config.Repository, bool) {
			r := s.router.snapshot()[name]
			if r == nil {
				return config.Repository{}, false
			}
			return r.repo, true
		},
		Auth:           s.authn,
		Audit:          s.audit,
		TrustedProxies: s.cfg.Server.TrustedProxyPrefixes(),
		Log:            s.log,
	})
}
