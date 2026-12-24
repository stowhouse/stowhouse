package server

import (
	"net/http"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/sbom"
)

// mountSBOM registers the SBOM upload API (ADR 0036) on mux, whatever
// ui.enabled says: it is a publish, authenticated by repository token
// like the repositories' own routes, not part of the admin API. Its
// pattern is more specific than the admin API's /api/v1/ catch-all, so it
// takes precedence when both are mounted.
func (s *Server) mountSBOM(mux *http.ServeMux) {
	s.endpoint(mux, sbom.UploadPattern, &sbom.Upload{
		Ingester: sbom.NewIngester(s.meta, s.blobs, nil),
		Content:  s.meta,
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
