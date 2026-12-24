package server

import (
	"net/http"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/format/terraform"
)

// terraformDiscovery answers terraform.DiscoveryPath of this host, where
// Terraform and OpenTofu look for the registry of a source address that
// starts with the host's name: the services of server.terraform_repository,
// to those who may read it (ADR 0097). To others it says no more than that
// credentials are needed.
func (s *Server) terraformDiscovery(w http.ResponseWriter, r *http.Request) {
	name := s.cfg.Server.TerraformRepository
	route := s.router.snapshot()[name]
	if route == nil || route.repo.Format != config.FormatTerraform {
		http.NotFound(w, r)
		return
	}
	s.authn.Middleware(name, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		terraform.ServeDiscovery(w, r, route.repo, format.RepoURL(r, s.cfg.Server.BaseURL, s.cfg.Server.TrustedProxyPrefixes(), name))
	})).ServeHTTP(w, r)
}
