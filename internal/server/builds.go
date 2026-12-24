package server

import (
	"crypto/ed25519"
	"fmt"
	"net/http"
	"os"

	"github.com/stowhouse/stowhouse/internal/builds"
	"github.com/stowhouse/stowhouse/internal/bundle"
	"github.com/stowhouse/stowhouse/internal/config"
)

// newBuilds makes the service of build records (ADR 0112).
func (s *Server) newBuilds() *builds.Service {
	return builds.New(builds.Options{Store: s.meta, Promote: s.promote, Audit: s.audit, Logger: s.log,
		Repository: func(name string) (config.Repository, bool) {
			route := s.router.snapshot()[name]
			if route == nil {
				return config.Repository{}, false
			}
			return route.repo, true
		}})
}

// newReleases makes the service of releases (ADR 0127), with the keys the
// variables of releases.signing_key_envs hold. One without a key is an error:
// a server asked to sign makes no unsigned release for want of a key.
func (s *Server) newReleases() (*builds.Releases, error) {
	keys, err := bundle.PrivateKeysFromEnv(s.cfg.Releases.SigningKeyEnvs, os.Getenv)
	if err != nil {
		return nil, fmt.Errorf("server: releases.signing_key_envs: %w", err)
	}
	if len(keys) > 0 {
		ids := make([]string, len(keys))
		for i, k := range keys {
			ids[i] = bundle.KeyID(k.Public().(ed25519.PublicKey)) //nolint:forcetypeassert // An Ed25519 private key's public key is always one.
		}
		s.log.Info("releases: signing manifests", "key_ids", ids)
	}
	return builds.NewReleases(s.builds, s.meta, keys), nil
}

// mountBuilds mounts the build records and the releases. Like the properties' routes they are
// the repositories' and not the admin API's: served whether or not it is
// enabled.
func (s *Server) mountBuilds(mux *http.ServeMux) {
	builds.NewHandler(builds.HandlerOptions{Service: s.builds, Releases: s.releases, Auth: s.authn, TrustedProxies: s.cfg.Server.TrustedProxyPrefixes(), Logger: s.log}).
		Mount(func(pattern string, h http.Handler) { s.endpoint(mux, pattern, h) })
}
