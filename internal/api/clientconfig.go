package api

import (
	"context"
	"net/http"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/clientconfig"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/session"
)

// ClientConfig is the client configuration to paste for one repository:
// what the web UI's CLI setup page shows and
// GET /api/v1/repositories/{name}/client-config returns. It holds no token:
// it is built from server.base_url and the repository's settings.
type ClientConfig struct {
	Repository string `json:"repository"`
	Format     string `json:"format"`
	Type       string `json:"type"`
	// URL is the repository's client URL.
	URL string `json:"url"`
	// AnonymousRead is whether the repository may be read without a token:
	// its own anonymous_read, or auth.anonymous_read (ADR 0070).
	AnonymousRead bool `json:"anonymous_read"`
	// Publishes is whether clients can publish to the repository, and so
	// whether the snippets include publishing.
	Publishes bool `json:"publishes"`
	// PublishTo is the writable member a group's publishes are handed to,
	// which authorizes them against itself; empty for a repository that is
	// not a group or takes no publishes.
	PublishTo string `json:"publish_to"`
	// TokenEnv is the environment variable the snippets read the token
	// from where the client can; TokenPlaceholder stands in the others
	// where the token is typed.
	TokenEnv         string `json:"token_env"`
	TokenPlaceholder string `json:"token_placeholder"`
	// Snippets are the blocks, in the order to show them; empty for a
	// format with no ready configuration.
	Snippets []clientconfig.Snippet `json:"snippets"`
}

// ClientConfig returns the client configuration of the repository name,
// with the repository and all the repositories id may read, as
// GetRepository and ListRepositories return them. Whoever may read the
// repository may ask: it shows only what its clients need. A group's
// publishes are its writable member's: a Limited caller who may not publish
// to that member is told the group takes none.
func (s *Service) ClientConfig(ctx context.Context, id session.Identity, name string) (ClientConfig, admin.Repository, []admin.Repository, error) {
	repo, err := s.getReadable(ctx, id, name)
	if err != nil {
		return ClientConfig{}, admin.Repository{}, nil, err
	}
	every, err := s.admin.List(ctx)
	if err != nil {
		return ClientConfig{}, admin.Repository{}, nil, err
	}
	// The name a client uses is the one the repository is stored and
	// served under, whatever the stored specification decodes to.
	cfg := repo.Config
	cfg.Name = repo.Name
	out := ClientConfig{
		Repository: repo.Name, Format: cfg.Format, Type: cfg.Type,
		AnonymousRead:    repo.AnonymousRead,
		Publishes:        clientconfig.Publishes(cfg, every),
		TokenEnv:         clientconfig.TokenEnv,
		TokenPlaceholder: clientconfig.TokenPlaceholder,
	}
	if out.Publishes && cfg.Type == config.TypeGroup {
		if to := cfg.Group.WritableMember; !Limited(id) || AuthorizeRepository(id, ActionPromote, to) == nil {
			out.PublishTo = to
		} else {
			out.Publishes = false
		}
	}
	out.URL, out.Snippets = clientconfig.SnippetsOn(s.cfg.Server.BaseURL, ociHost(s.cfg, cfg), cfg, out.Publishes)
	if out.Snippets == nil {
		out.Snippets = []clientconfig.Snippet{}
	}
	// The list has a check of its own, as in ListRepositories.
	if err := authorizeSome(id); err != nil {
		return ClientConfig{}, admin.Repository{}, nil, err
	}
	if Limited(id) {
		repo = limitedRepository(repo)
	}
	return out, repo, listedRepositories(id, every), nil
}

// clientConfig answers a repository's ClientConfig.
func (h *Handler) clientConfig(w http.ResponseWriter, r *http.Request, id session.Identity) {
	cc, _, _, err := h.svc.ClientConfig(r.Context(), id, r.PathValue("name"))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, cc)
}

// ociHost returns the hostname of oci.hosts that names repo, an oci
// repository (ADR 0144), "" for none and for any other format.
func ociHost(cfg *config.Config, repo config.Repository) string {
	if repo.Format != config.FormatOCI {
		return ""
	}
	return cfg.OCIRepositoryHost(repo.Name)
}
