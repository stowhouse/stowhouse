package ui

import (
	"net/http"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/session"
)

// CLISetupPath is the CLI setup page: client configuration to paste, for
// one repository. The repository is a query parameter, not a path segment,
// so the page needs no fixed segment under /ui/repositories/ (ADR 0015).
const CLISetupPath = "/ui/cli-setup"

// copyScriptPath is the same-origin script behind the page's Copy buttons.
const copyScriptPath = Prefix + "static/copy.js"

type cliSetupPage struct {
	// Repos are the repositories to choose from.
	Repos []admin.Repository
	// Repo is the chosen repository, nil before one is chosen.
	Repo *admin.Repository
	// Config is the chosen repository's client configuration: the same
	// value the admin API answers (api.Service.ClientConfig).
	Config api.ClientConfig
}

// cliSetup shows ready-to-paste client configuration for the repository
// named by ?repo=, or the chooser alone without one. Whoever
// may read a repository sees it for that one.
func (h *Handler) cliSetup(w http.ResponseWriter, r *http.Request, id session.Identity) {
	ctx := r.Context()
	var p cliSetupPage
	if name := r.URL.Query().Get("repo"); name != "" {
		cc, repo, repos, err := h.svc.ClientConfig(ctx, id, name)
		if err != nil {
			h.fail(w, r, id, err)
			return
		}
		p = cliSetupPage{Repos: repos, Repo: &repo, Config: cc}
	} else {
		repos, err := h.svc.ListRepositories(ctx, id)
		if err != nil {
			h.fail(w, r, id, err)
			return
		}
		p.Repos = repos
	}
	// The Copy buttons' script fetches nothing, so the page keeps the
	// policy of every page: connect-src stays closed.
	h.render(w, r, http.StatusOK, "clisetup.html", view{Title: "CLI setup", ID: id, Page: p})
}
