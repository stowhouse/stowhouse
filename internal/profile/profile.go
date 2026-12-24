// Package profile answers the client configuration of a profile (ADR 0135):
// the files that point every package client of an agent sandbox or a CI runner
// at the repositories the profile names. It makes no configuration of its own:
// everything is internal/clientconfig's, put together.
package profile

import (
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"slices"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/clientconfig"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
)

// Path is the endpoint.
const Path = "/api/v1/profiles/{name}/client-config"

// PathOf is Path for the profile name.
func PathOf(name string) string { return "/api/v1/profiles/" + url.PathEscape(name) + "/client-config" }

// ClientConfig is the client configuration of a profile, for one caller. It
// holds no token.
type ClientConfig struct {
	Profile string `json:"profile"`
	// URL is the base URL clients are pointed at.
	URL string `json:"url"`
	// Complete is false when the profile names a repository that is left
	// out: one the caller may not read, or that is not served. Which, and of
	// what format, is not said.
	Complete bool `json:"complete"`
	// TokenEnv is the environment variable the snippets read the token from.
	TokenEnv string `json:"token_env"`
	// TokenPlaceholder stands in the files where the token goes, and
	// BasicPlaceholder where the base64 form of "token:<token>" does.
	TokenPlaceholder string `json:"token_placeholder"`
	BasicPlaceholder string `json:"basic_placeholder"`
	// Repositories are those the caller may read, by format.
	Repositories []Repository `json:"repositories"`
	// Files are the files of all repositories, by path. A file that two
	// formats share is there once, with the parts of both.
	Files []clientconfig.File `json:"files"`
}

// Repository is one repository of a profile.
type Repository struct {
	Repository string `json:"repository"`
	Format     string `json:"format"`
	Type       string `json:"type"`
	// URL is the repository's client URL.
	URL string `json:"url"`
	// Files are the paths of the files this repository has a part in; empty
	// when its clients cannot be configured by a file alone and Snippets says
	// what is to do.
	Files []string `json:"files"`
	// Snippets are the blocks of GET /api/v1/repositories/{name}/client-config
	// but for those that publish.
	Snippets []clientconfig.Snippet `json:"snippets"`
}

// Build returns p's client configuration for clients that reach the server
// at baseURL. repository returns the repository served under a name when the
// caller may read it.
func Build(baseURL string, p config.Profile, repository func(name string) (config.Repository, bool)) ClientConfig {
	out := ClientConfig{Profile: p.Name, URL: baseURL, Complete: true,
		TokenEnv: clientconfig.TokenEnv, TokenPlaceholder: clientconfig.TokenPlaceholder, BasicPlaceholder: clientconfig.BasicPlaceholder,
		Repositories: []Repository{}, Files: []clientconfig.File{}}
	var all []clientconfig.Snippet
	for _, f := range slices.Sorted(maps.Keys(p.Repositories)) {
		repo, ok := repository(p.Repositories[f])
		// A runtime repository may have another format than the profile
		// expects: its clients would be the wrong ones.
		if !ok || repo.Format != f {
			out.Complete = false
			continue
		}
		at, snippets := clientconfig.Snippets(baseURL, repo, false)
		r := Repository{Repository: repo.Name, Format: repo.Format, Type: repo.Type, URL: at, Files: []string{}, Snippets: snippets}
		if r.Snippets == nil {
			r.Snippets = []clientconfig.Snippet{}
		}
		for _, file := range clientconfig.Merge(snippets) {
			r.Files = append(r.Files, file.Path)
		}
		out.Repositories = append(out.Repositories, r)
		all = append(all, snippets...)
	}
	out.Files = append(out.Files, clientconfig.Merge(all)...)
	return out
}

// HandlerOptions configure a Handler.
type HandlerOptions struct {
	// Profile returns the profile called name.
	Profile func(name string) (config.Profile, bool)
	// Repository returns the configuration of the repository served under
	// a name, or false.
	Repository func(name string) (config.Repository, bool)
	Auth       *auth.Authenticator
	// BaseURL and TrustedProxies are the server's.
	BaseURL        string
	TrustedProxies []netip.Prefix
	Logger         *slog.Logger
}

// Handler serves Path. Its credentials are those of repositories, so that a
// sandbox asks with the token it installs with, which needs no scope of the
// admin API. Errors are {"error": "...", "code": "..."}.
type Handler struct{ o HandlerOptions }

// NewHandler returns a Handler.
func NewHandler(o HandlerOptions) *Handler {
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	return &Handler{o: o}
}

// Mount registers the route through mount (pattern, handler).
func (h *Handler) Mount(mount func(pattern string, h http.Handler)) {
	mount("GET "+Path, http.HandlerFunc(h.clientConfig))
}

func (h *Handler) clientConfig(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	id, err := h.o.Auth.Authenticate(r)
	var limited *auth.RateLimitedError
	switch {
	case errors.As(err, &limited):
		w.Header().Set("Retry-After", limited.RetryAfter())
		writeError(w, http.StatusTooManyRequests, limited.Message("too many failed attempts; retry later"))
		return
	case err != nil:
		// Also where anonymous read is on: which repositories belong
		// together is nobody's business who has no token.
		w.Header().Set("WWW-Authenticate", `Basic realm="`+auth.Realm+`"`)
		writeError(w, http.StatusUnauthorized, "send a token that may read the profile's repositories")
		return
	}
	name := r.PathValue("name")
	p, found := h.o.Profile(name)
	out := Build(format.PublicBase(r, h.o.BaseURL, h.o.TrustedProxies), p, func(repo string) (config.Repository, bool) {
		if h.o.Auth.Authorize(id, repo, auth.ActionRead, "") != nil {
			return config.Repository{}, false
		}
		return h.o.Repository(repo)
	})
	// A profile of which the caller may read nothing is answered as one that
	// does not exist.
	if !found || len(out.Repositories) == 0 {
		writeError(w, http.StatusNotFound, "no such profile, or the token may read none of its repositories")
		return
	}
	h.o.Logger.LogAttrs(r.Context(), slog.LevelInfo, "client configuration of a profile", slog.String("profile", p.Name),
		slog.String("principal", id.Name()), slog.Bool("complete", out.Complete), slog.Int("repositories", len(out.Repositories)))
	writeJSON(w, http.StatusOK, out)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, struct {
		Error string `json:"error"`
		Code  string `json:"code"`
	}{msg, format.ErrorCode(status)})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
