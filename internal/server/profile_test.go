package server

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/profile"
)

// TestProfileClientConfig checks who gets a profile's client configuration
// and that nobody learns of a repository they may not read.
func TestProfileClientConfig(t *testing.T) {
	r, _, _ := evaluateAccessWorld(t, false, func(c *config.Config) {
		c.Server.BaseURL = "https://stow.example.com/base"
		c.RuntimeRepositories.Enabled = true
		c.Repositories = append(c.Repositories, filesRepo("rawstore"))
		c.Profiles = []config.Profile{
			{Name: "agents", Repositories: map[string]string{"npm": "npm", "pypi": "pypi", "generic": "rawstore"}},
			{Name: "python", Repositories: map[string]string{"pypi": "pypi"}},
			{Name: "gone", Repositories: map[string]string{"npm": "npm", "cargo": "not-made-yet"}},
		}
	})
	// Anonymous read opens repositories, not the list of those that belong together.
	open, _, _ := evaluateAccessWorld(t, true, func(c *config.Config) {
		c.Profiles = []config.Profile{{Name: "agents", Repositories: map[string]string{"npm": "npm"}}}
	})
	if resp, body := open.do(t, http.MethodGet, profile.PathOf("agents")); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("anonymous read: %d %s", resp.StatusCode, body)
	}
	missing := ""
	for _, tc := range []struct {
		name, profile, token string
		code                 int
		repos                []string
		complete             bool
	}{
		{"a reader of all", "agents", tokenReader, 200, []string{"rawstore", "npm", "pypi"}, true},
		{"a reader of one", "agents", tokenOneRepo, 200, []string{"npm"}, false},
		{"a missing profile", "nope", tokenOneRepo, 404, nil, false},
		{"a profile of which nothing may be read", "python", tokenOneRepo, 404, nil, false},
		{"a writer that may not read", "agents", tokenPublish, 404, nil, false},
		{"a repository that is not there", "gone", tokenReader, 200, []string{"npm"}, false},
		{"anonymous", "agents", "", 401, nil, false},
		{"an unknown token", "agents", "stw_nope", 401, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var hdr []string
			if tc.token != "" {
				hdr = bearer(tc.token)
			}
			resp, body := r.do(t, http.MethodGet, profile.PathOf(tc.profile), hdr...)
			if resp.StatusCode != tc.code {
				t.Fatalf("%d %s, want %d", resp.StatusCode, body, tc.code)
			}
			switch tc.code {
			case 404:
				// One answer, whatever the reason.
				if missing == "" {
					missing = body
				}
				if body != missing {
					t.Errorf("%s differs from %s", body, missing)
				}
				return
			case 401:
				if resp.Header.Get("WWW-Authenticate") == "" {
					t.Error("no challenge")
				}
				return
			}
			var got profile.ClientConfig
			if err := json.Unmarshal([]byte(body), &got); err != nil {
				t.Fatal(err)
			}
			var repos []string
			for _, repo := range got.Repositories {
				repos = append(repos, repo.Repository)
			}
			if !slices.Equal(repos, tc.repos) || got.Complete != tc.complete || got.URL != "https://stow.example.com/base" {
				t.Errorf("repositories %v, complete %t, url %s", repos, got.Complete, got.URL)
			}
			for _, name := range []string{"rawstore", "pypi", "not-made-yet", "cargo"} {
				if !slices.Contains(tc.repos, name) && strings.Contains(body, name) {
					t.Errorf("the answer names %s\n%s", name, body)
				}
			}
			if strings.Contains(body, tc.token) {
				t.Error("the answer holds the token")
			}
			if resp.Header.Get("Cache-Control") != "no-store" {
				t.Error("the answer may be cached")
			}
		})
	}
}
