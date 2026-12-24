package server

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format/nuget"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// TestNuGetAPIKey pushes with the token as the API key alone, to a hosted
// repository and through a group: the server takes the key for the
// credential before it authenticates. A key never authenticates a read.
func TestNuGetAPIKey(t *testing.T) {
	w := newWorld(t)
	cfg := w.configWith(t, "public", strings.Replace(writerAuth(), "anonymous_read: true", "anonymous_read: false", 1))
	h := config.DefaultHosted()
	cfg.Repositories = append(cfg.Repositories,
		config.Repository{Name: "dotnet", Format: config.FormatNuGet, Type: config.TypeHosted, Hosted: &h},
		config.Repository{Name: "dotnet-all", Format: config.FormatNuGet, Type: config.TypeGroup, Group: &config.Group{Members: []string{"dotnet"}, WritableMember: "dotnet"}})
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	r := start(t, fakeOptions(cfg, newFakeStore()))
	r.waitReady(t)
	for repo, version := range map[string]string{"dotnet": "1.0.0", "dotnet-all": "1.1.0"} {
		body := string(fakeupstream.NuGetPackage{ID: "Acme.Core", Version: version}.Nupkg(t))
		push := "/repository/" + repo + "/api/v2/package"
		for key, want := range map[string]int{"": http.StatusUnauthorized, "wrong": http.StatusUnauthorized} {
			if code, _ := r.send(t, http.MethodPut, push, body, nuget.APIKeyHeader, key); code != want {
				t.Errorf("%s: push with key %q = %d, want %d", repo, key, code, want)
			}
		}
		if code, answer := r.send(t, http.MethodPut, push, body, nuget.APIKeyHeader, tokenWriter); code != http.StatusCreated {
			t.Errorf("%s: push with the token as key = %d %s", repo, code, answer)
		}
		if code, _ := r.send(t, http.MethodGet, "/repository/"+repo+"/index.json", "", nuget.APIKeyHeader, tokenWriter); code != http.StatusUnauthorized {
			t.Errorf("%s: read with the key = %d, want 401", repo, code)
		}
	}
}
