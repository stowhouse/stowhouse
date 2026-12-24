package ui

import (
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/config"
)

// TestRemoteFormKeepsCredentials checks an edit through the form, which
// has no field for upstream credentials, keeps the ones the repository has
// (ADR 0022) rather than making its upstream anonymous, and that a new
// repository gets none.
func TestRemoteFormKeepsCredentials(t *testing.T) {
	up := config.DefaultUpstream()
	up.URL = "https://npm.corp.example"
	up.Credentials = &config.UpstreamCredentials{TokenEnv: "RT_TOKEN"}
	base := admin.Repository{Name: "private", Source: admin.SourceRuntime,
		Config: config.Repository{Name: "private", Format: config.FormatNPM, Type: config.TypeProxy, Upstream: up}}
	f := formFromRepository(base)
	f.Timeout = "10s"

	got, errs := f.spec(nil, &base)
	if len(errs) != 0 {
		t.Fatalf("errs = %v", errs)
	}
	c := got.Upstream.Credentials
	if c == nil || c.TokenEnv != "RT_TOKEN" {
		t.Fatalf("credentials after an edit = %+v, want the repository's", c)
	}
	if c == base.Config.Upstream.Credentials {
		t.Error("the edit shares the stored credentials block")
	}
	// Where the kept credentials are sent cannot change through the form,
	// which does not show them.
	moved := f
	moved.URL = "https://attacker.example"
	if _, errs := moved.spec(nil, &base); len(errs) != 1 || !strings.Contains(errs["url"], "JSON editor") {
		t.Errorf("changed URL: errs = %v, want url refused", errs)
	}
	moved = f
	moved.TokenRealmHosts = "auth.attacker.example"
	if _, errs := moved.spec(nil, &base); len(errs) != 1 || !strings.Contains(errs["token_realm_hosts"], "JSON editor") {
		t.Errorf("changed token realm hosts: errs = %v, want token_realm_hosts refused", errs)
	}
	// A repository without credentials is repointed as before.
	anon := base
	anon.Config = base.Config.Clone()
	anon.Config.Upstream.Credentials = nil
	if got, errs := moved.spec(nil, &anon); len(errs) != 0 || got.Upstream.Credentials != nil {
		t.Errorf("anonymous repository: errs = %v, credentials %+v", errs, got.Upstream.Credentials)
	}
	moved = formFromRepository(anon)
	moved.URL = "https://other.example"
	if _, errs := moved.spec(nil, &anon); len(errs) != 0 {
		t.Errorf("anonymous repository, changed URL: errs = %v", errs)
	}
	// URLs are compared with defaults applied: a blank URL on a cargo
	// proxy is the default index, so it is no change for a repository on
	// the default and a change for one on a private index.
	for _, tc := range []struct {
		stored  string
		refused bool
	}{{config.DefaultCargoIndexURL, false}, {"https://cargo.corp.example", true}} {
		cu := config.DefaultUpstream()
		cu.URL = tc.stored
		cu.Credentials = &config.UpstreamCredentials{TokenEnv: "RT_TOKEN"}
		cargo := admin.Repository{Name: "crates", Source: admin.SourceRuntime,
			Config: config.Repository{Name: "crates", Format: config.FormatCargo, Type: config.TypeProxy, Upstream: cu}.WithDefaults()}
		blank := formFromRepository(cargo)
		blank.URL = ""
		_, errs := blank.spec(nil, &cargo)
		if _, got := errs["url"]; got != tc.refused || len(errs) > 1 {
			t.Errorf("cargo on %s, blank URL: errs = %v, want url refused %v", tc.stored, errs, tc.refused)
		}
	}
	if fresh, _ := f.spec(nil, nil); fresh.Upstream.Credentials != nil {
		t.Errorf("a new repository has credentials %+v", fresh.Upstream.Credentials)
	}
}
