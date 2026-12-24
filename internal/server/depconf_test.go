package server

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// TestDependencyConfusionHostedClaims serves an npm proxy with a
// dependency-confusion rule beside a hosted npm repository: a public
// package whose name the hosted repository has claimed, even with nothing
// published under it any more, is refused through the proxy, while other
// public packages are served.
func TestDependencyConfusionHostedClaims(t *testing.T) {
	w := newWorld(t)
	cfg := w.config(t, "public")
	cfg.Policy.Rules = append(cfg.Policy.Rules, config.Rule{Name: "confusion", Type: config.RuleDependencyConfusion, OnError: config.FailClosed,
		Params: &config.DependencyConfusion{HostedClaims: true, SimilarToInternal: config.SimilarOff}})
	h := config.DefaultHosted()
	cfg.Repositories = append(cfg.Repositories,
		config.Repository{Name: "npm-internal", Format: config.FormatNPM, Type: config.TypeHosted, Hosted: &h},
		config.Repository{Name: "pypi-internal", Format: config.FormatPyPI, Type: config.TypeHosted, Hosted: &h})
	for i := range cfg.Repositories {
		if cfg.Repositories[i].Name == "npm" {
			cfg.Repositories[i].Policy = []string{"confusion"}
		}
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	store := newFakeStore()
	ctx := t.Context()
	// app-lib is claimed and then unpublished in npm-internal; fresh-lib is
	// claimed only by the PyPI repository, another ecosystem.
	for _, p := range []struct{ repo, name string }{{"npm-internal", "app-lib"}, {"pypi-internal", "fresh-lib"}} {
		if _, err := store.PutHosted(ctx, meta.HostedPublish{Repo: p.repo, Name: p.name, Version: &meta.HostedVersion{Version: "0.1.0"},
			Claim: true, Actor: "ci", Time: time.Now()}); err != nil {
			t.Fatal(err)
		}
		if _, err := store.DeleteHostedPackage(ctx, p.repo, p.name); err != nil {
			t.Fatal(err)
		}
	}
	r := start(t, fakeOptions(cfg, store))
	r.waitReady(t)

	if code, body := r.get(t, "/repository/npm/app-lib"); code == http.StatusOK && strings.Contains(body, `"1.0.0"`) {
		t.Errorf("claimed name served through the proxy: %d %s", code, body)
	}
	if code, body := r.get(t, "/repository/npm/fresh-lib"); code != http.StatusOK || !strings.Contains(body, `"1.0.0"`) {
		t.Errorf("unclaimed npm name = %d %s", code, body)
	}
	if !strings.Contains(r.audit.String(), `claimed by hosted repository npm-internal`) {
		t.Errorf("audit log lacks the refusal: %s", r.audit.String())
	}
	// A first internal publish through this server is refused by the proxy
	// on the very next request, not after the claim set's 30 seconds, and
	// releasing the claim serves the public package again at once.
	if _, err := r.srv.meta.PutHosted(ctx, meta.HostedPublish{Repo: "npm-internal", Name: "fresh-lib",
		Version: &meta.HostedVersion{Version: "0.1.0"}, Claim: true, Actor: "ci", Time: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if code, body := r.get(t, "/repository/npm/fresh-lib"); code == http.StatusOK && strings.Contains(body, `"1.0.0"`) {
		t.Errorf("name claimed through this server still served: %d %s", code, body)
	}
	if _, err := r.srv.meta.DeleteHostedPackage(ctx, "npm-internal", "fresh-lib"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.srv.meta.DeleteHostedClaim(ctx, "npm-internal", "fresh-lib"); err != nil {
		t.Fatal(err)
	}
	if code, body := r.get(t, "/repository/npm/fresh-lib"); code != http.StatusOK || !strings.Contains(body, `"1.0.0"`) {
		t.Errorf("released name = %d %s", code, body)
	}
	// A failed publish moves nothing.
	gen := r.srv.claimGen.Load()
	if _, err := r.srv.meta.PutHosted(ctx, meta.HostedPublish{Repo: "npm-internal", Claim: true}); err == nil || r.srv.claimGen.Load() != gen {
		t.Errorf("invalid publish: %v, generation %d -> %d", err, gen, r.srv.claimGen.Load())
	}
	// The claim source asks only the hosted repositories of the format,
	// and nothing when the format has none.
	src := routerClaims{r.srv}
	if cs, err := src.HostedClaims(ctx, config.FormatPyPI); err != nil || len(cs) != 1 || cs[0].Repo != "pypi-internal" {
		t.Errorf("pypi claims = %+v, %v", cs, err)
	}
	if cs, err := src.HostedClaims(ctx, config.FormatGo); err != nil || cs != nil {
		t.Errorf("go claims = %+v, %v", cs, err)
	}
}
