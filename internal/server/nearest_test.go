package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/evaluate"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// nearest asks r for the nearest allowed version to coords.
func (r *running) nearest(t *testing.T, token, repo string, fetch bool, coords string) evaluate.NearestResponse {
	t.Helper()
	code, body := r.askNearest(t, token, repo, fetch, coords)
	if code != http.StatusOK {
		t.Fatalf("nearest %s %s = %d %s", repo, coords, code, body)
	}
	var out evaluate.NearestResponse
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func (r *running) askNearest(t *testing.T, token, repo string, fetch bool, coords string) (int, string) {
	t.Helper()
	b, err := json.Marshal(evaluate.NearestRequest{Repo: repo, Coordinates: coords, Fetch: fetch})
	if err != nil {
		t.Fatal(err)
	}
	return r.send(t, http.MethodPost, evaluate.NearestPath, string(b), append(bearer(token), "Content-Type", "application/json")...)
}

// nearestWorld serves a proxy, and a group of it, of each format the search
// takes. Of the package "lib" the versions 1.9.0 to 1.11.0 are published
// long ago, 2.0.0 is as well, and those in fresh are refused for their age.
func nearestWorld(t *testing.T) (*running, *fakeStore) {
	t.Helper()
	old := time.Date(2024, 3, 1, 12, 0, 0, 0, time.UTC)
	fresh := []string{"1.10.0", "1.11.0"}
	at := func(v string) time.Time {
		if slices.Contains(fresh, v) {
			return time.Now()
		}
		return old
	}
	npm, pypi, gomod := fakeupstream.NewNPM(t), fakeupstream.NewPyPI(t), fakeupstream.NewGo(t)
	cargo, maven, nuget, gems := fakeupstream.NewCargo(t), fakeupstream.NewMaven(t), fakeupstream.NewNuGet(t), fakeupstream.NewRubyGems(t)
	// Added out of order: the order is the format's, not the document's.
	for _, v := range []string{"2.0.0", "1.9.0", "1.10.0", "1.8.0", "1.11.0"} {
		npm.Add(t, "lib", v, nil, at(v))
		pypi.Add(t, "lib", v, nil, at(v))
		goVersion := strings.Replace(v, "2.0.0", "1.12.0", 1) // 2.0.0 would be another module.
		gomod.Add(t, "example.com/Lib", "v"+goVersion, map[string]string{"a.go": "package lib\n"}, at(v))
		cargo.Add(t, "lib", v, nil, at(v))
		maven.Add(t, fakeupstream.MavenArtifact{Group: "com.acme", Artifact: "lib", Version: v, Published: at(v)})
		gems.Add(t, fakeupstream.Gem{Name: "lib", Version: v, Created: at(v)})
	}
	// Nearer, and no replacement: prereleases, a yanked gem, an unlisted
	// package, and a gem for another platform.
	npm.Add(t, "lib", "2.0.0-rc.1", nil, old)
	pypi.Add(t, "lib", "2.0.0rc1", nil, old)
	cargo.Add(t, "lib", "2.0.0-rc.1", nil, old)
	maven.Add(t, fakeupstream.MavenArtifact{Group: "com.acme", Artifact: "lib", Version: "2.0.0-rc1", Published: old})
	// A registration has its versions in order.
	for _, v := range []string{"1.8.0", "1.9.0", "1.10.0", "1.11.0", "1.12.0", "2.0.0"} {
		nuget.Add(t, fakeupstream.NuGetPackage{ID: "lib", Version: v, Published: at(v), Unlisted: v == "1.12.0"})
	}
	gems.Add(t, fakeupstream.Gem{Name: "lib", Version: "1.12.0", Platform: "java", Created: old})

	w := newWorld(t)
	cfg := w.configWith(t, "public", writerAuth())
	age := config.Rule{Name: "age", Type: config.RuleMinAge, OnError: config.FailClosed}
	for _, r := range cfg.Policy.Rules {
		if r.Type == config.RuleMinAge {
			age.MinAge = r.MinAge
		}
	}
	// The age of a Go module counts from when it was first seen.
	cfg.Policy.Rules = append(cfg.Policy.Rules, age, config.Rule{Name: "banned", Type: config.RulePackageList, OnError: config.FailClosed,
		Params: &config.PackageList{Deny: []config.PackageListEntry{{Ecosystem: "go", Packages: []string{"example.com/Lib"}, Versions: []string{"=1.10.0", "=1.11.0"}, Reason: "SEC-7"}}}})
	for format, url := range map[string]string{"npm": npm.URL, "pypi": pypi.URL, "go": gomod.URL, "cargo": cargo.URL, "maven": maven.URL, "nuget": nuget.URL, "rubygems": gems.URL} {
		up := config.DefaultUpstream()
		up.URL, up.ArtifactHosts = url, []string{}
		repo := config.Repository{Name: format + "x", Format: format, Type: config.TypeProxy, Upstream: up, Policy: []string{"age"}}
		if format == config.FormatGo {
			repo.Policy = []string{"banned"}
			repo.Go = &config.GoSettings{SumDB: config.GoSumDB{Name: gomod.SumDBName, URL: gomod.SumDBURL, PublicKey: gomod.SumDBKey}}
		}
		cfg.Repositories = append(cfg.Repositories, repo)
		if format != config.FormatGo && format != config.FormatCargo {
			cfg.Repositories = append(cfg.Repositories, config.Repository{Name: format + "all", Format: format, Type: config.TypeGroup, Group: &config.Group{Members: []string{repo.Name}}})
		}
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	store := newFakeStore()
	r := start(t, fakeOptions(cfg, store))
	r.waitReady(t)
	return r, store
}

// TestNearest asks every format it takes about a refused version, through a
// proxy and a group, and holds the answer against what a download is told.
func TestNearest(t *testing.T) {
	r, store := nearestWorld(t)
	for _, tc := range []struct {
		repo, name, v string // v is what a version starts with.
		path          func(v string) string
	}{
		{"npm", "npm:lib", "", func(v string) string { return "/lib/-/lib-" + v + ".tgz" }},
		{"pypi", "pypi:lib", "", func(v string) string { return "/files/lib/" + v + "/lib-" + v + "-py3-none-any.whl" }},
		{"go", "go:example.com/Lib", "v", func(v string) string { return "/example.com/!lib/@v/" + v + ".zip" }},
		{"cargo", "cargo:lib", "", func(v string) string { return "/api/v1/crates/lib/" + v + "/download" }},
		{"maven", "maven:com.acme:lib", "", func(v string) string { return "/com/acme/lib/" + v + "/lib-" + v + ".jar" }},
		{"nuget", "nuget:lib", "", func(v string) string { return "/v3/flatcontainer/lib/" + v + "/lib." + v + ".nupkg" }},
		{"rubygems", "rubygems:lib", "", func(v string) string { return "/gems/lib-" + v + ".gem" }},
	} {
		for _, through := range []string{"x", "all"} {
			repo := tc.repo + through
			if through == "all" && (tc.repo == "go" || tc.repo == "cargo") {
				continue
			}
			t.Run(repo, func(t *testing.T) {
				c := func(v string) string { return tc.name + "@" + tc.v + v }
				newest := "2.0.0"
				if tc.repo == "go" {
					newest = "1.12.0"
				}
				before, audited := store.Snapshot(false), r.audit.String()
				got := r.nearest(t, tokenWriter, repo, true, c("1.10.0"))
				if after := store.Snapshot(false); after != before {
					t.Errorf("the search wrote more than the cache:\n%s", changedLines(before, after))
				}
				if after := r.audit.String(); after != audited {
					t.Errorf("the search was audited:\n%s", strings.TrimPrefix(after, audited))
				}
				if got.Asked.Outcome != evaluate.Refused || got.Asked.Rule == "" {
					t.Fatalf("asked = %+v", got.Asked)
				}
				// 1.11.0 is refused too, so the older one is a step nearer.
				if got.Nearest != c("1.9.0") || got.Older != c("1.9.0") || got.Newer != c(newest) || got.Candidates != 4 || got.Limited || got.Note != "" {
					t.Errorf("= %+v", got)
				}
				var judged []string
				for _, n := range got.Judged {
					judged = append(judged, n.Coordinates+" "+string(n.Outcome))
				}
				if want := []string{c("1.11.0") + " refused", c("1.9.0") + " allowed", c(newest) + " allowed"}; !slices.Equal(judged, want) {
					t.Errorf("judged %q, want %q", judged, want)
				}
				if through == "x" {
					for v, want := range map[string]int{"1.10.0": 403, "1.9.0": 200, newest: 200} {
						if code, body := r.get(t, "/repository/"+repo+tc.path(tc.v+v), bearer(tokenWriter)...); code != want {
							t.Errorf("download of %s = %d %.200s, want %d", v, code, body, want)
						}
					}
				}
				if got := r.nearest(t, tokenWriter, repo, true, c("1.9.0")); got.Asked.Outcome != evaluate.Allowed || got.Nearest != "" || len(got.Judged) != 0 || got.Note == "" {
					t.Errorf("an allowed version = %+v", got)
				}
			})
		}
	}
	t.Run("a prerelease", func(t *testing.T) {
		// Its neighbours may be prereleases.
		got := r.nearest(t, tokenWriter, "npmx", true, "npm:lib@2.0.0-rc.0")
		if got.Asked.Outcome != evaluate.NotFound || got.Nearest != "npm:lib@2.0.0-rc.1" {
			t.Errorf("= %+v", got)
		}
	})
	t.Run("a version that is not there", func(t *testing.T) {
		got := r.nearest(t, tokenWriter, "npmx", true, "npm:lib@1.9.5")
		if got.Asked.Outcome != evaluate.NotFound || got.Nearest != "npm:lib@1.9.0" {
			t.Errorf("= %+v", got)
		}
	})
	t.Run("a package that is not there", func(t *testing.T) {
		got := r.nearest(t, tokenWriter, "npmx", true, "npm:nope@1.0.0")
		if got.Asked.Outcome != evaluate.NotFound || got.Nearest != "" || got.Candidates != 0 || got.Note == "" {
			t.Errorf("= %+v", got)
		}
	})
}

// TestNearestBounds: a side of the search ends after MaxNeighbours versions,
// and says so.
func TestNearestBounds(t *testing.T) {
	r, _, w := evaluateAccessWorld(t, false, nil)
	old := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	for n := range evaluate.MaxNeighbours + 3 {
		w.npm.Add(t, "many", fmt.Sprintf("1.%d.0", n), nil, time.Now())
	}
	got := r.nearest(t, tokenReader, "npm", true, "npm:many@1.0.0")
	if got.Nearest != "" || !got.Limited || len(got.Judged) != evaluate.MaxNeighbours || got.Candidates != evaluate.MaxNeighbours+2 || !strings.Contains(got.Note, "further away") {
		t.Errorf("= %d judged, %+v", len(got.Judged), got)
	}
	// Not fetched, nothing is known, and nothing is asked.
	w.npm.Add(t, "cold", "1.0.0", nil, old)
	asked := len(w.npm.Requests())
	if got := r.nearest(t, tokenReader, "npm", false, "npm:cold@1.0.0"); got.Asked.Outcome != evaluate.Unknown || len(got.Asked.Missing) == 0 || len(got.Judged) != 0 || got.Note == "" {
		t.Errorf("cold = %+v", got)
	}
	if n := len(w.npm.Requests()); n != asked {
		t.Errorf("the upstream was asked: %v", w.npm.Requests()[asked:])
	}
}

func TestNearestRequests(t *testing.T) {
	r, _, _ := evaluateAccessWorld(t, false, func(c *config.Config) {
		c.Repositories = append(c.Repositories, filesRepo("files"))
	})
	for _, tc := range []struct {
		name, token, repo, coords string
		code                      int
		contains                  string
	}{
		{"a reader of the repository", tokenOneRepo, "npm", "npm:app-lib@1.0.0", 200, `"unknown"`},
		{"an unknown token", "stw_nope", "npm", "npm:app-lib@1.0.0", 401, `"unauthenticated"`},
		{"a writer", tokenPublish, "npm", "npm:app-lib@1.0.0", 403, `"forbidden"`},
		{"another repository", tokenOneRepo, "pypi", "pypi:six@1.16.0", 403, `"forbidden"`},
		{"a missing repository", tokenOneRepo, "nope", "npm:app-lib@1.0.0", 403, `"forbidden"`},
		{"a missing repository, to one who reads all", tokenReader, "nope", "npm:app-lib@1.0.0", 404, `"not_found"`},
		{"no version", tokenReader, "npm", "npm:app-lib", 400, "no version"},
		{"another ecosystem", tokenReader, "npm", "pypi:six@1.16.0", 400, "serves npm"},
		{"a file", tokenReader, "pypi", "pypi:six@1.16.0#six-1.16.0.tar.gz", 400, "without '#'"},
		{"no place in the order", tokenReader, "npm", "npm:app-lib@latest", 400, "no place in the order"},
		{"a generic repository", tokenReader, "files", "npm:app-lib@1.0.0", 400, "generic"},
	} {
		if code, body := r.askNearest(t, tc.token, tc.repo, false, tc.coords); code != tc.code || !strings.Contains(body, tc.contains) {
			t.Errorf("%s = %d %.300s, want %d with %s", tc.name, code, body, tc.code, tc.contains)
		}
	}
}
