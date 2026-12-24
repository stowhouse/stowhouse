package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

const (
	tokenCacheAdmin  = "stw_cacheadmin00000000000000000000000000000000000" //nolint:gosec // Test token.
	tokenCacheViewer = "stw_cacheviewer0000000000000000000000000000000000" //nolint:gosec // Test token.
)

// adminConfig is the world's configuration with the admin API on, anonymous
// read, an admin, a viewer and a token that may do everything to
// repositories but administer nothing.
func (w *world) adminConfig(t *testing.T, extra string) *config.Config {
	t.Helper()
	t.Setenv(oidcSecretEnv, "server-test-secret")
	cfg := w.configWith(t, "public", "auth:\n  anonymous_read: true\n  tokens:\n"+
		"    - {name: root, sha256: "+auth.Hash(tokenCacheAdmin)+", repositories: [\"*\"], scopes: [read, admin]}\n"+
		"    - {name: watcher, sha256: "+auth.Hash(tokenCacheViewer)+", repositories: [\"*\"], scopes: [read, viewer]}\n"+
		"    - {name: writer, sha256: "+auth.Hash(tokenWriter)+", repositories: [\"*\"], scopes: [read, write, delete]}\n"+
		"ui:\n  enabled: false\n  oidc:\n    issuer: "+testutil.NewOIDCProvider(t, "server-test-secret", false).URL+
		"\n    client_id: stowhouse\n    client_secret_env: "+oidcSecretEnv+"\n    admin_groups: [admins]\n"+extra)
	cfg.UI.Enabled, cfg.Server.BaseURL = true, "http://127.0.0.1:1"
	return cfg
}

type invalidated struct {
	Repository, Package string
	Expired             int64 `json:"expired"`
	Negatives           int64 `json:"negatives_removed"`
}

// invalidate sends the invalidation to r, which must answer 200.
func (r *running) invalidate(t *testing.T, repo, pkg string) invalidated {
	t.Helper()
	p := "/api/v1/repositories/" + repo + "/cache"
	if pkg != "" {
		p += "?package=" + url.QueryEscape(pkg)
	}
	code, body := r.send(t, http.MethodDelete, p, "", bearer(tokenCacheAdmin)...)
	var out invalidated
	if err := json.Unmarshal([]byte(body), &out); code != http.StatusOK || err != nil {
		t.Fatalf("DELETE %s = %d %s", p, code, body)
	}
	return out
}

// TestCacheInvalidation: in every proxy format, invalidating one package,
// or the whole repository, makes its metadata go upstream again on the
// next request of either replica, and leaves other packages' and the
// artifacts alone.
func TestCacheInvalidation(t *testing.T) {
	w := newWorld(t)
	for _, tc := range proxyCases(t) {
		t.Run(tc.name, func(t *testing.T) {
			cfg := w.adminConfig(t, runtimeBlock(true))
			cfg.SigningKeys = apkSigningKeys
			store := newFakeStore()
			a, b := start(t, fakeOptions(cfg, store)), start(t, fakeOptions(cfg, store))
			a.waitReady(t)
			b.waitReady(t)
			if _, err := a.srv.Admin().Create(t.Context(), "alice", tc.repo); err != nil {
				t.Fatal(err)
			}
			at := mount(tc.repo.Format, "p")
			perPackage := tc.repo.Format != config.FormatApt && tc.repo.Format != config.FormatRPM && tc.repo.Format != config.FormatHelm && tc.repo.Format != config.FormatConda && tc.repo.Format != config.FormatAPK
			target, other := tc.refused[0], tc.allowed[0]
			if !perPackage {
				target, other = tc.meta[0], tc.allowed[0]
			}
			b.waitFor(t, at+target, http.StatusOK)
			for _, p := range slices.Concat(tc.refused[:tc.cached], tc.allowed, tc.meta) {
				if code, body := a.get(t, at+p); code != http.StatusOK {
					t.Fatalf("GET %s = %d %.300q", p, code, body)
				}
			}
			// asks counts the upstream requests a GET of p on r causes.
			asks := func(r *running, p string) int {
				t.Helper()
				before := len(tc.requests())
				if code, body := r.get(t, at+p); code != http.StatusOK {
					t.Fatalf("GET %s = %d %.300q", p, code, body)
				}
				return len(tc.requests()) - before
			}
			if n := asks(b, target) + asks(b, other); n != 0 {
				t.Fatalf("%d upstream requests for cached documents before the invalidation", n)
			}

			_, pkg, _ := strings.Cut(tc.coords, ":")
			if !perPackage {
				code, body := a.send(t, http.MethodDelete, "/api/v1/repositories/p/cache?package="+pkg, "", bearer(tokenCacheAdmin)...)
				if code != http.StatusBadRequest || !strings.Contains(body, "not kept per package") {
					t.Errorf("package of a %s repository = %d %s", tc.name, code, body)
				}
				pkg = ""
			}
			if got := a.invalidate(t, "p", pkg); got.Expired == 0 || got.Repository != "p" {
				t.Errorf("invalidate %q = %+v, want documents expired", pkg, got)
			}
			if perPackage {
				if n := asks(b, other); n != 0 {
					t.Errorf("another package was revalidated too (%d requests)", n)
				}
			}
			if n := asks(b, target); n == 0 {
				t.Error("the other replica did not revalidate the document")
			}
			if n := asks(a, target); n != 0 {
				t.Errorf("a revalidated document was fetched again (%d requests)", n)
			}
			a.invalidate(t, "p", "")
			if n := asks(a, target); n == 0 {
				t.Error("not revalidated after invalidating the repository")
			}
			if perPackage && asks(a, other) == 0 {
				t.Error("the other package was not revalidated after invalidating the repository")
			}
		})
	}
}

// TestCacheInvalidationKeeps: an invalidation forgets a cached 404, keeps
// what a stale answer needs while the upstream is down, touches no
// artifact, first-seen record or document whose content is fixed, and is
// audited.
func TestCacheInvalidationKeeps(t *testing.T) {
	w := newWorld(t)
	old := time.Date(2024, 3, 1, 12, 0, 0, 0, time.UTC)
	maven, oci := fakeupstream.NewMaven(t), fakeupstream.NewOCI(t)
	maven.Add(t, fakeupstream.MavenArtifact{Group: "com.acme", Artifact: "lib", Version: "1.0", Published: old})
	img := oci.AddImage(t, "acme/tool", "v1", "linux/amd64")
	cfg := w.adminConfig(t, "")
	for name, up := range map[string]string{config.FormatMaven: maven.URL, config.FormatOCI: oci.URL} {
		u := config.DefaultUpstream()
		u.URL = up
		cfg.Repositories = append(cfg.Repositories, config.Repository{Name: name, Format: name, Type: config.TypeProxy, Upstream: u}.WithDefaults())
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	store := newFakeStore()
	r := start(t, fakeOptions(cfg, store))
	r.waitReady(t)
	ctx := t.Context()
	for _, p := range []string{"/repository/npm/late-lib", "/repository/maven/com/acme/lib/9.9/lib-9.9.jar"} {
		if code, _ := r.get(t, p); code != http.StatusNotFound {
			t.Fatalf("GET %s = %d, want 404", p, code)
		}
	}
	for _, p := range []string{
		"/repository/maven/com/acme/lib/maven-metadata.xml", "/repository/maven/com/acme/lib/1.0/lib-1.0.jar",
		"/v2/oci/acme/tool/manifests/v1", "/v2/oci/acme/tool/manifests/" + img.Manifests[0], "/repository/npm/is-number",
	} {
		if code, body := r.get(t, p); code != http.StatusOK {
			t.Fatalf("GET %s = %d %.300q", p, code, body)
		}
	}
	docs := func(repo string) map[string]meta.Document {
		t.Helper()
		keys, err := store.ListDocumentKeys(ctx, repo, "", 1000)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]meta.Document{}
		for _, k := range keys {
			if out[k.Key], err = store.GetDocument(ctx, repo, k.Key); err != nil {
				t.Fatal(err)
			}
		}
		return out
	}
	before := map[string]map[string]meta.Document{"maven": docs("maven"), "oci": docs("oci")}

	w.npm.Add(t, "late-lib", "1.0.0", nil, old)
	if code, _ := r.get(t, "/repository/npm/late-lib"); code != http.StatusNotFound {
		t.Fatal("the 404 was not cached")
	}
	if got := r.invalidate(t, "npm", "late-*"); got.Expired != 0 || got.Negatives != 1 || got.Package != "late-*" {
		t.Errorf("invalidate late-* = %+v, want 1 negative entry", got)
	}
	if code, _ := r.get(t, "/repository/npm/late-lib"); code != http.StatusOK {
		t.Errorf("published package after the invalidation = %d", code)
	}

	r.invalidate(t, "maven", "")
	r.invalidate(t, "oci", "")
	kinds := map[string]bool{}
	for repo, was := range before {
		now := docs(repo)
		for key, d := range was {
			kind, _, _ := strings.Cut(key, "/")
			got, ok := now[key]
			fixed := kind != "metadata" && kind != "manifests" && kind != "tags"
			switch {
			case d.NotFound:
				if ok {
					t.Errorf("%s %s: negative entry kept", repo, key)
				}
			case fixed && !meta.SameDocument(got, d):
				t.Errorf("%s %s changed: %+v -> %+v", repo, key, d, got)
			case !fixed && !got.FetchedAt.Before(d.FetchedAt.Add(-config.DefaultUpstream().MetadataTTL.Std())):
				t.Errorf("%s %s still fresh: %s -> %s", repo, key, d.FetchedAt, got.FetchedAt)
			default:
				kinds[kind] = true
				got.FetchedAt = d.FetchedAt
				if !meta.SameDocument(got, d) {
					t.Errorf("%s %s lost more than its age: %+v -> %+v", repo, key, d, got)
				}
			}
		}
	}
	for _, k := range []string{"metadata", "pom", "manifests", "via"} {
		if !kinds[k] {
			t.Errorf("no %s document checked, only %v", k, kinds)
		}
	}
	oci.Down(http.StatusInternalServerError, "")
	if code, body := r.get(t, "/v2/oci/acme/tool/manifests/v1"); code != http.StatusOK {
		t.Errorf("stale tag while the upstream is down = %d %s", code, body)
	}

	found := false
	for _, l := range r.audit.Lines(t) {
		found = found || l["action"] == meta.ActionCacheInvalidate && l["repo"] == "npm" && l["coords"] == "npm:late-*" &&
			l["principal"] == "root" && strings.Contains(fmt.Sprint(l["reason"]), "1 negative")
	}
	if !found {
		t.Errorf("no invalidation audited:\n%s", r.audit)
	}
}

// TestCacheInvalidationRefused: only an admin may invalidate, only a
// proxy, and a malformed request reaches nothing.
func TestCacheInvalidationRefused(t *testing.T) {
	w := newWorld(t)
	cfg := w.adminConfig(t, "")
	cfg.Repositories = append(cfg.Repositories, filesRepo("files"))
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	r := start(t, fakeOptions(cfg, newFakeStore()))
	r.waitReady(t)
	if code, _ := r.get(t, "/repository/npm/is-number"); code != http.StatusOK {
		t.Fatal("not served")
	}
	before := len(w.npm.Requests())
	for _, tc := range []struct {
		path, token string
		want        int
	}{
		{"npm/cache", "", http.StatusUnauthorized},
		{"npm/cache", tokenCacheViewer, http.StatusForbidden},
		{"npm/cache", tokenWriter, http.StatusForbidden},
		{"files/cache", tokenCacheAdmin, http.StatusNotFound},
		{"nope/cache", tokenCacheAdmin, http.StatusNotFound},
		{"npm/cache?package=", tokenCacheAdmin, http.StatusBadRequest},
		{"npm/cache?package=/x", tokenCacheAdmin, http.StatusBadRequest},
		{"npm/cache?package=a&package=b", tokenCacheAdmin, http.StatusBadRequest},
		{"npm/cache?pakage=lodash", tokenCacheAdmin, http.StatusBadRequest},
		{"pypi/cache?package=Acme-*", tokenCacheAdmin, http.StatusBadRequest},
		{"pypi/cache?package=Acme_Lib", tokenCacheAdmin, http.StatusOK},
	} {
		var hdr []string
		if tc.token != "" {
			hdr = bearer(tc.token)
		}
		if code, body := r.send(t, http.MethodDelete, "/api/v1/repositories/"+tc.path, "", hdr...); code != tc.want {
			t.Errorf("DELETE %s = %d %s, want %d", tc.path, code, body, tc.want)
		}
	}
	if code, _ := r.get(t, "/repository/npm/is-number"); code != http.StatusOK || len(w.npm.Requests()) != before {
		t.Errorf("a refused invalidation expired the document (%d)", code)
	}
}

// TestCachedPackage maps the keys the formats cache documents under to the
// packages they are about.
func TestCachedPackage(t *testing.T) {
	hub := "https://registry-1.docker.io"
	for _, tc := range []struct {
		format, url, key string
		names            []string
		fixed            bool
	}{
		{"npm", "", "packument/@acme/tool", []string{"@acme/tool"}, false},
		{"npm", "", "attestations/@acme/tool@1.0.0", []string{"@acme/tool"}, false},
		{"npm", "", "keys", nil, false},
		{"pypi", "", "simple/six", []string{"six"}, false},
		{"pypi", "", "json/six/1.0", []string{"six"}, false},
		{"pypi", "", "integrity/six/six-1.0.tar.gz", []string{"six"}, false},
		{"cargo", "", "index/se/rd/serde", []string{"serde"}, false},
		{"cargo", "", "config.json", nil, false},
		{"maven", "", "metadata/com/acme/lib/maven-metadata.xml", []string{"com.acme:lib"}, false},
		{"maven", "", "pom/com/acme/lib/1.0/lib-1.0.pom", []string{"com.acme:lib"}, true},
		{"maven", "", "sha1/com/acme/lib/1.0/lib-1.0.jar", []string{"com.acme:lib"}, true},
		{"maven", "", "metadata/com/acme/lib/1.1-SNAPSHOT/maven-metadata.xml", []string{"com.acme:lib"}, false},
		{"maven", "", "pom/com/acme/lib/1.1-SNAPSHOT/lib-1.1-20261127.120000-3.pom", []string{"com.acme:lib"}, true},
		{"go", "", "list/github.com/!acme/tool", []string{"github.com/Acme/tool"}, false},
		{"go", "", "latest/example.com/m/v2", []string{"example.com/m/v2"}, false},
		{"go", "", "query/example.com/m@main", []string{"example.com/m"}, false},
		{"go", "", "info/example.com/m@v1.0.0", []string{"example.com/m"}, true},
		{"go", "", "sumdb/sum.golang.org/lookup/github.com/!acme/tool@v1.0.0", []string{"github.com/Acme/tool"}, true},
		{"go", "", "sumdb/sum.golang.org/latest", nil, false},
		{"go", "", "sumdb/sum.golang.org/tile/8/0/001", nil, true},
		{"go", "", "sumdb/sum.golang.org/tile/8/0/001.p/7", nil, false},
		{"oci", "", "manifests/acme/tool:v1", []string{"acme/tool"}, false},
		{"oci", "", "tags/acme/tool?n=100", []string{"acme/tool"}, false},
		{"oci", "", "referrers/acme/tool@sha256:00", []string{"acme/tool"}, false},
		{"oci", "", "referrers-api/acme/tool", []string{"acme/tool"}, false},
		{"oci", "", "sboms/acme/tool@sha256:00", []string{"acme/tool"}, false},
		{"oci", "", "via/acme/tool@sha256:00", []string{"acme/tool"}, true},
		{"oci", hub, "manifests/library/alpine:3", []string{"library/alpine", "alpine"}, false},
	} {
		repo := config.Repository{Format: tc.format, Upstream: config.Upstream{URL: tc.url}}
		names, fixed := formats[tc.format].(format.CachedPackager).CachedPackage(repo, tc.key)
		if !slices.Equal(names, tc.names) || fixed != tc.fixed {
			t.Errorf("%s %s = %q, %v; want %q, %v", tc.format, tc.key, names, fixed, tc.names, tc.fixed)
		}
	}
}
