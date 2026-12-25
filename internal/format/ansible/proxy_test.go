package ansible

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

func TestProxyRoot(t *testing.T) {
	e := newEnv(t)
	var d apiRoot
	e.get("one", "", &d)
	if d.AvailableVersions["v3"] != "api/v3/" || len(d.AvailableVersions) != 1 {
		t.Fatalf("root: %+v", d)
	}
	e.get("one", "api/", &d)
	if d.AvailableVersions["v3"] != "v3/" {
		t.Fatalf("api/: %+v", d)
	}
	e.get("one", "api", &d)
	// The root is the repository's own: the upstream was not asked.
	if n := len(e.up.Requests()); n != 0 {
		t.Fatalf("%d upstream requests for the API root", n)
	}
	e.want(http.StatusUnauthorized, "", http.MethodGet, "one", "api/", "", nil)
	e.want(http.StatusMethodNotAllowed, "read-only proxy", http.MethodPost, "one", publishPath, tokWriter, nil)
}

func TestProxyListsFetchesAndCaches(t *testing.T) {
	e := newEnv(t)
	e.up.SetPageSize(2)
	var tars = map[string][]byte{}
	for _, v := range []string{"0.9.0", "1.0.0", "1.1.0", "1.2.0", "2.0.0-beta.1"} {
		tars[v] = e.up.Add(t, "acme", "web", v, map[string]any{"dependencies": map[string]any{"acme.base": ">=1.0.0"}})
	}
	// Every page of the upstream is read; policy leaves 0.9.0 out.
	if got := e.versions("one", "acme", "web"); got != "2.0.0-beta.1 1.2.0 1.1.0 1.0.0" {
		t.Fatalf("versions: %q", got)
	}
	if e.audited(meta.ActionDecision, "ansible:acme.web@0.9.0", "no-old") == 0 {
		t.Fatal("the refusal of 0.9.0 is not audited")
	}
	var c collectionDoc
	e.get("one", collectionPath("acme", "web"), &c)
	if c.HighestVersion.Version != "1.2.0" || c.HighestVersion.Href != base+"one/"+versionPath("acme", "web", "1.2.0") ||
		c.VersionsURL != base+"one/"+versionsPath("acme", "web") || c.Namespace != "acme" || c.Name != "web" {
		t.Fatalf("collection: %+v", c)
	}
	d := e.detail("one", "acme", "web", "1.2.0")
	if d.Metadata.Dependencies["acme.base"] != ">=1.0.0" || d.RequiresAnsible == nil || *d.RequiresAnsible != ">=2.15.0" ||
		d.Namespace.Name != "acme" || d.Collection.Name != "web" || d.Name != "web" || d.Version != "1.2.0" ||
		d.Artifact.Filename != "acme-web-1.2.0.tar.gz" || !slices.Equal(d.Metadata.License, []string{"MIT"}) || d.Signatures == nil {
		t.Fatalf("version: %+v", d)
	}
	if got := e.install("one", "acme", "web", "1.2.0"); string(got) != string(tars["1.2.0"]) {
		t.Fatal("the tarball is not the upstream's")
	}
	if e.audited(meta.ActionServe, "ansible:acme.web@1.2.0", "") != 1 {
		t.Fatal("the download is not audited")
	}
	// Refused versions: the document and the tarball.
	e.want(http.StatusForbidden, "too old", http.MethodGet, "one", versionPath("acme", "web", "0.9.0"), tokReader, nil)
	rec := e.want(http.StatusForbidden, "rule no-old", http.MethodGet, "one", downloadPath("acme", "web", "0.9.0"), tokReader, nil)
	if !strings.Contains(rec.Body.String(), `"errors"`) || !strings.Contains(rec.Body.String(), `"detail"`) {
		t.Fatalf("a refusal is not a v3 error: %s", rec.Body)
	}
	e.want(http.StatusNotFound, "", http.MethodGet, "one", versionsPath("acme", "none"), tokReader, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "one", versionPath("acme", "web", "9.9.9"), tokReader, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "one", "api/v3/collections/acme/", tokReader, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "one", "api/v1/roles/", tokReader, nil)
	// With the upstream down, what was read is served: the list stale,
	// the tarball from the cache.
	e.up.SetDown(true)
	time.Sleep(2 * time.Millisecond)
	if got := e.versions("one", "acme", "web"); got != "2.0.0-beta.1 1.2.0 1.1.0 1.0.0" {
		t.Fatalf("versions with the upstream down: %q", got)
	}
	e.install("one", "acme", "web", "1.2.0")
	e.want(http.StatusServiceUnavailable, "", http.MethodGet, "one", versionPath("acme", "web", "1.1.0"), tokReader, nil)
}

func TestProxyIntegrity(t *testing.T) {
	e := newEnv(t)
	e.up.Add(t, "acme", "web", "1.0.0", nil)
	e.up.SetTarball("acme-web-1.0.0.tar.gz", fakeupstream.AnsibleCollection(t, "acme", "web", "1.0.0", map[string]any{"description": "tampered"}))
	p := downloadPath("acme", "web", "1.0.0")
	e.want(http.StatusBadGateway, "refusing to serve", http.MethodGet, "one", p, tokReader, nil)
	if e.audited(meta.ActionDecision, "ansible:acme.web@1.0.0", "ansible:integrity") != 1 {
		t.Fatalf("the tampered tarball is not audited:\n%v", e.audit.Lines(t))
	}
	// A document without a digest is not served either.
	e.up.Add(t, "acme", "db", "1.0.0", nil)
	e.up.Edit("acme", "db", "1.0.0", func(doc map[string]any) { doc["artifact"] = map[string]any{"filename": "x", "sha256": ""} })
	e.want(http.StatusBadGateway, "no SHA-256", http.MethodGet, "one", versionPath("acme", "db", "1.0.0"), tokReader, nil)
	// Nor one of another version, or with the tarball on a host that is
	// not allowed.
	e.up.Add(t, "acme", "moved", "1.0.0", nil)
	e.up.Edit("acme", "moved", "1.0.0", func(doc map[string]any) { doc["download_url"] = "https://elsewhere.example/acme-moved-1.0.0.tar.gz" })
	e.detail("one", "acme", "moved", "1.0.0")
	e.want(http.StatusBadGateway, "elsewhere.example", http.MethodGet, "one", downloadPath("acme", "moved", "1.0.0"), tokReader, nil)
	e.up.Add(t, "acme", "other", "1.0.0", nil)
	e.up.Edit("acme", "other", "1.0.0", func(doc map[string]any) { doc["version"] = "2.0.0" })
	e.want(http.StatusBadGateway, "", http.MethodGet, "one", versionPath("acme", "other", "1.0.0"), tokReader, nil)
}

func TestProxyPolicyFacts(t *testing.T) {
	e := newEnv(t)
	now := time.Now().UTC()
	e.up.Add(t, "acme", "web", "1.0.0", map[string]any{"created_at": now.Add(-30 * 24 * time.Hour).Format(time.RFC3339Nano)})
	e.up.Add(t, "acme", "web", "1.1.0", map[string]any{"created_at": now.Add(-time.Hour).Format(time.RFC3339Nano), "license": []any{"GPL-3.0-or-later"}})
	e.up.Add(t, "acme", "web", "1.2.0", map[string]any{"created_at": now.Add(-40 * 24 * time.Hour).Format(time.RFC3339Nano), "license": []any{}, "license_file": "COPYING"})
	// min-age counts from created_at: the version of an hour ago is not
	// listed.
	if got := e.versions("aged", "acme", "web"); got != "1.2.0 1.0.0" {
		t.Fatalf("aged versions: %q", got)
	}
	e.want(http.StatusForbidden, "rule age", http.MethodGet, "aged", downloadPath("acme", "web", "1.1.0"), tokReader, nil)
	// The list does not know licences, so it lists all; the version's
	// document and the tarball are refused by the licence it states, or
	// for stating none.
	if got := e.versions("lic", "acme", "web"); got != "1.2.0 1.1.0 1.0.0" {
		t.Fatalf("lic versions: %q", got)
	}
	e.install("lic", "acme", "web", "1.0.0")
	e.want(http.StatusForbidden, "GPL-3.0-or-later", http.MethodGet, "lic", versionPath("acme", "web", "1.1.0"), tokReader, nil)
	e.want(http.StatusForbidden, "GPL-3.0-or-later", http.MethodGet, "lic", downloadPath("acme", "web", "1.1.0"), tokReader, nil)
	e.want(http.StatusForbidden, "licence unknown", http.MethodGet, "lic", downloadPath("acme", "web", "1.2.0"), tokReader, nil)
}

func TestProxyUpstreamPatternsAndRoots(t *testing.T) {
	e := newEnv(t)
	e.up2.Add(t, "evil", "web", "1.0.0", nil)
	e.up2.Add(t, "good", "web", "1.0.0", nil)
	e.want(http.StatusForbidden, "upstream.exclude", http.MethodGet, "two", versionsPath("evil", "web"), tokReader, nil)
	if slices.ContainsFunc(e.up2.Requests(), func(p string) bool { return strings.Contains(p, "evil") }) {
		t.Fatal("an excluded name was asked of the upstream")
	}
	e.install("two", "good", "web", "1.0.0")
	// An upstream without v3 is said to be one.
	e.up.SetRoot(map[string]any{"available_versions": map[string]any{"v1": "v1/"}})
	e.want(http.StatusBadGateway, "no v3", http.MethodGet, "one", versionsPath("good", "web"), tokReader, nil)
	e.up.SetRoot(map[string]any{"available_versions": map[string]any{"v3": "../../elsewhere/"}})
	time.Sleep(2 * time.Millisecond)
	e.want(http.StatusBadGateway, "not a path below it", http.MethodGet, "one", versionsPath("good", "web"), tokReader, nil)
}

func TestParsePath(t *testing.T) {
	for p, want := range map[string]ref{
		"":                                      {kind: kindRoot},
		"api/":                                  {kind: kindAPIRoot},
		"api":                                   {kind: kindAPIRoot},
		"api/v3/collections/acme/web/":          {kind: kindCollection, namespace: "acme", name: "web"},
		"api/v3/collections/acme/web":           {kind: kindCollection, namespace: "acme", name: "web"},
		"api/v3/collections/acme/web/versions/": {kind: kindVersions, namespace: "acme", name: "web"},
		"api/v3/collections/acme/web/versions/1.0.0/":  {kind: kindVersion, namespace: "acme", name: "web", version: "1.0.0"},
		"api/v3/collections/acme/web/versions/1.0.0-a": {kind: kindVersion, namespace: "acme", name: "web", version: "1.0.0-a"},
		"download/acme-web-1.0.0-rc.1.tar.gz":          {kind: kindDownload, namespace: "acme", name: "web", version: "1.0.0-rc.1"},
		"api/v3/artifacts/collections/":                {kind: kindPublish},
		"api/v3/imports/collections/acme-web-1.0.0/":   {kind: kindImport, namespace: "acme", name: "web", version: "1.0.0"},
		"api/v3/collections/Acme/web/":                 {},
		"api/v3/collections/acme/we-b/":                {},
		"api/v3/collections/acme/web/versions/1.0/":    {},
		"api/v3/collections/acme/web/versions/1.0.0+b": {},
		"api/v3/collections/acme/../web/":              {},
		"api/v3/collections/acme/web/versions/1.0.0/x": {},
		"download/acme-web-1.0.0.tar.gz/":              {},
		"download/acme-web-1.0.0.zip":                  {},
		"download/a__b-web-1.0.0.tar.gz":               {},
		"download/../acme-web-1.0.0.tar.gz":            {},
		"api/v1/":                                      {},
	} {
		if got := parsePath(p); got != want {
			t.Errorf("parsePath(%q) = %+v, want %+v", p, got, want)
		}
	}
}

func FuzzParsePath(f *testing.F) {
	for _, s := range []string{"", "api/", "api/v3/collections/a/b/versions/1.0.0/", "download/a-b-1.0.0.tar.gz", "api/v3/imports/collections/a-b-1.0.0/"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, p string) {
		rf := parsePath(p)
		if rf.kind == kindNone {
			return
		}
		if rf.namespace != "" && (!validSegment(rf.namespace) || !validSegment(rf.name)) {
			t.Fatalf("parsePath(%q) = %+v: not a collection's name", p, rf)
		}
		if rf.version != "" {
			// What is parsed names one file, and is read back from it.
			ns, name, vers, ok := parseTarName(tarName(rf.namespace, rf.name, rf.version))
			if !ok || ns != rf.namespace || name != rf.name || vers != rf.version {
				t.Fatalf("parsePath(%q) = %+v: its tarball's name does not read back", p, rf)
			}
		}
	})
}

func TestHighest(t *testing.T) {
	if got := highest([]string{"1.0.0", "1.10.0", "1.9.0", "2.0.0-rc.1"}); got != "1.10.0" {
		t.Fatalf("highest = %q", got)
	}
	if got := highest([]string{"1.0.0-a", "1.0.0-b"}); got != "1.0.0-b" {
		t.Fatalf("highest of pre-releases = %q", got)
	}
}

func TestAbsolute(t *testing.T) {
	const base = "https://galaxy.example.com/api/v3/x/"
	for link, want := range map[string]string{
		"/api/v3/y/":                "https://galaxy.example.com/api/v3/y/",
		"/":                         "https://galaxy.example.com/",
		"https://cdn.example.com/a": "https://cdn.example.com/a",
		"//other.example.com/a":     "",
		`/\other.example.com/a`:     "",
		"relative/a":                "",
		"":                          "",
	} {
		got, ok := absolute(base, link)
		if got != want || ok != (want != "") {
			t.Errorf("absolute(%q) = %q, %t, want %q", link, got, ok, want)
		}
	}
}
