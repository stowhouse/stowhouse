package nuget

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

type pkg = fakeupstream.NuGetPackage

func count(all []string, s string) (n int) {
	for _, x := range all {
		if x == s {
			n++
		}
	}
	return n
}

func resources(t *testing.T, b []byte) map[string]string {
	t.Helper()
	var idx serviceIndex
	if err := json.Unmarshal(b, &idx); err != nil || idx.Version != "3.0.0" {
		t.Fatalf("service index: %v\n%s", err, b)
	}
	out := map[string]string{}
	for _, r := range idx.Resources {
		out[r.Type] = r.URL
	}
	return out
}

func TestProxy(t *testing.T) {
	e := newEnv(t)
	lib := e.up.Add(t, pkg{ID: "Fake.Lib", Version: "1.0", License: "MIT", Dependencies: []string{"Fake.Dep 2.0.0"}})
	e.up.Add(t, pkg{ID: "Fake.Lib", Version: "1.10.0-RC.1+build.5"})
	e.up.Add(t, pkg{ID: "Fake.Lib", Version: "1.2.0.4"})
	const base = "https://stow.example/base/repository/up/"

	res := resources(t, e.get("up", serviceIndexPath))
	if res["RegistrationsBaseUrl/3.6.0"] != base+registrationDir || res[flatType] != base+flatDir || res[publishType] != "" || res[vulnerabilitiesType] != "" {
		t.Errorf("resources = %v", res)
	}
	e.wantVersions("up", "FAKE.lib", "1.0.0 1.2.0.4 1.10.0-rc.1")

	items := e.registration("up", "fake.lib")
	first := items[0]
	if first.PackageContent != base+"v3/flatcontainer/fake.lib/1.0.0/fake.lib.1.0.0.nupkg" || first.CatalogEntry.ID != "Fake.Lib" || first.CatalogEntry.Version != "1.0" {
		t.Errorf("item = %+v", first)
	}
	if deps := first.CatalogEntry.DependencyGroups.v; len(deps) != 1 || deps[0].Dependencies[0] != (dependency{ID: "Fake.Dep", Range: "[2.0.0, )"}) {
		t.Errorf("dependencies = %+v", deps)
	}
	if strings.Contains(string(e.get("up", registrationDir+"fake.lib/index.json")), e.up.Base) {
		t.Error("the registration still has an upstream URL")
	}

	// Any spelling of the id and version is one package, fetched once.
	for _, p := range []string{"v3/flatcontainer/fake.lib/1.0.0/fake.lib.1.0.0.nupkg", "v3/flatcontainer/Fake.Lib/1.0/Fake.Lib.1.0.nupkg", "v3/flatcontainer/fake.lib/1.0.0.0/fake.lib.1.0.0.0.nupkg"} {
		rec := e.want(http.StatusOK, "", http.MethodGet, "up", p, tokReader, nil)
		if !bytes.Equal(rec.Body.Bytes(), lib) {
			t.Fatalf("%s is not the upstream's package", p)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != immutableCaching {
			t.Errorf("Cache-Control = %q", cc)
		}
	}
	if n := count(e.up.Requests(), "/v3-flatcontainer/fake.lib/1.0.0/fake.lib.1.0.0.nupkg"); n != 1 {
		t.Errorf("the package was fetched %d times, want 1", n)
	}
	if n := e.audited(meta.ActionServe, "nuget:fake.lib@1.0.0", ""); n != 3 {
		t.Errorf("%d serves audited, want 3", n)
	}

	// One version's document has what a proxy of this proxy needs.
	var leaf servedLeaf
	if err := json.Unmarshal(e.get("up", registrationDir+"fake.lib/1.0.0.json"), &leaf); err != nil {
		t.Fatal(err)
	}
	if leaf.ID != "Fake.Lib" || leaf.PackageHash == "" || leaf.Created == "" || leaf.CatalogEntry != base+registrationDir+"fake.lib/1.0.0.json" {
		t.Errorf("leaf = %+v", leaf)
	}
	e.want(http.StatusOK, "<id>Fake.Lib</id>", http.MethodGet, "up", flatDir+"fake.lib/1.0.0/fake.lib.nuspec", tokReader, nil)

	e.want(http.StatusNotFound, "lists no version", http.MethodGet, "up", pkgPath("fake.lib", "9.0.0"), tokReader, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "up", flatDir+"absent/index.json", tokReader, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "up", flatDir+"fake.lib/1.0.0/other.1.0.0.nupkg", tokReader, nil)
	e.want(http.StatusMethodNotAllowed, "read-only", http.MethodPut, "up", publishPath, tokWriter, lib)
	e.want(http.StatusUnauthorized, "", http.MethodGet, "up", serviceIndexPath, "", nil)
}

// TestProxyEncoding: documents are gzipped only for a client that takes
// it, and revalidate in either encoding.
func TestProxyEncoding(t *testing.T) {
	e := newEnv(t)
	e.up.Add(t, pkg{ID: "Fake.Lib", Version: "1.0.0"})
	p := registrationDir + "fake.lib/index.json"
	raw := e.do(http.MethodGet, "up", p, tokReader, nil)
	gz := e.do(http.MethodGet, "up", p, tokReader, nil, "Accept-Encoding", "gzip, deflate, br")
	if gz.Header().Get("Content-Encoding") != "gzip" || !bytes.Equal(gunzip(t, gz.Body.Bytes()), raw.Body.Bytes()) {
		t.Error("the gzipped document is not the plain one")
	}
	if no := e.do(http.MethodGet, "up", p, tokReader, nil, "Accept-Encoding", "gzip;q=0"); no.Header().Get("Content-Encoding") != "" {
		t.Error("gzipped for a client that refuses it")
	}
	for _, rec := range []*http.Header{ptr(raw.Header()), ptr(gz.Header())} {
		if again := e.do(http.MethodGet, "up", p, tokReader, nil, "If-None-Match", rec.Get("ETag")); again.Code != http.StatusNotModified {
			t.Errorf("If-None-Match %s = %d", rec.Get("ETag"), again.Code)
		}
	}
}

func ptr[T any](v T) *T { return &v }

// TestProxyPages: the versions of a package on pages of their own are all
// listed, one version costs the page it is on, and a page that cannot be
// read fails the package instead of shortening it.
func TestProxyPages(t *testing.T) {
	e := newEnv(t)
	e.up.Page(3)
	var want []string
	for i := range 10 {
		v := fmt.Sprintf("1.%d.0", i)
		e.up.Add(t, pkg{ID: "Paged", Version: v})
		want = append(want, v)
	}
	e.want(http.StatusOK, "", http.MethodGet, "up", pkgPath("paged", "1.4.0"), tokReader, nil)
	const pages = "/v3/registration5-gz-semver2/paged/page/"
	for i, n := range []int{0, 1, 0, 0} {
		if got := count(e.up.Requests(), fmt.Sprintf("%s%d.json", pages, i)); got != n {
			t.Errorf("page %d was fetched %d times for one version, want %d", i, got, n)
		}
	}
	e.wantVersions("up", "paged", strings.Join(want, " "))
	e.up2.Page(3)
	for i := range 5 {
		e.up2.Add(t, pkg{ID: "Paged", Version: fmt.Sprintf("1.%d.0", i)})
	}
	e.up2.SetDown(pages+"0.json", true)
	if got := e.versions("up2", "paged"); got == "200" || strings.Contains(got, ".") {
		t.Errorf("with a page missing the package lists %q", got)
	}
}

func TestProxyIntegrity(t *testing.T) {
	e := newEnv(t)
	other := base64.StdEncoding.EncodeToString(make([]byte, 64))
	e.up.Add(t, pkg{ID: "Tampered", Version: "1.0.0", Hash: other})
	e.up.Add(t, pkg{ID: "Swapped", Version: "1.0.0", Body: pkg{ID: "Evil", Version: "1.0.0"}.Nupkg(t)})
	e.up.Add(t, pkg{ID: "NotZip", Version: "1.0.0", Body: []byte("hello")})
	e.up.Add(t, pkg{ID: "Elsewhere", Version: "1.0.0", Content: "https://cdn.example/elsewhere.1.0.0.nupkg"})
	for _, id := range []string{"tampered", "swapped", "notzip"} {
		e.want(http.StatusBadGateway, "integrity", http.MethodGet, "up", pkgPath(id, "1.0.0"), tokReader, nil)
		if e.audited(meta.ActionDecision, "nuget:"+id+"@"+NormalizeVersion("1.0.0"), IntegrityRule) != 1 {
			t.Errorf("%s: the refusal is not audited", id)
		}
	}
	e.want(http.StatusBadGateway, "cdn.example", http.MethodGet, "up", pkgPath("elsewhere", "1.0.0"), tokReader, nil)

	// Without a hash the first download is kept.
	first := e.up.Add(t, pkg{ID: "NoHash", Version: "1.0.0", Hash: "-"})
	rec := e.want(http.StatusOK, "", http.MethodGet, "up", pkgPath("nohash", "1.0.0"), tokReader, nil)
	if cc := rec.Header().Get("Cache-Control"); cc != "no-cache" {
		t.Errorf("Cache-Control without a hash = %q", cc)
	}
	e.up.SetFile("/v3-flatcontainer/nohash/1.0.0/nohash.1.0.0.nupkg", []byte("replaced"))
	if !bytes.Equal(e.get("up", pkgPath("nohash", "1.0.0")), first) {
		t.Error("a package replaced upstream was served")
	}

	// A hash that exists but cannot be read is not the same as none.
	e.up.Add(t, pkg{ID: "Later", Version: "1.0.0"})
	e.up.SetDown("/v3/catalog0/", true)
	if rec := e.do(http.MethodGet, "up", pkgPath("later", "1.0.0"), tokReader, nil); rec.Code < 500 {
		t.Errorf("without the catalog a package is answered %d", rec.Code)
	}
	if count(e.up.Requests(), "/v3-flatcontainer/later/1.0.0/later.1.0.0.nupkg") != 0 {
		t.Error("a package was fetched without its hash")
	}
	e.up.SetDown("/v3/catalog0/", false)
	e.get("up", pkgPath("later", "1.0.0"))
}

func TestProxyPolicy(t *testing.T) {
	e := newEnv(t)
	day := 24 * time.Hour
	e.up.Add(t, pkg{ID: "Fake.Lib", Version: "1.0.0"})
	e.up.Add(t, pkg{ID: "Fake.Lib", Version: "1.1.0"})
	e.up.Add(t, pkg{ID: "Fake.Lib", Version: "1.2.0", License: "GPL-3.0-only"})
	e.up.Add(t, pkg{ID: "Fake.Lib", Version: "1.3.0", Published: time.Now().Add(-day)})
	// Unlisted versions: nuget.org hides the publish time of both.
	e.up.Add(t, pkg{ID: "Fake.Lib", Version: "1.4.0", Unlisted: true})
	e.up.Add(t, pkg{ID: "Fake.Lib", Version: "1.5.0", Unlisted: true, Published: time.Now().Add(-day)})
	e.wantVersions("up", "fake.lib", "1.0.0 1.1.0 1.2.0 1.3.0 1.4.0 1.5.0")
	e.wantVersions("strict", "fake.lib", "1.1.0 1.4.0")
	for _, it := range e.registration("strict", "fake.lib") {
		if unlisted := it.CatalogEntry.Version == "1.4.0"; *it.CatalogEntry.Listed == unlisted {
			t.Errorf("%s: listed = %v", it.CatalogEntry.Version, !unlisted)
		}
	}
	for v, rule := range map[string]string{"1.0.0": "no-old", "1.2.0": "no-gpl", "1.3.0": "week", "1.5.0": "week"} {
		rec := e.want(http.StatusForbidden, rule, http.MethodGet, "strict", pkgPath("fake.lib", v), tokReader, nil)
		if h := rec.Header().Get(warningHeader); !strings.Contains(h, rule) {
			t.Errorf("%s: %s = %q", v, warningHeader, h)
		}
		e.want(http.StatusForbidden, rule, http.MethodGet, "strict", registrationDir+"fake.lib/"+v+".json", tokReader, nil)
		if e.audited(meta.ActionDecision, "nuget:fake.lib@"+NormalizeVersion(v), rule) == 0 {
			t.Errorf("%s: the refusal is not audited", v)
		}
	}
	e.get("strict", pkgPath("fake.lib", "1.4.0"))
	e.get("up", pkgPath("fake.lib", "1.2.0"))
	if got := e.store.RecordedLicences("up"); len(got) != 1 || !slices.Equal(got["fake.lib@1.2.0 fake.lib.1.2.0.nupkg"], []string{"GPL-3.0-only"}) {
		t.Errorf("recorded licences: %q", got)
	}

	// Nothing left: the client is told why, not that there is no package.
	e.up.Add(t, pkg{ID: "Young", Version: "1.0.0", Published: time.Now().Add(-day)})
	e.want(http.StatusForbidden, "every version of young", http.MethodGet, "strict", flatDir+"young/index.json", tokReader, nil)
}

// TestProxyChain: a stowhouse behind another reads the hash and the true
// publish time from the first one's own documents.
func TestProxyChain(t *testing.T) {
	e := newEnv(t)
	p := pkg{ID: "Fake.Lib", Version: "2.0.0"}
	body := e.push("int", p)
	if rec := e.do(http.MethodDelete, "int", publishPath+"/Fake.Lib/2.0.0", tokWriter, nil); rec.Code != http.StatusNoContent {
		t.Fatal(rec.Code)
	}
	for _, doc := range []string{registrationDir + "fake.lib/index.json", registrationDir + "fake.lib/2.0.0.json"} {
		served := strings.ReplaceAll(string(e.get("int", doc)), "https://stow.example/base/repository/int", e.up.Base)
		e.up.SetFile("/"+doc, []byte(served))
	}
	service, _ := renderService(e.up.Base+"/", true, false)
	e.up.SetFile("/v3/index.json", service)
	e.up.SetFile("/"+pkgPath("fake.lib", "2.0.0"), body)
	e.wantVersions("up", "fake.lib", "2.0.0")
	if !bytes.Equal(e.get("up", pkgPath("fake.lib", "2.0.0")), body) {
		t.Error("other bytes than the first registry's")
	}
	// Published just now, which min-age sees though the version is unlisted.
	e.want(http.StatusForbidden, "week", http.MethodGet, "strict", pkgPath("fake.lib", "2.0.0"), tokReader, nil)
}

func TestProxyVulnerabilities(t *testing.T) {
	e := newEnv(t)
	e.want(http.StatusNotFound, "", http.MethodGet, "up", vulnerabilitiesDir+"index.json", tokReader, nil)
	const page = `{"fake.lib":[{"url":"https://example.com/a","severity":2,"versions":"(, 2.0.0)"}]}`
	e.up.SetVulnerabilities(page)
	if u := resources(t, e.get("up", serviceIndexPath))[vulnerabilitiesType]; !strings.HasSuffix(u, "/up/"+vulnerabilitiesDir+"index.json") {
		t.Errorf("the service index has %q", u)
	}
	var idx []vulnerabilityPage
	if err := json.Unmarshal(e.get("up", vulnerabilitiesDir+"index.json"), &idx); err != nil || len(idx) != 1 ||
		idx[0].URL != "https://stow.example/base/repository/up/v3/vulnerabilities/base.json" {
		t.Fatalf("index = %+v, %v", idx, err)
	}
	if got := string(e.get("up", vulnerabilitiesDir+"base.json")); got != page {
		t.Errorf("page = %s", got)
	}
	e.want(http.StatusNotFound, "", http.MethodGet, "up", vulnerabilitiesDir+"other.json", tokReader, nil)

	res := resources(t, e.get("all", serviceIndexPath))
	if !strings.HasSuffix(res[vulnerabilitiesType], "/all/"+vulnerabilitiesDir+"index.json") || res[publishType] == "" {
		t.Errorf("the group's resources = %v", res)
	}
	if got := string(e.get("all", vulnerabilitiesDir+"strict/base.json")); got != page {
		t.Errorf("the group's page = %s", got)
	}
	e.want(http.StatusNotFound, "", http.MethodGet, "all", vulnerabilitiesDir+"int/base.json", tokReader, nil)
}

func TestProxyUpstreamFailures(t *testing.T) {
	e := newEnv(t)
	e.up.Add(t, pkg{ID: "Fake.Lib", Version: "1.0.0"})
	e.up.SetFile("/v3/registration5-gz-semver2/broken/index.json", []byte(`{"items":[{"@id":"x"`))
	e.up.SetFile("/v3/registration5-gz-semver2/foreign/index.json", []byte(`{"items":[{"items":[{"catalogEntry":{"id":"other","version":"1.0.0"}}]}]}`))
	e.up.SetFile("/v3/registration5-gz-semver2/off/index.json", []byte(`{"items":[{"@id":"https://elsewhere.example/page.json","lower":"1.0.0","upper":"2.0.0"}]}`))
	for _, id := range []string{"broken", "foreign", "off"} {
		if rec := e.do(http.MethodGet, "up", flatDir+id+"/index.json", tokReader, nil); rec.Code != http.StatusBadGateway {
			t.Errorf("%s = %d %s", id, rec.Code, rec.Body)
		}
	}
	e.up2.SetDown("/v3/index.json", true)
	e.want(http.StatusOK, flatType, http.MethodGet, "up2", serviceIndexPath, tokReader, nil)
	if rec := e.do(http.MethodGet, "up2", flatDir+"fake.lib/index.json", tokReader, nil); rec.Code < 500 {
		t.Errorf("without a service index = %d", rec.Code)
	}
}

func TestServiceURL(t *testing.T) {
	for in, want := range map[string]string{
		"https://api.nuget.org/v3/index.json":     "https://api.nuget.org/v3/index.json",
		"https://nuget.example/repository/int/":   "https://nuget.example/repository/int/index.json",
		"https://nuget.example/repository/int":    "https://nuget.example/repository/int/index.json",
		"https://nuget.example/feed/INDEX.JSON?a": "https://nuget.example/feed/INDEX.JSON?a",
	} {
		if u, err := serviceURL(in); err != nil || u.String() != want {
			t.Errorf("serviceURL(%s) = %v, %v; want %s", in, u, err, want)
		}
	}
}

func TestDescribeAndCachedPackage(t *testing.T) {
	const items = `[{"catalogEntry":{"id":"Fake.Lib","version":"1.0.0","description":"Old","tags":"a b"}},
		{"catalogEntry":{"id":"Fake.Lib","version":"2.0.0","description":"New","tags":["c d","e"]}},
		{"catalogEntry":{"id":"Fake.Lib","version":"2.1.0","description":"Gone","listed":false}},
		{"catalogEntry":{"id":"Fake.Lib","version":"3.0.0-beta","description":"Beta"}}]`
	body := func(s string) func() (io.ReadCloser, error) {
		return func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(s)), nil }
	}
	for key, doc := range map[string]string{
		registrationKey + "fake.lib": `{"items":[{"items":` + items + `}]}`,
		lastPageKey + "fake.lib":     `{"items":` + items + `}`,
	} {
		d, ok, err := Format{}.Describe(key, body(doc))
		if err != nil || !ok || d.Name != "fake.lib" || d.Version != "2.0.0" || d.Description != "New" || strings.Join(d.Keywords, " ") != "c d e" {
			t.Errorf("Describe(%s) = %+v, %v, %v", key, d, ok, err)
		}
	}
	if _, ok, err := (Format{}).Describe(registrationKey+"fake.lib", body(`{"items":[{"@id":"https://x/page.json"}]}`)); ok || err != nil {
		t.Errorf("an index of page URLs is described: %v, %v", ok, err)
	}
	for key, want := range map[string]string{
		serviceKey: "", vulnerabilityKey: "", vulnerabilityPageOf + "base": "", registrationKey + "a": "a",
		pageKey + "a/0": "a", lastPageKey + "a": "a", catalogKey + "a/1/x": "a", nuspecKey + "a/1": "a",
	} {
		names, _ := Format{}.CachedPackage(config.Repository{}, key)
		if strings.Join(names, ",") != want {
			t.Errorf("CachedPackage(%s) = %q, want %q", key, names, want)
		}
	}
}

func TestSearch(t *testing.T) {
	e := newEnv(t)
	e.push("int", pkg{ID: "Acme.Tools", Version: "1.0.0"})
	e.push("int", pkg{ID: "Acme.Tools", Version: "2.0.0-beta"})
	e.push("int", pkg{ID: "Acme.Preview", Version: "0.1.0-alpha"})
	find := func(repo, query, token string) string {
		t.Helper()
		rec := e.want(http.StatusOK, "", http.MethodGet, repo, searchPath+"?"+query, token, nil)
		var res searchResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, d := range res.Data {
			out = append(out, d.ID+"@"+d.Version)
		}
		return fmt.Sprintf("%d %s", res.TotalHits, strings.Join(out, " "))
	}
	if got := find("int", "q=acme", tokReader); got != "1 acme.tools@1.0.0" {
		t.Errorf("search = %s", got)
	}
	if got := find("all", "q=acme&prerelease=true&take=1", tokReader); !strings.HasPrefix(got, "2 acme.") {
		t.Errorf("search of the group = %s", got)
	}
	if got := find("int", "q=acme&prerelease=true&skip=5", tokReader); got != "2 " {
		t.Errorf("search past the end = %s", got)
	}
	e.want(http.StatusBadRequest, "take", http.MethodGet, "int", searchPath+"?take=-1", tokReader, nil)
}

func TestAPIKey(t *testing.T) {
	var got string
	h := APIKey(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = r.Header.Get("Authorization") }))
	for _, tc := range []struct{ method, key, authz, want string }{
		{http.MethodPut, "stw_x", "", "Bearer stw_x"},
		{http.MethodPut, "other", "", "Bearer other"}, // refused as a wrong token, not as a missing one
		{http.MethodPut, "az", "Basic abc", "Basic abc"},
		{http.MethodPut, "stw_x", "Basic abc", "Bearer stw_x"},
		{http.MethodDelete, "stw_x", "", "Bearer stw_x"},
		{http.MethodGet, "stw_x", "", ""},
		{http.MethodPut, "", "Basic abc", "Basic abc"},
	} {
		r, _ := http.NewRequestWithContext(t.Context(), tc.method, "/", nil)
		if tc.key != "" {
			r.Header.Set(APIKeyHeader, tc.key)
		}
		if tc.authz != "" {
			r.Header.Set("Authorization", tc.authz)
		}
		h.ServeHTTP(nil, r)
		if got != tc.want {
			t.Errorf("%s key %q authorization %q: got %q, want %q", tc.method, tc.key, tc.authz, got, tc.want)
		}
	}
}

func TestRefusedVersionsHeader(t *testing.T) {
	e := newEnv(t)
	e.up.Add(t, pkg{ID: "Fake.Lib", Version: "1.0.0"})
	e.up.Add(t, pkg{ID: "Fake.Lib", Version: "1.1.0"})
	rec := e.do(http.MethodGet, "strict", registrationDir+"fake.lib/index.json", tokReader, nil)
	if v := rec.Header().Get(format.HeaderRefusedVersions); v != "" {
		t.Errorf("a client is told %s: %s", format.HeaderRefusedVersions, v)
	}
}
