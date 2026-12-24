package helm

import (
	"bytes"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

const proxyRepos = `
  - {name: up, format: helm, type: proxy, upstream: {url: "%[1]s"}}
  - {name: cdn, format: helm, type: proxy, upstream: {url: "%[1]s", artifact_hosts: [cdn.example]}}
  - {name: young, format: helm, type: proxy, upstream: {url: "%[1]s"}, policy: [min-age]}
  - {name: trial, format: helm, type: proxy, upstream: {url: "%[1]s"}, policy: [min-age], dry_run: true}
  - {name: mit, format: helm, type: proxy, upstream: {url: "%[1]s"}, policy: [licences]}
  - {name: listed, format: helm, type: proxy, upstream: {url: "%[1]s"}, policy: [deny-old]}
  - {name: some, format: helm, type: proxy, upstream: {url: "%[1]s", include: ["web*"], exclude: ["web-old"]}}`

// helmRules are the policy rules of every test configuration.
const helmRules = `{name: min-age, type: min-age, min_age: 7d}, {name: licences, type: licence, licence: {allow: [MIT], on_unknown: deny}},
    {name: deny-old, type: package-list, package_list: {deny: [{ecosystem: helm, packages: [web], versions: ["<2.0.0"], reason: too old}]}}`

func TestProxy(t *testing.T) {
	e := newEnv(t, proxyRepos)
	web := e.up.Add(t, fakeupstream.HelmEntry{Name: "web", Version: "1.0.0"})
	e.up.Add(t, fakeupstream.HelmEntry{Name: "web", Version: "v1.2.0+b1", URL: e.up.URL + "/charts/web-v1.2.0+b1.tgz", Digest: "-"})
	e.up.Add(t, fakeupstream.HelmEntry{Name: "api", Version: "0.1.0", URL: "https://elsewhere.example/api-0.1.0.tgz"})
	e.up.SetFile("/charts/web-1.0.0.tgz.prov", []byte("signed"))

	e.wantIndex("up", tokReader, "api@0.1.0 web@v1.2.0+b1 web@1.0.0")
	x := e.index("up", tokReader)
	if u := x.Entries["web"][1].URLs; len(u) != 1 || u[0] != "charts/web/web-1.0.0.tgz" {
		t.Fatalf("urls = %q, want this server's own", u)
	}
	if x.ServerInfo.ContextPath != "" {
		t.Error("a proxy's index says it takes pushes")
	}
	// Served, then from the cache, with a digest a client can check.
	for range 2 {
		rec := e.want(http.StatusOK, "", http.MethodGet, "up", "charts/web/web-1.0.0.tgz", tokReader, nil)
		if !bytes.Equal(rec.Body.Bytes(), web) || hexSum(web) != x.Entries["web"][1].Digest {
			t.Fatal("the chart is not the upstream's")
		}
		if cc := rec.Header().Get("Cache-Control"); cc != immutableCaching {
			t.Errorf("Cache-Control = %q", cc)
		}
	}
	if n := count(e.up.Requests(), "/charts/web-1.0.0.tgz"); n != 1 {
		t.Errorf("the chart was fetched %d times, want 1", n)
	}
	if e.audited(meta.ActionServe, "helm:web@1.0.0", "") != 2 {
		t.Error("downloads are not audited")
	}
	// An entry without a digest: what was downloaded first is kept.
	first := e.want(http.StatusOK, "", http.MethodGet, "up", "charts/web/web-v1.2.0+b1.tgz", tokReader, nil)
	if cc := first.Header().Get("Cache-Control"); cc != "no-cache" {
		t.Errorf("Cache-Control without a digest = %q", cc)
	}
	e.up.SetFile("/charts/web-v1.2.0+b1.tgz", []byte("replaced"))
	if again := e.want(http.StatusOK, "", http.MethodGet, "up", "charts/web/web-v1.2.0+b1.tgz", tokReader, nil); !bytes.Equal(again.Body.Bytes(), first.Body.Bytes()) {
		t.Error("a chart replaced upstream was served under the version downloaded before")
	}

	e.want(http.StatusOK, "signed", http.MethodGet, "up", "charts/web/web-1.0.0.tgz.prov", tokReader, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "up", "charts/web/web-v1.2.0+b1.tgz.prov", tokReader, nil)
	e.want(http.StatusNotFound, "lists no usable version", http.MethodGet, "up", "charts/web/web-9.0.0.tgz", tokReader, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "up", "charts/web-1.0.0.tgz", tokReader, nil)
	e.want(http.StatusBadGateway, "elsewhere.example", http.MethodGet, "up", "charts/api/api-0.1.0.tgz", tokReader, nil)
	e.want(http.StatusMethodNotAllowed, "read-only", http.MethodPut, "up", "charts/web/web-3.0.0.tgz", tokWriter, web)
	e.want(http.StatusUnauthorized, "", http.MethodGet, "up", indexFile, "", nil)
}

func count(all []string, s string) (n int) {
	for _, x := range all {
		if x == s {
			n++
		}
	}
	return n
}

// TestProxyTamperedChart checks that bytes other than the index states
// never reach a client.
func TestProxyTamperedChart(t *testing.T) {
	e := newEnv(t, proxyRepos)
	e.up.Add(t, fakeupstream.HelmEntry{Name: "web", Version: "1.0.0", Digest: strings.Repeat("ab", 32)})
	rec := e.want(http.StatusBadGateway, "does not match the digest", http.MethodGet, "up", "charts/web/web-1.0.0.tgz", tokReader, nil)
	if bytes.Contains(rec.Body.Bytes(), []byte{0x1f, 0x8b}) {
		t.Error("the response holds the archive")
	}
	if e.audited(meta.ActionDecision, "helm:web@1.0.0", IntegrityRule) != 1 {
		t.Errorf("no audit event by %s: %s", IntegrityRule, e.audit)
	}
}

func TestProxyPolicy(t *testing.T) {
	e := newEnv(t, proxyRepos)
	e.up.Add(t, fakeupstream.HelmEntry{Name: "web", Version: "1.0.0"})
	e.up.Add(t, fakeupstream.HelmEntry{Name: "web", Version: "2.0.0", Extra: "    annotations:\n      artifacthub.io/license: MIT\n"})
	e.up.Add(t, fakeupstream.HelmEntry{Name: "web-old", Version: "1.0.0"})
	e.up.Add(t, fakeupstream.HelmEntry{Name: "api", Version: "1.0.0"})

	// "created" is years ago in the fake's index, and is not believed.
	e.wantIndex("young", tokReader, "")
	e.want(http.StatusForbidden, "min-age", http.MethodGet, "young", "charts/web/web-2.0.0.tgz", tokReader, nil)
	e.wantIndex("trial", tokReader, "api@1.0.0 web@2.0.0 web@1.0.0 web-old@1.0.0")
	e.want(http.StatusOK, "", http.MethodGet, "trial", "charts/web/web-2.0.0.tgz", tokReader, nil)

	// A version that declares no licence is listed, and refused when it is
	// asked for (ADR 0031).
	e.up.Add(t, fakeupstream.HelmEntry{Name: "gpl", Version: "1.0.0", Extra: "    annotations:\n      artifacthub.io/license: GPL-3.0-only\n"})
	e.wantIndex("mit", tokReader, "api@1.0.0 web@2.0.0 web@1.0.0 web-old@1.0.0")
	e.want(http.StatusForbidden, "licences", http.MethodGet, "mit", "charts/gpl/gpl-1.0.0.tgz", tokReader, nil)
	e.want(http.StatusForbidden, "licences", http.MethodGet, "mit", "charts/api/api-1.0.0.tgz", tokReader, nil)
	e.want(http.StatusOK, "", http.MethodGet, "mit", "charts/web/web-2.0.0.tgz", tokReader, nil)

	e.want(http.StatusOK, "", http.MethodGet, "up", "charts/api/api-1.0.0.tgz", tokReader, nil)
	if got := e.store.RecordedLicences("mit"); len(got) != 1 || !slices.Equal(got["web@2.0.0 web-2.0.0.tgz"], []string{"MIT"}) {
		t.Errorf("recorded licences: %q", got)
	}
	if got := e.store.RecordedLicences("up"); len(got) != 1 || got["api@1.0.0 api-1.0.0.tgz"] == nil || len(got["api@1.0.0 api-1.0.0.tgz"]) != 0 {
		t.Errorf("recorded licences of a chart without one: %#v", got)
	}

	e.wantIndex("listed", tokReader, "api@1.0.0 gpl@1.0.0 web@2.0.0 web-old@1.0.0")
	e.want(http.StatusForbidden, "deny-old", http.MethodGet, "listed", "charts/web/web-1.0.0.tgz", tokReader, nil)
	// The provenance file is refused with its chart.
	e.want(http.StatusForbidden, "deny-old", http.MethodGet, "listed", "charts/web/web-1.0.0.tgz.prov", tokReader, nil)
	// The index's own refusal and the two downloads'.
	if n := e.audited(meta.ActionDecision, "helm:web@1.0.0", "deny-old"); n != 3 {
		t.Errorf("%d audit events of the refusal, want 3", n)
	}
	e.wantIndex("listed", tokReader, "api@1.0.0 gpl@1.0.0 web@2.0.0 web-old@1.0.0")
	if n := e.audited(meta.ActionDecision, "helm:web@1.0.0", "deny-old"); n != 3 {
		t.Errorf("%d audit events after reading the index again, want 3", n)
	}

	before := len(e.up.Requests())
	e.wantIndex("some", tokReader, "web@2.0.0 web@1.0.0")
	e.want(http.StatusForbidden, "", http.MethodGet, "some", "charts/api/api-1.0.0.tgz", tokReader, nil)
	e.want(http.StatusForbidden, "", http.MethodGet, "some", "charts/web-old/web-old-1.0.0.tgz", tokReader, nil)
	if got := e.up.Requests()[before:]; slices.ContainsFunc(got, func(p string) bool { return strings.HasSuffix(p, ".tgz") }) {
		t.Errorf("a chart the patterns exclude was fetched: %q", got)
	}
}

func TestProxyIndexFailures(t *testing.T) {
	e := newEnv(t, proxyRepos)
	e.up.SetIndex([]byte("<html>Sign in</html>"))
	e.want(http.StatusBadGateway, "cannot be used", http.MethodGet, "up", indexFile, tokReader, nil)
	e.want(http.StatusBadGateway, "cannot be used", http.MethodGet, "up", "charts/web/web-1.0.0.tgz", tokReader, nil)
}

func TestIndexConditionalAndGzip(t *testing.T) {
	e := newEnv(t, proxyRepos)
	e.up.Add(t, fakeupstream.HelmEntry{Name: "web", Version: "1.0.0"})
	plain := e.want(http.StatusOK, "", http.MethodGet, "up", indexFile, tokReader, nil)
	etag := plain.Header().Get("ETag")
	packed := e.do(http.MethodGet, "up", indexFile, tokReader, nil, "Accept-Encoding", "gzip")
	if packed.Header().Get("Content-Encoding") != "gzip" || packed.Header().Get("ETag") == etag || !bytes.Equal(gunzip(t, packed.Body.Bytes()), plain.Body.Bytes()) {
		t.Errorf("gzip answer: %v", packed.Header())
	}
	for _, tag := range []string{etag, packed.Header().Get("ETag")} {
		if rec := e.do(http.MethodGet, "up", indexFile, tokReader, nil, "If-None-Match", tag); rec.Code != http.StatusNotModified || rec.Body.Len() != 0 {
			t.Errorf("If-None-Match %s = %d", tag, rec.Code)
		}
	}
	if rec := e.do(http.MethodHead, "up", indexFile, tokReader, nil); rec.Code != http.StatusOK || rec.Body.Len() != 0 || rec.Header().Get("Content-Length") == "" {
		t.Errorf("HEAD = %d, %d bytes", rec.Code, rec.Body.Len())
	}
	e.up.Add(t, fakeupstream.HelmEntry{Name: "web", Version: "1.0.1"})
	if rec := e.do(http.MethodGet, "up", indexFile, tokReader, nil, "If-None-Match", etag); rec.Code != http.StatusOK {
		t.Errorf("a changed index = %d, want 200", rec.Code)
	}
	// Internal signals are for groups only.
	for _, h := range []string{format.HeaderRefusedVersions, format.HeaderUpstreamPatterns} {
		rec := e.do(http.MethodGet, "some", indexFile, tokReader, nil)
		if rec.Header().Get(h) != "" {
			t.Errorf("%s reaches a client", h)
		}
	}
}
