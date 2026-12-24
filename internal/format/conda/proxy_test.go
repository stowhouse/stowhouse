package conda

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

const proxyRepos = `
  - {name: up, format: conda, type: proxy, upstream: {url: "%[1]s"}}
  - {name: young, format: conda, type: proxy, upstream: {url: "%[1]s"}, policy: [min-age]}
  - {name: trial, format: conda, type: proxy, upstream: {url: "%[1]s"}, policy: [min-age], dry_run: true}
  - {name: bsd, format: conda, type: proxy, upstream: {url: "%[1]s"}, policy: [licences]}
  - {name: listed, format: conda, type: proxy, upstream: {url: "%[1]s"}, policy: [deny-old]}
  - {name: some, format: conda, type: proxy, upstream: {url: "%[1]s", include: ["web*"], exclude: ["web-old"]}}`

// condaRules are the policy rules of every test configuration.
const condaRules = `{name: min-age, type: min-age, min_age: 7d}, {name: licences, type: licence, licence: {allow: [BSD-3-Clause], on_unknown: deny}},
    {name: deny-old, type: package-list, package_list: {deny: [{ecosystem: conda, packages: [web], versions: ["<2.0"], reason: too old}]}}`

func TestProxy(t *testing.T) {
	e := newEnv(t, proxyRepos)
	p := pkg("web-1.0-py310_0")
	p.Record = map[string]any{"depends": []string{"patched >=1"}, "x_unknown": map[string]any{"a": 1.50}}
	web := e.up.Add(t, p)
	e.up.Add(t, pkg("web-1.0-py311_0"))
	e.up.Add(t, pkgFor("web-1.0-py310_0", "osx-arm64"))
	e.up.Add(t, pkg("web-0.9-0"))
	e.up.Remove("linux-64", "web-0.9-0.conda")
	e.up.AddOld(nil)

	e.wantFiles("up", "linux-64", tokReader, "web-1.0-py310_0.conda web-1.0-py311_0.conda")
	e.wantFiles("up", "noarch", tokReader, "old-tool-1.0-0.tar.bz2")
	d := e.repodata("up", "linux-64", tokReader)
	if !slices.Equal(d.Removed, []string{"web-0.9-0.conda"}) {
		t.Errorf("removed = %q", d.Removed)
	}
	// The record is the channel's, patches and all, and not the package's.
	rec := d.Conda["web-1.0-py310_0.conda"]
	if fmt.Sprint(rec["depends"], rec["x_unknown"]) != "[patched >=1] map[a:1.5]" || rec["sha256"] != hexSum(web) {
		t.Errorf("record = %v", rec)
	}

	for range 2 {
		rec := e.want(http.StatusOK, "", http.MethodGet, "up", "linux-64/web-1.0-py310_0.conda", tokReader, nil)
		if !bytes.Equal(rec.Body.Bytes(), web) || rec.Header().Get("Cache-Control") != immutableCaching {
			t.Fatalf("the package is not the upstream's: %v", rec.Header())
		}
	}
	if n := count(e.up.Requests(), "/linux-64/web-1.0-py310_0.conda"); n != 1 {
		t.Errorf("the package was fetched %d times, want 1", n)
	}
	// The same build for another platform is another package.
	if rec := e.want(http.StatusOK, "", http.MethodGet, "up", "osx-arm64/web-1.0-py310_0.conda", tokReader, nil); bytes.Equal(rec.Body.Bytes(), web) {
		t.Error("the package for linux-64 was served for osx-arm64")
	}
	for coords, n := range map[string]int{"conda:web@1.0-py310_0.linux-64": 2, "conda:web@1.0-py310_0.osx-arm64": 1} {
		if got := e.audited(meta.ActionServe, coords, ""); got != n {
			t.Errorf("%d downloads of %s audited, want %d", got, coords, n)
		}
	}
	if rec := e.want(http.StatusOK, "", http.MethodGet, "up", "noarch/old-tool-1.0-0.tar.bz2", tokReader, nil); !bytes.Equal(rec.Body.Bytes(), fakeupstream.OldCondaPackage) {
		t.Error("the .tar.bz2 package is not the upstream's")
	}
	if rec := e.do(http.MethodHead, "up", "linux-64/web-1.0-py310_0.conda", tokReader, nil); rec.Code != http.StatusOK || rec.Body.Len() != 0 || rec.Header().Get("Content-Length") != fmt.Sprint(len(web)) {
		t.Errorf("HEAD = %d %v", rec.Code, rec.Header())
	}

	// What the channel took out of its index is not served, though its
	// file is still there.
	e.want(http.StatusNotFound, "lists no usable package", http.MethodGet, "up", "linux-64/web-0.9-0.conda", tokReader, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "up", "linux-64/web-1.0-py310_0.tar.bz2", tokReader, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "up", "win-64/repodata.json", tokReader, nil)
	for _, p := range []string{
		"", "repodata.json", "linux-64/", "linux-64/repodata.json.bz2", "linux-64/current_repodata.json", "linux-64/current_repodata.json.zst",
		"linux-64/repodata_shards.msgpack.zst", "linux-64/repodata.jlap", "linux-64/run_exports.json", "channeldata.json", "label/", "label/x",
		"a/linux-64/repodata.json", "linux-64/../repodata.json", "LINUX-64/repodata.json", "linux-64%2frepodata.json", "linux-64/web.conda",
	} {
		e.want(http.StatusNotFound, "", http.MethodGet, "up", p, tokReader, nil)
	}
	e.want(http.StatusMethodNotAllowed, "read-only", http.MethodPut, "up", "linux-64/web-1.0-py310_0.conda", tokWriter, web)
	e.want(http.StatusUnauthorized, "", http.MethodGet, "up", "linux-64/repodata.json", "", nil)
}

func count(all []string, s string) (n int) {
	for _, x := range all {
		if x == s {
			n++
		}
	}
	return n
}

// TestLabelsDoNotEvictTheChannel: a reader who asks for one label after the
// other does not make the channel's own index be read again.
func TestLabelsDoNotEvictTheChannel(t *testing.T) {
	e := newEnv(t, proxyRepos)
	e.up.Add(t, pkg("web-1.0-0"))
	get := func(p string) {
		t.Helper()
		e.want(http.StatusOK, "", http.MethodGet, "up", p+"linux-64/repodata.json", tokReader, nil)
	}
	get("")
	h := e.raw["up"].(*Handler)
	before := h.dirs.Get("linux-64").view.Last()
	for i := range maxDirs + 1 {
		label := fmt.Sprintf("label/l%d/", i)
		e.up.SetFile("/"+label+"linux-64/repodata.json", e.up.Repodata("linux-64"))
		get(label)
	}
	if now := h.dirs.Get("linux-64").view.Last(); before == nil || now != before {
		t.Error("the labels pushed the channel's index out")
	}
	if n := h.labelDirs.Len(); n > maxLabelDirs {
		t.Errorf("%d labels are kept", n)
	}
}

// TestProxyLabel: a label is an index of its own over the channel's files,
// so a package has the same coordinates under each.
func TestProxyLabel(t *testing.T) {
	e := newEnv(t, proxyRepos)
	e.up.Add(t, pkg("web-1.0-0"))
	dev := fakeupstream.CondaFile(t, pkg("web-2.0rc1-0"))
	rec := map[string]any{"name": "web", "version": "2.0rc1", "build": "0", "sha256": hexSum(dev)}
	doc, _ := json.Marshal(map[string]any{"packages.conda": map[string]any{"web-2.0rc1-0.conda": rec}})
	e.up.SetFile("/label/dev/linux-64/repodata.json", doc)
	e.up.SetFile("/label/dev/linux-64/web-2.0rc1-0.conda", dev)
	e.wantFiles("up", "linux-64", tokReader, "web-1.0-0.conda")
	if got := e.want(http.StatusOK, "", http.MethodGet, "up", "label/dev/linux-64/repodata.json", tokReader, nil).Body.String(); !strings.Contains(got, `"subdir":"linux-64"`) || !strings.Contains(got, "web-2.0rc1-0.conda") {
		t.Errorf("the label's index: %s", got)
	}
	if got := e.want(http.StatusOK, "", http.MethodGet, "up", "label/dev/linux-64/web-2.0rc1-0.conda", tokReader, nil); !bytes.Equal(got.Body.Bytes(), dev) {
		t.Error("the label's package is not the upstream's")
	}
	e.want(http.StatusNotFound, "", http.MethodGet, "up", "linux-64/web-2.0rc1-0.conda", tokReader, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "up", "label/none/linux-64/repodata.json", tokReader, nil)
	if e.audited(meta.ActionServe, "conda:web@2.0rc1-0.linux-64", "") != 1 {
		t.Error("the download is not audited by the package's coordinates")
	}
}

// TestProxyOldChannel: a channel with only a repodata.json, records without
// a SHA-256 and its packages at a base_url.
func TestProxyOldChannel(t *testing.T) {
	e := newEnv(t, proxyRepos)
	e.up.NoZst = true
	e.up.AddOld(map[string]any{"sha256": nil})
	e.wantFiles("up", "noarch", tokReader, "old-tool-1.0-0.tar.bz2")
	e.want(http.StatusOK, "", http.MethodGet, "up", "noarch/old-tool-1.0-0.tar.bz2", tokReader, nil)

	e.up.SetFile("/files/noarch/old-tool-1.0-0.tar.bz2", fakeupstream.OldCondaPackage)
	doc := e.up.Repodata("noarch")
	e.up.SetRepodata("noarch", bytes.Replace(doc, []byte(`"info":{`), []byte(`"info":{"base_url":"../files/noarch",`), 1))
	h := newEnv(t, strings.ReplaceAll(proxyRepos, "%[1]s", e.up.URL))
	h.want(http.StatusOK, "", http.MethodGet, "up", "noarch/old-tool-1.0-0.tar.bz2", tokReader, nil)
	if count(e.up.Requests(), "/files/noarch/old-tool-1.0-0.tar.bz2") != 1 {
		t.Error("the package was not fetched from the base_url")
	}
	if strings.Contains(h.want(http.StatusOK, "", http.MethodGet, "up", "noarch/repodata.json", tokReader, nil).Body.String(), "base_url") {
		t.Error("clients are sent to the upstream's base_url")
	}
	e.up.SetRepodata("noarch", bytes.Replace(doc, []byte(`"info":{`), []byte(`"info":{"base_url":"https://elsewhere.example/x",`), 1))
	h = newEnv(t, strings.ReplaceAll(proxyRepos, "%[1]s", e.up.URL))
	h.want(http.StatusBadGateway, "elsewhere.example", http.MethodGet, "up", "noarch/old-tool-1.0-0.tar.bz2", tokReader, nil)
}

// TestProxyTampered checks that bytes other than the record states never
// reach a client, by SHA-256 and by MD5.
func TestProxyTampered(t *testing.T) {
	e := newEnv(t, proxyRepos)
	p := pkg("web-1.0-0")
	p.Record = map[string]any{"sha256": strings.Repeat("ab", 32)}
	e.up.Add(t, p)
	p = pkg("web-2.0-0")
	p.Record = map[string]any{"sha256": nil, "md5": strings.Repeat("ab", 16)}
	e.up.Add(t, p)
	for _, v := range []string{"1.0-0", "2.0-0"} {
		rec := e.want(http.StatusBadGateway, "does not match the digest", http.MethodGet, "up", "linux-64/web-"+v+".conda", tokReader, nil)
		if bytes.Contains(rec.Body.Bytes(), []byte("PK\x03\x04")) {
			t.Error("the response holds the package")
		}
		if e.audited(meta.ActionDecision, "conda:web@"+v+".linux-64", IntegrityRule) != 1 {
			t.Errorf("no audit event by %s: %s", IntegrityRule, e.audit)
		}
	}
}

func TestProxyPolicy(t *testing.T) {
	e := newEnv(t, proxyRepos)
	e.up.Add(t, pkg("web-1.10-0"))
	e.up.Add(t, pkg("web-2.0-0"))
	e.up.Add(t, pkg("web-old-1.0-0"))
	gpl := pkg("gpl-1.0-0")
	gpl.Record = map[string]any{"license": "GPL-3.0-only"}
	e.up.Add(t, gpl)
	none := pkg("none-1.0-0")
	none.Record = map[string]any{"license": nil}
	e.up.Add(t, none)
	const all = "gpl-1.0-0.conda none-1.0-0.conda web-1.10-0.conda web-2.0-0.conda web-old-1.0-0.conda"

	// The timestamp is years ago in the fake's records, and not believed.
	e.wantFiles("young", "linux-64", tokReader, "")
	e.want(http.StatusForbidden, "first seen", http.MethodGet, "young", "linux-64/web-2.0-0.conda", tokReader, nil)
	e.wantFiles("trial", "linux-64", tokReader, all)
	if got := e.do(http.MethodGet, "trial", "linux-64/repodata.json", tokReader, nil).Header().Get(format.PolicyHeader); !strings.Contains(got, "5") {
		t.Errorf("%s of a dry run = %q, want the 5 versions", format.PolicyHeader, got)
	}
	e.want(http.StatusOK, "", http.MethodGet, "trial", "linux-64/web-2.0-0.conda", tokReader, nil)

	// A package that declares no licence is listed, and refused when it is
	// asked for (ADR 0031).
	e.wantFiles("bsd", "linux-64", tokReader, "none-1.0-0.conda web-1.10-0.conda web-2.0-0.conda web-old-1.0-0.conda")
	e.want(http.StatusForbidden, "licences", http.MethodGet, "bsd", "linux-64/gpl-1.0-0.conda", tokReader, nil)
	e.want(http.StatusForbidden, "licences", http.MethodGet, "bsd", "linux-64/none-1.0-0.conda", tokReader, nil)
	e.want(http.StatusOK, "", http.MethodGet, "bsd", "linux-64/web-2.0-0.conda", tokReader, nil)
	if got := e.store.RecordedLicences("bsd"); len(got) != 1 || !slices.Equal(got["web@2.0-0.linux-64 web-2.0-0.conda"], []string{"BSD-3-Clause"}) {
		t.Errorf("recorded licences: %q", got)
	}

	// 1.10 is before 2.0 and after 1.9.
	e.wantFiles("listed", "linux-64", tokReader, "gpl-1.0-0.conda none-1.0-0.conda web-2.0-0.conda web-old-1.0-0.conda")
	e.want(http.StatusForbidden, "deny-old", http.MethodGet, "listed", "linux-64/web-1.10-0.conda", tokReader, nil)
	e.wantFiles("listed", "linux-64", tokReader, "gpl-1.0-0.conda none-1.0-0.conda web-2.0-0.conda web-old-1.0-0.conda")
	// The index's own refusal, once, and the download's.
	if n := e.audited(meta.ActionDecision, "conda:web@1.10-0.linux-64", "deny-old"); n != 2 {
		t.Errorf("%d audit events of the refusal, want 2", n)
	}

	before := len(e.up.Requests())
	e.wantFiles("some", "linux-64", tokReader, "web-1.10-0.conda web-2.0-0.conda")
	e.want(http.StatusForbidden, "", http.MethodGet, "some", "linux-64/gpl-1.0-0.conda", tokReader, nil)
	e.want(http.StatusForbidden, "", http.MethodGet, "some", "linux-64/web-old-1.0-0.conda", tokReader, nil)
	if got := e.up.Requests()[before:]; slices.ContainsFunc(got, func(p string) bool { return strings.HasSuffix(p, ".conda") }) {
		t.Errorf("a package the patterns exclude was fetched: %q", got)
	}
}

// TestProxyTwoFilesOfABuild: the .conda and the .tar.bz2 of a build are
// one version, judged by what both records say.
func TestProxyTwoFilesOfABuild(t *testing.T) {
	e := newEnv(t, proxyRepos)
	e.up.AddOld(map[string]any{"license": "GPL-3.0-only"})
	p := pkgFor("old-tool-1.0-0", "noarch")
	e.up.Add(t, p)
	e.wantFiles("up", "noarch", tokReader, "old-tool-1.0-0.tar.bz2 old-tool-1.0-0.conda")
	e.wantFiles("bsd", "noarch", tokReader, "")
	for _, ext := range []string{ExtConda, ExtTarBz2} {
		e.want(http.StatusOK, "", http.MethodGet, "up", "noarch/old-tool-1.0-0"+ext, tokReader, nil)
		e.want(http.StatusForbidden, "licences", http.MethodGet, "bsd", "noarch/old-tool-1.0-0"+ext, tokReader, nil)
	}
}

// TestProxyUnusableRecords: a record that does not describe its file, or
// that no file can be verified by, is left out; the rest is served.
func TestProxyUnusableRecords(t *testing.T) {
	e := newEnv(t, proxyRepos)
	good := `"web-1.0-0.conda":{"name":"web","version":"1.0","build":"0","sha256":"` + strings.Repeat("ab", 32) + `"}`
	for name, bad := range map[string]string{
		"another name":       strings.Replace(good, `"name":"web"`, `"name":"numpy"`, 1),
		"another build":      strings.Replace(good, `"build":"0"`, `"build":"1"`, 1),
		"no digest":          `"web-1.0-0.conda":{"name":"web","version":"1.0","build":"0"}`,
		"a short digest":     strings.Replace(good, "abab", "ab", 1),
		"a member twice":     strings.Replace(good, `"name":"web"`, `"name":"web","depends":[],"depends":["x"]`, 1),
		"listed twice":       good + "," + good,
		"a wrong extension":  strings.Replace(good, "0.conda", "0.tar.bz2", 1),
		"a path":             strings.Replace(good, `"web-1.0-0.conda"`, `"../web-1.0-0.conda"`, 1),
		"an uppercase name":  strings.ReplaceAll(good, "web", "Web"),
		"no object":          `"web-1.0-0.conda":[]`,
		"another type":       strings.Replace(good, `"version":"1.0"`, `"version":1.0`, 1),
		"invalid UTF-8":      strings.Replace(good, `"name":"web"`, "\"name\":\"web\",\"x\":\"\xff\"", 1),
		"a negative size":    strings.Replace(good, `"name"`, `"size":-1,"name"`, 1),
		"an escaped newline": strings.Replace(good, `"web-1.0-0.conda"`, `"web-1.0-0\n.conda"`, 1),
	} {
		e.up.SetRepodata("linux-64", []byte(`{"packages.conda":{`+bad+`,`+strings.ReplaceAll(good, "web", "ok")+`}}`))
		if got := e.repodata("up", "linux-64", tokReader).files(); got != "ok-1.0-0.conda" {
			t.Errorf("%s: lists %q", name, got)
		}
		e.want(http.StatusNotFound, "", http.MethodGet, "up", "linux-64/web-1.0-0.conda", tokReader, nil)
	}
	for name, doc := range map[string]string{
		"HTML": "<html>Sign in</html>", "cut short": `{"packages":{`, "nothing": "", "two sections": `{"packages":{},"packages":{}}`,
		"an array": "[]", "more after it": "{} {}", "packages is a list": `{"packages":[]}`,
	} {
		e.up.SetRepodata("linux-64", []byte(doc))
		if rec := e.do(http.MethodGet, "up", "linux-64/repodata.json", tokReader, nil); rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "cannot be used") {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
	for _, doc := range []string{`{}`, `{"packages":null,"info":{}}`, `{"packages":{},"signatures":{"a":{"b":[1,{}]}}}`} {
		e.up.SetRepodata("linux-64", []byte(doc))
		e.wantFiles("up", "linux-64", tokReader, "")
	}
	e.up.SetFile("/linux-64/repodata.json.zst", []byte("not zstd"))
	e.want(http.StatusBadGateway, "cannot be used", http.MethodGet, "up", "linux-64/repodata.json", tokReader, nil)
}

// TestRepodataNegotiation: every representation has its own ETag, and
// holds the same document.
func TestRepodataNegotiation(t *testing.T) {
	e := newEnv(t, proxyRepos)
	e.up.Add(t, pkg("web-1.0-0"))
	plain := e.want(http.StatusOK, "", http.MethodGet, "up", "linux-64/repodata.json", tokReader, nil)
	decode := map[string]func([]byte) []byte{
		"identity":          func(b []byte) []byte { return b },
		"gzip, deflate":     func(b []byte) []byte { return gunzip(t, b) },
		"gzip, br, zstd":    func(b []byte) []byte { return unzst(t, b) },
		"zstd;q=0, gzip":    func(b []byte) []byte { return gunzip(t, b) },
		"gzip;q=0;, x;q=.1": func(b []byte) []byte { return b },
	}
	tags := map[string]bool{}
	for enc, fn := range decode {
		rec := e.do(http.MethodGet, "up", "linux-64/repodata.json", tokReader, nil, "Accept-Encoding", enc)
		if !bytes.Equal(fn(rec.Body.Bytes()), plain.Body.Bytes()) {
			t.Errorf("Accept-Encoding %s: another document", enc)
		}
		tag := rec.Header().Get("ETag")
		tags[tag] = true
		if rec := e.do(http.MethodGet, "up", "linux-64/repodata.json", tokReader, nil, "Accept-Encoding", enc, "If-None-Match", tag); rec.Code != http.StatusNotModified || rec.Body.Len() != 0 {
			t.Errorf("Accept-Encoding %s: If-None-Match = %d", enc, rec.Code)
		}
	}
	zst := e.want(http.StatusOK, "", http.MethodGet, "up", "linux-64/repodata.json.zst", tokReader, nil)
	tags[zst.Header().Get("ETag")] = true
	if len(tags) != 4 {
		t.Errorf("%d ETags for 4 representations: %v", len(tags), tags)
	}
	if rec := e.do(http.MethodHead, "up", "linux-64/repodata.json.zst", tokReader, nil); rec.Code != http.StatusOK || rec.Body.Len() != 0 || rec.Header().Get("Content-Length") != fmt.Sprint(zst.Body.Len()) {
		t.Errorf("HEAD = %d %v", rec.Code, rec.Header())
	}
	e.up.Add(t, pkg("web-1.1-0"))
	if rec := e.do(http.MethodGet, "up", "linux-64/repodata.json.zst", tokReader, nil, "If-None-Match", zst.Header().Get("ETag")); rec.Code != http.StatusOK {
		t.Errorf("a changed index = %d, want 200", rec.Code)
	}
	rec := e.do(http.MethodGet, "some", "linux-64/repodata.json", tokReader, nil)
	for _, h := range []string{format.HeaderRefusedPackages, format.HeaderUpstreamPatterns} {
		if rec.Header().Get(h) != "" {
			t.Errorf("%s reaches a client", h)
		}
	}
}

func gunzip(t testing.TB, b []byte) []byte {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestProxyReusesWork: an index that did not change is neither read nor
// judged again, and one whose verdicts did not change is not written
// again.
func TestProxyReusesWork(t *testing.T) {
	e := newEnv(t, proxyRepos)
	e.up.Add(t, pkg("web-1.0-0"))
	e.up.Add(t, pkg("web-2.0-0"))
	h := e.raw["listed"].(*Handler)
	now := time.Now()
	h.judge.now = func() time.Time { return now }
	view := func() *view {
		e.wantFiles("listed", "linux-64", tokReader, "web-2.0-0.conda")
		return h.dirs.Get("linux-64").view.Last()
	}
	one, two := view(), view()
	if one != two {
		t.Error("an unchanged index was judged again")
	}
	now = now.Add(viewTTL)
	if two = view(); one == two || one.idx != two.idx || one.served.f != two.served.f {
		t.Error("after viewTTL: want the verdicts of the same catalog, and the same file")
	}
	e.up.Add(t, pkg("web-1.5-0"))
	if two = view(); one.idx == two.idx || one.served.sum != two.served.sum {
		t.Error("a changed index was not read again")
	}
}
