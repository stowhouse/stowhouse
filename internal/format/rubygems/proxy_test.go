package rubygems

import (
	"bytes"
	"crypto/md5" //nolint:gosec // The protocol's.
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// gemRules are the policy rules of every test configuration.
const gemRules = `{name: min-age, type: min-age, min_age: 7d}, {name: licences, type: licence, licence: {allow: [MIT], on_unknown: deny}},
    {name: malware, type: osv-malicious},
    {name: deny-old, type: package-list, package_list: {deny: [{ecosystem: rubygems, packages: [web], versions: ["<2.0"], reason: too old}, {ecosystem: rubygems, packages: [banned], reason: no}]}}`

const proxyRepos = `
  - {name: up, format: rubygems, type: proxy, upstream: {url: "%[1]s"}}
  - {name: young, format: rubygems, type: proxy, upstream: {url: "%[1]s"}, policy: [min-age]}
  - {name: trial, format: rubygems, type: proxy, upstream: {url: "%[1]s"}, policy: [min-age, deny-old], dry_run: true}
  - {name: mit, format: rubygems, type: proxy, upstream: {url: "%[1]s"}, policy: [licences]}
  - {name: listed, format: rubygems, type: proxy, upstream: {url: "%[1]s"}, policy: [deny-old]}
  - {name: scanned, format: rubygems, type: proxy, upstream: {url: "%[1]s"}, policy: [malware]}
  - {name: some, format: rubygems, type: proxy, upstream: {url: "%[1]s", include: ["web*"], exclude: ["web-old"]}}`

func TestProxy(t *testing.T) {
	e := newEnv(t, proxyRepos)
	web := e.up.Add(t, gem("web", "1.0", "lib >= 1"))
	java := e.up.Add(t, gem("web", "1.0-java"))
	e.up.Add(t, gem("lib-2", "0.1"))
	e.up.Add(t, gem("web", "1.1"))
	e.up.Yank("web", "1.1")

	// All of it passes: it is the upstream's own, byte for byte.
	if got := e.get("up", "versions", tokReader).Body.String(); got != e.up.Versions() {
		t.Errorf("versions = %q", got)
	}
	rec := e.get("up", "info/web", tokReader)
	if rec.Body.String() != e.up.Info("web") || rec.Header().Get("Content-Type") != textContentType {
		t.Errorf("info/web = %q", rec.Body)
	}
	if got := e.get("up", "names", tokReader).Body.String(); got != "---\nlib-2\nweb\n" {
		t.Errorf("names = %q", got)
	}
	for p, want := range map[string]string{"specs.4.8.gz": "lib-2 0.1 ruby, web 1.0 ruby, web 1.0 java", "latest_specs.4.8.gz": "lib-2 0.1 ruby, web 1.0 java, web 1.0 ruby", "prerelease_specs.4.8.gz": ""} {
		if got := strings.Join(readSpecs(t, e.get("up", p, tokReader).Body.Bytes()), ", "); got != want {
			t.Errorf("%s = %s, want %s", p, got, want)
		}
	}
	if got := e.get("up", quickDir+"web-1.0.gemspec.rz", tokReader).Body.Bytes(); !bytes.Equal(got, fakeupstream.QuickGemspec(gem("web", "1.0", "lib >= 1"))) {
		t.Error("the gemspec is not the upstream's")
	}

	for range 2 {
		rec := e.get("up", "gems/web-1.0.gem", tokReader)
		if !bytes.Equal(rec.Body.Bytes(), web) || rec.Header().Get("Cache-Control") != immutableCaching {
			t.Fatalf("the gem is not the upstream's: %v", rec.Header())
		}
	}
	if n := count(e.up.Requests(), "/gems/web-1.0.gem"); n != 1 {
		t.Errorf("the gem was fetched %d times, want 1", n)
	}
	if !bytes.Equal(e.get("up", "gems/web-1.0-java.gem", tokReader).Body.Bytes(), java) {
		t.Error("the gem for java is not the upstream's")
	}
	// A name may end in what looks like a version.
	e.get("up", "gems/lib-2-0.1.gem", tokReader)
	for coords, n := range map[string]int{"rubygems:web@1.0": 2, "rubygems:web@1.0-java": 1, "rubygems:lib-2@0.1": 1} {
		if got := e.audited(meta.ActionServe, coords, ""); got != n {
			t.Errorf("%d downloads of %s audited, want %d", got, coords, n)
		}
	}
	if rec := e.do(http.MethodHead, "up", "gems/web-1.0.gem", tokReader, nil); rec.Code != http.StatusOK || rec.Body.Len() != 0 || rec.Header().Get("Content-Length") == "" {
		t.Errorf("HEAD = %d %v", rec.Code, rec.Header())
	}

	// What an older gem asks for before it reads the compact index.
	if rec := e.do(http.MethodHead, "up", "", tokReader, nil); rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Errorf("HEAD of the repository = %d", rec.Code)
	}
	e.want(http.StatusUnauthorized, "", http.MethodHead, "up", "", "", nil)

	// A yanked gem is not served, though its file is still there.
	e.want(http.StatusNotFound, "lists no gem", http.MethodGet, "up", "gems/web-1.1.gem", tokReader, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "up", quickDir+"web-1.1.gemspec.rz", tokReader, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "up", "info/none", tokReader, nil)
	for _, p := range []string{
		"info/", "info/a/b", "gems/", "gems/web.gem", "gems/web-1.0", "specs.4.8", "quick/web-1.0.gemspec.rz", "api/v1/gems", "api/v1/dependencies", "gems/../versions",
		"info%2fweb", "gems/web-1.0.gem.sig",
	} {
		e.want(http.StatusNotFound, "", http.MethodGet, "up", p, tokReader, nil)
	}
	e.want(http.StatusMethodNotAllowed, "read-only", http.MethodPost, "up", "api/v1/gems", tokWriter, web)
	e.want(http.StatusUnauthorized, "", http.MethodGet, "up", "versions", "", nil)
}

// TestCompactIndexRequests: what Bundler relies on to keep its copy of an
// index file: the MD5 as ETag, the digest of the whole, and ranges.
func TestCompactIndexRequests(t *testing.T) {
	e := newEnv(t, proxyRepos)
	e.up.Add(t, gem("web", "2.0"))
	for _, p := range []string{"versions", "info/web", "names"} {
		rec := e.get("up", p, tokReader)
		body := rec.Body.Bytes()
		sum, sha := md5.Sum(body), sha256.Sum256(body) //nolint:gosec // As above.
		etag, b64 := `"`+hex.EncodeToString(sum[:])+`"`, base64.StdEncoding.EncodeToString(sha[:])
		check := func(hdr http.Header) {
			t.Helper()
			if hdr.Get("ETag") != etag || hdr.Get("Repr-Digest") != "sha-256=:"+b64+":" || hdr.Get("Digest") != "sha-256="+b64 {
				t.Errorf("%s: headers %v", p, hdr)
			}
		}
		check(rec.Header())
		if rec := e.do(http.MethodGet, "up", p, tokReader, nil, "If-None-Match", etag); rec.Code != http.StatusNotModified {
			t.Errorf("%s with its ETag = %d", p, rec.Code)
		}
		rec = e.do(http.MethodGet, "up", p, tokReader, nil, "If-None-Match", `"old"`, "Range", "bytes=5-")
		if rec.Code != http.StatusPartialContent || !bytes.Equal(rec.Body.Bytes(), body[5:]) {
			t.Errorf("the end of %s = %d %q", p, rec.Code, rec.Body)
		}
		check(rec.Header())
	}

	// The proxy itself asks for what is new.
	e.up.Add(t, gem("web", "2.1"))
	if got := e.get("up", "versions", tokReader).Body.String(); got != e.up.Versions() {
		t.Errorf("versions = %q", got)
	}
	if r := e.up.Ranges(); len(r) < 2 || r[0] != "" || !strings.HasPrefix(r[len(r)-1], "bytes=") {
		t.Errorf("asked for the ranges %q", r)
	}
}

// TestProxyPolicy: a refused version is in no index and cannot be had.
func TestProxyPolicy(t *testing.T) {
	e := newEnv(t, proxyRepos)
	for _, g := range []fakeupstream.Gem{gem("web", "1.0"), gem("web", "2.0"), gem("lib", "1.0"), gem("banned", "1.0"), gem("old", "0.1")} {
		e.up.Add(t, g)
	}
	e.wantVersions("listed", tokReader, "web 2.0; lib 1.0; old 0.1", "web")
	e.wantInfo("listed", "web", "2.0")
	e.wantInfo("listed", "banned", "")
	if got := strings.Join(readSpecs(t, e.get("listed", "specs.4.8.gz", tokReader).Body.Bytes()), ", "); got != "lib 1.0 ruby, old 0.1 ruby, web 2.0 ruby" {
		t.Errorf("specs = %s", got)
	}
	for _, p := range []string{"gems/web-1.0.gem", quickDir + "web-1.0.gemspec.rz", "gems/banned-1.0.gem"} {
		e.want(http.StatusForbidden, "deny-old: ", http.MethodGet, "listed", p, tokReader, nil)
	}
	e.get("listed", "gems/web-2.0.gem", tokReader)
	// Once for the info file, however often it is asked for, and for every
	// file.
	e.wantInfo("listed", "web", "2.0")
	if n := e.audited(meta.ActionDecision, "rubygems:web@1.0", "deny-old"); n != 3 {
		t.Errorf("%d refusals of web 1.0 audited, want 3", n)
	}

	// In a dry run all is served, with a word about it.
	e.wantVersions("trial", tokReader, "web 1.0; web 2.0; lib 1.0; banned 1.0; old 0.1")
	if rec := e.get("trial", "info/web", tokReader); rec.Header().Get(format.PolicyHeader) != "dry-run would-refuse 1" {
		t.Errorf("headers of a dry run: %v", rec.Header())
	}
	if rec := e.get("trial", "gems/web-1.0.gem", tokReader); rec.Header().Get(format.PolicyHeader) != "dry-run would-refuse deny-old" {
		t.Errorf("headers of a dry run: %v", rec.Header())
	}
}

// TestProxyPatterns: what the upstream's patterns keep out is in no index,
// and never asked for.
func TestProxyPatterns(t *testing.T) {
	e := newEnv(t, proxyRepos)
	for _, name := range []string{"web", "web-old", "other"} {
		e.up.Add(t, gem(name, "1.0"))
	}
	e.wantVersions("some", tokReader, "web 1.0")
	for _, name := range []string{"web-old", "other"} {
		e.wantInfo("some", name, "")
		e.want(http.StatusForbidden, "upstream patterns", http.MethodGet, "some", "gems/"+name+"-1.0.gem", tokReader, nil)
		if n := count(e.up.Requests(), "/info/"+name); n != 0 {
			t.Errorf("%s was asked for", name)
		}
	}
}

// TestProxyMinAge: the time comes from the index, and a version of which
// it says none counts from when it was first seen.
func TestProxyMinAge(t *testing.T) {
	e := newEnv(t, proxyRepos)
	e.up.Add(t, gem("web", "1.0"))
	young, silent := gem("web", "1.1"), gem("web", "1.2")
	young.Created, silent.NoCreated = time.Now().Add(-time.Hour), true
	e.up.Add(t, young)
	e.up.Add(t, silent)
	e.wantInfo("young", "web", "1.0")
	for _, v := range []string{"1.1", "1.2"} {
		e.want(http.StatusForbidden, "min-age: ", http.MethodGet, "young", "gems/web-"+v+".gem", tokReader, nil)
	}
	e.get("young", "gems/web-1.0.gem", tokReader)
	// The file of all versions states no times.
	e.wantVersions("young", tokReader, "web 1.0; web 1.1; web 1.2", "web")
}

func TestProxyLicence(t *testing.T) {
	e := newEnv(t, proxyRepos)
	gpl, none, odd := gem("gpl", "1.0"), gem("none", "1.0"), gem("odd", "1.0")
	gpl.Licences, none.Licences = []string{"GPL-3.0-only"}, []string{}
	e.up.Add(t, gem("web", "1.0"))
	e.up.Add(t, gpl)
	e.up.Add(t, none)
	b := fakeupstream.GemTar(t, "data.tar.gz", []byte("x"))
	e.up.AddFile(odd, b, sha256.Sum256(b))
	e.get("mit", "gems/web-1.0.gem", tokReader)
	for _, name := range []string{"gpl", "none", "odd"} {
		e.want(http.StatusForbidden, "licences: ", http.MethodGet, "mit", "gems/"+name+"-1.0.gem", tokReader, nil)
	}
	// The repositories that do not ask record what it is all the same.
	e.get("up", "gems/gpl-1.0.gem", tokReader)
	a, err := e.store.GetArtifact(t.Context(), meta.ArtifactKey{Repo: "up", Coordinates: coords("gpl", "1.0"), Filename: "gpl-1.0.gem"})
	if err != nil || strings.Join(a.Licences, " ") != "GPL-3.0-only" {
		t.Errorf("recorded licences %q, %v", a.Licences, err)
	}
}

// TestProxyMalware: a gem reported after its catalog was served leaves it,
// and a catalog that cannot be judged is not served.
func TestProxyMalware(t *testing.T) {
	e := newEnv(t, proxyRepos)
	e.up.Add(t, gem("web", "1.0"))
	e.up.Add(t, gem("web", "1.1-java"))
	e.up.Add(t, gem("evil", "1.0"))
	if rec := e.want(http.StatusServiceUnavailable, "policy cannot decide", http.MethodGet, "scanned", "versions", tokReader, nil); rec.Header().Get("Retry-After") == "" {
		t.Error("no Retry-After")
	}
	report := func(recs ...meta.MaliciousRecord) {
		t.Helper()
		for i := range recs {
			recs[i].Ecosystem, recs[i].ID = "RubyGems", "MAL-"+recs[i].Name
		}
		if err := e.store.ReplaceMalicious(t.Context(), "RubyGems", recs, meta.FeedState{Ecosystem: "RubyGems", LastSuccess: time.Now(), LastAttempt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	report()
	h := e.raw["scanned"].(*Handler)
	now := time.Now()
	h.judge.now = func() time.Time { return now }
	e.wantVersions("scanned", tokReader, "web 1.0; web 1.1-java; evil 1.0")
	report(meta.MaliciousRecord{Name: "evil", Ranges: []meta.Range{{Type: "ECOSYSTEM", Events: []meta.Event{{Introduced: "0"}}}}}, meta.MaliciousRecord{Name: "web", Versions: []string{"1.1"}})
	now = now.Add(screenTTL)
	// Its last line left is of when the refused version was not there yet.
	e.wantVersions("scanned", tokReader, "web 1.0")
	e.wantInfo("scanned", "evil", "")
	e.want(http.StatusForbidden, "malware", http.MethodGet, "scanned", "gems/web-1.1-java.gem", tokReader, nil)
}

// TestProxyIntegrity: neither a gem with another checksum nor a gemspec of
// another gem is served.
func TestProxyIntegrity(t *testing.T) {
	e := newEnv(t, proxyRepos)
	g := gem("web", "1.0")
	e.up.AddFile(g, fakeupstream.GemFile(t, g), [32]byte{1})
	e.up.SetFile("/"+quickDir+"web-1.0.gemspec.rz", fakeupstream.QuickGemspec(gem("evil", "1.0")))
	e.want(http.StatusBadGateway, "does not match the checksum", http.MethodGet, "up", "gems/web-1.0.gem", tokReader, nil)
	if e.audited(meta.ActionDecision, "rubygems:web@1.0", IntegrityRule) != 1 {
		t.Error("the refusal is not audited")
	}
	e.want(http.StatusBadGateway, "cannot be used", http.MethodGet, "up", quickDir+"web-1.0.gemspec.rz", tokReader, nil)
	e.up.SetFile("/versions", []byte("<html>sign in</html>"))
	e.up.SetFile("/info/web", []byte("<html>sign in</html>"))
	for _, p := range []string{"versions", "names", "info/web", "gems/web-1.0.gem"} {
		e.want(http.StatusBadGateway, "cannot be used", http.MethodGet, "up", p, tokReader, nil)
	}
}

// TestProxyFreshInfo: an info file cached before the versions file said
// that it changed is fetched again, though it has not expired.
func TestProxyFreshInfo(t *testing.T) {
	e := newEnv(t, strings.Replace(proxyRepos, `{url: "%[1]s"}}`, `{url: "%[1]s", metadata_ttl: 1h}}`, 1))
	e.up.Add(t, gem("web", "1.0"))
	e.wantInfo("up", "web", "1.0")
	e.up.Add(t, gem("web", "1.1"))
	e.wantInfo("up", "web", "1.0")
	e.wantVersions("up", tokReader, "web 1.0; web 1.1")
	e.wantInfo("up", "web", "1.0 1.1")
	n := len(e.up.Requests())
	e.wantInfo("up", "web", "1.0 1.1")
	if len(e.up.Requests()) != n {
		t.Error("the info file is fetched for every request")
	}
}
