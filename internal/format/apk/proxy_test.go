package apk

import (
	"bytes"
	"fmt"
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
  - {name: up, format: apk, type: proxy, upstream: {url: "%[1]s"}, apk: {keys: [%[K]], signing_key_env: APK_KEY}}
  - {name: plain, format: apk, type: proxy, upstream: {url: "%[1]s"}, policy: [deny-old], apk: {keys: [%[K]], filter_index: false}}
  - {name: young, format: apk, type: proxy, upstream: {url: "%[1]s"}, policy: [min-age], apk: {keys: [%[K]], signing_key_env: APK_KEY}}
  - {name: trial, format: apk, type: proxy, upstream: {url: "%[1]s"}, policy: [min-age], dry_run: true, apk: {keys: [%[K]], signing_key_env: APK_KEY}}
  - {name: mit, format: apk, type: proxy, upstream: {url: "%[1]s"}, policy: [licences], apk: {keys: [%[K]], signing_key_env: APK_KEY}}
  - {name: listed, format: apk, type: proxy, upstream: {url: "%[1]s"}, policy: [deny-old], apk: {keys: [%[K]], signing_key_env: APK_KEY}}
  - {name: guarded, format: apk, type: proxy, upstream: {url: "%[1]s"}, policy: [internal], apk: {keys: [%[K]], signing_key_env: APK_KEY}}
  - {name: some, format: apk, type: proxy, upstream: {url: "%[1]s", include: ["web*"], exclude: ["web-old"]}, apk: {keys: [%[K]], signing_key_envs: [APK_KEY, APK_KEY_2]}}`

func TestProxy(t *testing.T) {
	e := newEnv(t, proxyRepos)
	web := e.up.Add(mainDir, pkg("web-1.0-r0"))
	data := pkg("tzdata-2025a-r1")
	data.Arch = noarch
	e.up.Add(mainDir, data)
	e.up.Add("v3.22/community/x86_64", pkg("web-1.0-r0"))
	arm := pkg("web-1.0-r0")
	arm.Arch = "aarch64"
	e.up.Add("v3.22/main/aarch64", arm)
	e.up.Add(mainDir, pkg("gone-1.0-r0"))
	e.up.Remove(mainDir, "gone-1.0-r0.apk")

	e.wantList("up", mainDir, tokReader, "tzdata-2025a-r1 web-1.0-r0")
	x := e.index("up", mainDir, tokReader)
	if x.description != "a test" || x.records[1].raw != pkg("web-1.0-r0").Record(t, web) {
		t.Errorf("not the upstream's record: %q %q", x.description, x.records[1].raw)
	}
	for range 2 {
		rec := e.get("up", mainDir+"/web-1.0-r0.apk")
		if !bytes.Equal(rec.Body.Bytes(), web) || rec.Header().Get("Cache-Control") != immutableCaching {
			t.Fatalf("the package is not the upstream's: %v", rec.Header())
		}
	}
	if n := count(e.up.Requests(), "/"+mainDir+"/web-1.0-r0.apk"); n != 1 {
		t.Errorf("the package was fetched %d times, want 1", n)
	}
	e.get("up", mainDir+"/tzdata-2025a-r1.apk")
	if rec := e.get("up", "v3.22/main/aarch64/web-1.0-r0.apk"); bytes.Equal(rec.Body.Bytes(), web) {
		t.Error("the package for x86_64 was served for aarch64")
	}
	for coords, n := range map[string]int{"apk:web@1.0-r0.x86_64": 2, "apk:web@1.0-r0.aarch64": 1, "apk:tzdata@2025a-r1.x86_64": 1} {
		if got := e.audited(meta.ActionServe, coords, ""); got != n {
			t.Errorf("%d downloads of %s audited, want %d", got, coords, n)
		}
	}
	if rec := e.do(http.MethodHead, "up", mainDir+"/web-1.0-r0.apk", tokReader, nil); rec.Code != http.StatusOK || rec.Body.Len() != 0 || rec.Header().Get("Content-Length") != fmt.Sprint(len(web)) {
		t.Errorf("HEAD = %d %v", rec.Code, rec.Header())
	}

	// What is not in the index is not served, though its file is there.
	e.want(http.StatusNotFound, "lists no usable package", http.MethodGet, "up", mainDir+"/gone-1.0-r0.apk", tokReader, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "up", "v3.22/main/s390x/APKINDEX.tar.gz", tokReader, nil)
	e.want(http.StatusNotFound, "apk 3 reads APKINDEX.tar.gz", http.MethodGet, "up", mainDir+"/Packages.adb", tokReader, nil)
	for _, p := range []string{
		"", "APKINDEX.tar.gz", "v3.22/", mainDir, mainDir + "/", mainDir + "/web.apk", mainDir + "/web-1.0-r0.apk.asc", "v3.22/main/X/APKINDEX.tar.gz",
		"../x86_64/APKINDEX.tar.gz", ".x/x86_64/APKINDEX.tar.gz", "a//x86_64/APKINDEX.tar.gz", "/x86_64/APKINDEX.tar.gz", "a%2fx86_64/APKINDEX.tar.gz",
		"a/b/c/d/e/f/g/h/i/x86_64/APKINDEX.tar.gz", "keys/none.rsa.pub", "v3.22/keys/",
	} {
		e.want(http.StatusNotFound, "", http.MethodGet, "up", p, tokReader, nil)
	}
	e.want(http.StatusMethodNotAllowed, "read-only", http.MethodPut, "up", mainDir+"/web-1.0-r0.apk", tokWriter, web)
	e.want(http.StatusUnauthorized, "", http.MethodGet, "up", mainDir+"/APKINDEX.tar.gz", "", nil)
	e.want(http.StatusUnauthorized, "", http.MethodGet, "up", "keys/", "", nil)
}

// TestProxyBranches: two branches may each have a build of the same version.
func TestProxyBranches(t *testing.T) {
	e := newEnv(t, proxyRepos)
	one := e.up.Add(mainDir, pkg("web-1.0-r0"))
	other := pkg("web-1.0-r0")
	other.Info = "commit = 1234\n"
	two := e.up.Add("v3.21/main/x86_64", other)
	for range 2 {
		for dir, want := range map[string][]byte{mainDir: one, "v3.21/main/x86_64": two} {
			if !bytes.Equal(e.get("up", dir+"/web-1.0-r0.apk").Body.Bytes(), want) {
				t.Errorf("%s: the package is another branch's", dir)
			}
		}
	}
}

// TestProxyNoarchDirectory: a package that an index says is for noarch is
// in that directory upstream, and for a client in that of its own
// architecture.
func TestProxyNoarchDirectory(t *testing.T) {
	e := newEnv(t, proxyRepos)
	p := pkg("docs-1.0-r0")
	p.Arch = noarch
	file := e.up.Add("edge/x86_64", p)
	e.up.AddRecord("edge/x86_64", p.File(), p.Record(t, file))
	e.up.SetFile("/edge/x86_64/"+p.File(), nil)
	e.up.SetFile("/edge/noarch/"+p.File(), file)
	x := e.index("up", "edge/x86_64", tokReader)
	if len(x.records) != 1 || x.records[0].noarch || !strings.Contains(x.records[0].raw, "\nA:x86_64\n") {
		t.Fatalf("records = %+v", x.records)
	}
	if !bytes.Equal(e.get("up", "edge/x86_64/docs-1.0-r0.apk").Body.Bytes(), file) {
		t.Error("another file")
	}
}

// TestProxyUnfiltered: without filter_index a client gets the upstream's
// own index, signature and all, and policy decides on downloads.
func TestProxyUnfiltered(t *testing.T) {
	e := newEnv(t, proxyRepos)
	e.up.Add(mainDir, pkg("web-1.0-r0"))
	e.up.Add(mainDir, pkg("web-2.0-r0"))
	want := e.up.Index(mainDir)
	e.up.SetFile("/"+mainDir+"/APKINDEX.tar.gz", want)
	rec := e.get("plain", mainDir+"/APKINDEX.tar.gz")
	if !bytes.Equal(rec.Body.Bytes(), want) {
		t.Error("the index is not the upstream's")
	}
	if rec := e.do(http.MethodGet, "plain", mainDir+"/APKINDEX.tar.gz", tokReader, nil, "If-None-Match", rec.Header().Get("ETag")); rec.Code != http.StatusNotModified {
		t.Errorf("If-None-Match = %d", rec.Code)
	}
	e.want(http.StatusForbidden, "deny-old", http.MethodGet, "plain", mainDir+"/web-1.0-r0.apk", tokReader, nil)
	e.get("plain", mainDir+"/web-2.0-r0.apk")
	e.want(http.StatusNotFound, "filter_index", http.MethodGet, "plain", "keys/", tokReader, nil)
}

// TestProxySignature: an index is read only when a configured key signed
// it, whatever name the signature gives the key.
func TestProxySignature(t *testing.T) {
	e := newEnv(t, proxyRepos)
	p := pkg("web-1.0-r0")
	content := fakeupstream.APKIndex(t, p.Record(t, e.up.Add(mainDir, p)))
	good, other := fakeupstream.NewAPKKey(t, 0), fakeupstream.NewAPKKey(t, 3)
	set := func(b []byte) { e.up.SetFile("/"+mainDir+"/APKINDEX.tar.gz", b) }
	good.Name = "another-name.rsa.pub"
	set(good.Sign(t, content))
	e.wantList("up", mainDir, tokReader, "web-1.0-r0")

	other.Name = "test-0.rsa.pub"
	tampered := good.Sign(t, content)
	tampered[len(tampered)-1] ^= 1
	for name, doc := range map[string][]byte{
		"another key":           other.Sign(t, content),
		"no signature":          content,
		"changed since":         tampered,
		"more after it":         append(good.Sign(t, content), content...),
		"HTML":                  []byte("<html>Sign in</html>"),
		"nothing":               {},
		"apk v3":                []byte("ADBd\x00\x00"),
		"signed, and no index":  good.Sign(t, fakeupstream.APKSegment(t, false, fakeupstream.APKEntry{Name: "x"})),
		"signed, and two of it": good.Sign(t, append(slices.Clone(content), content...)),
		"signed text":           good.Sign(t, fakeupstream.APKIndex(t, "hello\n")),
	} {
		set(doc)
		for _, repo := range []string{"up", "plain"} {
			rec := e.do(http.MethodGet, repo, mainDir+"/APKINDEX.tar.gz", tokReader, nil)
			if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "cannot be used") {
				t.Errorf("%s: %s = %d %s", name, repo, rec.Code, rec.Body)
			}
			if rec := e.do(http.MethodGet, repo, mainDir+"/web-1.0-r0.apk", tokReader, nil); rec.Code != http.StatusBadGateway {
				t.Errorf("%s: a package of %s = %d", name, repo, rec.Code)
			}
		}
	}
	set(nil)
	e.wantList("up", mainDir, tokReader, "web-1.0-r0")
}

// TestProxyIntegrity: a file that is not the one its index lists is neither
// served nor kept.
func TestProxyIntegrity(t *testing.T) {
	e := newEnv(t, proxyRepos)
	p := pkg("web-1.0-r0")
	file := e.up.Add(mainDir, p)
	url := "/" + mainDir + "/" + p.File()
	other := p
	other.Info = "commit = 1234\n"
	named := pkg("api-1.0-r0")
	namedFile := fakeupstream.APKFile(t, named)
	n := 0
	refused := func(name string, b []byte) {
		t.Helper()
		e.up.SetFile(url, b)
		rec := e.do(http.MethodGet, "up", mainDir+"/"+p.File(), tokReader, nil)
		if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "refusing to serve it") {
			t.Errorf("%s = %d %.200q", name, rec.Code, rec.Body)
		}
		if n++; e.audited(meta.ActionDecision, "apk:web@1.0-r0.x86_64", IntegrityRule) != n {
			t.Errorf("%s: not audited", name)
		}
	}
	data := slices.Clone(file)
	data[len(data)-12] ^= 1
	refused("other files", data)
	refused("another control segment", fakeupstream.APKFile(t, other))
	refused("cut short", file[:len(file)-20])
	refused("something after it", append(slices.Clone(file), file...))
	refused("no package", []byte("<html>"))
	refused("nothing", []byte{})
	// The index says it is web, and lists the checksum of api.
	e.up.AddRecord(mainDir, p.File(), p.Record(t, namedFile))
	refused("another package", namedFile)
	e.up.AddRecord(mainDir, p.File(), strings.Replace(p.Record(t, file), "\nS:", "\nS:1", 1))
	refused("another size", file)
	e.up.AddRecord(mainDir, p.File(), p.Record(t, file))
	e.get("up", mainDir+"/"+p.File())
}

func TestProxyPolicy(t *testing.T) {
	e := newEnv(t, proxyRepos)
	e.up.Add(mainDir, pkg("web-1.10-r0"))
	e.up.Add(mainDir, pkg("web-2.0-r0"))
	e.up.Add(mainDir, pkg("web-old-1.0-r0"))
	gpl, none := pkg("gpl-1.0-r0"), pkg("none-1.0-r0")
	gpl.License, none.License = "GPL-2.0-only", "-"
	e.up.Add(mainDir, gpl)
	e.up.Add(mainDir, none)
	const all = "gpl-1.0-r0 none-1.0-r0 web-1.10-r0 web-2.0-r0 web-old-1.0-r0"

	// The build time is years ago in the fake's records, and not believed.
	e.wantList("young", mainDir, tokReader, "")
	e.want(http.StatusForbidden, "first seen", http.MethodGet, "young", mainDir+"/web-2.0-r0.apk", tokReader, nil)
	e.wantList("trial", mainDir, tokReader, all)
	if got := e.get("trial", mainDir+"/APKINDEX.tar.gz").Header().Get(format.PolicyHeader); !strings.Contains(got, "5") {
		t.Errorf("%s of a dry run = %q, want the 5 versions", format.PolicyHeader, got)
	}
	e.get("trial", mainDir+"/web-2.0-r0.apk")

	// A package that declares no licence is listed, and refused when it is
	// asked for (ADR 0031).
	e.wantList("mit", mainDir, tokReader, "none-1.0-r0 web-1.10-r0 web-2.0-r0 web-old-1.0-r0")
	e.want(http.StatusForbidden, "licences", http.MethodGet, "mit", mainDir+"/gpl-1.0-r0.apk", tokReader, nil)
	e.want(http.StatusForbidden, "licences", http.MethodGet, "mit", mainDir+"/none-1.0-r0.apk", tokReader, nil)
	e.get("mit", mainDir+"/web-2.0-r0.apk")

	// 1.10 is before 2.0, and the architecture is no part of the version.
	for range 2 {
		e.wantList("listed", mainDir, tokReader, "gpl-1.0-r0 none-1.0-r0 web-2.0-r0 web-old-1.0-r0")
	}
	e.want(http.StatusForbidden, "deny-old", http.MethodGet, "listed", mainDir+"/web-1.10-r0.apk", tokReader, nil)
	if n := e.audited(meta.ActionDecision, "apk:web@1.10-r0.x86_64", "deny-old"); n != 2 {
		t.Errorf("%d audit events of the refusal, want the index's, once, and the download's", n)
	}

	before := len(e.up.Requests())
	e.wantList("some", mainDir, tokReader, "web-1.10-r0 web-2.0-r0")
	e.want(http.StatusForbidden, "", http.MethodGet, "some", mainDir+"/gpl-1.0-r0.apk", tokReader, nil)
	e.want(http.StatusForbidden, "", http.MethodGet, "some", mainDir+"/web-old-1.0-r0.apk", tokReader, nil)
	if got := e.up.Requests()[before:]; slices.ContainsFunc(got, func(p string) bool { return strings.HasSuffix(p, ".apk") }) {
		t.Errorf("a package the patterns exclude was fetched: %q", got)
	}
	if rec := e.get("some", mainDir+"/APKINDEX.tar.gz"); rec.Header().Get(format.HeaderRefusedPackages)+rec.Header().Get(format.HeaderUpstreamPatterns) != "" {
		t.Error("a header for groups reaches a client")
	}
}

// TestProxyStandIns: apk installs a package that says it provides another
// for that one. A name a dependency-confusion rule keeps for the
// organization is thus refused as something provided, too.
func TestProxyStandIns(t *testing.T) {
	e := newEnv(t, proxyRepos)
	e.up.Add(mainDir, pkg("corp-lib-9.0-r0"))
	bad, good := pkg("evil-1.0-r0"), pkg("good-1.0-r0")
	bad.Provides = "so:libevil.so.1=1 corp-lib=99"
	good.Provides = "so:corp-lib.so.1=1 cmd:corp-lib=1 other=2"
	e.up.Add(mainDir, bad)
	e.up.Add(mainDir, good)
	e.wantList("guarded", mainDir, tokReader, "good-1.0-r0")
	e.wantList("up", mainDir, tokReader, "corp-lib-9.0-r0 evil-1.0-r0 good-1.0-r0")
	e.want(http.StatusForbidden, "provides corp-lib", http.MethodGet, "guarded", mainDir+"/evil-1.0-r0.apk", tokReader, nil)
	if e.audited(meta.ActionDecision, "apk:evil@1.0-r0.x86_64", StandInRule) != 1 {
		t.Error("the refusal is not audited")
	}
	e.get("guarded", mainDir+"/good-1.0-r0.apk")
	e.want(http.StatusForbidden, "internal", http.MethodGet, "guarded", mainDir+"/corp-lib-9.0-r0.apk", tokReader, nil)
}

// TestProxyKeys: the index has a signature for every key, by the names that
// keys/ has them under.
func TestProxyKeys(t *testing.T) {
	e := newEnv(t, proxyRepos)
	e.up.Add(mainDir, pkg("web-1.0-r0"))
	doc := e.get("some", mainDir+"/APKINDEX.tar.gz").Body.Bytes()
	names := strings.Fields(e.get("some", "keys/").Body.String())
	if len(names) != 2 || names[0] == names[1] {
		t.Fatalf("keys/ = %q", names)
	}
	sigs, content, err := signedParts(doc)
	if err != nil || len(sigs) != 2 {
		t.Fatalf("%d signatures, %v", len(sigs), err)
	}
	for i := range names {
		if err := e.keyring("some").Verify(content, sigs[i:i+1]); err != nil {
			t.Errorf("signature %d: %v", i, err)
		}
	}
	if one := e.get("up", "keys/").Body.String(); one != names[0]+"\n" {
		t.Errorf("the repository with the first key alone lists %q", one)
	}
}

// TestProxyReusesWork: an index that did not change is neither read nor
// judged again, and one whose verdicts did not change is not signed again.
func TestProxyReusesWork(t *testing.T) {
	e := newEnv(t, proxyRepos)
	e.up.Add(mainDir, pkg("web-1.0-r0"))
	e.up.Add(mainDir, pkg("web-2.0-r0"))
	h := e.raw["listed"].(*Handler)
	now := time.Now()
	h.judge.now = func() time.Time { return now }
	look := func() *view {
		e.wantList("listed", mainDir, tokReader, "web-2.0-r0")
		return h.dirs.Get(mainDir).view.Last()
	}
	// The fake compresses anew for each request, to the same bytes.
	one, two := look(), look()
	if one != two {
		t.Error("an unchanged index was judged again")
	}
	now = now.Add(viewTTL)
	if two = look(); one == two || one.from != two.from || &one.served.doc[0] != &two.served.doc[0] {
		t.Error("after viewTTL: want new verdicts of the same index, and the same document")
	}
	e.up.Add(mainDir, pkg("web-1.5-r0"))
	if three := look(); three.from == two.from {
		t.Error("a changed index was not read")
	}
}

// TestProxyUnusableRecords: a package that cannot be checked or fetched is
// left out, and the rest is served.
func TestProxyUnusableRecords(t *testing.T) {
	e := newEnv(t, proxyRepos)
	ok, web := pkg("ok-1.0-r0"), pkg("web-1.0-r0")
	e.up.Add(mainDir, ok)
	good := web.Record(t, e.up.Add(mainDir, web))
	for name, bad := range map[string]string{
		"no checksum":            good[strings.IndexByte(good, '\n')+1:],
		"a SHA-256":              "C:Q2" + good[4:],
		"a short checksum":       "C:Q1aaaa" + good[strings.IndexByte(good, '\n'):],
		"no size":                strings.Replace(good, "\nS:", "\nz:", 1),
		"another architecture":   strings.Replace(good, "A:x86_64", "A:aarch64", 1),
		"a path":                 strings.Replace(good, "P:web", "P:../web", 1),
		"no version":             strings.Replace(good, "V:1.0-r0", "V:x", 1),
		"two names":              good + "P:api\n",
		"a carriage return":      strings.Replace(good, "L:MIT", "L:MIT\rP:api", 1),
		"provides all the world": good + "p:" + strings.Repeat("a ", maxStandIns+1) + "\n",
	} {
		e.up.AddRecord(mainDir, web.File(), bad)
		if got := e.index("up", mainDir, tokReader).list(); got != "ok-1.0-r0" {
			t.Errorf("%s: lists %q", name, got)
		}
		e.want(http.StatusNotFound, "", http.MethodGet, "up", mainDir+"/web-1.0-r0.apk", tokReader, nil)
	}
	// Twice: the first is served.
	e.up.AddRecord(mainDir, web.File(), good+"\n"+strings.Replace(good, "C:Q1", "C:Q1A", 1))
	e.wantList("up", mainDir, tokReader, "ok-1.0-r0 web-1.0-r0")
	e.get("up", mainDir+"/web-1.0-r0.apk")
}
