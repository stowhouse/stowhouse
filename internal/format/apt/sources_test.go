package apt

import (
	"bytes"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

const hashC = "fcde2b2edba56bf408601fb721fe9b5c338d10ee429ea04fae5511b68fbf8fb9"

// sourceStanza is a Sources stanza of pkg at version whose files, "<hex>
// <size> <name>" lines, are in dir ("" for no Directory field).
func sourceStanza(pkg, version, dir string, lines ...string) string {
	var b strings.Builder
	b.WriteString("Package: " + pkg + "\nBinary: " + pkg + "\nVersion: " + version + "\nFormat: 3.0 (quilt)\n")
	if dir != "" {
		b.WriteString("Directory: " + dir + "\n")
	}
	b.WriteString("Files:\n 0123456789abcdef0123456789abcdef 1 ignored_md5.dsc\nChecksums-Sha256:\n")
	for _, l := range lines {
		b.WriteString(" " + l + "\n")
	}
	return b.String() + "\n"
}

func TestParseSources(t *testing.T) {
	const dir = "pool/main/h/hello"
	in := sourceStanza("hello", "2.10-2", dir, hashA+" 10 hello_2.10-2.dsc", hashB+" 20 hello_2.10.orig.tar.gz") +
		// The next revision lists the same upstream tarball.
		sourceStanza("hello", "2.10-3", dir+"/", hashC+" 11 hello_2.10-3.dsc", hashB+" 20 hello_2.10.orig.tar.gz", hashA+" 5 hello_2.10-3.debian.tar.xz") +
		// Listed twice by one version: no second owner.
		sourceStanza("hello", "2.10-3", dir, hashB+" 20 hello_2.10.orig.tar.gz") +
		// One path with two contents, by digest and by size.
		sourceStanza("clash", "1", "pool/c", hashA+" 1 clash_1.dsc", hashA+" 7 clash_1.tar.gz") +
		sourceStanza("clash", "2", "pool/c", hashB+" 1 clash_1.dsc", hashA+" 8 clash_1.tar.gz") +
		// A flat repository: no Directory, ".", and "./sub".
		sourceStanza("flat", "1", "", hashA+" 1 flat_1.dsc") +
		sourceStanza("dot", "1", ".", hashA+" 1 dot_1.dsc") +
		sourceStanza("sub", "1", "./sub", hashA+" 1 sub_1.dsc") +
		// Lines and stanzas that name nothing verifiable are skipped.
		sourceStanza("lines", "1", "pool/l", "nothex 1 a.dsc", hashA+" x b.dsc", hashA+" -1 c.dsc", hashA+" 1", hashA+" 1 d/e.dsc",
			hashA+" 1 ..", hashA[:40]+" 1 sha1.dsc", hashA+" 1 ok.dsc", hashA+" 1 two names.dsc") +
		sourceStanza("escape", "1", "../etc", hashA+" 1 passwd") +
		sourceStanza("abs", "1", "/etc", hashA+" 1 passwd") +
		sourceStanza("bad@name", "1", "pool/b", hashA+" 1 b.dsc") +
		sourceStanza("nover", "", "pool/n", hashA+" 1 n.dsc") +
		"Package: nolist\nVersion: 1\nDirectory: pool/x\n\n"
	idx, err := parseSources(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		dir + "/hello_2.10-2.dsc", dir + "/hello_2.10.orig.tar.gz", dir + "/hello_2.10-3.dsc", dir + "/hello_2.10-3.debian.tar.xz",
		"pool/c/clash_1.dsc", "pool/c/clash_1.tar.gz", "flat_1.dsc", "dot_1.dsc", "sub/sub_1.dsc", "pool/l/ok.dsc",
	}
	if len(idx) != len(want) {
		t.Errorf("index has %d entries, want %d: %v", len(idx), len(want), idx)
	}
	for _, p := range want {
		if _, ok := idx[p]; !ok {
			t.Errorf("no entry for %s", p)
		}
	}
	if e := idx[dir+"/hello_2.10-3.dsc"]; e.pkg != "hello" || e.version != "2.10-3" || e.size != 11 || e.digest.Hex() != hashC || e.conflict || len(e.others) != 0 {
		t.Errorf(".dsc entry %+v", e)
	}
	orig := idx[dir+"/hello_2.10.orig.tar.gz"]
	if orig.conflict || orig.version != "2.10-2" || len(orig.others) != 1 || orig.others[0] != (owner{"hello", "2.10-3"}) || orig.digest.Hex() != hashB || orig.size != 20 {
		t.Errorf("shared tarball entry %+v, want owners 2.10-2 and 2.10-3", orig)
	}
	if got := orig.owners(); len(got) != 2 || got[0] != (owner{"hello", "2.10-2"}) {
		t.Errorf("owners %v", got)
	}
	if !idx["pool/c/clash_1.dsc"].conflict || !idx["pool/c/clash_1.tar.gz"].conflict {
		t.Errorf("two contents of one path are not conflicts: %+v %+v", idx["pool/c/clash_1.dsc"], idx["pool/c/clash_1.tar.gz"])
	}
	if _, err := parseSources(strings.NewReader(" bad\n")); !errors.Is(err, errMalformed) {
		t.Errorf("malformed Sources: %v", err)
	}

	// A conflict stays one, whatever is listed after it.
	idx, err = parseSources(strings.NewReader(sourceStanza("c", "1", "p", hashA+" 1 f") + sourceStanza("c", "2", "p", hashB+" 1 f") + sourceStanza("c", "3", "p", hashB+" 1 f")))
	if err != nil || !idx["p/f"].conflict {
		t.Errorf("conflict then a repeat: %+v, %v", idx["p/f"], err)
	}
	// Owners past the bound are not kept.
	var many strings.Builder
	for i := range maxOwners + 5 {
		many.WriteString(sourceStanza("big", "1-"+string(rune('a'+i%26))+string(rune('a'+i/26)), "p", hashA+" 1 big.orig.tar.gz"))
	}
	idx, err = parseSources(strings.NewReader(many.String()))
	if err != nil || len(idx["p/big.orig.tar.gz"].owners()) != maxOwners {
		t.Errorf("owners of a widely shared file: %d, %v; want %d", len(idx["p/big.orig.tar.gz"].owners()), err, maxOwners)
	}
}

// A Packages Filename may start with "./", as a flat repository's does,
// and a conflict stays one when the file is listed a third time.
func TestParsePackagesFlatAndStickyConflict(t *testing.T) {
	in := stanza("hello", "1.0", "./hello_1.0_amd64.deb", "3", hashA) +
		stanza("deep", "1.0", "././sub/deep_1.0_amd64.deb", "3", hashA) +
		stanza("escape", "1.0", "./../x.deb", "3", hashA) +
		stanza("c", "1", "c.deb", "1", hashA) + stanza("c", "1", "c.deb", "1", hashB) + stanza("c", "1", "c.deb", "1", hashB) +
		// One .deb under two package names is a conflict in Packages.
		stanza("one", "1", "n.deb", "1", hashA) + stanza("other", "1", "n.deb", "1", hashA)
	idx, err := parsePackages(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if len(idx) != 4 || idx["hello_1.0_amd64.deb"].pkg != "hello" || idx["sub/deep_1.0_amd64.deb"].pkg != "deep" {
		t.Errorf("index %v", idx)
	}
	if !idx["c.deb"].conflict || !idx["n.deb"].conflict {
		t.Errorf("conflicts: %+v %+v", idx["c.deb"], idx["n.deb"])
	}
}

func TestSourcesDirs(t *testing.T) {
	rel := &release{files: map[string]fileRef{}}
	for _, p := range []string{
		"main/source/Sources.xz", "main/source/Sources", "contrib/source/Sources.gz", "main/binary-amd64/Packages.gz",
		"main/source/Release", "main/i18n/Translation-en", "source/Sources.gz", "main/notsource/Sources.gz",
	} {
		rel.files[p] = fileRef{path: p}
	}
	if got, want := strings.Join(sourcesDirs(rel), " "), "contrib/source main/source source"; got != want {
		t.Errorf("sourcesDirs = %q, want %q", got, want)
	}
}

// sourceFiles are the files of the source package hello at revision rev
// of upstream version 2.10, sharing the upstream tarball.
func sourceFiles(rev string) map[string][]byte {
	return map[string][]byte{
		"hello_2.10-" + rev + ".dsc":           []byte("Format: 3.0 (quilt)\nSource: hello\nVersion: 2.10-" + rev + "\n"),
		"hello_2.10.orig.tar.gz":               []byte("the upstream tarball of hello 2.10"),
		"hello_2.10-" + rev + ".debian.tar.xz": []byte("the Debian changes of revision " + rev),
	}
}

func sourcePackages(t *testing.T, a *fakeupstream.Apt) {
	defaultPackages(t, a)
	a.AddSource("bookworm", "main", "hello", "2.10-2", sourceFiles("2"))
	a.AddSource("bookworm", "main", "hello", "2.10-3", sourceFiles("3"))
}

// The files of a source package are served from pool/ once a verified
// Sources index lists them, verified against its SHA256, under the
// coordinates apt:<Package>@<Version> of the stanza.
func TestSourcePackage(t *testing.T) {
	e := newEnv(t, envOptions{populate: sourcePackages})
	dir := fakeupstream.SourceDir("main", "hello")
	files := sourceFiles("3")
	for name, want := range files {
		resp, body := e.get(t, "/"+dir+"/"+name)
		if resp.StatusCode != http.StatusOK || !bytes.Equal(body, want) {
			t.Fatalf("%s: status %d: %.80s", name, resp.StatusCode, body)
		}
		wantType := "application/octet-stream"
		if strings.HasSuffix(name, ".dsc") {
			wantType = "text/plain; charset=utf-8"
		}
		if got := resp.Header.Get("Content-Type"); got != wantType {
			t.Errorf("%s: Content-Type %q, want %q", name, got, wantType)
		}
		if resp.Header.Get("ETag") != `"`+sha256Hex(want)+`"` || resp.Header.Get("Accept-Ranges") != "bytes" || resp.Header.Get("Last-Modified") == "" ||
			resp.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: headers %v", name, resp.Header)
		}
	}
	if !auditHas(t, e, "serve", "apt:hello@2.10-3", "", "") {
		t.Errorf("no serve event for apt:hello@2.10-3: %v", e.audit.Lines(t))
	}
	// The shared tarball is served under the first version listing it.
	if !auditHas(t, e, "serve", "apt:hello@2.10-2", "", "") {
		t.Errorf("no serve event for the shared tarball under apt:hello@2.10-2: %v", e.audit.Lines(t))
	}
	// The Sources index itself is served as the Release lists it.
	e.mustGet(t, "/dists/bookworm/main/source/Sources.gz")

	// A download resumes, as a .deb's does.
	tarball := files["hello_2.10.orig.tar.gz"]
	resp, body := e.do(t, http.MethodGet, "/"+dir+"/hello_2.10.orig.tar.gz", http.Header{"Range": {"bytes=4-"}})
	if resp.StatusCode != http.StatusPartialContent || !bytes.Equal(body, tarball[4:]) {
		t.Errorf("ranged tarball: status %d, %q", resp.StatusCode, body)
	}
	// HEAD answers without a body.
	if resp, body := e.do(t, http.MethodHead, "/"+dir+"/hello_2.10-3.dsc", nil); resp.StatusCode != http.StatusOK || len(body) != 0 {
		t.Errorf("HEAD: status %d, %d bytes", resp.StatusCode, len(body))
	}
	// A pool file no index lists is not fetched.
	for _, p := range []string{dir + "/evil_1.0.tar.gz", dir + "/hello_2.10-4.dsc", "pool/main/h/hello/sub/hello_2.10-3.dsc"} {
		if resp, _ := e.get(t, "/"+p); resp.StatusCode != http.StatusNotFound {
			t.Errorf("unlisted %s: status %d, want 404", p, resp.StatusCode)
		}
		if got := e.upstreamRequests(p); len(got) != 0 {
			t.Errorf("unlisted %s was asked of the upstream: %v", p, got)
		}
	}
	// A .deb is still looked up in Packages, not in Sources.
	e.mustGet(t, "/"+fakeupstream.DebPath("main", "hello", "2.10-3", "amd64"))
}

// Bytes that are not the ones the Sources stanza lists are refused and
// audited, never cached.
func TestSourcePackageTampered(t *testing.T) {
	e := newEnv(t, envOptions{populate: sourcePackages})
	p := fakeupstream.SourceDir("main", "hello") + "/hello_2.10-3.dsc"
	e.up.Tamper(p, []byte("Format: 3.0 (quilt)\nSource: hello\nVersion: 6.66\n"))
	resp, body := e.get(t, "/"+p)
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(body), "verified Sources index") {
		t.Errorf("tampered .dsc: status %d: %s", resp.StatusCode, body)
	}
	if !auditHas(t, e, "decision", "apt:hello@2.10-3", "deny", IntegrityRule) {
		t.Errorf("mismatch not audited: %v", e.audit.Lines(t))
	}
	if e.metric("stowhouse_integrity_failures_total") == "" {
		t.Error("integrity failure not counted")
	}
	// A tampered Sources index authorizes nothing.
	e = newEnv(t, envOptions{populate: sourcePackages})
	gz := e.up.File("dists/bookworm/main/source/Sources.gz")
	e.up.Tamper("dists/bookworm/main/source/by-hash/SHA256/"+sha256Hex(gz), []byte("x"))
	if resp, _ := e.get(t, "/"+p); resp.StatusCode != http.StatusBadGateway {
		t.Errorf("source file in a tampered index: %d, want 502", resp.StatusCode)
	}
}

// Policy judges a source package's files by the version listing them. A
// file several versions share is served when any of them is allowed.
func TestSourcePackagePolicy(t *testing.T) {
	rule := config.Rule{Name: "age", Type: config.RuleMinAge, MinAge: config.Duration(time.Hour)}
	dir := fakeupstream.SourceDir("main", "hello")

	// Both versions first seen just now: everything is refused, the
	// shared tarball with the verdict of the first version listing it.
	e := newEnv(t, envOptions{populate: sourcePackages, rules: []config.Rule{rule}})
	resp, body := e.get(t, "/"+dir+"/hello_2.10-3.dsc")
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "hello 2.10-3 is refused by stowhouse policy rule age") {
		t.Errorf(".dsc of a young version: status %d: %s", resp.StatusCode, body)
	}
	resp, body = e.get(t, "/"+dir+"/hello_2.10.orig.tar.gz")
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "hello 2.10-2 is refused") {
		t.Errorf("tarball of two young versions: status %d: %s", resp.StatusCode, body)
	}
	if !auditHas(t, e, "decision", "apt:hello@2.10-2", "deny", "age") {
		t.Errorf("refusal not audited: %v", e.audit.Lines(t))
	}
	if got := e.upstreamRequests(dir + "/hello_2"); len(got) != 0 {
		t.Errorf("a refused source file was fetched: %v", got)
	}

	// 2.10-3 has been seen for a day; 2.10-2 is first seen now.
	e = newEnv(t, envOptions{populate: sourcePackages, rules: []config.Rule{rule}})
	old := coord.Coordinates{Ecosystem: ecosystem, Name: "hello", Version: "2.10-3"}
	if _, err := e.store.FirstSeen(t.Context(), testRepo, old, time.Now().Add(-24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if resp, _ := e.get(t, "/"+dir+"/hello_2.10-2.dsc"); resp.StatusCode != http.StatusForbidden {
		t.Errorf(".dsc of the young version: status %d, want 403", resp.StatusCode)
	}
	e.mustGet(t, "/"+dir+"/hello_2.10-3.dsc")
	resp, body = e.get(t, "/"+dir+"/hello_2.10.orig.tar.gz")
	if resp.StatusCode != http.StatusOK || !bytes.Equal(body, sourceFiles("3")["hello_2.10.orig.tar.gz"]) {
		t.Fatalf("tarball shared with an allowed version: status %d: %s", resp.StatusCode, body)
	}
	served := 0
	for _, l := range e.audit.Lines(t) {
		if l["action"] == "serve" && l["coords"] == "apt:hello@2.10-3" {
			served++
		}
		if l["action"] == "serve" && l["coords"] == "apt:hello@2.10-2" {
			t.Errorf("a file was served under the refused version: %v", l)
		}
	}
	if served != 2 {
		t.Errorf("%d serve events under apt:hello@2.10-3, want 2 (the .dsc and the tarball)", served)
	}
}

// One pool path listed with two contents is served as neither.
func TestSourcePackageConflict(t *testing.T) {
	e := newEnv(t, envOptions{populate: func(t *testing.T, a *fakeupstream.Apt) {
		defaultPackages(t, a)
		a.AddSource("bookworm", "main", "hello", "2.10-2", map[string][]byte{"hello_2.10.orig.tar.gz": []byte("one")})
		a.AddSource("bookworm", "main", "hello", "2.10-3", map[string][]byte{"hello_2.10.orig.tar.gz": []byte("another")})
	}})
	resp, body := e.get(t, "/"+fakeupstream.SourceDir("main", "hello")+"/hello_2.10.orig.tar.gz")
	if resp.StatusCode != http.StatusBadGateway {
		t.Errorf("conflicting source file: status %d: %s", resp.StatusCode, body)
	}
}
