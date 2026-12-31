package apt

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// A mergeMember is one member of a mergeGroup: a fake archive whose
// indexes are given by path, below dists/bookworm/ or below each flat
// directory.
type mergeMember struct {
	name  string
	proxy bool
	flat  []string
	// indexes are the plain indexes by path below the repository, such as
	// "dists/bookworm/main/source/Sources"; each is listed and served
	// gzip-compressed.
	indexes map[string]string
	files   map[string]string
	// raw are index files listed and served as they are.
	raw map[string][]byte
	// absent are index files the Release lists and the member lacks.
	absent []string

	fake *fakeMember
}

// mergeGroup serves the group "all" of members, in their order.
type mergeGroup struct {
	t testing.TB
	h http.Handler
	// build makes the group's handler over members.
	build func(testMembers) http.Handler
}

func newMergeGroup(t testing.TB, exclusive string, members ...*mergeMember) *mergeGroup {
	t.Helper()
	key := testutil.NewPGPKey(t)
	t.Setenv(groupKeyEnv, string(key.SecretKey(t)))
	var repos strings.Builder
	names := make([]string, 0, len(members))
	resolved := testMembers{}
	for _, m := range members {
		typ, block := config.TypeHosted, `apt: {distributions: [bookworm], signing_key_env: `+groupKeyEnv+`}`
		if m.proxy {
			typ, block = config.TypeProxy, `upstream: {url: "https://deb.example.com/x"}, apt: {keyring_files: [/k.gpg], distributions: [bookworm]}`
		}
		fmt.Fprintf(&repos, "  - {name: %s, format: apt, type: %s, %s}\n", m.name, typ, block)
		names = append(names, m.name)
		m.fake = &fakeMember{name: m.name}
		m.publish(t, key)
		resolved[m.name] = format.Member{Name: m.name, Type: typ, Format: config.FormatApt, Handler: m.fake, AptFlat: m.flat}
	}
	cfg, err := config.Parse(strings.NewReader("version: 1\nfile_definitions_enabled: true\nstorage:\n  blob: {type: fs, fs: {path: /data/blobs}}\nrepositories:\n" +
		repos.String() + "  - {name: all, format: apt, type: group, group: {members: [" + strings.Join(names, ", ") + "], exclusive: [" + exclusive + "]}, apt: {distributions: [bookworm], signing_key_env: " + groupKeyEnv + "}}\nauth: {anonymous_read: true}\n"))
	if err != nil {
		t.Fatal(err)
	}
	authn, err := auth.New(auth.Options{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	r, _ := cfg.Repository("all")
	build := func(members testMembers) http.Handler {
		h, err := Format{}.NewGroupHandler(r, format.Deps{Members: members, Auth: authn})
		if err != nil {
			t.Fatal(err)
		}
		return authn.GroupMiddleware("all", h)
	}
	return &mergeGroup{t: t, h: build(resolved), build: build}
}

// publish signs a Release for every root of m and sets what it serves.
func (m *mergeMember) publish(t testing.TB, key *testutil.PGPKey) {
	t.Helper()
	roots := []string{"dists/bookworm/"}
	if len(m.flat) > 0 {
		roots = nil
		for _, d := range m.flat {
			roots = append(roots, flatSuite(d).root)
		}
	}
	files := map[string][]byte{}
	for p, body := range m.files {
		files[p] = []byte(body)
	}
	listed := maps.Clone(m.raw)
	if listed == nil {
		listed = map[string][]byte{}
	}
	for p, body := range m.indexes {
		listed[p+".gz"] = hosted.Gzip([]byte(body))
	}
	maps.Copy(files, listed)
	for _, p := range m.absent {
		listed[p] = nil
	}
	for _, root := range roots {
		var sums strings.Builder
		for _, p := range slices.Sorted(maps.Keys(listed)) {
			if below, ok := strings.CutPrefix(p, root); ok {
				fmt.Fprintf(&sums, " %x %d %s\n", sha256.Sum256(listed[p]), len(listed[p]), below)
			}
		}
		files[root+"InRelease"] = key.Clearsign(t, []byte("Origin: test\nDate: "+time.Unix(1_700_000_000, 0).UTC().Format(releaseDateFormat)+"\nSHA256:\n"+sums.String()))
	}
	m.fake.set(files)
}

func (g *mergeGroup) get(p string) (int, string) {
	g.t.Helper()
	rec := httptest.NewRecorder()
	g.h.ServeHTTP(rec, httptest.NewRequestWithContext(g.t.Context(), http.MethodGet, "/repository/all/"+p, nil))
	return rec.Code, rec.Body.String()
}

// index returns the group's decompressed index at p, "" when its Release
// does not list it.
func (g *mergeGroup) index(p string) string {
	g.t.Helper()
	code, release := g.get("dists/bookworm/Release")
	if code != http.StatusOK {
		g.t.Fatalf("Release = %d: %s", code, release)
	}
	code, gz := g.get("dists/bookworm/" + p + ".gz")
	sum := sha256.Sum256([]byte(gz))
	if listed := strings.Contains(release, " "+p+".gz\n"); listed != (code == http.StatusOK) {
		g.t.Fatalf("%s.gz = %d, listed: %t", p, code, listed)
	} else if !listed {
		return ""
	}
	if !strings.Contains(release, fmt.Sprintf(" %x %d %s.gz\n", sum, len(gz), p)) {
		g.t.Errorf("Release does not list the served %s.gz:\n%s", p, release)
	}
	dir := p[:strings.LastIndexByte(p, '/')]
	if code, got := g.get(fmt.Sprintf("dists/bookworm/%s/by-hash/SHA256/%x", dir, sum)); code != http.StatusOK || got != gz {
		g.t.Errorf("%s.gz by hash = %d", p, code)
	}
	zr, err := gzip.NewReader(strings.NewReader(gz))
	if err != nil {
		g.t.Fatal(err)
	}
	b, err := io.ReadAll(zr)
	if err != nil {
		g.t.Fatal(err)
	}
	if !strings.Contains(release, fmt.Sprintf(" %x %d %s\n", sha256.Sum256(b), len(b), p)) {
		g.t.Errorf("Release does not list the plain %s:\n%s", p, release)
	}
	return string(b)
}

const (
	mainSources  = "dists/bookworm/main/source/Sources"
	mainPackages = "dists/bookworm/main/binary-amd64/Packages"
)

func hexSum(body string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(body))) }

// sourceEntryText is a source package in dir of files (content by name),
// each in Checksums-Sha256 and Files.
func sourceEntryText(name, version, binaries, dir string, files map[string]string) string {
	var sha, md5 strings.Builder
	for _, f := range slices.Sorted(maps.Keys(files)) {
		fmt.Fprintf(&sha, " %s %d %s\n", hexSum(files[f]), len(files[f]), f)
		fmt.Fprintf(&md5, " %032d %d %s\n", 0, len(files[f]), f)
	}
	return fmt.Sprintf("Package: %s\nBinary: %s\nVersion: %s\nDirectory: %s\nFiles:\n%sChecksums-Sha256:\n%s", name, binaries, version, dir, md5.String(), sha.String())
}

// below returns files by their path below dir.
func below(dir string, files map[string]string) map[string]string {
	out := map[string]string{}
	for f, b := range files {
		out[dir+"/"+f] = b
	}
	return out
}

func merged(ms ...map[string]string) map[string]string {
	out := map[string]string{}
	for _, m := range ms {
		maps.Copy(out, m)
	}
	return out
}

// Source packages of hosted and proxy members merge by the rules of the
// binary ones, and their files are answered by the member they are from.
func TestGroupMergesSources(t *testing.T) {
	hello := map[string]string{"hello_2.10-3.dsc": "dsc", "hello_2.10.orig.tar.gz": "orig", "hello_2.10-3.debian.tar.xz": "debian"}
	acme := map[string]string{"acme_1.0.dsc": "acme dsc", "acme_1.0.tar.xz": "acme tar"}
	const helloDir, acmeDir = "pool/main/h/hello", "pool/main/a/acme"
	debs := &mergeMember{
		name:    "debs",
		indexes: map[string]string{mainSources: sourceEntryText("acme", "1.0", "acme-lib, acme-tools", acmeDir, acme), mainPackages: strings.Replace(stanzaFor("libpatched", "9", "pool/main/p/patched/libpatched_9_amd64.deb"), "Version:", "Source: patched (8)\nVersion:", 1)},
		files:   below(acmeDir, acme),
	}
	one := func(name, version, binaries, dir string) string {
		return sourceEntryText(name, version, binaries, dir, map[string]string{name + "_" + version + ".dsc": "public " + name})
	}
	stanzas := []string{
		sourceEntryText("hello", "2.10-3", "hello", helloDir, hello),
		one("acme", "99", "x-one", "pool/main/a/acme"),                // a hosted source package's name
		one("evil", "1", "evil, acme-tools", "pool/main/e/evil"),      // builds a hosted source package's binary
		one("evil2", "1", "evil2,\n libpatched", "pool/main/e/evil2"), // builds a hosted binary
		one("patched", "9", "patched-doc", "pool/main/p/patched"),     // what a hosted binary was built from
		one("secret-src", "1", "s", "pool/main/s/secret-src"),         // exclusive
		one("evil3", "1", "secret-tool", "pool/main/e/evil3"),         // builds an exclusive name
	}
	files := below(helloDir, hello)
	files["pool/main/a/acme/acme_99.dsc"], files["pool/main/e/evil/evil_1.dsc"] = "public acme", "public evil"
	debian := &mergeMember{name: "debian", proxy: true, indexes: map[string]string{mainSources: strings.Join(stanzas, "\n")}, files: files}
	// The proxy is first in the group; a hosted member still comes first.
	g := newMergeGroup(t, `"secret-*"`, debian, debs)

	sources := g.index("main/source/Sources")
	if want := sourceEntryText("acme", "1.0", "acme-lib, acme-tools", acmeDir, acme) + "\n" + stanzas[0]; sources != want {
		t.Errorf("Sources =\n%s\nwant\n%s", sources, want)
	}
	for p, want := range merged(below(helloDir, hello), below(acmeDir, acme)) {
		if code, got := g.get(p); code != http.StatusOK || got != want {
			t.Errorf("GET %s = %d %q, want %q", p, code, got, want)
		}
	}
	for _, p := range []string{"pool/main/a/acme/acme_99.dsc", "pool/main/e/evil/evil_1.dsc", "pool/main/h/hello/hello_1.dsc"} {
		if code, _ := g.get(p); code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", p, code)
		}
	}
	// Policy is the member's: a file it refuses is refused.
	debian.fake.mu.Lock()
	debian.fake.fail = http.StatusForbidden
	debian.fake.mu.Unlock()
	if code, _ := g.get(helloDir + "/hello_2.10-3.dsc"); code != http.StatusForbidden {
		t.Errorf("a source file its member refuses = %d, want 403", code)
	}
}

// Of two members' entries for one version the first stays; another version
// that shares a file stays only when the bytes are the same.
func TestGroupSourceClashes(t *testing.T) {
	const dir = "pool/main/h/hello"
	orig := map[string]string{"hello_2.10.orig.tar.gz": "orig"}
	rev := func(r, orig string) map[string]string {
		return map[string]string{"hello_2.10-" + r + ".dsc": "dsc " + r, "hello_2.10-" + r + ".debian.tar.xz": "debian " + r, "hello_2.10.orig.tar.gz": orig}
	}
	first := &mergeMember{name: "first", proxy: true, indexes: map[string]string{mainSources: sourceEntryText("hello", "2.10-1", "hello", dir, rev("1", "orig"))}, files: below(dir, rev("1", "orig"))}
	same1 := rev("1", "orig")
	same1["hello_2.10-1.dsc"] = "another dsc"
	second := &mergeMember{name: "second", proxy: true, indexes: map[string]string{mainSources: strings.Join([]string{
		sourceEntryText("hello", "2.10-1", "hello", dir, same1),
		sourceEntryText("hello", "2.10-2", "hello", dir, rev("2", "orig")),
		sourceEntryText("hello", "2.10-3", "hello", dir, rev("3", "repacked orig")),
	}, "\n")}, files: below(dir, merged(rev("3", "repacked orig"), rev("2", "orig"), same1))}
	g := newMergeGroup(t, "", first, second)
	want := sourceEntryText("hello", "2.10-1", "hello", dir, rev("1", "orig")) + "\n" + sourceEntryText("hello", "2.10-2", "hello", dir, rev("2", "orig"))
	if got := g.index("main/source/Sources"); got != want {
		t.Errorf("Sources =\n%s\nwant\n%s", got, want)
	}
	for p, body := range below(dir, merged(orig, rev("1", "orig"), rev("2", "orig"))) {
		if code, got := g.get(p); code != http.StatusOK || got != body {
			t.Errorf("GET %s = %d %q, want %q", p, code, got, body)
		}
	}
	if code, _ := g.get(dir + "/hello_2.10-3.dsc"); code != http.StatusNotFound {
		t.Errorf("a file of the source package left out = %d, want 404", code)
	}
}

// One index that gives a path two contents loses both source packages.
func TestGroupSourceSelfClash(t *testing.T) {
	a := sourceEntryText("a", "1", "a", "pool/main/x/x", map[string]string{"a.dsc": "a", "shared.tar.gz": "one"})
	b := sourceEntryText("b", "1", "b", "pool/main/x/x", map[string]string{"b.dsc": "b", "shared.tar.gz": "two"})
	c := sourceEntryText("c", "1", "c", "pool/main/x/x", map[string]string{"c.dsc": "c"})
	g := newMergeGroup(t, "", &mergeMember{name: "p", proxy: true, indexes: map[string]string{mainSources: a + "\n" + b + "\n" + c}})
	if got := g.index("main/source/Sources"); got != c {
		t.Errorf("Sources =\n%s\nwant\n%s", got, c)
	}
}

// A proxy whose Sources is missing, malformed or a bomb loses its source
// packages alone; one that fails, and a hosted member without its index,
// fail the request.
func TestGroupSourceFailures(t *testing.T) {
	pkgs := map[string]string{mainPackages: stanzaFor("hello", "2.10-3", publicHello)}
	good := &mergeMember{name: "good", proxy: true, indexes: map[string]string{mainSources: sourceEntryText("ok", "1", "ok", "pool/main/o/ok", map[string]string{"ok_1.dsc": "ok"})}}
	for name, m := range map[string]*mergeMember{
		"listed, not served": {absent: []string{mainSources, mainSources + ".xz"}},
		"not gzip":           {raw: map[string][]byte{mainSources + ".gz": []byte("nonsense")}},
		"truncated":          {raw: map[string][]byte{mainSources + ".gz": hosted.Gzip([]byte(strings.Repeat("Package: a\n", 999)))[:40]}},
		"not xz":             {raw: map[string][]byte{mainSources + ".xz": []byte("nonsense")}},
		"endless stanza":     {raw: map[string][]byte{mainSources + ".gz": hosted.Gzip(bytes.Repeat([]byte("X: y\n"), maxSourceStanzaBytes/4))}},
	} {
		m.name, m.proxy, m.indexes = "bad", true, pkgs
		g := newMergeGroup(t, "", m, good)
		if got := g.index("main/source/Sources"); !strings.HasPrefix(got, "Package: ok\n") || strings.Count(got, "Package:") != 1 {
			t.Errorf("%s: Sources = %q", name, got)
		}
		if got := g.index("main/binary-amd64/Packages"); !strings.Contains(got, "Package: hello\n") {
			t.Errorf("%s: Packages = %q", name, got)
		}
	}
	g := newMergeGroup(t, "", &mergeMember{name: "debs", indexes: pkgs, absent: []string{mainSources}}, good)
	if code, _ := g.get("dists/bookworm/InRelease"); code != http.StatusBadGateway {
		t.Errorf("InRelease with a hosted member without its Sources = %d, want 502", code)
	}
}

// A distribution whose members have no source packages has no Sources, and
// its Release is what the release before served.
func TestGroupWithoutSources(t *testing.T) {
	g := newMergeGroup(t, "", &mergeMember{name: "p", proxy: true, indexes: map[string]string{mainPackages: stanzaFor("hello", "2.10-3", publicHello), mainSources: ""}})
	if got := g.index("main/source/Sources"); got != "" {
		t.Errorf("Sources = %q", got)
	}
}

// A path has one owner in all indexes of a snapshot: another component's
// entry for it with other bytes is left out.
func TestGroupPoolPathOneOwner(t *testing.T) {
	const file = "pool/main/h/hello/hello_1_amd64.deb"
	other := strings.Replace(stanzaFor("hello", "1", file), strings.Repeat("0", 64), strings.Repeat("1", 64), 1)
	a := &mergeMember{name: "a", proxy: true, indexes: map[string]string{mainPackages: stanzaFor("hello", "1", file)}, files: map[string]string{file: "a"}}
	b := &mergeMember{name: "b", proxy: true, indexes: map[string]string{"dists/bookworm/extra/binary-amd64/Packages": other, "dists/bookworm/same/binary-amd64/Packages": stanzaFor("hello", "1", file)}, files: map[string]string{file: "b"}}
	g := newMergeGroup(t, "", a, b)
	if got := g.index("extra/binary-amd64/Packages"); got != "" {
		t.Errorf("extra lists a path that is another member's: %q", got)
	}
	if got := g.index("same/binary-amd64/Packages"); got == "" {
		t.Error("the same file in another component is left out")
	}
	if code, got := g.get(file); code != http.StatusOK || got != "a" {
		t.Errorf("GET %s = %d %q, want a's", file, code, got)
	}
}

// A flat member's packages are in main of every distribution, by
// architecture, at the paths the member gives them, under the group's
// rules.
func TestGroupFlatMember(t *testing.T) {
	stanza := func(name, arch, file string) string {
		return strings.Replace(stanzaFor(name, "1", file), "Architecture: amd64", "Architecture: "+arch, 1)
	}
	src := map[string]string{"tool_1.dsc": "tool dsc"}
	flat := &mergeMember{
		name: "flat", proxy: true, flat: []string{".", "stable"},
		indexes: map[string]string{
			"Packages": strings.Join([]string{
				stanza("tool", "amd64", "./tool_1_amd64.deb"), stanza("tool", "arm64", "./tool_1_arm64.deb"), stanza("tool-doc", "all", "tool-doc_1_all.deb"),
				stanza("acme-lib", "amd64", "./acme-lib_1_amd64.deb"), stanza("sneaky", "amd64", "dists/bookworm/sneaky_1_amd64.deb"), stanza("up", "amd64", "../up_1_amd64.deb"),
			}, "\n"),
			"Sources":         sourceEntryText("tool", "1", "tool, tool-doc", ".", src),
			"stable/Packages": stanza("more", "amd64", "stable/more_1_amd64.deb"),
		},
		files: merged(src, map[string]string{"tool_1_amd64.deb": "tool", "tool-doc_1_all.deb": "doc", "stable/more_1_amd64.deb": "more", "acme-lib_1_amd64.deb": "public acme"}),
	}
	debs := &mergeMember{name: "debs", indexes: map[string]string{mainPackages: stanzaFor("acme-lib", "1.0", hostedPkgs)}, files: map[string]string{hostedPkgs: "internal"}}
	g := newMergeGroup(t, "", flat, debs)
	names := func(index string) []string {
		var out []string
		for _, s := range splitStanzas([]byte(index)) {
			out = append(out, s.pkg)
		}
		return out
	}
	if got, want := names(g.index("main/binary-amd64/Packages")), []string{"acme-lib", "tool", "tool-doc", "more"}; !slices.Equal(got, want) {
		t.Errorf("amd64 = %v, want %v", got, want)
	}
	if got, want := names(g.index("main/binary-arm64/Packages")), []string{"tool", "tool-doc"}; !slices.Equal(got, want) {
		t.Errorf("arm64 = %v, want %v", got, want)
	}
	if got := g.index("main/source/Sources"); !strings.HasPrefix(got, "Package: tool\n") {
		t.Errorf("Sources = %q", got)
	}
	for p, want := range map[string]string{"tool_1_amd64.deb": "tool", "tool-doc_1_all.deb": "doc", "stable/more_1_amd64.deb": "more", "tool_1.dsc": "tool dsc", hostedPkgs: "internal"} {
		if code, got := g.get(p); code != http.StatusOK || got != want {
			t.Errorf("GET %s = %d %q, want %q", p, code, got, want)
		}
	}
	for _, p := range []string{"acme-lib_1_amd64.deb", "Packages", "InRelease", "stable/InRelease", "dists/bookworm/sneaky_1_amd64.deb"} {
		if code, _ := g.get(p); code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", p, code)
		}
	}
}

func TestParseSourceStanza(t *testing.T) {
	distribution := &groupMember{}
	good := sourceEntryText("hello", "1", "hello", "pool/main/h/hello", map[string]string{"hello_1.dsc": "dsc", "hello_1.tar.gz": "tar"})
	if s, ok := parseSourceStanza([]byte(good), distribution.file); !ok || len(s.files) != 2 || !slices.Equal(s.binaries, []string{"hello"}) {
		t.Fatalf("parseSourceStanza = %+v, %t", s, ok)
	}
	sum := hexSum("dsc")
	for name, bad := range map[string]string{
		"no package":         strings.Replace(good, "Package: hello\n", "", 1),
		"no version":         strings.Replace(good, "Version: 1\n", "", 1),
		"package twice":      good + "Package: other\n",
		"package twice, odd": good + "PACKAGE : other\n",
		"other field twice":  good + "X: 1\nX: 2\n",
		"comment":            "#x\n" + good,
		"control character":  good + "X: a\rPackage: other\n",
		"NUL":                good + "X: a\x00\n",
		"no field":           good + "nonsense\n",
		"continuation first": " x\n" + good,
		"outside pool":       strings.Replace(good, "pool/main/h/hello", "dists/bookworm", 1),
		"traversal":          strings.Replace(good, "pool/main/h/hello", "pool/../../etc", 1),
		"absolute":           strings.Replace(good, "pool/main/h/hello", "/pool/main/h", 1),
		"no directory":       strings.Replace(good, "Directory: pool/main/h/hello\n", "", 1),
		"file with a slash":  strings.ReplaceAll(good, "hello_1.tar.gz", "x/hello_1.tar.gz"),
		"a binary package":   strings.ReplaceAll(good, "hello_1.tar.gz", "hello_1_amd64.deb"),
		"no dsc":             strings.ReplaceAll(good, "hello_1.dsc", "hello_1.txt"),
		"short digest":       strings.Replace(good, sum, sum[:62], 1),
		"negative size":      strings.Replace(good, sum+" 3 ", sum+" -3 ", 1),
		"file twice":         good + " " + sum + " 3 hello_1.dsc\n",
		"only an MD5":        strings.Replace(good, "Files:\n", "Files:\n 0 1 unhashed.tar.gz\n", 1),
		"no checksums":       strings.Replace(good, "Checksums-Sha256", "Checksums-Sha999", 1),
	} {
		if s, ok := parseSourceStanza([]byte(bad), distribution.file); ok {
			t.Errorf("%s: accepted as %+v", name, s)
		}
	}
}

func FuzzParseSourceStanza(f *testing.F) {
	f.Add([]byte(sourceEntryText("hello", "1", "hello", "pool/main/h/hello", map[string]string{"hello_1.dsc": "dsc"})))
	f.Add([]byte("Package: a\n \nVersion: 1"))
	m := &groupMember{}
	f.Fuzz(func(t *testing.T, b []byte) {
		_ = eachStanza(bytes.NewReader(b), func(block []byte) error {
			s, ok := parseSourceStanza(block, m.file)
			if !ok {
				return nil
			}
			if s.pkg == "" || s.version == "" || len(s.files) == 0 {
				t.Errorf("accepted %q as %+v", block, s)
			}
			for p := range s.files {
				if !strings.HasPrefix(p, "pool/") || !validRelPath(p) {
					t.Errorf("accepted the path %q", p)
				}
			}
			return nil
		})
	})
}

func TestEachStanza(t *testing.T) {
	long := "Long: " + strings.Repeat("x", 100<<10) + "\n"
	var got []string
	err := eachStanza(strings.NewReader("\n\nA: 1\n b\n\n \t\nB: 2\r\n\r\n"+long+"\nC: 3"), func(b []byte) error {
		got = append(got, string(b))
		return nil
	})
	if want := []string{"A: 1\n b\n", "B: 2\r\n", long, "C: 3"}; err != nil || !slices.Equal(got, want) {
		t.Errorf("eachStanza = %.60q, %v", got, err)
	}
}

// A binary stanza that gives a field twice is left out: apt could read
// the name the group did not judge.
func TestSplitStanzasDuplicateField(t *testing.T) {
	good := stanzaFor("ok", "1", "pool/main/o/ok/ok_1_amd64.deb")
	for _, dup := range []string{"Package: other\n", "package : other\n", "Filename: x_1_amd64.deb\n", " \nPackage: other\n"} {
		if got := splitStanzas([]byte(good + dup + "\n" + good)); len(got) != 1 {
			t.Errorf("%q: %d stanzas, want 1", dup, len(got))
		}
	}
}
