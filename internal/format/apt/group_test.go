package apt

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/pgp"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// fakeMember serves fixed files below its mount, as an apt member does:
// the files map by path below the repository. A path it lacks is 404, and
// a status other than 200 in fail answers every request with it.
type fakeMember struct {
	mu    sync.Mutex
	name  string
	files map[string][]byte
	fail  int
	hits  map[string]int
}

func (f *fakeMember) set(files map[string][]byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.files = files
}

func (f *fakeMember) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := strings.TrimPrefix(r.URL.Path, format.MountPath(f.name))
	if f.hits == nil {
		f.hits = map[string]int{}
	}
	f.hits[p]++
	if f.fail != 0 {
		http.Error(w, "member failure", f.fail)
		return
	}
	b, ok := f.files[p]
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	hosted.WriteGenerated(w, r, "application/octet-stream", b)
}

type testMembers map[string]format.Member

func (m testMembers) Member(name string) (format.Member, bool) {
	r, ok := m[name]
	return r, ok
}

// archive builds a fake member archive of dist: a signed InRelease listing
// the Packages indexes (plain and gzip, or gzip alone), and the pool
// files.
func archive(t *testing.T, key *testutil.PGPKey, dist string, date time.Time, plain bool, packages string, pool map[string]string) map[string][]byte {
	t.Helper()
	files := map[string][]byte{}
	var sums strings.Builder
	add := func(p string, b []byte) {
		files["dists/"+dist+"/"+p] = b
		fmt.Fprintf(&sums, " %x %d %s\n", sha256.Sum256(b), len(b), p)
	}
	if plain {
		add("main/binary-amd64/Packages", []byte(packages))
	}
	add("main/binary-amd64/Packages.gz", hosted.Gzip([]byte(packages)))
	// A hosted Release also lists Sources and Translation-en per
	// component (ADR 0060). A group does not merge Translation-en, and
	// lists no source package without a version and files (ADR 0123).
	add("main/source/Sources", []byte("Package: hello\n"))
	add("main/source/Sources.gz", hosted.Gzip([]byte("Package: hello\n")))
	add("main/i18n/Translation-en", []byte("Package: hello\n"))
	release := fmt.Sprintf("Origin: test\nSuite: %s\nCodename: %s\nDate: %s\nValid-Until: %s\nArchitectures: amd64\nComponents: main\nSHA256:\n%s",
		dist, dist, date.UTC().Format(releaseDateFormat), date.Add(48*time.Hour).UTC().Format(releaseDateFormat), sums.String())
	files["dists/"+dist+"/InRelease"] = key.Clearsign(t, []byte(release))
	for p, body := range pool {
		files[p] = []byte(body)
	}
	return files
}

func stanzaFor(name, version, file string) string {
	return fmt.Sprintf("Package: %s\nVersion: %s\nArchitecture: amd64\nFilename: %s\nSize: 1\nSHA256: %064d\n", name, version, file, 0)
}

type groupFixture struct {
	t       *testing.T
	key     *testutil.PGPKey // the group's key, public half to verify with
	hostedK *testutil.PGPKey
	proxyK  *testutil.PGPKey
	hosted  *fakeMember
	proxy   *fakeMember
	h       http.Handler
	date    time.Time
	// mount builds h again, from the group as edit returns it.
	mount func(edit func(config.Repository) config.Repository)
}

const (
	groupKeyEnv  = "STOWHOUSE_TEST_APT_GROUP_KEY" //nolint:gosec // The name of a variable, not a credential.
	hostedPkgs   = "pool/main/a/acme-lib/acme-lib_1.0_amd64.deb"
	publicHello  = "pool/main/h/hello/hello_2.10-3_amd64.deb"
	publicAcme99 = "pool/main/a/acme-lib/acme-lib_99.0_amd64.deb"
	publicSecret = "pool/main/s/secret-tool/secret-tool_1.0_amd64.deb" //nolint:gosec // A path, not a credential.
)

func newGroupFixture(t *testing.T, exclusive string) *groupFixture {
	t.Helper()
	f := &groupFixture{t: t, key: testutil.NewPGPKey(t), hostedK: testutil.NewPGPKey(t), proxyK: testutil.NewPGPKey(t), date: time.Now().Add(-time.Hour).Truncate(time.Second)}
	t.Setenv(groupKeyEnv, string(f.key.SecretKey(t)))
	cfg, err := config.Parse(strings.NewReader(`version: 1
file_definitions_enabled: true
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
  - {name: debs, format: apt, type: hosted, apt: {distributions: [bookworm], signing_key_env: ` + groupKeyEnv + `}}
  - {name: debian, format: apt, type: proxy, upstream: {url: "https://deb.example.com/debian"}, apt: {keyring_files: [/k.gpg], distributions: [bookworm]}}
  - {name: all, format: apt, type: group, group: {members: [debs, debian], exclusive: [` + exclusive + `]}, apt: {distributions: [bookworm], signing_key_env: ` + groupKeyEnv + `}}
auth: {anonymous_read: true}
`))
	if err != nil {
		t.Fatal(err)
	}
	authn, err := auth.New(auth.Options{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	f.hosted, f.proxy = &fakeMember{name: "debs"}, &fakeMember{name: "debian"}
	f.setHosted(stanzaFor("acme-lib", "1.0", hostedPkgs), map[string]string{hostedPkgs: "internal acme-lib"})
	f.setProxy(map[string]string{
		"hello":       stanzaFor("hello", "2.10-3", publicHello),
		"acme-lib":    stanzaFor("acme-lib", "99.0", publicAcme99),
		"secret-tool": stanzaFor("secret-tool", "1.0", publicSecret),
	})
	members := testMembers{
		"debs":   {Name: "debs", Type: config.TypeHosted, Format: config.FormatApt, Handler: f.hosted},
		"debian": {Name: "debian", Type: config.TypeProxy, Format: config.FormatApt, Handler: f.proxy},
	}
	f.mount = func(edit func(config.Repository) config.Repository) {
		t.Helper()
		r, _ := cfg.Repository("all")
		h, err := Format{}.NewGroupHandler(edit(r), format.Deps{Members: members, Auth: authn})
		if err != nil {
			t.Fatal(err)
		}
		f.h = authn.GroupMiddleware(r.Name, h)
	}
	f.mount(func(r config.Repository) config.Repository { return r })
	return f
}

func (f *groupFixture) setHosted(packages string, pool map[string]string) {
	f.hosted.set(archive(f.t, f.hostedK, "bookworm", f.date, true, packages, pool))
}

// setProxy sets the proxy's packages by name, in name order, and serves
// every one's pool file.
func (f *groupFixture) setProxy(pkgs map[string]string) {
	var sb strings.Builder
	pool := map[string]string{}
	for _, name := range []string{"acme-lib", "hello", "secret-tool"} {
		s, ok := pkgs[name]
		if !ok {
			continue
		}
		if sb.Len() > 0 {
			sb.WriteByte('\n')
		}
		sb.WriteString(s)
		for line := range strings.SplitSeq(s, "\n") {
			if file, ok := strings.CutPrefix(line, "Filename: "); ok {
				pool[file] = "public " + file
			}
		}
	}
	// The proxy's archive lists the plain Packages without keeping it.
	files := archive(f.t, f.proxyK, "bookworm", f.date.Add(-time.Minute), true, sb.String(), pool)
	delete(files, "dists/bookworm/main/binary-amd64/Packages")
	f.proxy.set(files)
}

func (f *groupFixture) get(path string) *httptest.ResponseRecorder {
	f.t.Helper()
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, httptest.NewRequestWithContext(f.t.Context(), http.MethodGet, "/repository/all/"+path, nil))
	return rec
}

func (f *groupFixture) mustGet(path string) string {
	f.t.Helper()
	rec := f.get(path)
	if rec.Code != http.StatusOK {
		f.t.Fatalf("GET %s = %d: %s", path, rec.Code, rec.Body.String())
	}
	return rec.Body.String()
}

// Hosted and proxy members merge into one signed index; a public package
// under an internal or exclusive name is neither listed nor served, and a
// file the index does not list is not served.
func TestGroupMergesAndSigns(t *testing.T) {
	f := newGroupFixture(t, `"secret-*"`)
	kr, err := pgp.ParseKeyring(f.key.PublicKey(t))
	if err != nil {
		t.Fatal(err)
	}
	release, _, err := kr.VerifyClearsigned([]byte(f.mustGet("dists/bookworm/InRelease")), time.Now())
	if err != nil {
		t.Fatalf("InRelease does not verify with the group's key: %v", err)
	}
	if got := f.mustGet("dists/bookworm/Release"); got != string(release) {
		t.Error("Release is not InRelease's signed text")
	}
	if _, err := kr.VerifyDetached(release, []byte(f.mustGet("dists/bookworm/Release.gpg")), time.Now()); err != nil {
		t.Errorf("Release.gpg does not verify: %v", err)
	}
	// Its Date is the newer member's, Valid-Until the earlier's.
	rel, err := parseRelease(release)
	if err != nil {
		t.Fatal(err)
	}
	if wantUntil := f.date.Add(48*time.Hour - time.Minute); !rel.date.Equal(f.date) || !rel.validUntil.Equal(wantUntil) {
		t.Errorf("Release dated %s valid until %s, want %s and %s", rel.date, rel.validUntil, f.date, wantUntil)
	}
	for _, want := range []string{"Acquire-By-Hash: yes\n", "Architectures: amd64\n", "Components: main\n", "Suite: bookworm\n"} {
		if !strings.Contains(string(release), want) {
			t.Errorf("Release lacks %q:\n%s", want, release)
		}
	}
	packages := f.mustGet("dists/bookworm/main/binary-amd64/Packages")
	sum := sha256.Sum256([]byte(packages))
	if !strings.Contains(string(release), fmt.Sprintf(" %x %d main/binary-amd64/Packages\n", sum, len(packages))) {
		t.Errorf("Release does not list the served Packages:\n%s", release)
	}
	if got := f.mustGet(fmt.Sprintf("dists/bookworm/main/binary-amd64/by-hash/SHA256/%x", sum)); got != packages {
		t.Error("the by-hash Packages is not the served one")
	}
	for _, want := range []string{"Package: acme-lib\nVersion: 1.0\n", "Package: hello\n"} {
		if !strings.Contains(packages, want) {
			t.Errorf("Packages lacks %q:\n%s", want, packages)
		}
	}
	for _, bad := range []string{"99.0", "secret-tool"} {
		if strings.Contains(packages, bad) {
			t.Errorf("Packages lists %q:\n%s", bad, packages)
		}
	}
	for _, unmerged := range []string{"Sources", "Translation-en"} {
		if strings.Contains(string(release), unmerged) {
			t.Errorf("Release lists %s, which the group has nothing for:\n%s", unmerged, release)
		}
	}
	zr := f.mustGet("dists/bookworm/main/binary-amd64/Packages.gz")
	if !strings.HasPrefix(zr, "\x1f\x8b") {
		t.Error("Packages.gz is not gzip")
	}

	if got := f.mustGet(hostedPkgs); got != "internal acme-lib" {
		t.Errorf("internal acme-lib = %q", got)
	}
	if got := f.mustGet(publicHello); got != "public "+publicHello {
		t.Errorf("hello = %q", got)
	}
	for _, p := range []string{publicAcme99, publicSecret, "pool/main/x/unlisted/unlisted_1.0_amd64.deb"} {
		if rec := f.get(p); rec.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", p, rec.Code)
		}
	}
	// No Sources lists it.
	if rec := f.get("pool/main/h/hello/hello_2.10-3.dsc"); rec.Code != http.StatusNotFound {
		t.Errorf("GET a source file = %d, want 404", rec.Code)
	}
	if rec := f.get("dists/trixie/InRelease"); rec.Code != http.StatusNotFound {
		t.Errorf("GET an unconfigured distribution = %d, want 404", rec.Code)
	}
	if rec := f.get("archive-key.asc"); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "BEGIN PGP PUBLIC KEY BLOCK") {
		t.Errorf("GET archive-key.asc = %d", rec.Code)
	}
}

// The first member's entry of a package, hosted members first, stays, and
// a path two members list has one owner.
func TestGroupFirstMemberWins(t *testing.T) {
	f := newGroupFixture(t, ``)
	f.setProxy(map[string]string{"hello": stanzaFor("hello", "2.10-3", publicHello)})
	f.setHosted(stanzaFor("hello", "2.10-3", publicHello), map[string]string{publicHello: "internal hello"})
	packages := f.mustGet("dists/bookworm/main/binary-amd64/Packages")
	if n := strings.Count(packages, "Package: hello\n"); n != 1 {
		t.Errorf("Packages lists hello %d times:\n%s", n, packages)
	}
	if got := f.mustGet(publicHello); got != "internal hello" {
		t.Errorf("hello = %q, want the hosted member's", got)
	}
}

// A publish to a member shows in the next InRelease, and the index the
// publish replaced stays served by hash.
func TestGroupRevalidatesAndKeepsReplacedIndexes(t *testing.T) {
	f := newGroupFixture(t, ``)
	old := f.mustGet("dists/bookworm/main/binary-amd64/Packages")
	oldSum := sha256.Sum256([]byte(old))
	const added = "pool/main/n/newpkg/newpkg_1.0_amd64.deb"
	f.date = f.date.Add(time.Minute)
	f.setHosted(stanzaFor("acme-lib", "1.0", hostedPkgs)+"\n"+stanzaFor("newpkg", "1.0", added), map[string]string{hostedPkgs: "internal acme-lib", added: "new"})
	if rec := f.get(added); rec.Code != http.StatusOK {
		// A path no snapshot lists makes the group look again.
		t.Fatalf("GET %s = %d, want 200 after a publish", added, rec.Code)
	}
	in := f.mustGet("dists/bookworm/InRelease")
	if !strings.Contains(f.mustGet("dists/bookworm/main/binary-amd64/Packages"), "Package: newpkg\n") {
		t.Errorf("the new package is not listed after InRelease %q", in)
	}
	if got := f.mustGet(fmt.Sprintf("dists/bookworm/main/binary-amd64/by-hash/SHA256/%x", oldSum)); got != old {
		t.Error("the replaced Packages is not served by hash")
	}
}

// A member that fails fails the request; a member without the
// distribution is skipped.
func TestGroupMemberFailures(t *testing.T) {
	f := newGroupFixture(t, ``)
	f.proxy.mu.Lock()
	f.proxy.fail = http.StatusBadGateway
	f.proxy.mu.Unlock()
	if rec := f.get("dists/bookworm/InRelease"); rec.Code != http.StatusBadGateway {
		t.Errorf("InRelease with a failing proxy = %d, want 502", rec.Code)
	}
	f.proxy.mu.Lock()
	f.proxy.fail = 0
	f.proxy.files = nil
	f.proxy.mu.Unlock()
	packages := f.mustGet("dists/bookworm/main/binary-amd64/Packages")
	if !strings.Contains(packages, "acme-lib") || strings.Contains(packages, "hello") {
		t.Errorf("Packages without the proxy's distribution:\n%s", packages)
	}
	f.hosted.set(nil)
	if rec := f.get("dists/bookworm/InRelease"); rec.Code != http.StatusNotFound {
		t.Errorf("InRelease with no member holding the distribution = %d, want 404", rec.Code)
	}
}

func TestSplitStanzas(t *testing.T) {
	in := "Package: a\nVersion: 1\nArchitecture: all\nFilename: pool/a_1_all.deb\nDescription: x\n y\n\n\nPackage: b\nVersion: 2\nArchitecture: amd64\n\nPackage: c\nVersion: 3\nArchitecture: amd64\nFilename: pool/c.deb"
	got := splitStanzas([]byte(in))
	if len(got) != 2 || got[0].pkg != "a" || got[1].pkg != "c" || got[1].filename != "pool/c.deb" || !strings.HasSuffix(string(got[1].raw), "pool/c.deb\n") {
		t.Errorf("splitStanzas = %+v", got)
	}
	if !strings.Contains(string(got[0].raw), "Description: x\n y\n") {
		t.Errorf("a continuation line was lost: %q", got[0].raw)
	}
}

// The pieces an index is read in do not show: a stanza over the end of one,
// or larger than one, is read as in the whole.
func TestReadStanzas(t *testing.T) {
	var b strings.Builder
	for i := range 9000 {
		fmt.Fprintf(&b, "Package: p%d\nVersion: 1\nArchitecture: amd64\nFilename: pool/p%d.deb\nDescription: x\n %s\n\n", i, i, strings.Repeat("y", i%700))
		if i%4000 == 10 {
			fmt.Fprintf(&b, "\n\nPackage: large%d\nVersion: 1\nArchitecture: all\nFilename: pool/l.deb\nDepends: %s\n\n\n", i, strings.Repeat("z", 3*indexChunk))
		}
	}
	whole := strings.TrimRight(b.String(), "\n") // The last stanza has no end.
	want := splitStanzas([]byte(whole))
	got, err := readStanzas(iotest.HalfReader(strings.NewReader(whole)))
	if err != nil || len(want) != 9003 || !reflect.DeepEqual(got, want) {
		t.Errorf("readStanzas = %d stanzas, %v; splitStanzas has %d", len(got), err, len(want))
	}
	if _, err := readStanzas(io.MultiReader(strings.NewReader(whole), iotest.ErrReader(io.ErrUnexpectedEOF))); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("a failed read = %v", err)
	}
}
