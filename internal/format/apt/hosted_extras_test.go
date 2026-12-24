package apt

import (
	"bytes"
	"crypto/md5" //nolint:gosec // The Files field of a .dsc is MD5.
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/pgp"
)

// srcFile is a file of a test source package.
type srcFile struct {
	name string
	body []byte
}

// testDsc returns the .dsc of version of source listing files, and its
// file name.
func testDsc(source, version string, files ...srcFile) ([]byte, string) {
	var md5s, s256 strings.Builder
	for _, f := range files {
		fmt.Fprintf(&md5s, " %x %d %s\n", md5.Sum(f.body), len(f.body), f.name) //nolint:gosec // See the import.
		fmt.Fprintf(&s256, " %x %d %s\n", sha256.Sum256(f.body), len(f.body), f.name)
	}
	dsc := fmt.Sprintf("Format: 3.0 (quilt)\nSource: %s\nBinary: %s\nArchitecture: any\nVersion: %s\nMaintainer: Test <t@example.invalid>\nStandards-Version: 4.6.2\nBuild-Depends: debhelper (>= 13)\nFiles:\n%sChecksums-Sha256:\n%s",
		source, source, version, md5s.String(), s256.String())
	return []byte(dsc), source + "_" + noEpoch(version) + ".dsc"
}

// helloSource is the source package hello 2.10-3 with its two tarballs.
func helloSource() (dsc []byte, dscName string, orig, deb srcFile) {
	orig = srcFile{"hello_2.10.orig.tar.gz", []byte("upstream tarball")}
	deb = srcFile{"hello_2.10-3.debian.tar.xz", []byte("debian tarball")}
	dsc, dscName = testDsc("hello", "2.10-3", orig, deb)
	return
}

func (e *hostedEnv) putSource(repo, name string, body []byte) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.do(http.MethodPut, repo, "upload/"+name, tokWrite, body)
}

func sourcesOf(b []byte) []string {
	var out []string
	for _, para := range strings.Split(strings.TrimSpace(string(b)), "\n\n") {
		if para != "" {
			out = append(out, strings.SplitN(para, "\n", 2)[0])
		}
	}
	return out
}

// A source package is uploaded as its .dsc, then the files it lists; it is
// listed in Sources once they are all stored, with the .dsc itself in its
// Files fields, and served from its pool directory.
func TestHostedSourcePackages(t *testing.T) {
	e := newHostedEnv(t)
	dsc, dscName, orig, deb := helloSource()
	const dir = "pool/main/h/hello/"

	// The files come after the .dsc that lists them.
	rec := e.putSource("debs", orig.name, orig.body)
	wantCode(t, "PUT orig before the .dsc", rec, http.StatusBadRequest)
	if !strings.Contains(rec.Body.String(), "upload the source package's .dsc first") {
		t.Errorf("answer = %s", rec.Body.String())
	}

	rec = e.putSource("debs", dscName, dsc)
	wantCode(t, "PUT .dsc", rec, http.StatusCreated)
	if loc := rec.Header().Get("Location"); loc != "/repository/debs/"+dir+dscName {
		t.Errorf("Location = %s", loc)
	}
	for _, want := range []string{`"architecture":"source"`, `"version":"2.10-3"`, `"missing":["hello_2.10-3.debian.tar.xz","hello_2.10.orig.tar.gz"]`} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("the .dsc answer lacks %s: %s", want, rec.Body.String())
		}
	}
	if got := sourcesOf(e.get("debs", "dists/stable/main/source/Sources")); len(got) != 0 {
		t.Errorf("Sources lists %v before its files are stored", got)
	}

	wantCode(t, "PUT orig", e.putSource("debs", orig.name, orig.body), http.StatusCreated)
	// The same bytes again are answered, not refused.
	wantCode(t, "PUT orig again", e.putSource("debs", orig.name, orig.body), http.StatusOK)
	wantCode(t, "PUT orig with other bytes", e.putSource("debs", orig.name, []byte("other")), http.StatusBadRequest)
	if got := sourcesOf(e.get("debs", "dists/stable/main/source/Sources")); len(got) != 0 {
		t.Errorf("Sources lists %v with a file missing", got)
	}
	wantCode(t, "PUT debian tarball", e.putSource("debs", deb.name, deb.body), http.StatusCreated)

	rel := e.release("debs", "stable")
	for _, p := range []string{"main/source/Sources", "main/source/Sources.gz", "main/i18n/Translation-en", "main/i18n/Translation-en.gz"} {
		if _, ok := rel.files[p]; !ok {
			t.Errorf("the Release does not list %s", p)
		}
	}
	sources := string(e.get("debs", "dists/stable/main/source/Sources"))
	if gunzip(t, e.get("debs", "dists/stable/main/source/Sources.gz")) != sources {
		t.Error("Sources.gz is not Sources compressed")
	}
	wantStanza := []string{"Package: hello\n", "Directory: " + strings.TrimSuffix(dir, "/") + "\n", "Version: 2.10-3\n", "Binary: hello\n",
		fmt.Sprintf("Checksums-Sha256:\n %x %d %s\n", sha256.Sum256(dsc), len(dsc), dscName),
		fmt.Sprintf("Files:\n %x %d %s\n", md5.Sum(dsc), len(dsc), dscName)} //nolint:gosec // See the import.
	for _, w := range wantStanza {
		if !strings.Contains(sources, w) {
			t.Errorf("Sources lacks %q:\n%s", w, sources)
		}
	}
	if strings.Contains(sources, "Source:") {
		t.Errorf("Sources keeps the Source field:\n%s", sources)
	}
	// Served from the pool, as the file it was uploaded as.
	for _, f := range []srcFile{{dscName, dsc}, orig, deb} {
		if got := e.get("debs", dir+f.name); !bytes.Equal(got, f.body) {
			t.Errorf("GET %s = %q", f.name, got)
		}
	}
	// By hash like every other index.
	if got := e.byHashGet(rel, "main/source/Sources"); got.Code != http.StatusOK || got.Body.String() != sources {
		t.Errorf("Sources by hash = %d", got.Code)
	}
	// The name is claimed, as a package's.
	if _, err := e.store.GetHostedClaim(t.Context(), "debs", "hello"); err != nil {
		t.Errorf("claim of hello: %v", err)
	}

	// A tarball's removal takes the source out of the index.
	wantCode(t, "DELETE tarball", e.do(http.MethodDelete, "debs", dir+deb.name, tokDelete, nil), http.StatusNoContent)
	if got := sourcesOf(e.get("debs", "dists/stable/main/source/Sources")); len(got) != 0 {
		t.Errorf("Sources lists %v after a file was deleted", got)
	}
}

// A tarball two revisions share is stored once and answers both; a
// revision of other bytes under the same name is refused.
func TestHostedSourceRevisionsShareTarballs(t *testing.T) {
	e := newHostedEnv(t)
	orig := srcFile{"hello_2.10.orig.tar.gz", []byte("upstream tarball")}
	d1, n1 := testDsc("hello", "2.10-1", orig, srcFile{"hello_2.10-1.debian.tar.xz", []byte("one")})
	d2, n2 := testDsc("hello", "2.10-2", orig, srcFile{"hello_2.10-2.debian.tar.xz", []byte("two")})
	for _, step := range []struct {
		name string
		body []byte
	}{{n1, d1}, {orig.name, orig.body}, {"hello_2.10-1.debian.tar.xz", []byte("one")}, {n2, d2}, {orig.name, orig.body}, {"hello_2.10-2.debian.tar.xz", []byte("two")}} {
		if rec := e.putSource("debs", step.name, step.body); rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
			t.Fatalf("PUT %s = %d: %s", step.name, rec.Code, rec.Body.String())
		}
	}
	if got := sourcesOf(e.get("debs", "dists/stable/main/source/Sources")); !slices.Equal(got, []string{"Package: hello", "Package: hello"}) {
		t.Errorf("Sources lists %v, want both revisions", got)
	}
	files, err := e.store.ListHostedFiles(t.Context(), meta.HostedFileFilter{Repo: "debs", Name: "hello"})
	if err != nil || len(files) != 5 {
		t.Errorf("stored %d files (%v), want 5", len(files), err)
	}
}

func TestHostedSourceRefusals(t *testing.T) {
	e := newHostedEnv(t)
	dsc, dscName, orig, _ := helloSource()
	for name, tc := range map[string]struct {
		file string
		body []byte
		want string
	}{
		"not a dsc":        {dscName, []byte("hello"), "dsc"},
		"name differs":     {"hello_2.10-4.dsc", dsc, "does not match the .dsc's Source and Version"},
		"no sha256":        {dscName, bytes.ReplaceAll(dsc, []byte("Checksums-Sha256"), []byte("Checksums-Sha1")), "Checksums-Sha256"},
		"unknown suffix":   {"hello_2.10.txt", dsc, "upload a .deb"},
		"orphan companion": {orig.name, orig.body, "upload the source package's .dsc first"},
	} {
		rec := e.putSource("debs", tc.file, tc.body)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), tc.want) {
			t.Errorf("%s: PUT %s = %d %s, want 400 with %q", name, tc.file, rec.Code, rec.Body.String(), tc.want)
		}
	}
	wantCode(t, "PUT .dsc to a read-only repository", e.putSource("frozen", dscName, dsc), http.StatusMethodNotAllowed)
	wantCode(t, "anonymous PUT .dsc", e.do(http.MethodPut, "debs", "upload/"+dscName, "", dsc), http.StatusUnauthorized)
	wantCode(t, "PUT .dsc", e.putSource("debs", dscName, dsc), http.StatusCreated)
	wantCode(t, "PUT .dsc again", e.putSource("debs", dscName, dsc), http.StatusConflict)
	// A file that is not what the .dsc lists is refused, even under a
	// name it lists.
	rec := e.putSource("debs", orig.name, []byte("another tarball"))
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "differs") {
		t.Errorf("PUT other bytes = %d %s", rec.Code, rec.Body.String())
	}
}

func TestParseDsc(t *testing.T) {
	dsc, dscName, _, _ := helloSource()
	d, err := parseDsc(dsc)
	if err != nil || d.Source != "hello" || d.Version != "2.10-3" || len(d.files) != 2 || dscFileName(d.Source, d.Version) != dscName {
		t.Fatalf("parseDsc = %+v, %v", d, err)
	}
	// A clearsigned .dsc parses as the text it signs, dash escapes
	// undone; the Sources stanza lists the stored (signed) bytes.
	signed := []byte("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n" +
		strings.Replace(string(dsc), "Standards-Version: 4.6.2\n", "Standards-Version: 4.6.2\nDescription: x\n - a line\n", 1) +
		"-----BEGIN PGP SIGNATURE-----\n\niQ==\n-----END PGP SIGNATURE-----\n")
	sd, err := parseDsc(signed)
	if err != nil || sd.Source != "hello" {
		t.Fatalf("clearsigned: %+v, %v", sd, err)
	}
	if !strings.Contains(sd.text, fmt.Sprintf(" %x %d hello_2.10-3.dsc\n", sha256.Sum256(signed), len(signed))) {
		t.Errorf("the stanza does not list the signed file:\n%s", sd.text)
	}
	for name, bad := range map[string]string{
		"two paragraphs": string(dsc) + "\nSource: x\n",
		"no format":      strings.Replace(string(dsc), "Format: 3.0 (quilt)\n", "", 1),
		"bad size":       strings.Replace(string(dsc), "Checksums-Sha256:\n", "Checksums-Sha256:\n deadbeef x file\n", 1),
		"slash in name":  strings.Replace(string(dsc), " hello_2.10.orig.tar.gz\nChecksums", " a/b\nChecksums", 1) + " 00 1 a/b\n",
		"twice":          string(dsc) + "Version: 1\n",
	} {
		if _, err := parseDsc([]byte(bad)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}

func TestSourceFileName(t *testing.T) {
	for name, want := range map[string]bool{
		"hello_2.10-3.dsc": true, "hello_2.10.orig.tar.gz": true, "hello_2.10.orig-docs.tar.xz": true, "hello_2.10-3.debian.tar.zst": true,
		"hello_2.10-3.diff.gz": true, "hello_2.10.orig.tar.gz.asc": true, "hello_1.0.tar.bz2": true,
		"hello.dsc": false, "hello_.dsc": false, "Hello_1.dsc": false, "hello_1.0_amd64.deb": false, "hello_1.0.zip": false,
	} {
		if _, _, ok := sourceFileName(name); ok != want {
			t.Errorf("sourceFileName(%q) = %v, want %v", name, ok, want)
		}
	}
}

func TestHostedFilePathSources(t *testing.T) {
	for _, tc := range []struct {
		pkg, version, path string
		want               bool
	}{
		{"hello", "1:2.10-3", "pool/main/h/hello/hello_2.10-3.dsc", true},
		{"hello", "2.10-3", "pool/main/h/hello/hello_2.10.orig.tar.gz", true},
		{"hello", "2.10-3", "pool/trixie/main/h/hello/hello_2.10-3.debian.tar.xz", true},
		{"hello", "2.10-3", "pool/main/h/hello/hello_2.10-4.dsc", false},
		{"hello", "2.10-3", "pool/main/x/hello/hello_2.10-3.dsc", false},
		{"other", "2.10-3", "pool/main/h/hello/hello_2.10-3.dsc", false},
		{"libfoo", "1.0-1", "pool/main/libf/libfoo/libfoo_1.0.orig.tar.gz", true},
	} {
		if got := HostedFilePath(tc.pkg, tc.version, tc.path); got != tc.want {
			t.Errorf("HostedFilePath(%q, %q, %q) = %v, want %v", tc.pkg, tc.version, tc.path, got, tc.want)
		}
	}
}

// Translation-en carries each package's description and its MD5, once.
func TestHostedTranslation(t *testing.T) {
	e := newHostedEnv(t)
	wantCode(t, "PUT amd64", e.put("debs", "hello_2.10-3_amd64.deb", testDeb(t, testControl)), http.StatusCreated)
	wantCode(t, "PUT arm64", e.put("debs", "hello_2.10-3_arm64.deb", testDeb(t, strings.Replace(testControl, "amd64", "arm64", 1))), http.StatusCreated)
	e.release("debs", "stable")
	desc := "greets\n a longer description\n .\n second paragraph"
	want := fmt.Sprintf("Package: hello\nDescription-md5: %x\nDescription-en: %s\n", md5.Sum([]byte(desc+"\n")), desc) //nolint:gosec // See the import.
	got := string(e.get("debs", "dists/stable/main/i18n/Translation-en"))
	if got != want {
		t.Errorf("Translation-en = %q, want %q", got, want)
	}
	if gunzip(t, e.get("debs", "dists/stable/main/i18n/Translation-en.gz")) != got {
		t.Error("Translation-en.gz is not Translation-en compressed")
	}
}

// debWithFiles is a .deb whose data archive holds files (name, body
// pairs) compressed as compress says: "", "gz", "xz" or "zst".
func debWithFiles(t *testing.T, control, compress string, files ...string) []byte {
	t.Helper()
	data := tarOf(t, files...)
	name := "data.tar"
	switch compress {
	case "gz":
		data, name = gz(t, data), "data.tar.gz"
	case "xz":
		data, name = xzOf(t, data), "data.tar.xz"
	case "zst":
		data, name = zstOf(t, data), "data.tar.zst"
	}
	return arArchive(arMember{"debian-binary", []byte("2.0\n")}, arMember{"control.tar.gz", gz(t, tarOf(t, "./control", control))}, arMember{name, data})
}

// With apt.contents, a Contents-<arch> per architecture lists the files
// of the packages whatever their data archive is compressed with; a file
// two packages install lists both.
func TestHostedContents(t *testing.T) {
	e := newHostedEnv(t)
	ctl := func(pkg, arch, section string) string {
		return fmt.Sprintf("Package: %s\nVersion: 1.0-1\nArchitecture: %s\nMaintainer: T <t@example.invalid>\nSection: %s\nDescription: %s\n", pkg, arch, section, pkg)
	}
	for _, p := range []struct {
		file string
		deb  []byte
	}{
		{"hello_1.0-1_amd64.deb", debWithFiles(t, ctl("hello", "amd64", "devel"), "xz", "./usr/bin/hello", "x", "./usr/share/doc/hello/copyright", "c")},
		{"docs_1.0-1_all.deb", debWithFiles(t, ctl("docs", "all", ""), "zst", "./usr/share/doc/hello/copyright", "c", "./usr/share/doc/docs/README", "r")},
		{"plain_1.0-1_amd64.deb", debWithFiles(t, ctl("plain", "amd64", "misc"), "", "usr/lib/plain.so", "l")},
		{"gzipped_1.0-1_amd64.deb", debWithFiles(t, ctl("gzipped", "amd64", "misc"), "gz", "/etc/gzipped.conf", "g")},
	} {
		wantCode(t, "PUT "+p.file, e.put("extras", p.file, p.deb), http.StatusCreated)
	}
	rel := e.release("extras", "stable")
	for _, p := range []string{"Contents-amd64", "Contents-amd64.gz"} {
		if _, ok := rel.files[p]; !ok {
			t.Errorf("the Release does not list %s", p)
		}
	}
	got := string(e.get("extras", "dists/stable/Contents-amd64"))
	want := "etc/gzipped.conf\tmisc/gzipped\n" +
		"usr/bin/hello\tdevel/hello\n" +
		"usr/lib/plain.so\tmisc/plain\n" +
		"usr/share/doc/docs/README\tdocs\n" +
		"usr/share/doc/hello/copyright\tdevel/hello,docs\n"
	if got != want {
		t.Errorf("Contents-amd64 =\n%s\nwant\n%s", got, want)
	}
	if gunzip(t, e.get("extras", "dists/stable/Contents-amd64.gz")) != got {
		t.Error("Contents-amd64.gz is not Contents-amd64 compressed")
	}
	// By hash at the distribution's root.
	ref := rel.files["Contents-amd64"]
	if rec := e.do(http.MethodGet, "extras", "dists/stable/by-hash/SHA256/"+ref.digest.Hex(), tokRead, nil); rec.Code != http.StatusOK || rec.Body.String() != got {
		t.Errorf("Contents by hash = %d", rec.Code)
	}
	// A repository without apt.contents has none.
	wantCode(t, "GET Contents", e.do(http.MethodGet, "debs", "dists/stable/Contents-amd64", tokRead, nil), http.StatusNotFound)
}

// A package whose files cannot be listed stays in Packages and is left
// out of Contents.
func TestHostedContentsLeavesOutUnreadablePackage(t *testing.T) {
	e := newHostedEnv(t)
	bad := arArchive(arMember{"debian-binary", []byte("2.0\n")}, arMember{"control.tar.gz", gz(t, tarOf(t, "./control", "Package: odd\nVersion: 1\nArchitecture: amd64\nDescription: d\n"))},
		arMember{"data.tar.lzma", []byte("x")})
	wantCode(t, "PUT odd", e.put("extras", "odd_1_amd64.deb", bad), http.StatusCreated)
	e.release("extras", "stable")
	if got := string(e.get("extras", "dists/stable/Contents-amd64")); got != "" {
		t.Errorf("Contents = %q", got)
	}
	if got := packagesOf(e.get("extras", "dists/stable/main/binary-amd64/Packages")); len(got) != 1 {
		t.Errorf("Packages lists %v", got)
	}
}

func TestListDebFilesBounds(t *testing.T) {
	open := func(deb []byte) func() (io.ReadCloser, error) {
		return func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(deb)), nil }
	}
	ctl := "Package: p\nVersion: 1\nArchitecture: all\nDescription: d\n"
	for name, tc := range map[string]struct {
		deb  []byte
		want []string
	}{
		"skips empty and unusable names": {debWithFiles(t, ctl, "gz", "./usr/a b", "x", "./usr/t\tab", "y"), []string{"usr/a b"}},
		"empty":                          {debWithFiles(t, ctl, ""), nil},
	} {
		got, err := listDebFiles(open(tc.deb))
		if err != nil || !slices.Equal(got, tc.want) {
			t.Errorf("%s: listDebFiles = %q, %v, want %q", name, got, err, tc.want)
		}
	}
	for name, deb := range map[string][]byte{
		"not a deb": []byte("junk"),
		"no data":   arArchive(arMember{"debian-binary", []byte("2.0\n")}, arMember{"control.tar.gz", gz(t, tarOf(t, "./control", ctl))}),
		"lzma":      arArchive(arMember{"debian-binary", []byte("2.0\n")}, arMember{"control.tar.gz", gz(t, tarOf(t, "./control", ctl))}, arMember{"data.tar.lzma", nil}),
		"bad gzip":  arArchive(arMember{"debian-binary", []byte("2.0\n")}, arMember{"control.tar.gz", gz(t, tarOf(t, "./control", ctl))}, arMember{"data.tar.gz", []byte("nope")}),
		"truncated": debWithFiles(t, ctl, "")[:len(debWithFiles(t, ctl, ""))-1],
		"torn xz":   arArchive(arMember{"debian-binary", []byte("2.0\n")}, arMember{"control.tar.gz", gz(t, tarOf(t, "./control", ctl))}, arMember{"data.tar.xz", []byte("not xz at all, no")}),
		"torn tar":  arArchive(arMember{"debian-binary", []byte("2.0\n")}, arMember{"control.tar.gz", gz(t, tarOf(t, "./control", ctl))}, arMember{"data.tar", []byte(strings.Repeat("x", 600))}),
	} {
		if _, err := listDebFiles(open(deb)); err == nil || (!errors.Is(err, errContents) && !errors.Is(err, errDeb)) {
			t.Errorf("%s: listDebFiles = %v, want an errContents or errDeb error", name, err)
		}
	}
}

// With apt.valid_until the Release says how long it is good for, and is
// signed again before half of that has passed: with the same indexes, so
// that clients holding the earlier one still match.
func TestHostedValidUntil(t *testing.T) {
	e := newHostedEnv(t)
	h := e.raw["extras"]
	now := time.Now()
	h.now = func() time.Time { return now }
	wantCode(t, "PUT", e.put("extras", "hello_2.10-3_amd64.deb", testDeb(t, testControl)), http.StatusCreated)
	validUntil := func() (time.Time, string) {
		t.Helper()
		s, err := h.indexes(t.Context(), "stable")
		if err != nil {
			t.Fatal(err)
		}
		rel, err := parseRelease(s.files[releaseFile])
		if err != nil {
			t.Fatal(err)
		}
		return rel.validUntil, string(s.files[inReleaseFile])
	}
	v1, in1 := validUntil()
	if want := now.Add(2 * time.Hour).Truncate(time.Second); !v1.Equal(want) {
		t.Fatalf("Valid-Until = %v, want %v", v1, want)
	}
	// Inside the first hour nothing is signed again.
	now = now.Add(59 * time.Minute)
	if v, in := validUntil(); !v.Equal(v1) || in != in1 {
		t.Errorf("signed again after 59m: Valid-Until %v", v)
	}
	before := h.snaps["stable"].files["main/binary-amd64/Packages"]
	now = now.Add(2 * time.Minute)
	v2, in2 := validUntil()
	if !v2.After(v1) || in2 == in1 {
		t.Errorf("not signed again after an hour: Valid-Until %v", v2)
	}
	if want := now.Add(2 * time.Hour).Truncate(time.Second); !v2.Equal(want) {
		t.Errorf("Valid-Until = %v, want %v", v2, want)
	}
	if !bytes.Equal(before, h.snaps["stable"].files["main/binary-amd64/Packages"]) {
		t.Error("the indexes changed with the signature")
	}
	// The new InRelease verifies, and a repository without the setting
	// has no Valid-Until.
	kr, err := pgp.ParseKeyring(e.get("extras", PublicKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := kr.VerifyClearsigned([]byte(in2), now); err != nil {
		t.Errorf("InRelease: %v", err)
	}
	if rel := string(e.get("debs", "dists/stable/Release")); strings.Contains(rel, "Valid-Until") {
		t.Errorf("Release without apt.valid_until: %s", rel)
	}
}

// A package, as a source package does, claims its name.
func TestHostedPublishClaimsNames(t *testing.T) {
	e := newHostedEnv(t)
	if _, err := e.store.GetHostedClaim(t.Context(), "debs", "hello"); err == nil {
		t.Fatal("hello claimed before any upload")
	}
	wantCode(t, "PUT", e.put("debs", "hello_2.10-3_amd64.deb", testDeb(t, testControl)), http.StatusCreated)
	c, err := e.store.GetHostedClaim(t.Context(), "debs", "hello")
	if err != nil || c.ClaimedBy == "" {
		t.Fatalf("claim of hello = %+v, %v", c, err)
	}
	// It outlives the package.
	wantCode(t, "DELETE", e.do(http.MethodDelete, "debs", "pool/main/h/hello/hello_2.10-3_amd64.deb", tokDelete, nil), http.StatusNoContent)
	if _, err := e.store.GetHostedClaim(t.Context(), "debs", "hello"); err != nil {
		t.Errorf("claim after deleting the package: %v", err)
	}
}
