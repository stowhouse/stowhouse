package apt

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/format"
)

const (
	hashA = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	hashB = "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae"
)

const sampleRelease = `Origin: Debian
Suite: stable
Codename: bookworm
Date: Sat, 16 Nov 2024 08:31:45 UTC
Valid-Until: Sat, 23 Nov 2024 08:31:45 UTC
Acquire-By-Hash: yes
Components: main contrib
MD5Sum:
 d41d8cd98f00b204e9800998ecf8427e 0 main/binary-amd64/Packages
SHA256:
 ` + hashA + ` 0 main/binary-amd64/Packages
 ` + hashB + `     3 main/binary-amd64/Packages.gz
 ` + hashB + ` 3 ../escape
SHA512:
 ` + "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e" + ` 0 main/binary-amd64/Packages
`

func TestParseRelease(t *testing.T) {
	rel, err := parseRelease([]byte(sampleRelease))
	if err != nil {
		t.Fatal(err)
	}
	if rel.suite != "stable" || rel.codename != "bookworm" || !rel.byHash || rel.validUntil.IsZero() {
		t.Errorf("release %+v", rel)
	}
	if len(rel.files) != 2 {
		t.Errorf("files %v, want the two safe paths", rel.files)
	}
	if ref := rel.files["main/binary-amd64/Packages.gz"]; ref.size != 3 || ref.digest.Hex() != hashB {
		t.Errorf("Packages.gz entry %+v", ref)
	}
	if !rel.expired(time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)) || rel.expired(time.Date(2024, 11, 20, 0, 0, 0, 0, time.UTC)) {
		t.Error("expired")
	}
	if (&release{}).expired(time.Now()) {
		t.Error("a release without Valid-Until expired")
	}

	for name, text := range map[string]string{
		"no sha256":       "Suite: x\nMD5Sum:\n d41d8cd98f00b204e9800998ecf8427e 0 a\n",
		"two paragraphs":  "Suite: x\n\nSuite: y\n",
		"empty":           "",
		"bad valid-until": "Valid-Until: someday\nSHA256:\n",
		"bad line":        "SHA256:\n " + hashA + " 0\n",
		"bad hash":        "SHA256:\n zz 0 a\n",
		"short hash":      "SHA256:\n abcd 0 a\n",
		"bad size":        "SHA256:\n " + hashA + " -1 a\n",
		"conflict":        "SHA256:\n " + hashA + " 0 a\n " + hashB + " 0 a\n",
		"bad sha512":      "SHA256:\n " + hashA + " 0 a\nSHA512:\n " + hashA + " 0 a\n",
		"not a field":     "Suite x\n",
	} {
		if _, err := parseRelease([]byte(text)); !errors.Is(err, errMalformed) {
			t.Errorf("%s: %v, want errMalformed", name, err)
		}
	}
	if _, err := parseRelease([]byte("SHA256:\n " + hashA + " 0 a\n " + hashA + " 0 a\n")); err != nil {
		t.Errorf("a path listed twice alike: %v", err)
	}
}

func TestReleaseNames(t *testing.T) {
	for _, tc := range []struct {
		suite, codename, dist string
		want                  bool
	}{
		{"stable", "bookworm", "bookworm", true},
		{"stable", "bookworm", "stable", true},
		{"stable-updates", "bookworm-updates", "bookworm-updates", true},
		{"oldoldstable", "buster", "buster/updates", true},
		{"stable", "bookworm", "trixie", false},
		{"stable", "bookworm", "bookworm-updates", false},
		{"", "", "bookworm", false},
		{"stable", "bookworm", "trixie/updates", false},
	} {
		if got := (&release{suite: tc.suite, codename: tc.codename}).names(tc.dist); got != tc.want {
			t.Errorf("Suite %q Codename %q names(%q) = %v, want %v", tc.suite, tc.codename, tc.dist, got, tc.want)
		}
	}
}

func TestReleaseDates(t *testing.T) {
	var r releaseDates
	now := time.Now()
	if _, ok := r.observe("a", time.Time{}); !ok {
		t.Error("an undated release was refused")
	}
	if _, ok := r.observe("a", now); !ok {
		t.Error("first release refused")
	}
	if n, ok := r.observe("a", now.Add(-time.Second)); ok || !n.Equal(now) {
		t.Errorf("older release: %v %v", n, ok)
	}
	if _, ok := r.observe("a", now); !ok {
		t.Error("the same date again refused")
	}
	if _, ok := r.observe("b", now.Add(-time.Hour)); !ok {
		t.Error("dates are not per distribution")
	}
	if rel, err := parseRelease([]byte(sampleRelease)); err != nil || rel.date.IsZero() {
		t.Errorf("Date not parsed: %v", err)
	}
	if _, err := parseRelease([]byte("Date: yesterday\nSHA256:\n")); !errors.Is(err, errMalformed) {
		t.Errorf("bad Date: %v", err)
	}
}

func TestReleaseLookup(t *testing.T) {
	rel, err := parseRelease([]byte(sampleRelease))
	if err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]struct {
		path   string
		byHash bool
		ok     bool
	}{
		"main/binary-amd64/Packages.gz":                     {"main/binary-amd64/Packages.gz", false, true},
		"main/binary-amd64/by-hash/SHA256/" + hashB:         {"main/binary-amd64/Packages.gz", true, true},
		"main/binary-i386/by-hash/SHA256/" + hashB:          {ok: false},
		"main/binary-amd64/by-hash/SHA256/" + hashA[:10]:    {ok: false},
		"main/binary-amd64/by-hash/SHA1/" + hashA:           {ok: false},
		"main/binary-amd64/by-hash/" + hashA:                {ok: false},
		"main/binary-amd64/Packages.xz":                     {ok: false},
		"main/binary-amd64/by-hash/SHA512/cf83e1357eefb8bd": {ok: false},
		"main/binary-amd64/by-hash/SHA512/cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e": {"main/binary-amd64/Packages", true, true},
	} {
		ref, byHash, ok := rel.lookup(p)
		if ok != want.ok || (ok && (ref.path != want.path || byHash != want.byHash)) {
			t.Errorf("lookup(%q) = %+v %v %v, want %+v", p, ref, byHash, ok, want)
		}
	}
}

func TestParseDate(t *testing.T) {
	for _, s := range []string{"Sat, 16 Nov 2024 08:31:45 UTC", "Sat, 16 Nov 2024 08:31:45 +0000", "Sat, 6 Nov 2024 08:31:45 UTC", "Sat, 6 Nov 2024 08:31:45 +0100"} {
		if _, err := parseDate(s); err != nil {
			t.Errorf("parseDate(%q): %v", s, err)
		}
	}
	if _, err := parseDate("2024-11-16"); err == nil {
		t.Error("ISO date accepted")
	}
}

func TestParagraphs(t *testing.T) {
	in := "# comment\nPackage: a\nDescription: first\n  second\n\tthird\n .\nSkip: x\n continued\n\r\n\n\nPackage: b\n"
	var got []map[string]string
	keep := func(k string) bool { return k != "skip" }
	err := paragraphs(strings.NewReader(in), keep, func(f map[string]string) error {
		got = append(got, f)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0]["description"] != "first\nsecond\nthird\n." || got[1]["package"] != "b" || got[0]["skip"] != "" {
		t.Errorf("paragraphs %q", got)
	}
	// A field whose value starts on the next line.
	err = paragraphs(strings.NewReader("SHA256:\n a\n b\n"), keep, func(f map[string]string) error {
		if f["sha256"] != "a\nb" {
			t.Errorf("multi-line value %q", f["sha256"])
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{
		"leading continuation": " x\n",
		"no colon":             "Package\n",
		"empty name":           ": x\n",
		"duplicate":            "Package: a\npackage: b\n",
		"long line":            "Package: " + strings.Repeat("x", maxLineBytes+1) + "\n",
	} {
		if err := paragraphs(strings.NewReader(text), keep, func(map[string]string) error { return nil }); !errors.Is(err, errMalformed) {
			t.Errorf("%s: %v, want errMalformed", name, err)
		}
	}
	stop := errors.New("stop")
	if err := paragraphs(strings.NewReader("A: 1\n\nB: 2\n"), keep, func(map[string]string) error { return stop }); !errors.Is(err, stop) {
		t.Errorf("callback error: %v", err)
	}
	if err := paragraphs(strings.NewReader("A: 1\n\nB: 2\n"), keep, func(f map[string]string) error {
		if f["b"] != "" {
			return stop
		}
		return nil
	}); !errors.Is(err, stop) {
		t.Errorf("callback error at the end: %v", err)
	}
	if err := paragraphs(errReader{}, keep, func(map[string]string) error { return nil }); err == nil || errors.Is(err, errMalformed) {
		t.Errorf("read error: %v", err)
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("boom") }

func stanza(pkg, ver, file, size, sum string) string {
	return "Package: " + pkg + "\nVersion: " + ver + "\nFilename: " + file + "\nSize: " + size + "\nSHA256: " + sum + "\nDescription: x\n long\n\n"
}

func TestParsePackages(t *testing.T) {
	in := stanza("hello", "2.10-3", "pool/main/h/hello/hello_2.10-3_amd64.deb", "3", hashA) +
		stanza("epoch", "1:2.0", "pool/main/e/epoch/epoch_2.0_amd64.deb", "1", hashB) +
		stanza("dup", "1", "pool/d.deb", "1", hashA) + stanza("dup", "1", "pool/d.deb", "1", hashA) +
		stanza("conflict", "1", "pool/c.deb", "1", hashA) + stanza("conflict", "1", "pool/c.deb", "1", hashB) +
		stanza("nosum", "1", "pool/n.deb", "1", "") +
		stanza("badsize", "1", "pool/s.deb", "x", hashA) +
		stanza("negsize", "1", "pool/s2.deb", "-3", hashA) +
		stanza("badpath", "1", "../etc/passwd", "1", hashA) +
		stanza("bad@name", "1", "pool/b.deb", "1", hashA) +
		stanza("nover", "", "pool/v.deb", "1", hashA)
	idx, err := parsePackages(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if len(idx) != 4 {
		t.Errorf("index has %d entries, want 4: %v", len(idx), idx)
	}
	if e := idx["pool/main/e/epoch/epoch_2.0_amd64.deb"]; e.pkg != "epoch" || e.version != "1:2.0" || e.size != 1 || e.digest.Hex() != hashB {
		t.Errorf("epoch entry %+v", e)
	}
	if idx["pool/d.deb"].conflict || !idx["pool/c.deb"].conflict {
		t.Errorf("conflicts: %+v %+v", idx["pool/d.deb"], idx["pool/c.deb"])
	}
	if _, err := parsePackages(strings.NewReader(" bad\n")); !errors.Is(err, errMalformed) {
		t.Errorf("malformed Packages: %v", err)
	}
}

func TestDecompressor(t *testing.T) {
	if r, err := decompressor("main/binary-amd64/Packages.lz4", strings.NewReader("")); r != nil || err != nil {
		t.Errorf("lz4: %v %v", r, err)
	}
	for _, p := range []string{"a/Packages.xz", "a/Packages.zst"} {
		r, err := decompressor(p, strings.NewReader("junk"))
		if err == nil {
			_, err = io.ReadAll(&limitedReader{r: r, left: 100})
		}
		if !errors.Is(err, errMalformed) {
			t.Errorf("%s of junk: %v", p, err)
		}
	}
	if _, err := decompressor("a/Packages.gz", strings.NewReader("not gzip")); !errors.Is(err, errMalformed) {
		t.Errorf("bad gzip: %v", err)
	}
	r, err := decompressor("a/Packages.bz2", bytes.NewReader(bz2Hello))
	if err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(r); err != nil || string(b) != "hello\n" {
		t.Errorf("bz2: %q %v", b, err)
	}
	if r, _ := decompressor("Packages", strings.NewReader("x")); r == nil {
		t.Error("plain Packages at the top level not readable")
	}
}

// bz2Hello is "hello\n" compressed with bzip2.
var bz2Hello = []byte{
	0x42, 0x5a, 0x68, 0x39, 0x31, 0x41, 0x59, 0x26, 0x53, 0x59, 0xc1, 0xc0, 0x80, 0xe2, 0x00, 0x00,
	0x01, 0x41, 0x00, 0x00, 0x10, 0x02, 0x44, 0xa0, 0x00, 0x30, 0xcd, 0x00, 0xc3, 0x46, 0x29, 0x97,
	0x17, 0x72, 0x45, 0x38, 0x50, 0x90, 0xc1, 0xc0, 0x80, 0xe2,
}

func TestLimitedReader(t *testing.T) {
	b, err := io.ReadAll(&limitedReader{r: strings.NewReader("abc"), left: 3})
	if err != nil || string(b) != "abc" {
		t.Errorf("at the limit: %q %v", b, err)
	}
	if _, err := io.ReadAll(&limitedReader{r: strings.NewReader("abcd"), left: 3}); !errors.Is(err, errMalformed) {
		t.Errorf("over the limit: %v", err)
	}
}

func TestIndexCache(t *testing.T) {
	c := indexCache{max: 2}
	ctx := context.Background()
	var loads atomic.Int32
	load := func(n int) func() (packagesIndex, error) {
		return func() (packagesIndex, error) {
			loads.Add(1)
			return packagesIndex{strconv.Itoa(n): {}}, nil
		}
	}
	d := func(n byte) blob.Digest { return blob.Digest{n} }
	for i := range 3 {
		if _, err := c.get(ctx, d(byte(i)), load(i)); err != nil {
			t.Fatal(err)
		}
	}
	if len(c.m) != 2 {
		t.Errorf("cache holds %d, want 2", len(c.m))
	}
	if _, ok := c.m[d(0)]; ok {
		t.Error("the least recently used index was kept")
	}
	if _, err := c.get(ctx, d(2), load(9)); err != nil || loads.Load() != 3 {
		t.Errorf("a cached index was loaded again (%d loads)", loads.Load())
	}

	boom := errors.New("boom")
	if _, err := c.get(ctx, d(7), func() (packagesIndex, error) { return nil, boom }); !errors.Is(err, boom) {
		t.Errorf("load error: %v", err)
	}
	if _, ok := c.m[d(7)]; ok {
		t.Error("a failed load was cached")
	}

	// Concurrent gets of one digest load it once.
	c = indexCache{max: 4}
	release := make(chan struct{})
	var wg sync.WaitGroup
	var n atomic.Int32
	for range 5 {
		wg.Go(func() {
			_, _ = c.get(ctx, d(1), func() (packagesIndex, error) {
				n.Add(1)
				<-release
				return packagesIndex{}, nil
			})
		})
	}
	time.Sleep(20 * time.Millisecond)
	close(release)
	wg.Wait()
	if n.Load() != 1 {
		t.Errorf("%d loads, want 1", n.Load())
	}

	// A waiter gives up with its context.
	c = indexCache{max: 4}
	block := make(chan struct{})
	go func() {
		_, _ = c.get(ctx, d(1), func() (packagesIndex, error) { <-block; return packagesIndex{}, nil })
	}()
	for {
		c.mu.Lock()
		_, started := c.m[d(1)]
		c.mu.Unlock()
		if started {
			break
		}
		time.Sleep(time.Millisecond)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := c.get(cctx, d(1), load(0)); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled waiter: %v", err)
	}
	close(block)
}

func TestParsePath(t *testing.T) {
	dists := []string{"bookworm", "bookworm/updates", "stable"}
	for p, want := range map[string]route{
		"/dists/bookworm/InRelease":                     {kind: routeRelease, suite: distSuite("bookworm"), file: "InRelease"},
		"/dists/bookworm/Release.gpg":                   {kind: routeRelease, suite: distSuite("bookworm"), file: "Release.gpg"},
		"/dists/bookworm/updates/InRelease":             {kind: routeRelease, suite: distSuite("bookworm/updates"), file: "InRelease"},
		"/dists/bookworm/main/binary-amd64/Packages.xz": {kind: routeIndex, suite: distSuite("bookworm"), file: "main/binary-amd64/Packages.xz"},
		"/pool/main/h/hello/hello_2.10-3_amd64.deb":     {kind: routeDeb, file: "pool/main/h/hello/hello_2.10-3_amd64.deb", arch: "amd64"},
		"/pool/main/d/di/di_1_all.udeb":                 {kind: routeDeb, file: "pool/main/d/di/di_1_all.udeb", arch: "all"},
		"/pool/main/h/hello/hello-dbgsym_1_arm64.ddeb":  {kind: routeDeb, file: "pool/main/h/hello/hello-dbgsym_1_arm64.ddeb", arch: "arm64"},
		"/pool/main/h/hello/odd.deb":                    {kind: routeDeb, file: "pool/main/h/hello/odd.deb"},
		"/pool/main/h/hello/libstdc++6_12_amd64.deb":    {kind: routeDeb, file: "pool/main/h/hello/libstdc++6_12_amd64.deb", arch: "amd64"},
		"/pool/main/h/hello/a_b_.deb":                   {kind: routeDeb, file: "pool/main/h/hello/a_b_.deb"},
		"/pool/main/h/hello/hello_2.10-3.dsc":           {kind: routeSource, file: "pool/main/h/hello/hello_2.10-3.dsc"},
		"/pool/main/h/hello/hello_2.10.orig.tar.gz":     {kind: routeSource, file: "pool/main/h/hello/hello_2.10.orig.tar.gz"},
		"/pool/main/hello.dsc":                          {kind: routeSource, file: "pool/main/hello.dsc"},
	} {
		got, ok := parsePath(p, dists)
		if !ok || got != want {
			t.Errorf("parsePath(%q) = %+v %v, want %+v", p, got, ok, want)
		}
	}
	for _, p := range []string{
		"", "/", "dists/bookworm/InRelease", "/dists/sid/InRelease", "/dists/bookworm", "/dists/bookworm/",
		"/dists/bookworm/../x", "/dists//bookworm/InRelease", "/pool/x.deb", "/pool/hello.dsc", "/pool/main/../hello.dsc",
		"/other/x", "/dists/bookworm/main/.hidden", "/pool/main/h/hello world_1_amd64.deb",
	} {
		if got, ok := parsePath(p, dists); ok {
			t.Errorf("parsePath(%q) = %+v, want no route", p, got)
		}
	}
}

func TestPackagesDirs(t *testing.T) {
	rel := &release{files: map[string]fileRef{}}
	for _, p := range []string{
		"main/binary-amd64/Packages", "main/binary-amd64/Packages.gz", "contrib/binary-amd64/Packages.xz",
		"main/debian-installer/binary-amd64/Packages.gz", "main/binary-all/Packages.gz", "main/binary-arm64/Packages.gz",
		"main/binary-amd64/Release", "main/source/Sources.gz",
	} {
		rel.files[p] = fileRef{path: p}
	}
	got := packagesDirs(rel, "amd64", nil)
	want := []string{"contrib/binary-amd64", "main/binary-amd64", "main/debian-installer/binary-amd64"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("amd64 dirs %v, want %v", got, want)
	}
	got = packagesDirs(rel, "all", []string{"arm64", "amd64"})
	want = []string{"main/binary-all", "main/binary-arm64", "contrib/binary-amd64", "main/binary-amd64", "main/debian-installer/binary-amd64"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("all dirs %v, want %v", got, want)
	}
}

func TestEtagMatches(t *testing.T) {
	for h, want := range map[string]bool{"": false, `"a"`: true, `W/"a"`: true, `"b", "a"`: true, "*": true, `"b"`: false} {
		if got := format.ETagMatches(h, `"a"`); got != want {
			t.Errorf("format.ETagMatches(%q) = %v", h, got)
		}
	}
	if indexContentType("x/Packages.zst") != "application/zstd" || indexContentType("x/Contents.lz4") != "application/x-lz4" ||
		indexContentType("x/Packages.bz2") != "application/x-bzip2" || indexContentType("x/Packages") != "text/plain; charset=utf-8" {
		t.Error("indexContentType")
	}
	if maxBytes(0) != 1 || maxBytes(5) != 5 {
		t.Error("maxBytes")
	}
}
