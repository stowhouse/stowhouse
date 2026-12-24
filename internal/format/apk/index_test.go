package apk

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/apksign"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

func TestPaths(t *testing.T) {
	for p, want := range map[string]packageRef{
		"x86_64/web-1.0-r0.apk":                 {"", "x86_64", "web", "1.0-r0"},
		"v3.22/main/x86_64/web-1.0-r0.apk":      {"v3.22/main/", "x86_64", "web", "1.0-r0"},
		"x86/gtk+3.0-3.24.43-r1.apk":            {"", "x86", "gtk+3.0", "3.24.43-r1"},
		"x86/ca-certificates-20250619-r0.apk":   {"", "x86", "ca-certificates", "20250619-r0"},
		"x86/.build-deps-20250101.120000.apk":   {},
		"x86/lib-1.2_git20240101~ab12c-r10.apk": {"", "x86", "lib", "1.2_git20240101~ab12c-r10"},
		"x86/web-1.0.apk":                       {"", "x86", "web", "1.0"},
		"x86/web-r1.apk":                        {},
		"x86/-1.0-r0.apk":                       {},
		"x86/web-1.0-r.apk":                     {},
		"x86/web-x1.0-r0.apk":                   {},
		"x86/web-1.0-r0.APK":                    {},
		"web-1.0-r0.apk":                        {},
		"x86-64/web-1.0-r0.apk":                 {},
		"keys/web-1.0-r0.apk":                   {},
		"a/../x86/web-1.0-r0.apk":               {},
		"a b/x86/web-1.0-r0.apk":                {},
	} {
		got, ok := parsePackagePath(p)
		if ok != (want != packageRef{}) || ok && (got != want || got.path() != p) {
			t.Errorf("%s = %+v, %t", p, got, ok)
		}
		if !ok {
			continue
		}
		c := got.coordinates()
		if v, arch, ok := SplitVersion(c.Version); !ok || v != got.version || arch != got.arch {
			t.Errorf("SplitVersion(%s) = %s, %s, %t", c.Version, v, arch, ok)
		}
		if err := c.Validate(); err != nil {
			t.Error(err)
		}
		if HostedFilePath(c.Name, c.Version, p) != (want.dir == "") || HostedFilePath("other", c.Version, p) || HostedFilePath(c.Name, "1.x86", p) {
			t.Errorf("HostedFilePath is wrong about %s", p)
		}
		cached := cachedName(got, checksum{1})
		if q, ok := CachedPath(cached); !ok || q != p {
			t.Errorf("CachedPath(%s) = %s, %t", cached, q, ok)
		}
		if f, ok := FileOf(c.Name, c.Version, cached); !ok || f != got.arch+"/"+got.file() {
			t.Errorf("FileOf(%s) = %s, %t", cached, f, ok)
		}
	}
	for _, f := range []string{"", "x86/web-1.0-r0.apk", "x86/web-1.0-r0.apk#12", "web#" + strings.Repeat("0", 40)} {
		if _, ok := CachedPath(f); ok {
			t.Errorf("CachedPath(%q) is ok", f)
		}
	}
	for _, v := range []string{"", "1.0", "1.0.X86", ".x86", "x.x86"} {
		if _, _, ok := SplitVersion(v); ok {
			t.Errorf("SplitVersion(%q) is ok", v)
		}
	}
}

func TestDescribeCached(t *testing.T) {
	file := fakeupstream.APKFile(t, pkg("web-1.0-r0"))
	k := meta.ArtifactKey{Coordinates: coord.Coordinates{Ecosystem: "apk", Name: "web", Version: "1.0-r0.x86_64"}, Filename: cachedName(packageRef{"v3/", "x86_64", "web", "1.0-r0"}, checksum{})}
	if !(Format{}).DescribesCached(k) || (Format{}).DescribesCached(meta.ArtifactKey{Coordinates: k.Coordinates, Filename: "x"}) {
		t.Error("DescribesCached is wrong")
	}
	d, err := Format{}.DescribeCached([]meta.Artifact{{ArtifactKey: k}}, func(meta.Artifact) (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(file)), nil
	})
	if err != nil || d.Name != "web" || d.Version != "1.0-r0.x86_64" || d.Description != "The web package" {
		t.Errorf("= %+v, %v", d, err)
	}
}

// TestReadPackageError: a failure to read is not the package's fault.
func TestReadPackageError(t *testing.T) {
	file := fakeupstream.APKFile(t, pkg("web-1.0-r0"))
	failure := errors.New("disk on fire")
	for n := range len(file) {
		_, err := readPackage(io.MultiReader(bytes.NewReader(file[:n]), errReader{failure}))
		if !errors.Is(err, failure) || errors.Is(err, errPackage) {
			t.Fatalf("after %d bytes: %v", n, err)
		}
		if _, err := readPackage(bytes.NewReader(file[:n])); !errors.Is(err, errPackage) {
			t.Fatalf("cut to %d bytes: %v", n, err)
		}
	}
}

type errReader struct{ err error }

func (r errReader) Read([]byte) (int, error) { return 0, r.err }

// TestIndexBounds: what a hostile index may cost is bounded, although a key
// that is trusted signed it.
func TestIndexBounds(t *testing.T) {
	record := pkg("web-1.0-r0").Record(t, fakeupstream.APKFile(t, pkg("web-1.0-r0")))
	index := func(text string) []byte { return fakeupstream.APKIndex(t, text) }
	for name, tc := range map[string]struct {
		content []byte
		want    string
	}{
		"a huge text":       {index(strings.Repeat("\n", maxIndexText)), "larger than"},
		"a huge other file": {fakeupstream.APKSegment(t, false, fakeupstream.APKEntry{Name: "x", Body: make([]byte, maxIndexText)}), "larger than"},
		"a huge record":     {index("T:" + strings.Repeat("a", maxRecordBytes) + "\n"), "larger than"},
		"many lines":        {index(strings.Repeat("x:\n", maxRecordLines+1)), "lines"},
		"many records":      {index(strings.Repeat("x:\n\n", maxRecords+1)), "packages"},
		"two APKINDEX":      {fakeupstream.APKSegment(t, false, fakeupstream.APKEntry{Name: "APKINDEX"}, fakeupstream.APKEntry{Name: "APKINDEX"}), "two files"},
		"another member":    {append(index(record), index(record)...), "follows"},
	} {
		if _, err := readContent(tc.content, "x86_64"); !errors.Is(err, errMalformed) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
	many := make([]fakeupstream.APKEntry, maxSignatures+1)
	for i := range many {
		many[i] = fakeupstream.APKEntry{Name: fmt.Sprintf(".SIGN.RSA.%d", i)}
	}
	for name, first := range map[string][]byte{
		"many signatures":  fakeupstream.APKSegment(t, true, many...),
		"a huge signature": fakeupstream.APKSegment(t, true, fakeupstream.APKEntry{Name: ".SIGN.RSA.x", Body: make([]byte, maxSignatureText)}),
	} {
		if _, _, err := signedParts(append(first, index(record)...)); !errors.Is(err, errMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// hostileIndexes are texts that cost the most for their kind of work, each
// as large as the bounds let it be.
func hostileIndexes() map[string]string {
	fill := func(n int, line func(i int) string) string {
		var b strings.Builder
		for i := range n {
			l := line(i)
			if b.Len()+len(l) > maxIndexText-4<<10 {
				break
			}
			b.WriteString(l)
		}
		return b.String()
	}
	const sum = "C:Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
	return map[string]string{
		"one name":  fill(maxRecords, func(i int) string { return fmt.Sprintf("%sP:a\nV:%d\nA:x86_64\nS:1\n\n", sum, i) }),
		"rewritten": fill(maxRecords, func(i int) string { return fmt.Sprintf("%sP:a%d\nV:1\nA:noarch\nS:1\nT:%0200d\n\n", sum, i, i) }),
		"provides": fill(maxRecords, func(i int) string {
			return fmt.Sprintf("%sP:a%d\nV:1\nA:x86_64\nS:1\np:%s\n\n", sum, i, strings.Repeat("b ", 120))
		}),
		"provides a lib": fill(64, func(i int) string {
			return fmt.Sprintf("%sP:a%d\nV:1\nA:x86_64\nS:1\np:%s\n\n", sum, i, strings.Repeat(": ", 500_000))
		}),
	}
}

// BenchmarkHostileIndex is the worst a trusted upstream can make of an
// index, from its compressed bytes to its records.
func BenchmarkHostileIndex(b *testing.B) {
	for name, text := range hostileIndexes() {
		doc := fakeupstream.NewAPKKey(b, 0).Sign(b, fakeupstream.APKIndex(b, text))
		keys, err := apksign.ParsePublicKeys([]byte(fakeupstream.NewAPKKey(b, 0).PublicKey(b)))
		if err != nil {
			b.Fatal(err)
		}
		b.Run(strings.ReplaceAll(name, " ", "-"), func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(text)))
			for b.Loop() {
				if _, err := openIndex(doc, keys, "x86_64"); err != nil && !errors.Is(err, errMalformed) {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkIndex reads an index as large as Alpine's largest and writes it
// again.
func BenchmarkIndex(b *testing.B) {
	var text strings.Builder
	for i := range 28_000 {
		p := fakeupstream.APKPackage{Name: fmt.Sprintf("package-%d", i), Version: "1.2.3-r4", Arch: "x86_64"}
		fmt.Fprintf(&text, "C:Q1%027d=\nP:%s\nV:%s\nA:x86_64\nS:123456\nI:4096\nT:A package of the test\nU:https://example.org/%d\nL:MIT\no:%s\nm:A Maintainer <m@example.org>\nt:1700000000\nc:%040d\nD:so:libc.musl-x86_64.so.1 so:libssl.so.3\np:so:lib%d.so.1=1.2.3 cmd:tool%d=1.2.3-r4\n\n", 0, p.Name, p.Version, i, p.Name, i, i, i)
	}
	content := fakeupstream.APKIndex(b, text.String())
	b.Run("read", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := readContent(content, "x86_64"); err != nil {
				b.Fatal(err)
			}
		}
	})
	x, err := readContent(content, "x86_64")
	if err != nil {
		b.Fatal(err)
	}
	records := make([]*record, len(x.records))
	for i := range x.records {
		records[i] = &x.records[i]
	}
	signers, err := apksign.ReadSigners([]string{"APK_BENCH_KEY"}, func(string) string { return fakeupstream.NewAPKKey(b, 1).PrivateKey(b) })
	if err != nil {
		b.Fatal(err)
	}
	b.Run("write", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := writeIndex("", records, signers); err != nil {
				b.Fatal(err)
			}
		}
	})
}

// BenchmarkHostilePackage is a package of 256 MB that compresses to a few hundred KB,
// all of it in the control segment: the bound on that cuts it off.
func BenchmarkHostilePackage(b *testing.B) {
	bomb := fakeupstream.APKSegment(b, true, fakeupstream.APKEntry{Name: ".x", Body: make([]byte, 256<<20)})
	b.ReportAllocs()
	for b.Loop() {
		if _, err := readPackage(bytes.NewReader(bomb)); !errors.Is(err, errPackage) {
			b.Fatal(err)
		}
	}
}
