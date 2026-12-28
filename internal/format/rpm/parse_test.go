package rpm

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/decompress"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/policy"
)

const (
	hashA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	hashB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

// sampleRepomd lists primary (gzip), a sha1-only updateinfo and a
// primary_db.
const sampleRepomd = `<?xml version="1.0" encoding="UTF-8"?>
<repomd xmlns="http://linux.duke.edu/metadata/repo">
  <revision>1700000001</revision>
  <data type="primary">
    <checksum type="sha256">` + hashA + `</checksum>
    <open-checksum type="sha256">` + hashB + `</open-checksum>
    <location href="repodata/a-primary.xml.gz"/>
    <timestamp>1700000001</timestamp>
    <size>10</size>
    <open-size>20</open-size>
  </data>
  <data type="updateinfo">
    <checksum type="sha">da39a3ee5e6b4b0d3255bfef95601890afd80709</checksum>
    <location href="repodata/u-updateinfo.xml.gz"/>
    <timestamp>1700000005.5</timestamp>
  </data>
  <data type="primary_db">
    <checksum type="sha256">` + hashB + `</checksum>
    <location xml:base="https://elsewhere.example/" href="repodata/b-primary.sqlite.bz2"/>
  </data>
</repomd>
`

func TestParseRepomd(t *testing.T) {
	m, err := parseRepomd([]byte(sampleRepomd))
	if err != nil {
		t.Fatal(err)
	}
	if len(m.data) != 3 || m.newest != 1700000005 {
		t.Fatalf("parsed %+v", m)
	}
	p, err := m.primary()
	if err != nil || p.href != "repodata/a-primary.xml.gz" || p.digest.Hex() != hashA || p.openDigest.Hex() != hashB || p.size != 10 || p.openSize != 20 {
		t.Errorf("primary = %+v, %v", p, err)
	}
	if u, ok := m.lookup("repodata/u-updateinfo.xml.gz"); !ok || !u.digest.IsZero() || u.size != -1 {
		t.Errorf("updateinfo = %+v %v", u, ok)
	}
	if _, ok := m.lookup("repodata/b-primary.sqlite.bz2"); ok {
		t.Error("an entry with xml:base is served")
	}
	f := &filtered{digest: blob.Sum([]byte("x")), size: 5, openSize: 7}
	out := string(m.rewrite([]byte(sampleRepomd), f))
	if strings.Contains(out, "primary_db") || strings.Contains(out, hashA) || !strings.Contains(out, f.href()) || !strings.Contains(out, "updateinfo") {
		t.Errorf("rewrite:\n%s", out)
	}
	m2, err := parseRepomd([]byte(out))
	if err != nil {
		t.Fatalf("rewritten repomd.xml does not parse: %v", err)
	}
	if p, _ := m2.primary(); p.digest != f.digest || p.size != 5 || p.openSize != 7 || p.timestamp != 1700000001 {
		t.Errorf("rewritten primary = %+v", p)
	}

	for name, doc := range map[string]string{
		"not xml":     "{}",
		"wrong root":  "<metadata/>",
		"truncated":   "<repomd><data type=\"primary\">",
		"two primary": "<repomd><data type=\"primary\"/><data type=\"primary\"/></repomd>",
		"conflict": `<repomd><data type="a"><checksum type="sha256">` + hashA + `</checksum><location href="x"/></data>` +
			`<data type="b"><checksum type="sha256">` + hashB + `</checksum><location href="x"/></data></repomd>`,
	} {
		if _, err := parseRepomd([]byte(doc)); !errors.Is(err, errMalformed) {
			t.Errorf("%s: %v, want errMalformed", name, err)
		}
	}
	m, _ = parseRepomd([]byte("<repomd/>"))
	if _, err := m.primary(); !errors.Is(err, errMalformed) {
		t.Errorf("no primary: %v", err)
	}
	m, _ = parseRepomd([]byte(`<repomd><data type="primary"><location href="p.xml"/></data></repomd>`))
	if _, err := m.primary(); !errors.Is(err, errUnsupported) {
		t.Errorf("primary without sha256: %v", err)
	}
}

func pkg(name, epoch, ver, arch, sum, href string) string {
	const rel = "1"
	return `<package type="rpm"><name>` + name + `</name><arch>` + arch + `</arch><version epoch="` + epoch + `" ver="` + ver + `" rel="` + rel + `"/>` +
		`<checksum type="sha256" pkgid="YES">` + sum + `</checksum><time file="1700000000" build="1"/><size package="3"/>` +
		`<location href="` + href + `"/><format><rpm:license>MIT</rpm:license></format></package>` + "\n"
}

func primaryDoc(pkgs ...string) string {
	return `<?xml version="1.0" encoding="UTF-8"?>` + "\n" +
		`<metadata xmlns="http://linux.duke.edu/metadata/common" xmlns:rpm="http://linux.duke.edu/metadata/rpm" packages="` + "99" + `">` + "\n" +
		strings.Join(pkgs, "") + "</metadata>\n"
}

func TestParsePrimary(t *testing.T) {
	doc := primaryDoc(
		pkg("hello", "0", "1.0", "x86_64", hashA, "Packages/h/hello-1.0-1.x86_64.rpm"),
		pkg("ssl", "2", "3.0", "x86_64", hashA, "Packages/s/ssl-3.0-1.x86_64.rpm"),
		pkg("nosum", "0", "1", "noarch", "xyz", "Packages/n/nosum.rpm"),
		pkg("badepoch", "x", "1", "noarch", hashA, "Packages/b/b.rpm"),
		pkg("srpm", "0", "1", "src", hashA, "Packages/s/s.src.tar"),
		pkg("dup", "0", "1", "noarch", hashA, "Packages/d/dup.rpm"),
		pkg("dup", "0", "1", "noarch", hashB, "Packages/d/dup.rpm"),
		pkg("same", "0", "1", "noarch", hashA, "Packages/s/same.rpm"),
		pkg("same", "0", "1", "noarch", hashA, "Packages/s/same.rpm"),
		pkg("padded", "01", "1", "noarch", hashA, "Packages/p/padded.rpm"),
		pkg("dash", "0", "1-2", "noarch", hashA, "Packages/d/dash.rpm"),
		pkg("twice", "0", "1", "noarch", hashA, "Packages/t/twice-a.rpm"),
		pkg("twice", "0", "1", "noarch", hashB, "Packages/t/twice-b.rpm"),
		`<package type="rpm"><name>based</name><arch>noarch</arch><version ver="1" rel="1"/><checksum type="sha256">`+hashA+
			`</checksum><size package="1"/><location xml:base="http://x/" href="Packages/b/based.rpm"/></package>`,
	)
	idx, err := parsePrimary(strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	if p := idx.entries[idx.byHref["Packages/p/padded.rpm"]]; p.version() != "1:1-1.noarch" {
		t.Errorf("epoch 01 gives version %s", p.version())
	}
	for _, p := range []string{"Packages/d/dash.rpm", "Packages/t/twice-a.rpm", "Packages/t/twice-b.rpm"} {
		if _, ok := idx.byHref[p]; ok {
			t.Errorf("%s is servable", p)
		}
	}
	if len(idx.entries) != 14 {
		t.Fatalf("%d entries", len(idx.entries))
	}
	h := idx.entries[idx.byHref["Packages/h/hello-1.0-1.x86_64.rpm"]]
	if h.coords().String() != "rpm:hello@1.0-1.x86_64" || h.size != 3 || h.license != "MIT" || h.published.Unix() != 1700000000 {
		t.Errorf("hello = %+v %s", h, h.coords())
	}
	if s := idx.entries[idx.byHref["Packages/s/ssl-3.0-1.x86_64.rpm"]]; s.version() != "2:3.0-1.x86_64" {
		t.Errorf("epoch version = %s", s.version())
	}
	for _, p := range []string{"Packages/n/nosum.rpm", "Packages/b/b.rpm", "Packages/s/s.src.tar", "Packages/b/based.rpm"} {
		if _, ok := idx.byHref[p]; ok {
			t.Errorf("%s is servable", p)
		}
	}
	if idx.byHref["Packages/d/dup.rpm"] != -1 || idx.byHref["Packages/s/same.rpm"] < 0 {
		t.Errorf("duplicates: %v", idx.byHref)
	}

	var out bytes.Buffer
	n, err := walkPrimary(strings.NewReader(doc), &out, func(i int) bool { return i != 0 }, 1, nil)
	if err != nil || n != 14 {
		t.Fatalf("walk: %d %v", n, err)
	}
	if !strings.Contains(out.String(), `packages="1"`) || strings.Count(out.String(), "<package ") != 1 || !strings.HasSuffix(out.String(), "</metadata>\n") {
		t.Errorf("filtered:\n%s", out.String())
	}
	var copied bytes.Buffer
	if _, err := walkPrimary(strings.NewReader(doc), &copied, nil, 99, nil); err != nil || copied.String() != doc {
		t.Errorf("a walk dropping nothing changed the document: %v\n%s", err, copied.String())
	}

	old := maxPackageBytes
	maxPackageBytes = 1 << 20
	t.Cleanup(func() { maxPackageBytes = old })
	for name, d := range map[string]string{
		"empty":      "",
		"no root":    `<?xml version="1.0"?>`,
		"wrong root": "<repomd/>",
		"two roots":  "<metadata/><metadata/>",
		"stray":      "<metadata><other/></metadata>",
		"truncated":  "<metadata><package>",
		"big":        "<metadata><package><description>" + strings.Repeat("x", maxPackageBytes+1) + "</description></package></metadata>",
	} {
		_, err := walkPrimary(strings.NewReader(d), io.Discard, nil, 0, nil)
		if !errors.Is(err, errMalformed) {
			t.Errorf("%s: %v, want errMalformed", name, err)
		}
	}
	big := "<metadata><package><description>" + strings.Repeat("x", maxPackageBytes+1) + "</description></package></metadata>"
	if _, err := parsePrimary(strings.NewReader(big)); !errors.Is(err, errMalformed) {
		t.Errorf("index walk of an oversized package: %v", err)
	}
	if _, err := walkPrimary(strings.NewReader(doc), failWriter{}, nil, 0, nil); err == nil {
		t.Error("a failing writer did not fail the walk")
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func TestCheckedReader(t *testing.T) {
	content := []byte("<metadata/>")
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	if _, err := zw.Write(content); err != nil || zw.Close() != nil {
		t.Fatal("gzip failed")
	}
	good := dataRef{href: "p.xml.gz", openSize: int64(len(content)), openDigest: blob.Sum(content)}
	for name, tc := range map[string]struct {
		ref  dataRef
		want error
	}{
		"good":        {good, nil},
		"unlisted":    {dataRef{href: "p.xml.gz", openSize: -1}, nil},
		"short":       {dataRef{href: "p.xml.gz", openSize: 100}, errMalformed},
		"long":        {dataRef{href: "p.xml.gz", openSize: 3}, errMalformed},
		"wrong sum":   {dataRef{href: "p.xml.gz", openSize: int64(len(content)), openDigest: blob.Sum(nil)}, errMalformed},
		"unknown ext": {dataRef{href: "p.xml.lz4"}, errUnsupported},
	} {
		t.Run(name, func(t *testing.T) {
			dr, err := decompressor(tc.ref.href, bytes.NewReader(gz.Bytes()))
			if err == nil {
				_, err = io.ReadAll(newCheckedReader(dr, tc.ref))
			}
			if !errors.Is(err, tc.want) && (tc.want != nil || err != nil) {
				t.Errorf("err %v, want %v", err, tc.want)
			}
		})
	}
	for _, href := range []string{"p.xml.gz", "p.xml.xz", "p.xml.zst"} {
		dr, err := decompressor(href, strings.NewReader("junk"))
		if err == nil {
			_, err = io.ReadAll(newCheckedReader(dr, dataRef{href: href, openSize: -1}))
		}
		if !errors.Is(err, errMalformed) {
			t.Errorf("%s of junk: %v", href, err)
		}
	}
	// A zstd frame declaring a 128 MiB window, one raw block of "a".
	big := []byte{0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x88, 0x09, 0x00, 0x00, 'a'}
	dr, err := decompressor("p.xml.zst", bytes.NewReader(big))
	if err == nil {
		_, err = io.ReadAll(newCheckedReader(dr, dataRef{href: "p.xml.zst", openSize: -1}))
	}
	if !errors.Is(err, errUnsupported) || !strings.Contains(err.Error(), "zstd window larger than 64 MiB") {
		t.Errorf("a 128 MiB zstd window: %v", err)
	}
	if dr, err := decompressor("p.xml.bz2", strings.NewReader("junk")); err != nil {
		t.Error(err)
	} else if _, err := io.ReadAll(dr); err == nil {
		t.Error("bzip2 of junk read")
	}
}

func TestDecompressErr(t *testing.T) {
	if err := decompressErr("p", nil); err != nil {
		t.Errorf("nil: %v", err)
	}
	other := errors.New("other")
	if err := decompressErr("p", other); !errors.Is(err, other) || errors.Is(err, errMalformed) {
		t.Errorf("other: %v", err)
	}
	if err := decompressErr("p", decompress.ErrWindow); !errors.Is(err, errUnsupported) {
		t.Errorf("window: %v", err)
	}
	if err := decompressErr("p", decompress.ErrMalformed); !errors.Is(err, errMalformed) {
		t.Errorf("malformed: %v", err)
	}
}

func TestReplayGuard(t *testing.T) {
	var g replayGuard
	now := time.Unix(1000, 0)
	future := now.Add(maxClockSkew).Unix() + 1
	for _, step := range []struct {
		ts   int64
		want error
	}{{0, nil}, {10, nil}, {10, nil}, {9, errUnverified}, {0, nil}, {future, errFuture}, {11, nil}} {
		if err := g.observe(step.ts, now); !errors.Is(err, step.want) || (step.want == nil) != (err == nil) {
			t.Errorf("observe(%d) = %v, want %v", step.ts, err, step.want)
		}
	}
}

func TestLRU(t *testing.T) {
	c := lru[int]{max: 2}
	ctx := context.Background()
	for i, k := range []string{"a", "b", "a", "c"} {
		v, err := c.get(ctx, k, func() (int, error) { return i, nil })
		if err != nil || (k == "a" && v != 0) {
			t.Errorf("get %s = %d %v", k, v, err)
		}
	}
	if _, ok := c.find(func(v int) bool { return v == 1 }); ok {
		t.Error("b was not evicted")
	}
	if _, err := c.get(ctx, "d", func() (int, error) { return 0, errors.New("x") }); err == nil {
		t.Error("failed load succeeded")
	}
	if _, ok := c.find(func(int) bool { return true }); !ok {
		t.Error("nothing cached")
	}
	block := make(chan struct{})
	go func() { _, _ = c.get(ctx, "slow", func() (int, error) { <-block; return 0, nil }) }()
	time.Sleep(10 * time.Millisecond)
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := c.get(cctx, "slow", nil); !errors.Is(err, context.Canceled) {
		t.Errorf("waiting on a load with a cancelled context: %v", err)
	}
	close(block)
}

func TestHelpers(t *testing.T) {
	for p, want := range map[string]bool{
		"repodata/repomd.xml": true, "Packages/g/gcc-c++-14.1-1.fc40.x86_64.rpm": true, "a/b^c~d": true,
		"": false, "/abs": false, "a//b": false, "../x": false, "a/.hidden": false, "a b": false, strings.Repeat("a", maxPathBytes+1): false,
	} {
		if validRelPath(p) != want {
			t.Errorf("validRelPath(%q) != %v", p, want)
		}
	}
	for p, want := range map[string]string{"a.gz": "application/gzip", "a.xz": "application/x-xz", "a.bz2": "application/x-bzip2",
		"a.zst": "application/zstd", "a.xml": "application/xml", "a.sqlite": "application/octet-stream"} {
		if got := contentType(p); got != want {
			t.Errorf("contentType(%s) = %s", p, got)
		}
	}
	if format.RefusalText(policy.Result{Verdict: policy.Deny, Reason: "r"}) != "deny: r" {
		t.Error("refusalText without a rule")
	}
	if format.ETagMatches("", `"a"`) || !format.ETagMatches(`W/"a", "b"`, `"a"`) || !format.ETagMatches("*", `"a"`) {
		t.Error("etagMatches")
	}
	if (entry{name: "a@b", ver: "1", rel: "1", arch: "x", href: "a.rpm", digest: blob.Sum(nil)}).valid() {
		t.Error("a name with '@' is valid")
	}
}
