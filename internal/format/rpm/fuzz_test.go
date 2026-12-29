package rpm

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/decompress"
)

// FuzzParseRepomd checks that repomd.xml either parses into entries whose
// served ones have safe local paths, and rewrites into a document that
// parses again with the filtered primary, or fails with errMalformed.
func FuzzParseRepomd(f *testing.F) {
	f.Add([]byte(sampleRepomd))
	f.Add([]byte(`<repomd><data type="primary"><location href="../x"/></data></repomd>`))
	f.Add([]byte(`<repomd><revision>1</revision><data type="primary_zck"/></repomd>`))
	f.Fuzz(func(t *testing.T, doc []byte) {
		m, err := parseRepomd(doc)
		if err != nil {
			if !errors.Is(err, errMalformed) {
				t.Fatalf("error %v does not wrap errMalformed", err)
			}
			return
		}
		for _, d := range m.data {
			if d.usable && !validRelPath(d.href) {
				t.Fatalf("unsafe entry %+v", d)
			}
			if d.start > d.end || d.end > int64(len(doc)) {
				t.Fatalf("entry offsets %d..%d outside the document", d.start, d.end)
			}
		}
		if _, err := m.primary(); err != nil {
			return
		}
		fl := &filtered{digest: blob.Sum(doc), size: 1, openSize: 2}
		m2, err := parseRepomd(m.rewrite(doc, fl))
		if err != nil {
			t.Fatalf("rewritten repomd.xml does not parse: %v", err)
		}
		if p, err := m2.primary(); err != nil || p.digest != fl.digest {
			t.Fatalf("rewritten primary = %+v, %v", p, err)
		}
	})
}

// FuzzWalkPrimary checks that primary metadata either walks into entries
// whose servable ones are valid, with the copy dropping nothing equal to
// the input and the copy dropping everything walking again to no
// packages, or fails with errMalformed.
func FuzzWalkPrimary(f *testing.F) {
	f.Add([]byte(primaryDoc(pkg("hello", "0", "1.0", "x86_64", hashA, "Packages/h/hello.rpm"))))
	f.Add([]byte(primaryDoc(pkg("a", "1", "1", "noarch", hashA, "a.rpm"), pkg("a", "1", "1", "noarch", hashB, "a.rpm"))))
	f.Add([]byte("<metadata packages='3'><package><format><rpm:license>x</rpm:license></format></package></metadata>"))
	f.Fuzz(func(t *testing.T, doc []byte) {
		idx, err := parsePrimary(bytes.NewReader(doc))
		if err != nil {
			if !errors.Is(err, errMalformed) {
				t.Fatalf("error %v does not wrap errMalformed", err)
			}
			return
		}
		for href, i := range idx.byHref {
			if i >= 0 && (!idx.entries[i].valid() || idx.entries[i].href != href) {
				t.Fatalf("servable entry %q invalid: %+v", href, idx.entries[i])
			}
		}
		var same bytes.Buffer
		if _, err := walkPrimary(bytes.NewReader(doc), &same, nil, len(idx.entries), nil); err != nil {
			t.Fatalf("copy walk failed after the index walk passed: %v", err)
		}
		if !bytes.Equal(packagesAttr.ReplaceAll(same.Bytes(), []byte("$1")), packagesAttr.ReplaceAll(doc, []byte("$1"))) {
			t.Fatalf("a copy dropping nothing changed the document")
		}
		var none bytes.Buffer
		if _, err := walkPrimary(bytes.NewReader(doc), &none, func(int) bool { return true }, 0, nil); err != nil {
			t.Fatal(err)
		}
		again, err := parsePrimary(&none)
		if err != nil || len(again.entries) != 0 {
			t.Fatalf("a copy dropping everything walks to %v entries, %v", again, err)
		}
	})
}

// FuzzDecompress checks that the decompressing, size- and digest-checking
// reader over arbitrary bytes ends in content, errMalformed,
// errUnsupported or a decompressor error, never a panic, and never yields
// more than the listed size. xz is decoded, as openPrimary does, only
// once decompress.CheckXZ has passed it.
func FuzzDecompress(f *testing.F) {
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	if _, err := zw.Write([]byte("<metadata/>")); err != nil || zw.Close() != nil {
		f.Fatal("gzip failed")
	}
	f.Add(gz.Bytes(), uint8(0), int64(11))
	f.Add([]byte("BZh91AY&SY"), uint8(1), int64(-1))
	f.Add([]byte("<metadata/>"), uint8(2), int64(3))
	f.Add([]byte("\xfd7zXZ\x00\x00\x04\xe6\xd6\xb4F\x00\x00\x00\x00\x1c\xdfD!\x1f\xb6\xf3}\x01\x00\x00\x00\x00\x04YZ"), uint8(3), int64(0))
	f.Add([]byte("\x28\xb5\x2f\xfd\x00\x88\x09\x00\x00a"), uint8(4), int64(1))
	f.Fuzz(func(t *testing.T, data []byte, kind uint8, openSize int64) {
		href := []string{"p.xml.gz", "p.xml.bz2", "p.xml", "p.xml.xz", "p.xml.zst"}[int(kind)%5]
		if href == "p.xml.xz" && decompress.CheckXZ(func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil }) != nil {
			return
		}
		if openSize > 1<<20 {
			openSize = 1 << 20
		}
		ref := dataRef{href: href, openSize: max(openSize, -1)}
		dr, err := decompressor(href, bytes.NewReader(data))
		if err != nil {
			if !errors.Is(err, errMalformed) && !errors.Is(err, errUnsupported) {
				t.Fatalf("decompressor error %v wraps neither errMalformed nor errUnsupported", err)
			}
			return
		}
		if c, ok := dr.(io.Closer); ok {
			defer c.Close() // The reads below may stop before the end.
		}
		n, err := io.Copy(io.Discard, io.LimitReader(newCheckedReader(dr, ref), 2<<20))
		if ref.openSize >= 0 && n > ref.openSize {
			t.Fatalf("read %d bytes past the listed %d", n, ref.openSize)
		}
		if err == nil && ref.openSize >= 0 && n != ref.openSize {
			t.Fatalf("read %d bytes without error, listed %d", n, ref.openSize)
		}
	})
}

// FuzzParsePrestodelta checks that prestodelta parsing never panics and
// keeps only deltas it could serve: a safe relative .drpm location, a
// size and a checksum.
func FuzzParsePrestodelta(f *testing.F) {
	f.Add([]byte(`<prestodelta><newpackage name="a" epoch="0" version="2" release="1" arch="x86_64"><delta oldepoch="0" oldversion="1" oldrelease="1">` +
		`<filename>drpms/a.drpm</filename><size>10</size><checksum type="sha256">` + strings.Repeat("ab", 32) + `</checksum></delta></newpackage></prestodelta>`))
	f.Add([]byte(`<prestodelta><newpackage name="a"><delta><filename>../a.drpm</filename><checksum type="sha">` + strings.Repeat("ab", 20) + `</checksum></delta></newpackage></prestodelta>`))
	f.Fuzz(func(t *testing.T, doc []byte) {
		for _, allowSHA1 := range []bool{false, true} {
			idx, err := parsePrestodelta(bytes.NewReader(doc), allowSHA1)
			if err != nil {
				continue
			}
			for href, d := range idx.byHref {
				if href != d.href || !validRelPath(href) || !strings.HasSuffix(href, ".drpm") || d.size < 0 ||
					d.digest.IsZero() && (d.sha1 == "" || !allowSHA1) || !d.digest.IsZero() && d.sha1 != "" {
					t.Fatalf("unservable delta kept: %+v", d)
				}
			}
		}
	})
}
