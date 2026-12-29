package hex

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// rawTarEntry is a tar entry of body, padded, with a header archive/tar's
// Writer refuses to write. edit changes the header before its checksum.
func rawTarEntry(name string, typeflag byte, magic, body string, edit func(h []byte)) []byte {
	h := make([]byte, 512)
	copy(h, name)
	copy(h[100:], "0000644\x00")
	copy(h[124:], fmt.Sprintf("%011o\x00", len(body)))
	copy(h[136:], "00000000000\x00")
	copy(h[148:], "        ")
	h[156] = typeflag
	copy(h[257:], magic)
	if edit != nil {
		edit(h)
	}
	sum := 0
	for _, c := range h {
		sum += int(c)
	}
	copy(h[148:], fmt.Sprintf("%06o\x00 ", sum))
	h = append(h, body...)
	return append(h, make([]byte, -len(body)&511)...)
}

// paxEntry is a regular file after a PAX extended header of the records,
// which are key, value pairs.
func paxEntry(name, body string, records ...string) []byte {
	const ustar = "ustar\x0000"
	var recs strings.Builder
	for kv := range slices.Chunk(records, 2) {
		rest := " " + strings.Join(kv, "=") + "\n"
		n := len(rest)
		for n != len(rest)+len(fmt.Sprint(n)) {
			n = len(rest) + len(fmt.Sprint(n))
		}
		fmt.Fprintf(&recs, "%d%s", n, rest)
	}
	return append(rawTarEntry("pax", tar.TypeXHeader, ustar, recs.String(), nil), rawTarEntry(name, tar.TypeReg, ustar, body, nil)...)
}

// A few bytes of tar can stand for a sparse file of any size, which would
// be hashed whole for the inner checksum.
func TestTarballRefusesSparseFile(t *testing.T) {
	// Small enough that hashing it, where it is not refused, ends soon.
	const realSize = 1 << 30
	const contents = "contents.tar.gz"
	size := fmt.Sprint(realSize)
	data := strings.Repeat("x", 512)
	for name, tc := range map[string]struct {
		entry []byte
		want  string
	}{
		"PAX 0.0": {paxEntry(contents, data, "GNU.sparse.size", size, "GNU.sparse.numblocks", "1", "GNU.sparse.offset", "0", "GNU.sparse.numbytes", "512"), "sparse file"},
		"PAX 0.1": {paxEntry(contents, data, "GNU.sparse.size", size, "GNU.sparse.numblocks", "1", "GNU.sparse.map", "0,512"), "sparse file"},
		"PAX 1.0": {paxEntry("GNUSparseFile.0/"+contents, "1\n0\n512\n"+strings.Repeat("\x00", 512-8)+data,
			"GNU.sparse.major", "1", "GNU.sparse.minor", "0", "GNU.sparse.name", contents, "GNU.sparse.realsize", size), "sparse file"},
		"old GNU": {rawTarEntry(contents, tar.TypeGNUSparse, "ustar  \x00", data, func(h []byte) {
			copy(h[386:], fmt.Sprintf("%011o\x00%011o\x00", 0, 512))
			copy(h[483:], fmt.Sprintf("%011o\x00", realSize))
		}), "no regular file"},
	} {
		t.Run(name, func(t *testing.T) {
			// The entry is one archive/tar expands, or the test shows nothing.
			tr := tar.NewReader(bytes.NewReader(tc.entry))
			hdr, err := tr.Next()
			if err != nil || hdr.Name != contents || hdr.Size != realSize {
				t.Fatalf("the crafted entry reads as %+v, %v", hdr, err)
			}
			if n, err := io.CopyN(io.Discard, tr, 1<<20); err != nil {
				t.Fatalf("the crafted entry has %d bytes: %v", n, err)
			}

			var b bytes.Buffer
			tw := tar.NewWriter(&b)
			for _, f := range [][2]string{{"VERSION", "3"}, {"metadata.config", fakeupstream.HexMetadata(pkgOf("web", "1.0.0", "MIT"))}} {
				if err := tw.WriteHeader(&tar.Header{Name: f[0], Mode: 0o644, Size: int64(len(f[1])), Typeflag: tar.TypeReg}); err != nil {
					t.Fatal(err)
				}
				if _, err := io.WriteString(tw, f[1]); err != nil {
					t.Fatal(err)
				}
			}
			if err := tw.Flush(); err != nil {
				t.Fatal(err)
			}
			b.Write(tc.entry)
			b.Write(make([]byte, 1024))
			_, err = readTarball(func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(b.Bytes())), nil }, false)
			if !errors.Is(err, errTarball) || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("readTarball = %v, want an errTarball with %q", err, tc.want)
			}
		})
	}
}

// The contents are read in a second pass, which is held to the size of the
// tarball the first one saw.
func TestTarballBoundsContentsOfSecondPass(t *testing.T) {
	small, _, _ := fakeupstream.HexTarball(t, pkgOf("web", "1.0.0", "MIT"))
	var big bytes.Buffer
	tw := tar.NewWriter(&big)
	if err := tw.WriteHeader(&tar.Header{Name: "contents.tar.gz", Mode: 0o644, Size: int64(len(small)) + 1, Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(make([]byte, len(small)+1)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	passes := [][]byte{small, big.Bytes()}
	_, err := readTarball(func() (io.ReadCloser, error) {
		b := passes[0]
		passes = passes[1:]
		return io.NopCloser(bytes.NewReader(b)), nil
	}, false)
	if !errors.Is(err, errTarball) || !strings.Contains(err.Error(), "larger than the tarball") {
		t.Errorf("readTarball = %v, want an errTarball for contents larger than the tarball", err)
	}
}
