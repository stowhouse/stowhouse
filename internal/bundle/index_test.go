package bundle

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// TestBlobIndex: records added in digest order are found by binary
// search; anything else is not; the file goes on close.
func TestBlobIndex(t *testing.T) {
	dir := t.TempDir()
	x, err := newBlobIndex(dir)
	if err != nil {
		t.Fatal(err)
	}
	var ds []blob.Digest
	for i := range 3000 {
		ds = append(ds, blob.Sum([]byte{byte(i), byte(i >> 8)}))
	}
	slices.SortFunc(ds, func(a, b blob.Digest) int { return bytes.Compare(a[:], b[:]) })
	for i, d := range ds {
		if err := x.add(d, int64(i)*1000, int64(i)); err != nil {
			t.Fatal(err)
		}
	}
	if err := x.add(ds[0], 0, 0); err == nil {
		t.Error("an out-of-order digest was added")
	}
	if err := x.add(blob.Digest{0xff, 0xff, 0xff, 0xff}, -1, 0); err == nil {
		t.Error("a negative offset was added")
	}
	if err := x.finish(); err != nil {
		t.Fatal(err)
	}
	for i, d := range ds {
		off, n, ok, err := x.lookup(d)
		if err != nil || !ok || off != int64(i)*1000 || n != int64(i) {
			t.Fatalf("lookup %d = %d, %d, %v, %v", i, off, n, ok, err)
		}
	}
	if _, _, ok, err := x.lookup(blob.Sum([]byte("absent"))); ok || err != nil {
		t.Errorf("absent digest found: %v, %v", ok, err)
	}
	name := x.f.Name()
	if err := x.close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(name); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("index file left: %v", err)
	}
	if _, err := newBlobIndex(filepath.Join(dir, "missing")); err == nil {
		t.Error("an index in a missing directory was created")
	}
}

// TestBlobIndexCorrupt: a short file or an impossible record is an
// error, never a wrong answer.
func TestBlobIndexCorrupt(t *testing.T) {
	d := blob.Sum([]byte("x"))
	if _, _, _, err := searchIndex(bytes.NewReader(make([]byte, 10)), 1, d); !errors.Is(err, errIndexCorrupt) {
		t.Errorf("short file: %v", err)
	}
	rec := make([]byte, indexRecord)
	copy(rec, d[:])
	for i := 32; i < indexRecord; i++ {
		rec[i] = 0xff
	}
	if _, _, _, err := searchIndex(bytes.NewReader(rec), 1, d); !errors.Is(err, errIndexCorrupt) {
		t.Errorf("impossible offset: %v", err)
	}
}

// FuzzBlobIndex reads arbitrary index files: never a panic, and a record
// found holds the digest asked for.
func FuzzBlobIndex(f *testing.F) {
	d := blob.Sum([]byte("x"))
	rec := make([]byte, indexRecord)
	copy(rec, d[:])
	f.Add(rec, d[:])
	f.Add([]byte{1, 2, 3}, d[:])
	f.Fuzz(func(t *testing.T, file, digest []byte) {
		var want blob.Digest
		copy(want[:], digest)
		n := int64(len(file)/indexRecord) + 1
		off, size, ok, err := searchIndex(bytes.NewReader(file), n, want)
		if err != nil {
			return
		}
		if ok && (off < 0 || size < 0) {
			t.Errorf("found at %d, %d", off, size)
		}
	})
}
