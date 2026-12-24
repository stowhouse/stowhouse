package goproxy

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/mod/sumdb/dirhash"
)

// TestHashZipMatchesDirhash checks hashZip against dirhash.HashZip, the
// function the go command uses, and the recorded zips against the hashes
// sum.golang.org records for them.
func TestHashZipMatchesDirhash(t *testing.T) {
	want := map[string]string{
		tomlEsc + "/@v/v0.1.0.zip":                   "h1:o5kUUOTNGTDgVf5Cmj6EkHCBf1pZ/OUs+wdQruDOSAI=",
		tomlEsc + "/@v/v0.2.0.zip":                   "h1:OthAm9ZSUx4uAmn3WbPwc06nowWrByRwBsYRhbmFjBs=",
		tomlEsc + "/@v/v0.3.1.zip":                   "h1:WXkYYl6Yr3qBf1K79EBnL4mak0OimBfB0XUf9Vl28OQ=",
		"golang.org/x/xerrors/@v/" + pseudo + ".zip": "h1:noIWHXmPHxILtqtCOPIhSt0ABwskkZKjD3bXGnZGpNY=",
	}
	for rel, sum := range want {
		p := filepath.Join("testdata", "upstream", filepath.FromSlash(rel))
		ref, err := dirhash.HashZip(p, dirhash.Hash1)
		if err != nil {
			t.Fatal(err)
		}
		b := readFixture(t, "upstream/"+rel)
		got, err := hashZip(context.Background(), bytes.NewReader(b), int64(len(b)))
		if err != nil {
			t.Fatal(err)
		}
		if got != ref || got != sum {
			t.Errorf("%s: hashZip %s, dirhash %s, sum.golang.org %s", rel, got, ref, sum)
		}
	}
}

func TestHashMod(t *testing.T) {
	b := readFixture(t, "upstream/"+tomlEsc+"/@v/v0.3.1.mod")
	got, err := hashMod(bytes.NewReader(b), int64(len(b)))
	if want := "h1:xHWCNGjB5oqiDr8zfno3MHue2Ht5sIBksp03qcyfWMU="; err != nil || got != want {
		t.Errorf("hashMod = %q, %v; want %s", got, err, want)
	}
}

func TestHashZipErrors(t *testing.T) {
	if _, err := hashZip(context.Background(), strings.NewReader("not a zip"), 9); err == nil {
		t.Error("hashZip accepted a non-zip")
	}
	b := readFixture(t, "upstream/"+tomlEsc+"/@v/v0.1.0.zip")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := hashZip(ctx, bytes.NewReader(b), int64(len(b))); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
}

func TestBudget(t *testing.T) {
	for _, tt := range []struct {
		budget, size int64
		ok           bool
	}{{10, 10, true}, {10, 9, true}, {10, 11, false}, {0, 0, true}, {0, 1, false}} {
		b := &budgetReader{left: tt.budget}
		_, err := io.Copy(io.Discard, b.wrap(io.NopCloser(bytes.NewReader(make([]byte, tt.size)))))
		if (err == nil) != tt.ok || (err != nil && !errors.Is(err, errZipTooLarge)) {
			t.Errorf("budget %d, size %d: err %v, want ok %v", tt.budget, tt.size, err, tt.ok)
		}
	}
	// The budget is shared by every file of one zip.
	b := &budgetReader{left: 10}
	if _, err := io.Copy(io.Discard, b.wrap(io.NopCloser(bytes.NewReader(make([]byte, 6))))); err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, b.wrap(io.NopCloser(bytes.NewReader(make([]byte, 6))))); !errors.Is(err, errZipTooLarge) {
		t.Errorf("second file: %v, want errZipTooLarge", err)
	}
}

// TestHashZipDuplicateNames pins dirhash.HashZip's treatment of a zip
// with two entries of one name, which hashZip must reproduce exactly.
func TestHashZipDuplicateNames(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, body := range []string{"first", "second"} {
		w, err := zw.Create("m@v1.0.0/a.go")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(w, body)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "dup.zip")
	if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	ref, err := dirhash.HashZip(p, dirhash.Hash1)
	if err != nil {
		t.Fatal(err)
	}
	got, err := hashZip(context.Background(), bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil || got != ref {
		t.Errorf("hashZip = %q, %v; dirhash %q", got, err, ref)
	}
}
