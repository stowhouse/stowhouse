package conan

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestReadRecipeOfComments reads the longest recipe of nothing but
// comments in a time that grows with its length alone.
func TestReadRecipeOfComments(t *testing.T) {
	src := "class A:\n  license = \"MIT\"\n" + strings.Repeat("#\n", maxRecipeBytes/2-20)
	done := make(chan []string, 1)
	go func() { done <- readRecipe(src).licences }()
	select {
	case got := <-done:
		if len(got) != 1 || got[0] != "MIT" {
			t.Errorf("licences %q, want MIT", got)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("not read after 20 s")
	}
}

func tarHeader(name string, typeflag byte, physical int, edit ...func(h []byte)) []byte {
	h := make([]byte, 512)
	copy(h, name)
	copy(h[100:], "0000644\x000000000\x000000000\x00")
	copy(h[124:], fmt.Sprintf("%011o\x00%011o\x00", physical, 0))
	h[156] = typeflag
	copy(h[257:], "ustar  \x00")
	for _, f := range edit {
		f(h)
	}
	copy(h[148:], "        ")
	sum := 0
	for _, b := range h {
		sum += int(b)
	}
	copy(h[148:], fmt.Sprintf("%06o\x00 ", sum))
	return h
}

// sparsePAX is a file of size bytes that has none but holes, as a regular
// file with the records of PAX.
func sparsePAX(name string, size uint64) []byte {
	var records string
	for _, kv := range [][2]string{{"GNU.sparse.major", "0"}, {"GNU.sparse.minor", "1"}, {"GNU.sparse.numblocks", "1"},
		{"GNU.sparse.map", fmt.Sprintf("%d,0", size)}, {"GNU.sparse.size", fmt.Sprint(size)}} {
		n := len(kv[0]) + len(kv[1]) + 3
		for len(fmt.Sprint(n))+len(kv[0])+len(kv[1])+3 != n {
			n = len(fmt.Sprint(n)) + len(kv[0]) + len(kv[1]) + 3
		}
		records += fmt.Sprintf("%d %s=%s\n", n, kv[0], kv[1])
	}
	body := make([]byte, 512)
	copy(body, records)
	posix := func(h []byte) { copy(h[257:], "ustar\x0000") }
	return slices.Concat(tarHeader("pax", tar.TypeXHeader, len(records), posix), body, tarHeader(name, tar.TypeReg, 0, posix))
}

// TestSparseEntryRefused refuses an entry that takes no bytes of the
// archive and would be read as an exabyte of zeros.
func TestSparseEntryRefused(t *testing.T) {
	var packed bytes.Buffer
	zw := gzip.NewWriter(&packed)
	if _, err := zw.Write(append(sparsePAX("big", 1<<60), make([]byte, 1024)...)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	b, m := packed.Bytes(), manifest{"big": strings.Repeat("0", 32)}
	done := make(chan error, 1)
	go func() {
		done <- m.checkFile(binaryArchive+".tgz", section(bytes.NewReader(b), int64(len(b))), int64(len(b)))
	}()
	select {
	case err := <-done:
		if !errors.Is(err, errContent) || !strings.Contains(err.Error(), "sparse") {
			t.Errorf("error %v, want one of a sparse entry", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("still reading after 10 s")
	}
}
