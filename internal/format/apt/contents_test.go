package apt

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
)

type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// writeZerosTar writes a tar of ./big, size zero bytes, and an empty
// ./after to w.
func writeZerosTar(t *testing.T, w io.Writer, size int64) {
	t.Helper()
	tw := tar.NewWriter(w)
	if err := tw.WriteHeader(&tar.Header{Name: "./big", Mode: 0o644, Size: size, Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.CopyN(tw, zeros{}, size); err != nil {
		t.Fatal(err)
	}
	if err := tw.WriteHeader(&tar.Header{Name: "./after", Mode: 0o644, Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
}

// A data archive over the bound is refused without reading past the bound,
// wherever in the tar the bound falls.
func TestListDebFilesStopsAtDataTarBound(t *testing.T) {
	old := maxDataTar
	t.Cleanup(func() { maxDataTar = old })
	maxDataTar = 1 << 20
	const block = 512

	// list returns what listDebFiles does with a .deb of the data archive,
	// and how much of that member it read.
	list := func(name string, data []byte) ([]string, int64, error) {
		deb := arArchive(arMember{"debian-binary", []byte("2.0\n")}, arMember{"control.tar.gz", gz(t, tarOf(t, "./control", testControl))}, arMember{name, data})
		c := &countingReader{r: bytes.NewReader(deb)}
		files, err := listDebFiles(func() (io.ReadCloser, error) { return io.NopCloser(c), nil })
		return files, c.n - int64(len(deb)-len(data)-len(data)%2), err
	}
	refused := func(what string, files []string, err error) {
		t.Helper()
		if !errors.Is(err, errContents) || !strings.Contains(err.Error(), "larger than") {
			t.Errorf("%s: listDebFiles = %q, %v, want a \"larger than\" error", what, files, err)
		}
	}

	for what, size := range map[string]int64{
		"the bound in a file": 4 * maxDataTar,
		// archive/tar takes an end inside a file's padding for the end of
		// the archive.
		"the bound at a file's padding": maxDataTar - block + 1,
	} {
		var b bytes.Buffer
		writeZerosTar(t, &b, size)
		files, read, err := list("data.tar", b.Bytes())
		refused(what, files, err)
		if read > maxDataTar+1 {
			t.Errorf("%s: read %d bytes of the data archive, want at most %d", what, read, maxDataTar+1)
		}
	}

	var bomb bytes.Buffer
	zw := gzip.NewWriter(&bomb)
	writeZerosTar(t, zw, 16*maxDataTar)
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	files, read, err := list("data.tar.gz", bomb.Bytes())
	refused("gzip", files, err)
	// The zeros compress evenly, and gzip reads a little ahead.
	if read > int64(bomb.Len())/2 {
		t.Errorf("gzip: read %d of %d compressed bytes for a sixteenth of the archive", read, bomb.Len())
	}

	// Two headers and the two blocks that end a tar.
	var full bytes.Buffer
	writeZerosTar(t, &full, maxDataTar-4*block)
	if files, _, err := list("data.tar", full.Bytes()); err != nil || int64(full.Len()) != maxDataTar || !slices.Equal(files, []string{"big", "after"}) {
		t.Errorf("an archive of %d bytes, the bound: listDebFiles = %q, %v", full.Len(), files, err)
	}
}
