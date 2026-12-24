package decompress

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
)

// bigWindow is a zstd frame declaring a 128 MiB window (window
// descriptor 0x88: 2^(10+17)) holding one raw block of "a".
var bigWindow = []byte{0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x88, 0x09, 0x00, 0x00, 'a'}

// zstdFile compresses content as a stream.
func zstdFile(t testing.TB, content []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	w, err := zstd.NewWriter(&b)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(content); err != nil || w.Close() != nil {
		t.Fatal("zstd failed")
	}
	return b.Bytes()
}

func TestZstdReader(t *testing.T) {
	content := []byte(strings.Repeat("Package: hello\n", 1000))
	zr, err := NewZstdReader(bytes.NewReader(zstdFile(t, content)))
	if err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(zr); err != nil || !bytes.Equal(b, content) {
		t.Errorf("decoded %d bytes, %v", len(b), err)
	}
	// The same frame with a 64 MiB window (0x80) decodes.
	maxed := append([]byte(nil), bigWindow...)
	maxed[5] = 0x80
	zr, err = NewZstdReader(bytes.NewReader(maxed))
	if err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(zr); err != nil || string(b) != "a" {
		t.Errorf("64 MiB window: %q, %v", b, err)
	}
	for name, tc := range map[string]struct {
		data []byte
		want error
	}{
		"128 MiB window": {bigWindow, ErrWindow},
		"not zstd":       {[]byte(strings.Repeat("junk", 10)), ErrMalformed},
		"truncated":      {zstdFile(t, content)[:20], ErrMalformed},
	} {
		t.Run(name, func(t *testing.T) {
			zr, err := NewZstdReader(bytes.NewReader(tc.data))
			if err == nil {
				_, err = io.ReadAll(zr)
			}
			if !errors.Is(err, tc.want) {
				t.Errorf("err %v, want %v", err, tc.want)
			}
		})
	}
	gone := errors.New("gone")
	zr, err = NewZstdReader(io.MultiReader(bytes.NewReader(zstdFile(t, content)[:20]), iotestReader{gone}))
	if err == nil {
		_, err = io.ReadAll(zr)
	}
	if !errors.Is(err, gone) || errors.Is(err, ErrMalformed) {
		t.Errorf("a source error: %v", err)
	}
}

// TestZstdBomb checks that a small stream of a large output decodes in
// bounded pieces: the cap on the decompressed size is the caller's, and
// the decoder never needs more than its window to honour it.
func TestZstdBomb(t *testing.T) {
	bomb := zstdFile(t, make([]byte, 64<<20))
	if len(bomb) > 64<<10 {
		t.Fatalf("bomb of %d bytes", len(bomb))
	}
	zr, err := NewZstdReader(bytes.NewReader(bomb))
	if err != nil {
		t.Fatal(err)
	}
	if n, err := io.Copy(io.Discard, io.LimitReader(zr, 1<<20)); n != 1<<20 || err != nil {
		t.Errorf("read %d bytes, %v", n, err)
	}
}

type iotestReader struct{ err error }

func (r iotestReader) Read([]byte) (int, error) { return 0, r.err }
