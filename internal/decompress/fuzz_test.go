package decompress

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"github.com/ulikunitz/xz/lzma"
)

// FuzzCheckXZ checks that the xz index, block header and chunk check over
// arbitrary bytes passes or fails with ErrMalformed or ErrWindow, never
// panicking, and that a file it passes decodes (or fails to) within the
// dictionary cap.
func FuzzCheckXZ(f *testing.F) {
	f.Add(xzFile(f, []byte("<metadata/>"), 0))
	f.Add(xzFile(f, []byte("<metadata/>"), 40))
	f.Add([]byte("\xfd7zXZ\x00\x00\x04\xe6\xd6\xb4F\x00\x00\x00\x00\x1c\xdfD!\x1f\xb6\xf3}\x01\x00\x00\x00\x00\x04YZ"))
	f.Fuzz(func(t *testing.T, data []byte) {
		err := CheckXZ(opener(data))
		if err != nil {
			if !errors.Is(err, ErrMalformed) && !errors.Is(err, ErrWindow) {
				t.Fatalf("error %v wraps neither ErrMalformed nor ErrWindow", err)
			}
			return
		}
		zr, err := NewXZReader(bytes.NewReader(data))
		if err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(zr, 4<<20))
	})
}

// FuzzZstd checks that decoding arbitrary bytes as zstd ends in content,
// ErrMalformed or ErrWindow, never a panic.
func FuzzZstd(f *testing.F) {
	f.Add(zstdFile(f, []byte("Package: hello\n")))
	f.Add(bigWindow)
	f.Add([]byte("\x28\xb5\x2f\xfd"))
	f.Fuzz(func(t *testing.T, data []byte) {
		zr, err := NewZstdReader(bytes.NewReader(data))
		if err == nil {
			_, err = io.Copy(io.Discard, io.LimitReader(zr, 4<<20))
		}
		if err != nil && !errors.Is(err, ErrMalformed) && !errors.Is(err, ErrWindow) {
			t.Fatalf("error %v wraps neither ErrMalformed nor ErrWindow", err)
		}
	})
}

// FuzzXZDictionary checks that checkBlockHeader and the xz decoder agree on
// the dictionary an LZMA2 properties byte declares: a byte the decoder
// refuses is refused, a dictionary over MaxWindow is ErrWindow, and any
// other is accepted at the size the decoder allocates, which is the size
// the memory budget is sized from.
func FuzzXZDictionary(f *testing.F) {
	for _, p := range []byte{0, 1, 2, 27, 28, 29, 38, 39, 40, 41, 0x3f, 0x40, 0xc0, 0xff} {
		f.Add(p)
	}
	f.Fuzz(func(t *testing.T, props byte) {
		// A one-filter block header of 12 bytes: size, flags, LZMA2 id and
		// its one property byte, padding; the CRC32 is the decoder's to check.
		hdr := []byte{2, 0, 0x21, 1, props, 0, 0, 0, 0, 0, 0, 0}
		_, dict, err := checkBlockHeader(bytes.NewReader(hdr))
		want, decErr := lzma.DecodeDictCap(props)
		switch {
		case decErr != nil:
			if err == nil {
				t.Fatalf("props %#x: header accepted with dictionary %d, decoder refuses the byte", props, dict)
			}
		case want > MaxWindow:
			if !errors.Is(err, ErrWindow) {
				t.Fatalf("props %#x: decoder allocates %d bytes, header check: %v", props, want, err)
			}
		case err != nil:
			t.Fatalf("props %#x: header refused (%v), decoder allocates %d bytes", props, err, want)
		case dict != want:
			t.Fatalf("props %#x: header check says dictionary %d, decoder allocates %d", props, dict, want)
		}
	})
}
