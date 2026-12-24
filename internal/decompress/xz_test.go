package decompress

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/ulikunitz/xz"
)

// xzFile compresses content with the given LZMA2 dictionary property
// byte patched into its block header (40 is 4 GiB), skipping the
// header CRC, which CheckXZ leaves to the decoder.
func xzFile(t testing.TB, content []byte, dictProp byte) []byte {
	t.Helper()
	var b bytes.Buffer
	w, err := xz.NewWriter(&b)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(content); err != nil || w.Close() != nil {
		t.Fatal("xz failed")
	}
	out := b.Bytes()
	if dictProp != 0 {
		i := bytes.Index(out[12:], []byte{0x21, 0x01})
		if i < 0 {
			t.Fatal("no LZMA2 filter flags")
		}
		out[12+i+2] = dictProp
	}
	return out
}

func opener(b []byte) func() (io.ReadCloser, error) {
	return func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(b)), nil }
}

// misindexed returns good, a one-block xz file, with its index's unpadded
// size of the block off by one, its padded size unchanged.
func misindexed(t *testing.T, good []byte) []byte {
	t.Helper()
	bad := append([]byte(nil), good...)
	indexSize := (int(binary.LittleEndian.Uint32(bad[len(bad)-8:])) + 1) * 4
	rec := bad[len(bad)-12-indexSize+2:]
	u, n := binary.Uvarint(rec)
	v := u + 1
	if u%4 == 0 {
		v = u - 1
	}
	if m := binary.PutUvarint(rec, v); m != n {
		t.Fatal("varint length changed")
	}
	return bad
}

func TestCheckXZ(t *testing.T) {
	content := []byte(strings.Repeat("<metadata/>", 1000))
	good := xzFile(t, content, 0)
	if err := CheckXZ(opener(good)); err != nil {
		t.Fatalf("a createrepo-like xz file: %v", err)
	}
	zr, err := NewXZReader(bytes.NewReader(good))
	if err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(zr); err != nil || !bytes.Equal(b, content) {
		t.Errorf("decoded %d bytes, %v", len(b), err)
	}
	if _, err := NewXZReader(strings.NewReader("junk")); !errors.Is(err, ErrMalformed) {
		t.Errorf("NewXZReader of junk: %v", err)
	}
	for name, tc := range map[string]struct {
		data []byte
		want error
	}{
		"4 GiB dictionary":   {xzFile(t, []byte("x"), 40), ErrWindow},
		"128 MiB dictionary": {xzFile(t, []byte("x"), 32), ErrWindow},
		"bad property":       {xzFile(t, []byte("x"), 41), ErrMalformed},
		"misindexed":         {misindexed(t, good), ErrMalformed},
		"concatenated":       {append(append([]byte{}, good...), good...)[:len(good)+12], ErrMalformed},
		"padded":             {append(append([]byte{}, good...), 0, 0, 0, 0), ErrMalformed},
		"truncated block":    {append(append([]byte{}, good[:14]...), good[len(good)-36:]...), ErrMalformed},
		"not xz":             {[]byte(strings.Repeat("junk", 10)), ErrMalformed},
		"empty":              {nil, ErrMalformed},
	} {
		t.Run(name, func(t *testing.T) {
			if err := CheckXZ(opener(tc.data)); !errors.Is(err, tc.want) {
				t.Errorf("err %v, want %v", err, tc.want)
			}
		})
	}
	if err := CheckXZ(func() (io.ReadCloser, error) { return nil, errors.New("gone") }); err == nil {
		t.Error("an open failure passed")
	}
	opens := 0
	second := func() (io.ReadCloser, error) {
		if opens++; opens > 1 {
			return nil, errors.New("gone")
		}
		return opener(good)()
	}
	if err := CheckXZ(second); err == nil || errors.Is(err, ErrMalformed) {
		t.Errorf("a second open failure: %v", err)
	}
	failing := func() (io.ReadCloser, error) { return io.NopCloser(iotestErrReader{}), nil }
	if err := CheckXZ(failing); err == nil || errors.Is(err, ErrMalformed) {
		t.Errorf("a read failure: %v", err)
	}
}

type iotestErrReader struct{}

func (iotestErrReader) Read([]byte) (int, error) { return 0, errors.New("read failed") }

func TestCheckBlockHeader(t *testing.T) {
	// header builds a block header of flags and body, padded to a
	// multiple of four with a (unchecked) CRC32.
	header := func(flags byte, body ...byte) []byte {
		h := append([]byte{0, flags}, body...)
		for (len(h)+4)%4 != 0 {
			h = append(h, 0)
		}
		h = append(h, 0, 0, 0, 0)
		h[0] = byte(len(h)/4 - 1) //nolint:gosec // A test header of a few bytes.
		return h
	}
	for name, tc := range map[string]struct {
		hdr  []byte
		want error
	}{
		"sizes and delta then lzma2": {header(0xc1, 0x05, 0x07, 0x03, 0x01, 0x00, 0x21, 0x01, 0x16), nil},
		"64 MiB lzma2":               {header(0x00, 0x21, 0x01, 0x1c), nil},
		"big lzma2":                  {header(0x00, 0x21, 0x01, 0x1d), ErrWindow},
		"delta last":                 {header(0x01, 0x21, 0x01, 0x16, 0x03, 0x01, 0x00), ErrMalformed},
		"index indicator":            {[]byte{0}, ErrMalformed},
		"truncated":                  {[]byte{3, 0}, ErrMalformed},
		"bad compressed size":        {header(0x40, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff), ErrMalformed},
		"bad uncompressed size":      {header(0x80, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff), ErrMalformed},
		"props past header":          {header(0x00, 0x21, 0x09), ErrMalformed},
		"lzma2 props size":           {header(0x00, 0x21, 0x02, 0x00, 0x00), ErrMalformed},
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := checkBlockHeader(bytes.NewReader(tc.hdr))
			if !errors.Is(err, tc.want) || (tc.want == nil) != (err == nil) {
				t.Errorf("err %v, want %v", err, tc.want)
			}
		})
	}
	for name, index := range map[string][]byte{
		"empty": nil, "not an index": {1}, "bad count": {0, 0xff}, "huge count": {0, 0x7f},
		"zero block": {0, 1, 0, 0}, "truncated record": {0, 1, 0x80},
	} {
		if _, _, err := xzBlocks(index); !errors.Is(err, ErrMalformed) {
			t.Errorf("xzBlocks %s: %v", name, err)
		}
	}
}

func TestWalkLZMA2(t *testing.T) {
	for name, tc := range map[string]struct {
		data []byte
		want int64
	}{
		"end only":            {[]byte{0}, 1},
		"uncompressed":        {[]byte{1, 0, 1, 'a', 'b', 0}, 6},
		"lzma with props":     {[]byte{0xe0, 0, 0, 0, 1, 0x5d, 'a', 'b', 0}, 9},
		"lzma without props":  {[]byte{0x80, 0, 0, 0, 0, 'a', 0}, 7},
		"bad control":         {[]byte{3}, -1},
		"empty":               {nil, -1},
		"short chunk header":  {[]byte{0x80, 0}, -1},
		"short chunk":         {[]byte{1, 0, 9, 'a'}, -1},
		"no end of data mark": {[]byte{1, 0, 0, 'a'}, -1},
	} {
		t.Run(name, func(t *testing.T) {
			n, err := walkLZMA2(bufio.NewReader(bytes.NewReader(tc.data)))
			if tc.want < 0 {
				if !errors.Is(err, ErrMalformed) {
					t.Errorf("err %v, want ErrMalformed", err)
				}
			} else if err != nil || n != tc.want {
				t.Errorf("%d, %v; want %d", n, err, tc.want)
			}
		})
	}
}
