package format

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

type failingReader struct {
	chunks [][]byte
	err    error
}

func (r *failingReader) Read(p []byte) (int, error) {
	if len(r.chunks) == 0 {
		return 0, r.err
	}
	n := copy(p, r.chunks[0])
	r.chunks = r.chunks[1:]
	if len(r.chunks) == 0 && r.err != nil {
		return n, r.err
	}
	return n, nil
}

func TestCopyHoldingLast(t *testing.T) {
	var out bytes.Buffer
	n, err := CopyHoldingLast(&out, &failingReader{chunks: [][]byte{[]byte("ab"), []byte("cd"), []byte("ef")}, err: io.EOF})
	if err != nil || n != 6 || out.String() != "abcdef" {
		t.Errorf("clean: %d %v %q", n, err, out.String())
	}
	out.Reset()
	bad := errors.New("digest mismatch")
	n, err = CopyHoldingLast(&out, &failingReader{chunks: [][]byte{[]byte("ab"), []byte("cd"), []byte("ef")}, err: bad})
	if !errors.Is(err, bad) || out.String() != "ab" || n != 2 {
		t.Errorf("failing: %d %v %q", n, err, out.String())
	}
}
