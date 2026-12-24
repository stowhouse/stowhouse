package format

import (
	"errors"
	"io"
)

// CopyBufferSize is the chunk size artifacts are streamed to clients in.
const CopyBufferSize = 32 << 10

// CopyHoldingLast copies r to w, always holding back the most recent chunk
// until the next read succeeds. An upstream.Artifact body reports a digest
// mismatch on its final read; holding the last chunk back means the client
// then gets fewer bytes than Content-Length announced, and fails, instead of
// the complete mismatching content.
func CopyHoldingLast(w io.Writer, r io.Reader) (int64, error) {
	cur := make([]byte, CopyBufferSize)
	held := make([]byte, 0, CopyBufferSize)
	var written int64
	for {
		n, err := r.Read(cur)
		if err != nil && !errors.Is(err, io.EOF) {
			return written, err
		}
		if n > 0 && len(held) > 0 {
			m, werr := w.Write(held)
			written += int64(m)
			if werr != nil {
				return written, werr
			}
		}
		if n > 0 {
			held, cur = cur[:n], held[:cap(held)]
		}
		if errors.Is(err, io.EOF) {
			m, werr := w.Write(held)
			written += int64(m)
			return written, werr
		}
	}
}
