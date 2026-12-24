package rubygems

import (
	"bufio"
	"bytes"
	"crypto/md5" //nolint:gosec // Clients compare the index with its MD5.
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/live"
)

// document is a file of an index as it is served. A large one is in a file
// without a name, a small one in memory.
type document struct {
	r    io.ReaderAt
	size int64
	md5  [md5.Size]byte
	sha  [sha256.Size]byte
}

// newDocument writes a large document with fill.
func newDocument(what string, fill func(w io.Writer) error) (_ *document, err error) {
	f, err := live.UnnamedFile("rubygems-" + what)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = f.Close()
		}
	}()
	m, s := md5.New(), sha256.New() //nolint:gosec // As above.
	bw := bufio.NewWriterSize(io.MultiWriter(f, m, s), 256<<10)
	if err = fill(bw); err != nil {
		return nil, err
	}
	if err = bw.Flush(); err != nil {
		return nil, fmt.Errorf("rubygems: writing %s: %w", what, err)
	}
	d := &document{r: f, md5: [md5.Size]byte(m.Sum(nil)), sha: [sha256.Size]byte(s.Sum(nil))}
	if d.size, err = f.Seek(0, io.SeekEnd); err != nil {
		return nil, fmt.Errorf("rubygems: writing %s: %w", what, err)
	}
	return d, nil
}

func bytesDocument(b []byte) *document {
	return &document{r: bytes.NewReader(b), size: int64(len(b)), md5: md5.Sum(b), sha: sha256.Sum256(b)} //nolint:gosec // As above.
}

func (d *document) open() *io.SectionReader { return io.NewSectionReader(d.r, 0, d.size) }

// serve answers d. Bundler before 2.5 takes the ETag for the MD5 of the
// whole document, also of one it fetched the end of; later ones check the
// digest.
func (d *document) serve(w http.ResponseWriter, r *http.Request, contentType string) {
	hdr := w.Header()
	format.Sandbox(hdr)
	sum := base64.StdEncoding.EncodeToString(d.sha[:])
	hdr.Set("ETag", `"`+hex.EncodeToString(d.md5[:])+`"`)
	hdr.Set("Repr-Digest", "sha-256=:"+sum+":")
	hdr.Set("Digest", "sha-256="+sum)
	hdr.Set("Cache-Control", "no-cache")
	hdr.Set("Content-Type", contentType)
	// It answers If-None-Match and Range.
	http.ServeContent(w, r, "", time.Time{}, d.open())
}
