package bundle

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"time"

	"github.com/stowhouse/stowhouse/internal/bundle/record"
)

// tarWriter writes entries with the fixed header fields of ADR 0039: mode
// 0644, uid and gid 0, no user or group names, and one mtime (the
// manifest's created_at), so the same content always gives the same
// headers.
type tarWriter struct {
	tw    *tar.Writer
	mtime time.Time
}

func newTarWriter(w io.Writer, mtime time.Time) *tarWriter {
	return &tarWriter{tw: tar.NewWriter(w), mtime: mtime}
}

// header returns the header of a regular file entry.
func (w *tarWriter) header(name string, size int64) *tar.Header {
	return &tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: 0o644, Size: size, ModTime: w.mtime, Format: tar.FormatPAX}
}

// entry writes one entry of size bytes read from r.
func (w *tarWriter) entry(name string, size int64, r io.Reader) error {
	if err := w.tw.WriteHeader(w.header(name, size)); err != nil {
		return fmt.Errorf("bundle: write %s: %w", name, err)
	}
	n, err := io.Copy(w.tw, r)
	if err != nil {
		return fmt.Errorf("bundle: write %s: %w", name, err)
	}
	if n != size {
		return fmt.Errorf("bundle: write %s: wrote %d bytes, expected %d", name, n, size)
	}
	return nil
}

// bytesEntry writes an entry holding b.
func (w *tarWriter) bytesEntry(name string, b []byte) error {
	return w.entry(name, int64(len(b)), bytes.NewReader(b))
}

func (w *tarWriter) close() error {
	if err := w.tw.Close(); err != nil {
		return fmt.Errorf("bundle: finish: %w", err)
	}
	return nil
}

// partWriter collects one kind's lines into parts of at most limit bytes
// (or one line) and writes each part as an entry when it is full.
type partWriter struct {
	w     *tarWriter
	kind  record.Kind
	limit int
	buf   bytes.Buffer
	count int64
	parts []Part
}

func newPartWriter(w *tarWriter, kind record.Kind, limit int) *partWriter {
	return &partWriter{w: w, kind: kind, limit: limit}
}

// add encodes rec and appends its line, flushing the current part first
// when the line would take it past the limit.
func (p *partWriter) add(rec record.Record) error {
	line, err := record.Encode(rec)
	if err != nil {
		return err
	}
	if p.buf.Len() > 0 && p.buf.Len()+len(line) > p.limit {
		if err := p.flush(); err != nil {
			return err
		}
	}
	p.buf.Write(line)
	p.count++
	return nil
}

// flush writes the current part, if it holds any line.
func (p *partWriter) flush() error {
	if p.buf.Len() == 0 {
		return nil
	}
	n := len(p.parts) + 1
	if n > maxParts {
		return fmt.Errorf("bundle: kind %s needs more than %d parts", p.kind.Name, maxParts)
	}
	path := PartPath(p.kind.Name, n)
	sum := sha256.Sum256(p.buf.Bytes())
	if err := p.w.bytesEntry(path, p.buf.Bytes()); err != nil {
		return err
	}
	p.parts = append(p.parts, Part{Kind: p.kind.Name, V: p.kind.V, Path: path, Count: p.count,
		Size: int64(p.buf.Len()), SHA256: hex.EncodeToString(sum[:])})
	p.buf.Reset()
	p.count = 0
	return nil
}
