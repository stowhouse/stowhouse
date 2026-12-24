package bundle

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/bundle/record"
)

// Base is what an earlier bundle says a target that imported it holds: the
// exact line of every record it carried and the digest of every blob it
// carried or expected (ADR 0039, amendment of #167). An incremental export
// is made against one or more Bases.
//
// A Base is read from a bundle file without verifying it. It authenticates
// nothing: it only tells the exporter what to leave out, and the new bundle
// is verified in full by whoever imports it, whose preflight checks that
// every blob left out is in the target.
type Base struct {
	// ID and InstallID are the base bundle's id and source installation.
	ID, InstallID string
	// lines maps a record's identity (baseKey) to the SHA-256 of its line.
	lines map[string][sha256.Size]byte
	// blobs are the blobs a target holding the base holds.
	blobs map[blob.Digest]bool
}

// Records and Blobs are the sizes of what b remembers.
func (b *Base) Records() int { return len(b.lines) }

// Blobs is the number of blobs a target holding b is expected to hold.
func (b *Base) Blobs() int { return len(b.blobs) }

// baseKey identifies a record across bundles: its kind and key fields.
func baseKey(kind string, key []string) string { return kind + "\x00" + strings.Join(key, "\x00") }

// ReadBase reads the base bundle in r, which should be a file (a tar
// reader skips an entry's content by seeking when it can, so the blobs of a
// large bundle are not read). Record parts are decoded and checked against
// the manifest's digests; blob entries are listed by name only.
func ReadBase(ctx context.Context, r io.Reader) (*Base, error) {
	b := &Base{lines: map[string][sha256.Size]byte{}, blobs: map[blob.Digest]bool{}}
	tr := tar.NewReader(r)
	var parts []Part
	var manifest *Manifest
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("bundle: base: reading the tar: %w", err)
		}
		switch {
		case h.Name == MagicEntry || h.Name == SignatureEntry:
		case strings.HasPrefix(h.Name, recordsDir):
			p, err := b.readPart(tr, h)
			if err != nil {
				return nil, err
			}
			parts = append(parts, p)
		case strings.HasPrefix(h.Name, blobsDir):
			d, err := blob.ParseHex(strings.TrimPrefix(h.Name, blobsDir))
			if err != nil {
				return nil, fmt.Errorf("bundle: base: blob entry %q is not blobs/sha256/<hex>", h.Name)
			}
			b.blobs[d] = true
		case h.Name == ManifestEntry:
			if h.Size > MaxManifest {
				return nil, fmt.Errorf("bundle: base: manifest of %d bytes is over %d", h.Size, MaxManifest)
			}
			mb, err := io.ReadAll(tr)
			if err != nil {
				return nil, fmt.Errorf("bundle: base: reading the manifest: %w", err)
			}
			m, err := ParseManifest(mb)
			if err != nil {
				return nil, fmt.Errorf("bundle: base: %w", err)
			}
			manifest = &m
		default:
			return nil, fmt.Errorf("bundle: base: unexpected entry %q", h.Name)
		}
	}
	if manifest == nil {
		return nil, errors.New("bundle: base: the file has no manifest (an incomplete export?)")
	}
	if len(parts) != len(manifest.Records) {
		return nil, errors.New("bundle: base: its record parts are not the manifest's")
	}
	for i, p := range parts {
		if p != manifest.Records[i] {
			return nil, fmt.Errorf("bundle: base: record part %s is not the manifest's", p.Path)
		}
	}
	b.ID, b.InstallID = manifest.BundleID, manifest.Source.InstallID
	// What the base's own base held, the target holds too.
	if inc := manifest.Incremental; inc != nil {
		for _, d := range inc.ExpectedBlobs {
			b.blobs[d] = true
		}
	}
	return b, nil
}

// readPart records the lines of one part and returns its description.
func (b *Base) readPart(r io.Reader, h *tar.Header) (Part, error) {
	kind, _, ok := parsePartPath(h.Name)
	if !ok {
		return Part{}, fmt.Errorf("bundle: base: record entry %q is not records/<kind>/<NNNNNN>.ndjson", h.Name)
	}
	if h.Size > MaxPart {
		return Part{}, fmt.Errorf("bundle: base: record part %q of %d bytes is over %d", h.Name, h.Size, MaxPart)
	}
	data, err := io.ReadAll(r)
	if err != nil {
		return Part{}, fmt.Errorf("bundle: base: reading %q: %w", h.Name, err)
	}
	if len(data) == 0 || data[len(data)-1] != '\n' {
		return Part{}, fmt.Errorf("bundle: base: record part %q is empty or does not end with a newline", h.Name)
	}
	sum := sha256.Sum256(data)
	p := Part{Kind: kind, Path: h.Name, Size: int64(len(data)), SHA256: hex.EncodeToString(sum[:])}
	for line := range bytes.SplitSeq(data[:len(data)-1], []byte("\n")) {
		l, err := record.Decode(line, record.OpPut)
		if err != nil {
			return Part{}, fmt.Errorf("bundle: base: %q: %w", h.Name, err)
		}
		if p.V == 0 {
			p.V = l.V
		}
		p.Count++
		b.lines[baseKey(l.Kind, l.Rec.Key())] = lineSum(line)
	}
	return p, nil
}

// mergeBases returns the union of bases, a later base overriding an earlier
// one's record of the same key. All must come from one installation.
func mergeBases(bases []*Base) (*Base, error) {
	out := &Base{lines: map[string][sha256.Size]byte{}, blobs: map[blob.Digest]bool{}}
	for _, b := range bases {
		if out.InstallID != "" && b.InstallID != out.InstallID {
			return nil, fmt.Errorf("bundle: export: base bundles %s and %s come from different installations", out.ID, b.ID)
		}
		out.ID, out.InstallID = b.ID, b.InstallID
		for k, v := range b.lines {
			out.lines[k] = v
		}
		for d := range b.blobs {
			out.blobs[d] = true
		}
	}
	return out, nil
}

// differs reports whether rec is not exactly what the base carried: new,
// or carried with another line.
func (b *Base) differs(rec record.Record) (bool, error) {
	line, err := record.Encode(rec)
	if err != nil {
		return false, err
	}
	prev, ok := b.lines[baseKey(rec.Kind(), rec.Key())]
	return !ok || prev != lineSum(bytes.TrimSuffix(line, []byte("\n"))), nil
}

// lineSum is the SHA-256 of a record line and its newline.
func lineSum(line []byte) [sha256.Size]byte {
	h := sha256.New()
	h.Write(line)
	h.Write([]byte{'\n'})
	var out [sha256.Size]byte
	h.Sum(out[:0])
	return out
}
