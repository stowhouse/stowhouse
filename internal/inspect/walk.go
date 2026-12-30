package inspect

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/stowhouse/stowhouse/internal/decompress"
)

// headBytes is how much of every file is read to tell what it is and to
// look for secrets in.
const headBytes = 1 << 20

// memSpoolBytes is the largest file spooled in memory rather than in a
// temporary file.
const memSpoolBytes = 8 << 20

// maxTextBytes is the largest package database or metadata file parsed.
const maxTextBytes = 64 << 20

// walker reads one tree: an archive, or one layer of an image.
type walker struct {
	// root is the name of the file being inspected, "" for a layer.
	root string
	ctx  context.Context
	opt  Options
	inv  *Inventory
	// layer is the digest of the layer being read, or "".
	layer string
	// found receives what a file holds; top is the path, in the tree being
	// read, of the file it was found in or in an archive inside.
	found func(top string, cs []Component)
	// secret receives a secret.
	secret func(s Secret)
	// os receives an os-release file.
	os func(p string, o OS)
	// removed receives a whiteout of an image layer: the path it removes
	// from the layers below, or with opaque the directory whose content
	// below it hides. Nil outside an image.
	removed func(p string, opaque bool)
	// present receives the path of every regular file of an image layer,
	// which replaces the file of that path below. Nil outside an image.
	present func(p string)
	// head is file's buffer: an image has tens of thousands of files.
	head []byte
}

func (w *walker) skip(format string, args ...any) {
	if len(w.inv.Skipped) <= 2*maxSkipped {
		w.inv.Skipped = append(w.inv.Skipped, fmt.Sprintf(format, args...))
	}
}

// meter charges what a stream produces to the inspection's byte bound, and
// holds a compressed stream to the ratio bound.
type meter struct {
	w *walker
	r io.Reader
	// in returns the compressed bytes read so far, or is nil for a stream
	// that is not compressed.
	in  func() int64
	out int64
}

type countReader struct {
	r io.Reader
	n int64
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func (m *meter) Read(p []byte) (int, error) {
	if err := m.w.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := m.r.Read(p)
	m.out += int64(n)
	inv, lim := m.w.inv, m.w.opt.Limits
	inv.UnpackedBytes += int64(n)
	if inv.UnpackedBytes > lim.MaxUnpackedBytes {
		return 0, limitErr("more than %d bytes unpacked", lim.MaxUnpackedBytes)
	}
	if m.in != nil && m.out > ratioSlack && m.out > lim.MaxRatio*max(m.in(), 1) {
		return 0, limitErr("a compressed stream expands to more than %d times its size", lim.MaxRatio)
	}
	return n, err
}

func (w *walker) entry() error {
	if err := w.ctx.Err(); err != nil {
		return err
	}
	w.inv.Entries++
	if w.inv.Entries > w.opt.Limits.MaxEntries {
		return limitErr("more than %d archive entries", w.opt.Limits.MaxEntries)
	}
	return nil
}

// fatal reports whether err ends the inspection: a limit, the context, or a
// failure to read the artifact itself is; a malformed nested file is not.
func fatal(err error) bool {
	return errors.Is(err, ErrLimit) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, errSource)
}

// errSource is wrapped by a failure of the artifact's own reader, as
// opposed to what it holds.
var errSource = errors.New("inspect: read the artifact")

// sourceReader marks the errors of the reader an inspection is given.
type sourceReader struct{ r io.Reader }

func (s sourceReader) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		err = fmt.Errorf("%w: %w", errSource, err)
	}
	return n, err
}

// Compressions and archives, by their first bytes.
var (
	magicGzip  = []byte{0x1f, 0x8b}
	magicZstd  = []byte{0x28, 0xb5, 0x2f, 0xfd}
	magicBzip2 = []byte("BZh")
	magicZip   = []byte("PK\x03\x04")
	magicZipE  = []byte("PK\x05\x06")
)

// isTar reports whether head starts a tar archive: the "ustar" magic of a
// POSIX or GNU header, or a header of the old format whose checksum holds.
func isTar(head []byte) bool {
	if len(head) < 512 {
		return false
	}
	if bytes.Equal(head[257:262], []byte("ustar")) {
		return true
	}
	var sum, stored int64
	for i, c := range head[:512] {
		if i >= 148 && i < 156 {
			c = ' '
		}
		sum += int64(c)
	}
	field := strings.Trim(string(head[148:156]), " \x00")
	if field == "" {
		return false
	}
	for _, c := range field {
		if c < '0' || c > '7' {
			return false
		}
		stored = stored*8 + int64(c-'0')
	}
	return stored == sum
}

// maxWraps is how many compressions may be wrapped around one stream. A
// compressed file can be made to decompress to itself.
const maxWraps = 3

// stream reads what r holds at p: a compressed stream is decompressed and
// read again, a tar archive is walked as the tree at depth, and anything
// else is one file. top is as walker.found's. A zip archive needs random
// access: see archive.
func (w *walker) stream(p, top string, r io.Reader, size int64, depth, wraps int) error {
	br := bufio.NewReaderSize(r, 64<<10)
	head, _ := br.Peek(512)
	var (
		dec io.Reader
		in  = &countReader{r: br}
	)
	switch {
	case bytes.HasPrefix(head, magicGzip):
		zr, err := gzip.NewReader(in)
		if err != nil {
			return formatErr(p, err)
		}
		dec = zr
	case bytes.HasPrefix(head, magicZstd):
		zr, err := decompress.NewZstdReader(in)
		if err != nil {
			return formatErr(p, err)
		}
		defer zr.Close()
		dec = zr
	case bytes.HasPrefix(head, magicBzip2):
		dec = bzip2.NewReader(in)
	case isTar(head):
		return w.tar(p, top, br, depth)
	default:
		return w.file(p, top, br, size)
	}
	if wraps >= maxWraps {
		w.skip("%s: more than %d compressions around one stream", p, maxWraps)
		return nil
	}
	return w.stream(p, top, &meter{w: w, r: dec, in: func() int64 { return in.n }}, -1, depth, wraps+1)
}

// formatErr is the error for malformed content at p. An error that ends
// the inspection is returned as it is.
func formatErr(p string, err error) error {
	if fatal(err) {
		return err
	}
	return fmt.Errorf("%w: %s: %w", ErrFormat, p, err)
}

// join names file inside the archive at p.
func join(p, file string) string {
	if p == "" {
		return file
	}
	return p + "!/" + file
}

// tar walks the tar archive r, which is the file at p.
func (w *walker) tar(p, top string, r io.Reader, depth int) error {
	if depth > w.opt.Limits.MaxDepth {
		w.skip("%s: archives nest deeper than %d", p, w.opt.Limits.MaxDepth)
		return nil
	}
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return formatErr(p, err)
		}
		if err := w.entry(); err != nil {
			return err
		}
		name, ok := cleanPath(h.Name)
		if !ok {
			continue
		}
		if w.whiteout(name) || h.Typeflag != tar.TypeReg {
			continue
		}
		t := top
		if t == "" {
			t = name
			if w.present != nil {
				w.present(name)
			}
		}
		if err := w.member(join(p, name), t, tr, h.Size, depth); err != nil {
			return err
		}
	}
}

// whiteoutPrefix marks, in an image layer, a file removed from the layers
// below (".wh.<name>") or, as whiteoutOpaque, a directory whose content
// below is hidden.
const (
	whiteoutPrefix = ".wh."
	whiteoutOpaque = ".wh..wh..opq"
)

// whiteout handles a whiteout entry of a layer, reporting whether name is
// one. Outside an image a file so named is a file.
func (w *walker) whiteout(name string) bool {
	if w.layer == "" || w.removed == nil {
		return false
	}
	dir, base := path.Split(name)
	if !strings.HasPrefix(base, whiteoutPrefix) {
		return false
	}
	if base == whiteoutOpaque {
		w.removed(strings.TrimSuffix(dir, "/"), true)
	} else {
		w.removed(dir+strings.TrimPrefix(base, whiteoutPrefix), false)
	}
	return true
}

// member reads one file of the tree at depth: an archive by its name is
// walked as the tree below, when MaxDepth allows, and anything else is a
// file. A nested archive that is malformed is left out.
func (w *walker) member(p, top string, r io.Reader, size int64, depth int) error {
	if kindOf(p) != kindArchive {
		return w.file(p, top, r, size)
	}
	if depth >= w.opt.Limits.MaxDepth {
		w.skip("%s: archives nest deeper than %d", p, w.opt.Limits.MaxDepth)
		return nil
	}
	err := w.archive(p, top, r, size, depth+1)
	if err != nil && !fatal(err) {
		w.skip("%s", unwrapFormat(err))
		return nil
	}
	return err
}

func unwrapFormat(err error) string {
	return strings.TrimPrefix(err.Error(), ErrFormat.Error()+": ")
}

// archive reads r, the file at p, as the tree at depth: a zip archive, a
// tar archive under any of the compressions, or, when it is neither, one
// file.
func (w *walker) archive(p, top string, r io.Reader, size int64, depth int) error {
	br := bufio.NewReaderSize(r, 64<<10)
	head, _ := br.Peek(4)
	if bytes.HasPrefix(head, magicZip) || bytes.HasPrefix(head, magicZipE) {
		return w.zipFrom(p, top, br, size, depth)
	}
	return w.stream(p, top, br, size, depth, 0)
}

// zipFrom spools the zip archive r and walks it.
func (w *walker) zipFrom(p, top string, r io.Reader, size int64, depth int) error {
	sp, err := w.spool(r, size)
	if err != nil {
		if errors.Is(err, errTooLarge) {
			w.skip("%s: larger than %d bytes", p, w.opt.Limits.MaxFileBytes)
			return nil
		}
		return err
	}
	defer sp.Close()
	return w.zip(p, top, sp, sp.size, depth)
}

// zip walks the zip archive in ra. Only the entries that are read are
// decompressed, each through a meter.
func (w *walker) zip(p, top string, ra io.ReaderAt, size int64, depth int) error {
	if depth > w.opt.Limits.MaxDepth {
		w.skip("%s: archives nest deeper than %d", p, w.opt.Limits.MaxDepth)
		return nil
	}
	zr, err := zip.NewReader(ra, size)
	if err != nil {
		return formatErr(p, err)
	}
	// The file inspected has no path inside itself: its name says what it is.
	java := isJavaArchive(p) || p == "" && isJavaArchive(w.root)
	var jar jarInfo
	for _, f := range zr.File {
		if err := w.entry(); err != nil {
			return err
		}
		name, ok := cleanPath(f.Name)
		if !ok || f.FileInfo().IsDir() || !f.Mode().IsRegular() {
			continue
		}
		k := kindOf(name)
		if java && jar.wants(name) {
			k = kindJarMeta
		}
		// A file that is neither metadata, nor an archive, nor a candidate
		// for a secret or a binary costs nothing: it is not decompressed.
		if k == kindOther && !w.opt.Secrets && f.Mode()&0o111 == 0 {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			w.skip("%s: %v", join(p, name), err)
			continue
		}
		t := top
		if t == "" {
			t = name
		}
		compressed := int64(min(f.CompressedSize64, 1<<62))
		m := &meter{w: w, r: rc, in: func() int64 { return compressed }}
		if k == kindJarMeta {
			err = jar.read(name, m)
		} else {
			err = w.member(join(p, name), t, m, int64(min(f.UncompressedSize64, 1<<62)), depth)
		}
		_ = rc.Close()
		if err != nil {
			if fatal(err) {
				return err
			}
			w.skip("%s: %v", join(p, name), unwrapFormat(err))
		}
	}
	if java {
		t := top
		if t == "" {
			t = p
		}
		w.add(t, jar.components(p))
	}
	return nil
}

// add reports components found under top, each in this walker's layer.
func (w *walker) add(top string, cs []Component) {
	if len(cs) == 0 {
		return
	}
	for i := range cs {
		cs[i].Layer = w.layer
	}
	w.found(top, cs)
}

// file reads one file that is no archive: what kindOf says it is, or else
// a binary with build information, and looks for secrets in its first
// headBytes.
func (w *walker) file(p, top string, r io.Reader, size int64) error {
	k := kindOf(p)
	n := int64(headBytes)
	if size >= 0 {
		n = min(n, max(size, 512))
	}
	head := slices.Grow(w.head[:0], int(n))[:n]
	w.head = head
	got, more := 0, true
	for got < len(head) {
		m, err := r.Read(head[got:])
		got += m
		if err == io.EOF {
			more = false
			break
		}
		if err != nil {
			return formatErr(p, err)
		}
	}
	head = head[:got]
	switch k {
	case kindOther, kindArchive:
		if !isExecutable(head) {
			break
		}
		sp, err := w.spool(io.MultiReader(bytes.NewReader(head), r), size)
		if err != nil {
			if errors.Is(err, errTooLarge) {
				w.skip("%s: larger than %d bytes", p, w.opt.Limits.MaxFileBytes)
				return nil
			}
			return formatErr(p, err)
		}
		defer sp.Close()
		w.add(top, goBinary(p, sp))
		return nil
	default:
		data, limit := head, min(maxTextBytes, w.opt.Limits.MaxFileBytes)
		if more {
			rest, err := io.ReadAll(io.LimitReader(r, limit-int64(len(head))+1))
			if err != nil {
				return formatErr(p, err)
			}
			data = append(data, rest...)
		}
		if int64(len(data)) > limit {
			w.skip("%s: larger than %d bytes", p, limit)
			return nil
		}
		w.parse(k, p, top, data)
	}
	if w.opt.Secrets && !isBinary(head) {
		for _, s := range findSecrets(head) {
			s.Path, s.Layer = p, w.layer
			w.secret(s)
		}
	}
	return nil
}

// parse reads the metadata file data of kind k at p.
func (w *walker) parse(k kind, p, top string, data []byte) {
	var cs []Component
	switch k {
	case kindDpkg:
		cs = parseDpkg(data)
	case kindAPK:
		cs = parseAPKInstalled(data)
	case kindOSRelease:
		if o, ok := parseOSRelease(data); ok && w.os != nil {
			w.os(p, o)
		}
		return
	case kindPython:
		cs = parsePythonMetadata(data)
	case kindNPM:
		cs = parsePackageJSON(data)
	case kindDotnet:
		cs = parseDepsJSON(data)
	case kindComposer:
		cs = parseComposerInstalled(data)
	case kindGemspec:
		cs = parseGemspec(data)
	}
	for i := range cs {
		cs[i].Path = p
	}
	w.add(top, cs)
}

// isBinary reports whether head is not text: it holds a NUL byte in its
// first 8000 bytes, the test git uses.
func isBinary(head []byte) bool {
	return bytes.IndexByte(head[:min(len(head), 8000)], 0) >= 0
}

// isExecutable reports whether head starts an ELF, Mach-O or PE file.
func isExecutable(head []byte) bool {
	for _, m := range [][]byte{
		[]byte("\x7fELF"), []byte("MZ"),
		{0xfe, 0xed, 0xfa, 0xce}, {0xfe, 0xed, 0xfa, 0xcf}, {0xce, 0xfa, 0xed, 0xfe}, {0xcf, 0xfa, 0xed, 0xfe}, {0xca, 0xfe, 0xba, 0xbe},
	} {
		if bytes.HasPrefix(head, m) {
			return true
		}
	}
	return false
}

// spooled is a file read whole for random access: in memory when small, in
// a temporary file that Close removes otherwise.
type spooled struct {
	io.ReaderAt
	size int64
	file *os.File
}

func (s *spooled) Close() {
	if s.file != nil {
		_ = s.file.Close()
		_ = os.Remove(s.file.Name())
	}
}

var errTooLarge = errors.New("file too large")

// spool reads r, of size bytes when that is not negative, for random
// access. A file larger than MaxFileBytes is errTooLarge.
func (w *walker) spool(r io.Reader, size int64) (*spooled, error) {
	lim := w.opt.Limits.MaxFileBytes
	if size > lim {
		return nil, errTooLarge
	}
	var buf bytes.Buffer
	n, err := io.Copy(&buf, io.LimitReader(r, memSpoolBytes+1))
	if err != nil {
		return nil, err
	}
	if n <= memSpoolBytes {
		if n > lim {
			return nil, errTooLarge
		}
		return &spooled{ReaderAt: bytes.NewReader(buf.Bytes()), size: n}, nil
	}
	f, err := os.CreateTemp(w.opt.TempDir, "stowhouse-inspect-*")
	if err != nil {
		return nil, fmt.Errorf("%w: spool: %w", errSource, err)
	}
	sp := &spooled{ReaderAt: f, file: f}
	m, err := io.Copy(tempWriter{f}, io.LimitReader(io.MultiReader(&buf, r), lim+1))
	switch {
	case err != nil:
		sp.Close()
		return nil, err
	case m > lim:
		sp.Close()
		return nil, errTooLarge
	}
	sp.size = m
	return sp, nil
}

// tempWriter marks a failure to write the temporary file as one of the
// inspection, not of what is inspected.
type tempWriter struct{ w io.Writer }

func (t tempWriter) Write(p []byte) (int, error) {
	n, err := t.w.Write(p)
	if err != nil {
		err = fmt.Errorf("%w: spool: %w", errSource, err)
	}
	return n, err
}
