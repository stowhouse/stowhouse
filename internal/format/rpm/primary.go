package rpm

import (
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"crypto/sha1" //nolint:gosec // The checksum EL5-era repositories list; used only with rpm.allow_sha1.
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"hash"
	"io"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/decompress"
)

// Bounds of primary metadata parsing.
const (
	// maxPrimaryBytes bounds decompressed primary metadata whose
	// repomd.xml entry lists no open-size: 4 GiB. Fedora's largest is a
	// few hundred MiB. It is streamed, never held whole.
	maxPrimaryBytes = 4 << 30
	// maxFieldBytes bounds one text field of a package entry.
	maxFieldBytes = 4096
)

// maxPackageBytes bounds one <package> element as the filter holds it to
// decide whether to keep it. A variable for tests.
var maxPackageBytes = 16 << 20

// entry is one <package> element of primary metadata.
type entry struct {
	name, epoch, ver, rel, arch string
	href                        string
	digest                      blob.Digest
	size                        int64
	published                   time.Time
	license                     string
	// sha1 is the file's SHA-1 in hex when the entry lists that and no
	// SHA-256; kept only by a repository that allows it (rpm.allow_sha1).
	sha1 string
	// sum and sumType are the checksum text and type while the element is
	// read.
	sum, sumType string
}

// version is the entry's coordinates version: [<epoch>:]<ver>-<rel>.<arch>,
// the epoch left out when it is 0 or absent.
func (e entry) version() string {
	v := e.ver + "-" + e.rel + "." + e.arch
	if e.epoch != "" && e.epoch != "0" {
		v = e.epoch + ":" + v
	}
	return v
}

func (e entry) coords() coord.Coordinates {
	return coord.Coordinates{Ecosystem: ecosystem, Name: e.name, Version: e.version()}
}

// valid reports whether e names an .rpm stowhouse can verify and judge.
func (e entry) valid() bool {
	if e.name == "" || e.ver == "" || e.rel == "" || e.arch == "" || e.digest.IsZero() && e.sha1 == "" || e.size < 0 ||
		!validRelPath(e.href) || !strings.HasSuffix(e.href, ".rpm") {
		return false
	}
	if e.epoch != "" {
		if _, err := strconv.ParseUint(e.epoch, 10, 32); err != nil {
			return false
		}
	}
	// rpm forbids '-' in a version or release; it would make two EVRs
	// spell the same coordinates.
	return e.coords().Validate() == nil && !strings.ContainsAny(e.name+e.ver+e.rel+e.arch, "@:") &&
		!strings.Contains(e.ver+e.rel, "-")
}

// normalizeEpoch rewrites a decimal epoch in canonical form ("01" is
// "1"), so one EVR has one spelling; anything else is left for valid to
// refuse.
func (e *entry) normalizeEpoch() {
	if n, err := strconv.ParseUint(e.epoch, 10, 32); err == nil {
		e.epoch = strconv.FormatUint(n, 10)
	}
}

// recorder is the reader under the XML decoder: it keeps what was read
// since the last take, so the filter copies the document's own bytes
// rather than re-encoding them.
type recorder struct {
	r    io.Reader
	keep bool
	mem  []byte // what buf is in, reused from its start when it is full
	buf  []byte
	base int64 // input offset of buf[0]
}

func (rc *recorder) Read(p []byte) (int, error) {
	n, err := rc.r.Read(p)
	if rc.keep {
		if len(rc.buf)+n > cap(rc.buf) {
			// Everything taken is written by now.
			rc.mem = append(append(rc.mem[:0], rc.buf...), p[:n]...)
			rc.buf = rc.mem
		} else {
			rc.buf = append(rc.buf, p[:n]...)
		}
	}
	return n, err
}

// take removes and returns the kept bytes before input offset off. They are
// valid until the next Read.
func (rc *recorder) take(off int64) []byte {
	if !rc.keep {
		return nil
	}
	n := off - rc.base
	out := rc.buf[:n:n]
	rc.buf = rc.buf[n:]
	rc.base = off
	return out
}

// packagesAttr is the <metadata> start tag's package count attribute.
var packagesAttr = regexp.MustCompile(`(\s)packages\s*=\s*("[^"]*"|'[^']*')`)

// walkPrimary reads decompressed primary metadata from r and calls visit,
// when not nil, for each <package> element in order with its ordinal and
// entry once its end tag is read. With out set it copies the document to
// out byte for byte, except that the package elements whose ordinal drop
// reports are left out and the <metadata> packages attribute is set to
// kept; only one package element is held at a time. It returns the number
// of package elements. A document that is not well-formed XML with a
// <metadata> root holding only <package> elements wraps errMalformed.
func walkPrimary(r io.Reader, out io.Writer, drop func(int) bool, kept int, visit func(int, entry)) (int, error) {
	rc := &recorder{r: r, keep: out != nil}
	dec := xml.NewDecoder(rc)
	depth, n := 0, 0
	root := false
	var pkg entryParser
	var pkgStart int64
	malformed := func(format string, a ...any) error {
		return fmt.Errorf("%w: primary: "+format, append([]any{errMalformed}, a...)...)
	}
	write := func(b []byte) error {
		if out == nil || len(b) == 0 {
			return nil
		}
		_, err := out.Write(b)
		return err
	}
	for {
		off := dec.InputOffset()
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return n, malformed("%w", err)
		}
		if len(rc.buf) > maxPackageBytes || depth >= 2 && dec.InputOffset()-pkgStart > int64(maxPackageBytes) {
			return n, malformed("package element %d larger than %d bytes", n, maxPackageBytes)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			depth++
			switch {
			case depth == 1:
				if root || t.Name.Local != "metadata" {
					return n, malformed("root is <%s>", t.Name.Local)
				}
				root = true
				if err := write(rc.take(off)); err != nil {
					return n, err
				}
				tag := packagesAttr.ReplaceAll(rc.take(dec.InputOffset()), []byte(`${1}packages="`+strconv.Itoa(kept)+`"`))
				if err := write(tag); err != nil {
					return n, err
				}
			case depth == 2 && t.Name.Local == "package":
				if err := write(rc.take(off)); err != nil {
					return n, err
				}
				pkg.begin()
				pkgStart = off
			case depth == 2:
				return n, malformed("unexpected <%s> in <metadata>", t.Name.Local)
			default:
				pkg.start(t, depth)
			}
		case xml.CharData:
			pkg.text(t)
		case xml.EndElement:
			pkg.end()
			if depth == 2 {
				if visit != nil {
					visit(n, pkg.finish())
				}
				b := rc.take(dec.InputOffset())
				if drop == nil || !drop(n) {
					if err := write(b); err != nil {
						return n, err
					}
				}
				n++
			}
			depth--
		}
	}
	if depth != 0 || !root {
		return n, malformed("incomplete document")
	}
	return n, write(rc.buf)
}

// entryParser reads the entry of one <package> element of primary metadata
// from its tokens: begin at its start tag, start, text and end for what is
// in it, finish at its end tag. Its fields are what the tokens so far say.
type entryParser struct {
	e     entry
	field *string // what the text being read is for, nil for nothing
	buf   strings.Builder
}

func (p *entryParser) begin() { p.e, p.field = entry{size: -1}, nil }

func (p *entryParser) start(t xml.StartElement, depth int) {
	p.field = p.e.start(t, depth)
	p.buf.Reset()
}

func (p *entryParser) text(t xml.CharData) {
	if p.field != nil && p.buf.Len() <= maxFieldBytes {
		p.buf.Write(t)
	}
}

func (p *entryParser) end() {
	if p.field != nil {
		if p.buf.Len() <= maxFieldBytes {
			*p.field = strings.TrimSpace(p.buf.String())
		}
		p.field = nil
	}
}

func (p *entryParser) finish() entry {
	if p.e.sumType == "sha256" {
		p.e.digest = decodeDigest(p.e.sum)
	} else {
		p.e.sha1, _ = sha1Hex(p.e.sumType, p.e.sum)
	}
	p.e.normalizeEpoch()
	return p.e
}

// start handles a start tag at depth inside a <package> element: it
// records the attributes the entry needs and returns the field the
// element's text goes to, or nil.
func (e *entry) start(t xml.StartElement, depth int) *string {
	switch {
	case depth == 4 && t.Name.Local == "license":
		return &e.license
	case depth != 3:
		return nil
	}
	switch t.Name.Local {
	case "name":
		return &e.name
	case "arch":
		return &e.arch
	case "version":
		e.epoch, e.ver, e.rel = attr(t, "epoch"), attr(t, "ver"), attr(t, "rel")
	case "checksum":
		e.sumType = attr(t, "type")
		return &e.sum
	case "time":
		if s, err := strconv.ParseInt(attr(t, "file"), 10, 64); err == nil && s > 0 {
			e.published = time.Unix(s, 0).UTC()
		}
	case "size":
		if s, err := strconv.ParseInt(attr(t, "package"), 10, 64); err == nil {
			e.size = s
		}
	case "location":
		if attr(t, "base") == "" {
			e.href = attr(t, "href")
		}
	}
	return nil
}

// primaryIndex is parsed primary metadata: the entries by ordinal and the
// ordinal of each .rpm location.
type primaryIndex struct {
	entries []entry
	ok      []bool
	// byHref maps a location to its entry's ordinal, -1 for a location
	// listed twice with different content (served neither way).
	byHref map[string]int
	// byCoords maps the coordinates of each usable entry to its first
	// ordinal; built by lookupCoords when a delta rpm is first asked for.
	coordsOnce sync.Once
	byCoords   map[string]int
}

// lookupCoords returns the usable entry of the version c names.
func (idx *primaryIndex) lookupCoords(c coord.Coordinates) (entry, bool) {
	idx.coordsOnce.Do(func() {
		idx.byCoords = map[string]int{}
		for i, e := range idx.entries {
			if !idx.ok[i] {
				continue
			}
			if _, dup := idx.byCoords[e.coords().String()]; !dup {
				idx.byCoords[e.coords().String()] = i
			}
		}
	})
	i, ok := idx.byCoords[c.String()]
	if !ok {
		return entry{}, false
	}
	return idx.entries[i], true
}

// parsePrimaryWith reads decompressed primary metadata into a primaryIndex.
// An entry listed with a SHA-1 checksum only is unusable, unless allowSHA1:
// it is then held to that SHA-1.
func parsePrimaryWith(r io.Reader, allowSHA1 bool) (*primaryIndex, error) {
	idx := &primaryIndex{byHref: map[string]int{}}
	_, err := walkPrimary(r, nil, nil, 0, func(i int, e entry) {
		e.sum, e.sumType = "", ""
		if !allowSHA1 {
			e.sha1 = ""
		}
		ok := e.valid()
		idx.entries = append(idx.entries, e)
		idx.ok = append(idx.ok, ok)
		if !ok {
			return
		}
		if j, dup := idx.byHref[e.href]; dup && (j < 0 || idx.entries[j] != e) {
			idx.byHref[e.href] = -1
			return
		}
		idx.byHref[e.href] = i
	})
	if err != nil {
		return nil, err
	}
	idx.dropAmbiguous()
	return idx, nil
}

// dropAmbiguous marks unusable every entry of a version (coordinates)
// listed more than once with different content: policy judges a version
// once, by one entry's publish time, digest and licence, so the listing
// and a download could otherwise disagree about the others.
func (idx *primaryIndex) dropAmbiguous() {
	first := map[string]int{}
	bad := map[string]bool{}
	for i, e := range idx.entries {
		if !idx.ok[i] {
			continue
		}
		c := e.coords().String()
		if j, ok := first[c]; !ok {
			first[c] = i
		} else if o := idx.entries[j]; o.digest != e.digest || o.sha1 != e.sha1 || !o.published.Equal(e.published) || o.license != e.license {
			bad[c] = true
		}
	}
	for i, e := range idx.entries {
		if idx.ok[i] && bad[e.coords().String()] {
			idx.ok[i] = false
			if idx.byHref[e.href] == i {
				delete(idx.byHref, e.href)
			}
		}
	}
}

// decodeDigest parses a SHA-256 hex string; "" or anything else is the
// zero digest.
func decodeDigest(s string) blob.Digest {
	var d blob.Digest
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(d) {
		return blob.Digest{}
	}
	copy(d[:], b)
	return d
}

// decompressor returns a reader of the decompressed content of the
// metadata file href by its suffix. An xz file must have passed
// decompress.CheckXZ.
func decompressor(href string, r io.Reader) (io.Reader, error) {
	switch {
	case strings.HasSuffix(href, ".gz"):
		zr, err := gzip.NewReader(r)
		if err != nil {
			return nil, fmt.Errorf("%w: %s: %w", errMalformed, href, err)
		}
		return zr, nil
	case strings.HasSuffix(href, ".bz2"):
		return bzip2.NewReader(r), nil
	case strings.HasSuffix(href, ".xz"):
		zr, err := decompress.NewXZReader(r)
		return zr, decompressErr(href, err)
	case strings.HasSuffix(href, ".zst"):
		zr, err := decompress.NewZstdReader(r)
		return zr, decompressErr(href, err)
	case strings.HasSuffix(href, ".xml"):
		return r, nil
	}
	return nil, fmt.Errorf("%w: %s has a compression stowhouse does not know", errUnsupported, href)
}

// decompressErr maps an error of package decompress about href to
// errUnsupported (a window over its cap) or errMalformed; nil and other
// errors are returned as they are.
func decompressErr(href string, err error) error {
	switch {
	case errors.Is(err, decompress.ErrWindow):
		return fmt.Errorf("%w: %s: %w", errUnsupported, href, err)
	case errors.Is(err, decompress.ErrMalformed):
		return fmt.Errorf("%w: %s: %w", errMalformed, href, err)
	}
	return err
}

// checkedReader reads decompressed metadata, failing (never truncating)
// past left bytes, and at the end when its content is not the size and
// SHA-256 repomd.xml lists (when it lists them).
type checkedReader struct {
	r    io.Reader
	left int64
	read int64
	want int64 // -1: not listed
	// sum is the listed open-checksum (nil when not listed) and h its
	// hash: SHA-256, or SHA-1 when only that is listed.
	sum []byte
	h   hash.Hash
}

func newCheckedReader(r io.Reader, d dataRef) *checkedReader {
	left := int64(maxPrimaryBytes)
	if d.openSize >= 0 {
		left = d.openSize
	}
	c := &checkedReader{r: r, left: left, want: d.openSize, h: sha256.New()}
	switch {
	case !d.openDigest.IsZero():
		c.sum = d.openDigest[:]
	case d.openSHA1 != "":
		c.sum, _ = hex.DecodeString(d.openSHA1)
		c.h = sha1.New() //nolint:gosec // The open-checksum the repository lists.
	}
	return c
}

func (c *checkedReader) Read(p []byte) (int, error) {
	if c.left <= 0 {
		var one [1]byte
		if n, _ := io.ReadFull(c.r, one[:]); n > 0 {
			return 0, fmt.Errorf("%w: decompressed primary larger than its listed or allowed size", errMalformed)
		}
		return 0, c.finish()
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.r.Read(p)
	err = decompressErr("primary", err)
	c.left -= int64(n)
	c.read += int64(n)
	c.h.Write(p[:n])
	if errors.Is(err, io.EOF) {
		return n, c.finish()
	}
	return n, err
}

func (c *checkedReader) finish() error {
	if c.want >= 0 && c.read != c.want {
		return fmt.Errorf("%w: decompressed primary is %d bytes, repomd.xml lists %d", errMalformed, c.read, c.want)
	}
	if c.sum != nil && !bytes.Equal(c.h.Sum(nil), c.sum) {
		return fmt.Errorf("%w: decompressed primary does not match its open-checksum", errMalformed)
	}
	return io.EOF
}

// lru keeps values by key, least recently used out past max, and
// coalesces concurrent loads of one key. A failed load is not kept.
type lru[V any] struct {
	max int
	// evict, when set, is called with each value evicted.
	evict func(V)
	mu    sync.Mutex
	tick  uint64
	m     map[string]*lruEntry[V]
}

type lruEntry[V any] struct {
	ready chan struct{}
	v     V
	err   error
	used  uint64
}

// Cache sizes: a parsed Fedora primary takes some tens of MiB; a filter
// summary a bit per package.
const (
	indexCacheSize  = 4
	filterCacheSize = 16
	// spoolCacheSize bounds the filtered primaries spooled to local disk
	// per repository.
	spoolCacheSize = 4
)

// find returns a loaded value match reports.
func (c *lru[V]) find(match func(V) bool) (V, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, e := range c.m {
		select {
		case <-e.ready:
			if e.err == nil && match(e.v) {
				return e.v, true
			}
		default:
		}
	}
	var zero V
	return zero, false
}

// get returns the value for key, calling load when it is not cached or
// being loaded.
func (c *lru[V]) get(ctx context.Context, key string, load func() (V, error)) (V, error) {
	var zero V
	c.mu.Lock()
	if c.m == nil {
		c.m = map[string]*lruEntry[V]{}
	}
	c.tick++
	if e, ok := c.m[key]; ok {
		e.used = c.tick
		c.mu.Unlock()
		select {
		case <-e.ready:
			return e.v, e.err
		case <-ctx.Done():
			return zero, ctx.Err()
		}
	}
	e := &lruEntry[V]{ready: make(chan struct{}), used: c.tick}
	c.m[key] = e
	c.mu.Unlock()

	e.v, e.err = load()
	close(e.ready)

	c.mu.Lock()
	defer c.mu.Unlock()
	if e.err != nil {
		delete(c.m, key)
		return zero, e.err
	}
	for len(c.m) > c.max {
		var oldest string
		var at uint64
		for k, v := range c.m {
			if k != key && (at == 0 || v.used < at) {
				oldest, at = k, v.used
			}
		}
		if c.evict != nil {
			c.evict(c.m[oldest].v)
		}
		delete(c.m, oldest)
	}
	return e.v, nil
}
