package apt

import (
	"compress/bzip2"
	"compress/gzip"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/decompress"
)

// maxPackagesBytes bounds a decompressed Packages or Sources file whose Release does
// not list its uncompressed size (only its .gz or .bz2 variant): 256 MiB.
// Debian's largest (main, amd64) is about 50 MiB decompressed. Content
// past the bound is refused as malformed, never parsed truncated.
const maxPackagesBytes = 256 << 20

// owner is a package version an index lists a file for.
type owner struct {
	pkg, version string
}

// maxOwners bounds the versions of a source package remembered for one
// shared file (an upstream tarball every Debian revision of an upstream
// release lists). An archive keeps a handful.
const maxOwners = 32

// debEntry is a pool file as a verified index lists it: a .deb from one
// stanza of a Packages file, or one file of a source package from a
// Sources stanza.
type debEntry struct {
	// pkg and version are the stanza's Package and Version: the policy
	// coordinates.
	pkg, version string
	digest       blob.Digest
	size         int64
	// conflict marks a path listed twice with different content (or, in a
	// Packages file, for different packages or versions); such a file is
	// not served.
	conflict bool
	// others are the further versions a Sources file lists the same file
	// for, in index order: the upstream tarball of hello 2.10-2 is also
	// that of 2.10-3. Empty for a .deb.
	others []owner
}

// owners are the versions the file is listed for, the first stanza's
// first.
func (e debEntry) owners() []owner {
	return append([]owner{{e.pkg, e.version}}, e.others...)
}

// packagesIndex is an index file's entries by path below the archive root
// ("pool/main/h/hello/hello_2.10-3_amd64.deb"): a Packages file's stanzas
// by Filename, or a Sources file's files by Directory and name.
type packagesIndex map[string]debEntry

// add records e for file. A file listed again with other content is a
// conflict, and stays one. Listed again with the same content for another
// package version it is a conflict in a Packages file; in a Sources file
// (shared) that version becomes one more owner.
func (idx packagesIndex) add(file string, e debEntry, shared bool) {
	old, dup := idx[file]
	if !dup {
		idx[file] = e
		return
	}
	same := old.pkg == e.pkg && old.version == e.version
	switch {
	case old.conflict:
	case old.digest != e.digest || old.size != e.size, !same && !shared:
		old.conflict = true
	case !same && len(old.others) < maxOwners-1 && !slices.Contains(old.others, owner{e.pkg, e.version}):
		old.others = append(old.others, owner{e.pkg, e.version})
	}
	idx[file] = old
}

// packagesFields are the Packages fields parsePackages reads.
var packagesFields = map[string]bool{"package": true, "version": true, "filename": true, "size": true, "sha256": true}

// parsePackages reads a decompressed Packages file. A stanza without a
// usable Package, Version, Filename, Size or SHA256 is skipped: it names
// nothing stowhouse can verify. A Filename listed twice with different
// content is kept as a conflict, so neither version is served.
func parsePackages(r io.Reader) (packagesIndex, error) {
	idx := packagesIndex{}
	err := paragraphs(r, func(k string) bool { return packagesFields[k] }, func(f map[string]string) error {
		if e, file, ok := packagesEntry(f); ok {
			idx.add(file, e, false)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return idx, nil
}

// archivePath returns p, a path an index gives relative to the archive
// root, without the "./" a flat repository's indexes start it with
// (dpkg-scanpackages writes "Filename: ./hello_1.0_amd64.deb"), and
// whether it is then a relative path of safe segments.
func archivePath(p string) (string, bool) {
	for strings.HasPrefix(p, "./") {
		p = p[2:]
	}
	return p, validRelPath(p)
}

// packagesEntry builds the debEntry of one stanza and its Filename.
func packagesEntry(f map[string]string) (debEntry, string, bool) {
	file, okPath := archivePath(f["filename"])
	sum, err := hex.DecodeString(f["sha256"])
	if err != nil || len(sum) != 32 || !okPath {
		return debEntry{}, "", false
	}
	size, err := strconv.ParseInt(f["size"], 10, 64)
	if err != nil || size < 0 {
		return debEntry{}, "", false
	}
	e := debEntry{pkg: f["package"], version: f["version"], size: size}
	if !validOwner(e.pkg, e.version) {
		return debEntry{}, "", false
	}
	copy(e.digest[:], sum)
	return e, file, true
}

// validOwner reports whether pkg and version make policy coordinates.
func validOwner(pkg, version string) bool {
	return version != "" && (coord.Coordinates{Ecosystem: ecosystem, Name: pkg, Version: version}).Validate() == nil
}

// sourcesFields are the Sources fields parseSources reads.
var sourcesFields = map[string]bool{"package": true, "version": true, "directory": true, "checksums-sha256": true}

// parseSources reads a decompressed Sources file: per stanza (one version
// of a source package) the files of its Checksums-Sha256 list, "<sha256>
// <size> <name>" each, by their path below the archive root, which is the
// stanza's Directory and the name (the name alone without a Directory, or
// with ".", as in a flat repository's root). A stanza without a usable
// Package and Version, and a line without a usable digest, size or name
// (one safe segment), names nothing stowhouse can verify and is skipped;
// Files (MD5) and Checksums-Sha1 are not read. A path listed with two
// contents is a conflict; listed with one content by several versions it
// belongs to each of them (debEntry.others).
func parseSources(r io.Reader) (packagesIndex, error) {
	idx := packagesIndex{}
	err := paragraphs(r, func(k string) bool { return sourcesFields[k] }, func(f map[string]string) error {
		e := debEntry{pkg: f["package"], version: f["version"]}
		if !validOwner(e.pkg, e.version) {
			return nil
		}
		dir := strings.TrimRight(f["directory"], "/")
		for line := range strings.SplitSeq(f["checksums-sha256"], "\n") {
			col := strings.Fields(line)
			if len(col) != 3 || len(col[0]) != 64 || !config.ValidAptSegment(col[2]) {
				continue
			}
			sum, err := hex.DecodeString(col[0])
			size, err2 := strconv.ParseInt(col[1], 10, 64)
			if err != nil || err2 != nil || size < 0 {
				continue
			}
			file := col[2]
			if dir != "" && dir != "." {
				file = dir + "/" + file
			}
			file, ok := archivePath(file)
			if !ok {
				continue
			}
			e.size = size
			copy(e.digest[:], sum)
			idx.add(file, e, true)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return idx, nil
}

// decompressor returns a reader of the decompressed content of the
// Packages or Sources file variant p, or nil when stowhouse cannot decompress it
// (lz4: apt clients still get that variant, verified, but stowhouse reads
// another). An xz file must have passed decompress.CheckXZ.
func decompressor(p string, r io.Reader) (io.Reader, error) {
	switch {
	case strings.HasSuffix(p, ".gz"):
		zr, err := gzip.NewReader(r)
		if err != nil {
			return nil, fmt.Errorf("%w: %s: %w", errMalformed, p, err)
		}
		return zr, nil
	case strings.HasSuffix(p, ".xz"):
		zr, err := decompress.NewXZReader(r)
		return zr, decompressErr(err)
	case strings.HasSuffix(p, ".zst"):
		zr, err := decompress.NewZstdReader(r)
		return zr, decompressErr(err)
	case strings.HasSuffix(p, ".bz2"):
		return bzip2.NewReader(r), nil
	case path.Base(p) == packagesName || path.Base(p) == sourcesName:
		return r, nil
	}
	return nil, nil
}

// decompressErr wraps an error of package decompress (malformed data, a
// window over its cap) with errMalformed; nil and other errors are
// returned as they are.
func decompressErr(err error) error {
	if errors.Is(err, decompress.ErrMalformed) || errors.Is(err, decompress.ErrWindow) {
		return fmt.Errorf("%w: %w", errMalformed, err)
	}
	return err
}

// Index file names, without a compression suffix.
const (
	packagesName = "Packages"
	sourcesName  = "Sources"
)

// readableVariants are the Packages and Sources file variants stowhouse reads, in the
// order it tries them: the uncompressed file is often listed in Release
// but absent from the archive.
var readableVariants = []string{".gz", ".xz", ".zst", ".bz2", ""}

// limitedReader fails, rather than ends, past its limit, so a
// decompression bomb is refused instead of parsed as truncated.
type limitedReader struct {
	r    io.Reader
	left int64
}

func (l *limitedReader) Read(p []byte) (int, error) {
	if l.left <= 0 {
		var one [1]byte
		if n, _ := l.r.Read(one[:]); n > 0 {
			return 0, fmt.Errorf("%w: decompressed Packages larger than its listed size", errMalformed)
		}
		return 0, io.EOF
	}
	if int64(len(p)) > l.left {
		p = p[:l.left]
	}
	n, err := l.r.Read(p)
	l.left -= int64(n)
	return n, decompressErr(err)
}

// indexCache keeps parsed Packages files by the digest of the file they
// were parsed from, least recently used first out, and coalesces
// concurrent loads of one file.
type indexCache struct {
	max  int
	mu   sync.Mutex
	tick uint64
	m    map[blob.Digest]*cachedIndex
}

type cachedIndex struct {
	ready chan struct{}
	idx   packagesIndex
	err   error
	used  uint64
}

// defaultIndexCacheSize is how many parsed Packages files a handler keeps:
// a Debian main/binary-amd64 one takes some tens of MiB.
const defaultIndexCacheSize = 16

// get returns the index parsed from the file with digest d, calling load
// for it when it is not cached or being loaded. A failed load is not
// cached.
func (c *indexCache) get(ctx context.Context, d blob.Digest, load func() (packagesIndex, error)) (packagesIndex, error) {
	c.mu.Lock()
	if c.m == nil {
		c.m = map[blob.Digest]*cachedIndex{}
	}
	c.tick++
	if e, ok := c.m[d]; ok {
		e.used = c.tick
		c.mu.Unlock()
		select {
		case <-e.ready:
			return e.idx, e.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	e := &cachedIndex{ready: make(chan struct{}), used: c.tick}
	c.m[d] = e
	c.mu.Unlock()

	e.idx, e.err = load()
	close(e.ready)

	c.mu.Lock()
	defer c.mu.Unlock()
	if e.err != nil {
		delete(c.m, d)
		return nil, e.err
	}
	for len(c.m) > c.max {
		var oldest blob.Digest
		var at uint64
		for k, v := range c.m {
			if k == d {
				continue
			}
			if at == 0 || v.used < at {
				oldest, at = k, v.used
			}
		}
		delete(c.m, oldest)
	}
	return e.idx, nil
}
