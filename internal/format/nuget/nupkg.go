package nuget

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"unicode/utf16"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/version"
)

// A .nupkg is untrusted: a proxied one is what a stranger published, and a
// pushed one is what a client sent. stowhouse unpacks one member, the
// .nuspec at the root, and judges the others by the zip's directory alone.
const (
	// maxNuspecBytes bounds a decompressed .nuspec. nuget.org's own limit
	// is 1 MiB.
	maxNuspecBytes = 1 << 20
	// maxDirectoryBytes bounds a zip's central directory, which is read
	// into memory whole.
	maxDirectoryBytes = 32 << 20
	// maxUnpackedBytes bounds what the directory of a pushed package says
	// its files unpack to.
	maxUnpackedBytes = 4 << 30
	// maxText bounds, in bytes, each descriptive field kept of a nuspec.
	maxText = 4000
	// maxDependencies bounds a manifest's dependencies, over all groups.
	maxDependencies = 10000
)

// errPackage is wrapped by errors for content that is not a usable .nupkg.
var errPackage = errors.New("not a NuGet package")

func badPackage(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errPackage, fmt.Sprintf(format, args...))
}

// manifest is what stowhouse reads of a .nuspec.
type manifest struct {
	entry
	// id is the package id in lowercase.
	id     string
	parsed version.NuGet
	// symbols is whether it is a symbol package (.snupkg).
	symbols bool
	// raw is the .nuspec itself.
	raw []byte
}

// matches reports whether m is version vers of package id, both as stored.
func (m *manifest) matches(id, vers string) bool { return m.id == id && m.parsed.String() == vers }

const (
	endRecordLen = 22
	endSignature = "PK\x05\x06"
)

// openZip opens the zip in r after checking that its directory is of a
// size to read into memory: zip.NewReader allocates for every record.
func openZip(r io.ReaderAt, size int64) (*zip.Reader, error) {
	tail := make([]byte, min(size, endRecordLen+0xffff))
	if _, err := r.ReadAt(tail, size-int64(len(tail))); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("nuget: reading the package: %w", err)
	}
	// The end record is the last one whose comment ends the file.
	i := len(tail) - endRecordLen
	for ; i >= 0; i-- {
		if string(tail[i:i+4]) == endSignature && int(binary.LittleEndian.Uint16(tail[i+20:])) == len(tail)-i-endRecordLen {
			break
		}
	}
	if i < 0 {
		return nil, badPackage("no zip archive")
	}
	files, dir, offset := binary.LittleEndian.Uint16(tail[i+10:]), binary.LittleEndian.Uint32(tail[i+12:]), binary.LittleEndian.Uint32(tail[i+16:])
	switch {
	case files == 0xffff || dir == 0xffffffff || offset == 0xffffffff:
		// The values are in a zip64 record.
		return nil, badPackage("a zip with 65535 files or more, or of 4 GiB")
	case dir > maxDirectoryBytes:
		return nil, badPackage("the zip's directory has %d bytes, more than %d", dir, maxDirectoryBytes)
	}
	zr, err := zip.NewReader(r, size)
	if err != nil && !errors.Is(err, zip.ErrInsecurePath) {
		return nil, badPackage("%v", err)
	}
	return zr, nil
}

// readPackage reads the manifest of the .nupkg in r. A package must have
// exactly one .nuspec at its root: with two, which one a client reads is
// its zip library's choice.
func readPackage(r io.ReaderAt, size int64) (*manifest, *zip.Reader, error) {
	zr, err := openZip(r, size)
	if err != nil {
		return nil, nil, err
	}
	var spec *zip.File
	for _, f := range zr.File {
		if strings.ContainsAny(f.Name, `/\`) || !strings.HasSuffix(strings.ToLower(f.Name), ".nuspec") {
			continue
		}
		if spec != nil {
			return nil, nil, badPackage("more than one .nuspec at its root")
		}
		spec = f
	}
	if spec == nil {
		return nil, nil, badPackage("no .nuspec at its root")
	}
	rc, err := spec.Open()
	if err != nil {
		return nil, nil, badPackage("%.100q: %v", spec.Name, err)
	}
	defer rc.Close()
	raw, err := io.ReadAll(io.LimitReader(rc, maxNuspecBytes+1))
	switch {
	case err != nil:
		return nil, nil, badPackage("%.100q: %v", spec.Name, err)
	case len(raw) > maxNuspecBytes:
		return nil, nil, badPackage("%.100q is larger than %d bytes", spec.Name, maxNuspecBytes)
	}
	m, err := parseNuspec(raw)
	return m, zr, err
}

// readPushed reads the manifest of a pushed .nupkg and checks what every
// restore of it will unpack: no name that leaves the directory it is
// unpacked to, none twice, and no more than maxUnpackedBytes.
func readPushed(r io.ReaderAt, size int64) (*manifest, error) {
	m, zr, err := readPackage(r, size)
	if err != nil {
		return nil, err
	}
	var total uint64
	seen := make(map[string]bool, len(zr.File))
	for _, f := range zr.File {
		// The names in a package are escaped as URLs are.
		name, err := url.PathUnescape(f.Name)
		if err != nil {
			name = f.Name
		}
		if !safePath(name) {
			return nil, badPackage("the file name %.100q leaves the package's directory", f.Name)
		}
		folded := strings.ToLower(name)
		if seen[folded] {
			return nil, badPackage("two files named %.100q", f.Name)
		}
		seen[folded] = true
		total += min(f.UncompressedSize64, maxUnpackedBytes+1)
		if total > maxUnpackedBytes {
			return nil, badPackage("its files unpack to more than %d bytes", int64(maxUnpackedBytes))
		}
		if mode := f.Mode(); !mode.IsRegular() && !mode.IsDir() {
			return nil, badPackage("%.100q is neither a file nor a directory", f.Name)
		}
	}
	return m, nil
}

// safePath reports whether name, a file in a package, is a relative path
// that stays below the directory it is unpacked to on every system.
func safePath(name string) bool {
	if name == "" || name[0] == '/' || strings.ContainsAny(name, "\\:\x00") {
		return false
	}
	for seg := range strings.SplitSeq(strings.TrimSuffix(name, "/"), "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

// rawNuspec decodes a .nuspec. The elements that identify the package are
// slices, so that a repeated one is noticed: it must not tell stowhouse
// one thing and a client another.
type rawNuspec struct {
	XMLName  xml.Name      `xml:"package"`
	Metadata []rawMetadata `xml:"metadata"`
}

type rawMetadata struct {
	MinClientVersion string   `xml:"minClientVersion,attr"`
	ID               []string `xml:"id"`
	Version          []string `xml:"version"`
	Title            string   `xml:"title"`
	Authors          string   `xml:"authors"`
	Description      string   `xml:"description"`
	Summary          string   `xml:"summary"`
	Tags             string   `xml:"tags"`
	Language         string   `xml:"language"`
	IconURL          string   `xml:"iconUrl"`
	ProjectURL       string   `xml:"projectUrl"`
	LicenseURL       string   `xml:"licenseUrl"`
	Licenses         []struct {
		Type string `xml:"type,attr"`
		Text string `xml:",chardata"`
	} `xml:"license"`
	RequireLicenseAcceptance string `xml:"requireLicenseAcceptance"`
	Dependencies             []struct {
		Groups []struct {
			TargetFramework string          `xml:"targetFramework,attr"`
			Dependencies    []rawDependency `xml:"dependency"`
		} `xml:"group"`
		Dependencies []rawDependency `xml:"dependency"`
	} `xml:"dependencies"`
	PackageTypes []struct {
		Types []struct {
			Name string `xml:"name,attr"`
		} `xml:"packageType"`
	} `xml:"packageTypes"`
}

type rawDependency struct {
	ID      string `xml:"id,attr"`
	Version string `xml:"version,attr"`
}

// parseNuspec reads a .nuspec: one <package> element with one <metadata>,
// which has one <id> and one <version>. encoding/xml reads no DTD and
// expands no entity but XML's own five, so the document cannot make
// stowhouse fetch anything or expand without bound.
func parseNuspec(raw []byte) (*manifest, error) {
	doc, converted := utf8Text(raw)
	dec := xml.NewDecoder(bytes.NewReader(doc)) //nolint:gosec // See above; the document is bounded by its callers.
	dec.CharsetReader = func(charset string, in io.Reader) (io.Reader, error) {
		if converted {
			return in, nil // the declaration names what doc was
		}
		switch strings.ToLower(charset) {
		case "utf-8", "us-ascii", "ascii":
			return in, nil
		case "iso-8859-1", "windows-1252":
			b, err := io.ReadAll(in)
			if err != nil {
				return nil, err
			}
			rs := make([]rune, len(b))
			for i, c := range b {
				rs[i] = rune(c)
			}
			return strings.NewReader(string(rs)), nil
		}
		return nil, fmt.Errorf("encoding %.40q is not supported", charset)
	}
	var x rawNuspec
	if err := dec.Decode(&x); err != nil {
		return nil, badPackage("its .nuspec is not one: %v", err)
	}
	if len(x.Metadata) != 1 || len(x.Metadata[0].ID) != 1 || len(x.Metadata[0].Version) != 1 {
		return nil, badPackage("its .nuspec needs one <metadata> with one <id> and one <version>")
	}
	md := x.Metadata[0]
	id, vers := strings.TrimSpace(md.ID[0]), strings.TrimSpace(md.Version[0])
	if !validID(id) {
		return nil, badPackage("its id %.120q is not letters, digits and '_' of ASCII, joined by single '.' or '-', of at most %d characters", id, maxIDLen)
	}
	v, ok := parseVersion(vers)
	if !ok {
		return nil, badPackage("its version %.120q is not a NuGet version", vers)
	}
	m := &manifest{id: NormalizeID(id), parsed: v, raw: raw}
	m.entry = entry{
		ID: id, Version: vers, Title: clip(md.Title), Description: clip(md.Description), Summary: clip(md.Summary), Language: clip(md.Language),
		IconURL: clip(md.IconURL), ProjectURL: clip(md.ProjectURL), LicenseURL: clip(md.LicenseURL), MinClientVersion: clip(md.MinClientVersion),
	}
	for a := range strings.SplitSeq(string(clip(md.Authors)), ",") {
		if a = strings.TrimSpace(a); a != "" {
			m.Authors = append(m.Authors, a)
		}
	}
	m.Tags = texts{string(clip(md.Tags))}.words()
	m.RequireLicenseAcceptance.v = strings.TrimSpace(md.RequireLicenseAcceptance) == "true"
	if len(md.Licenses) == 1 && strings.EqualFold(md.Licenses[0].Type, "expression") {
		m.LicenseExpression = clip(md.Licenses[0].Text)
	}
	n := 0
	add := func(framework string, deps []rawDependency) {
		g := dependencyGroup{TargetFramework: clip(framework)}
		for _, d := range deps {
			g.Dependencies = append(g.Dependencies, dependency{ID: clip(d.ID), Range: clip(d.Version)})
		}
		n += len(deps) + 1
		m.DependencyGroups.v = append(m.DependencyGroups.v, g)
	}
	for _, d := range md.Dependencies {
		if len(d.Dependencies) > 0 {
			add("", d.Dependencies)
		}
		for _, g := range d.Groups {
			add(g.TargetFramework, g.Dependencies)
		}
	}
	if n > maxDependencies {
		return nil, badPackage("its .nuspec has more than %d dependencies", maxDependencies)
	}
	for _, ts := range md.PackageTypes {
		for _, t := range ts.Types {
			m.symbols = m.symbols || strings.EqualFold(t.Name, "SymbolsPackage")
		}
	}
	return m, nil
}

// clip is s without surrounding space and cut at maxText bytes, as text a
// JSON document and Postgres can hold.
func clip(s string) text {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\x00", ""))
	if len(s) > maxText {
		s = s[:maxText]
	}
	return text(strings.ToValidUTF8(s, ""))
}

// utf8Text returns b without its byte order mark, and from UTF-16 when the
// mark says so (converted).
func utf8Text(b []byte) (doc []byte, converted bool) {
	var order binary.ByteOrder
	switch {
	case bytes.HasPrefix(b, []byte("\xef\xbb\xbf")):
		return b[3:], false
	case bytes.HasPrefix(b, []byte("\xff\xfe")):
		order = binary.LittleEndian
	case bytes.HasPrefix(b, []byte("\xfe\xff")):
		order = binary.BigEndian
	default:
		return b, false
	}
	b = b[2:]
	units := make([]uint16, len(b)/2)
	for i := range units {
		units[i] = order.Uint16(b[2*i:])
	}
	return []byte(string(utf16.Decode(units))), true
}

// readerAtChunk is how much of a stored package one read fetches.
const readerAtChunk = 256 << 10

// blobReader reads a stored blob at any offset, a chunk at a time, keeping
// the chunk it read last. It is not safe for concurrent use.
type blobReader struct {
	ctx   context.Context //nolint:containedctx // An io.ReaderAt has no other way to carry it; it lives for one call.
	blobs blob.Store
	d     blob.Digest
	size  int64
	// at and chunk are the chunk held.
	at    int64
	chunk []byte
	// err is the store's failure, which a reader of the zip would take
	// for a malformed one.
	err error
}

func (b *blobReader) ReadAt(p []byte, off int64) (int, error) {
	n := 0
	for n < len(p) {
		pos := off + int64(n)
		if pos >= b.size {
			return n, io.EOF
		}
		if pos < b.at || pos >= b.at+int64(len(b.chunk)) {
			if err := b.load(pos - pos%readerAtChunk); err != nil {
				b.err = err
				return n, err
			}
		}
		n += copy(p[n:], b.chunk[pos-b.at:])
	}
	return n, nil
}

func (b *blobReader) load(at int64) error {
	br := format.ByteRange{Start: at, End: min(at+readerAtChunk, b.size) - 1, Size: b.size}
	rc, err := format.StoreRange(b.ctx, b.blobs, b.d, br)
	if rc == nil && err == nil { // a store without ranged reads
		rc, err = format.WholeRange(b.ctx, b.blobs, b.d, br)
	}
	if err != nil {
		return err
	}
	defer rc.Close()
	chunk := make([]byte, min(readerAtChunk, b.size-at))
	if _, err := io.ReadFull(rc, chunk); err != nil {
		return err
	}
	b.at, b.chunk = at, chunk
	return nil
}

// readStored reads the manifest of a stored package.
func readStored(ctx context.Context, blobs blob.Store, d blob.Digest, size int64) (*manifest, error) {
	br := &blobReader{ctx: ctx, blobs: blobs, d: d, size: size}
	m, _, err := readPackage(br, size)
	if br.err != nil {
		return nil, fmt.Errorf("nuget: reading %s: %w", d, br.err)
	}
	return m, err
}
