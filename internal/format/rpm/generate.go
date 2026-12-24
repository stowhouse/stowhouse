package rpm

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// XML namespaces of repository metadata, as createrepo writes them.
const (
	nsCommon    = "http://linux.duke.edu/metadata/common"
	nsRPM       = "http://linux.duke.edu/metadata/rpm"
	nsFilelists = "http://linux.duke.edu/metadata/filelists"
	nsOther     = "http://linux.duke.edu/metadata/other"
	nsRepo      = "http://linux.duke.edu/metadata/repo"
)

// hostedEntry is one stored package of a metadata build.
type hostedEntry struct {
	file meta.HostedFile
	pkg  *rpmPackage
}

// generated is one build of a hosted repository's metadata: repomd.xml
// and the files it lists by path below the repository.
type generated struct {
	repomd []byte
	files  map[string][]byte
}

// maxMetadataBytes bounds each generated metadata document before
// compression. A variable so that tests can shrink it.
var maxMetadataBytes int64 = 1 << 30

// fileLister returns the full file list of an entry: the cache keeps
// only the files primary lists, so a build rereads the rest.
type fileLister func(hostedEntry) ([]rpmFile, error)

// doc is one metadata document being written: XML is gzip-compressed as
// it is produced, with the SHA-256 and size of both forms.
type doc struct {
	gz       bytes.Buffer
	zw       *gzip.Writer
	open     hash.Hash
	openSize int64
}

func newDoc() *doc {
	d := &doc{open: sha256.New()}
	// A valid level: nothing here can fail.
	d.zw, _ = gzip.NewWriterLevel(&d.gz, gzip.BestCompression)
	return d
}

// flush moves what x holds into the document.
func (d *doc) flush(x *xmlWriter) error {
	d.openSize += int64(len(x.b))
	if d.openSize > maxMetadataBytes {
		return fmt.Errorf("rpm: generated metadata larger than %d bytes", maxMetadataBytes)
	}
	d.open.Write(x.b)
	_, _ = d.zw.Write(x.b) // into a bytes.Buffer
	x.b = x.b[:0]
	return nil
}

// generate builds createrepo-style metadata of entries: primary,
// filelists and other, each gzip-compressed (as it is written, never held
// uncompressed) and stored at a path named by its SHA-256 (createrepo's
// unique metadata file names), and the repomd.xml listing each one's
// checksum, open-checksum and sizes, with revision as its revision and
// every timestamp. The bytes are a function of the entries (in any
// order), their file lists, extras and revision alone. extras, the
// uploaded documents, follow as updateinfo, group and group_gz. A document larger than
// maxMetadataBytes, or a file list that cannot be read, fails it.
func generate(entries []hostedEntry, revision int64, extras []extraDoc, files fileLister) (generated, error) {
	entries = slices.Clone(entries)
	slices.SortFunc(entries, func(a, b hostedEntry) int {
		return cmp.Or(cmp.Compare(a.pkg.name, b.pkg.name), cmp.Compare(a.pkg.epoch, b.pkg.epoch), cmp.Compare(a.pkg.ver, b.pkg.ver),
			cmp.Compare(a.pkg.rel, b.pkg.rel), cmp.Compare(a.pkg.arch, b.pkg.arch), cmp.Compare(a.file.Path, b.file.Path))
	})
	g := generated{files: map[string][]byte{}}
	rev := strconv.FormatInt(revision, 10)
	n := strconv.Itoa(len(entries))
	var md xmlWriter
	md.raw(`<?xml version="1.0" encoding="UTF-8"?>` + "\n" + `<repomd xmlns="` + nsRepo + `" xmlns:rpm="` + nsRPM + `">` + "\n")
	md.raw("  <revision>" + rev + "</revision>\n")
	for _, kind := range []struct {
		typ, start, end string
		write           func(*xmlWriter, hostedEntry) error
	}{
		{"primary", `<metadata xmlns="` + nsCommon + `" xmlns:rpm="` + nsRPM + `" packages="` + n + `">`, "</metadata>", writePrimary},
		{"filelists", `<filelists xmlns="` + nsFilelists + `" packages="` + n + `">`, "</filelists>", func(x *xmlWriter, e hostedEntry) error {
			fs, err := files(e)
			if err != nil {
				return err
			}
			writeFilelists(x, e, fs)
			return nil
		}},
		{"other", `<otherdata xmlns="` + nsOther + `" packages="` + n + `">`, "</otherdata>", writeOther},
	} {
		d := newDoc()
		var x xmlWriter
		x.raw(`<?xml version="1.0" encoding="UTF-8"?>` + "\n" + kind.start + "\n")
		for _, e := range entries {
			if err := kind.write(&x, e); err != nil {
				return generated{}, err
			}
			if err := d.flush(&x); err != nil {
				return generated{}, err
			}
		}
		x.raw(kind.end + "\n")
		if err := d.flush(&x); err != nil {
			return generated{}, err
		}
		_ = d.zw.Close()
		gz := d.gz.Bytes()
		sum := sha256.Sum256(gz)
		href := "repodata/" + hex.EncodeToString(sum[:]) + "-" + kind.typ + ".xml.gz"
		g.files[href] = gz
		md.data(kind.typ, href, rev, sum[:], len(gz), d.open.Sum(nil), d.openSize)
	}
	for _, e := range extras {
		open := sha256.Sum256(e.raw)
		if e.doc.plainType != "" {
			href := "repodata/" + hex.EncodeToString(open[:]) + "-" + e.doc.base + "." + e.doc.ext
			g.files[href] = e.raw
			md.data(e.doc.plainType, href, rev, open[:], len(e.raw), nil, 0)
		}
		gz := hosted.Gzip(e.raw)
		sum := sha256.Sum256(gz)
		href := "repodata/" + hex.EncodeToString(sum[:]) + "-" + e.doc.base + "." + e.doc.ext + ".gz"
		g.files[href] = gz
		md.data(e.doc.typ, href, rev, sum[:], len(gz), open[:], int64(len(e.raw)))
	}
	md.raw("</repomd>\n")
	g.repomd = md.Bytes()
	return g, nil
}

// data writes one <data> entry of repomd.xml: a file of size bytes with
// SHA-256 sum at href and, when open is set, its decompressed content's
// SHA-256 and size.
func (x *xmlWriter) data(typ, href, rev string, sum []byte, size int, open []byte, openSize int64) {
	x.raw(`  <data type="` + typ + `">` + "\n")
	x.raw(`    <checksum type="sha256">` + hex.EncodeToString(sum) + "</checksum>\n")
	if open != nil {
		x.raw(`    <open-checksum type="sha256">` + hex.EncodeToString(open) + "</open-checksum>\n")
	}
	x.raw(`    <location href="` + href + `"/>` + "\n")
	x.raw("    <timestamp>" + rev + "</timestamp>\n")
	x.raw("    <size>" + strconv.Itoa(size) + "</size>\n")
	if open != nil {
		x.raw("    <open-size>" + strconv.FormatInt(openSize, 10) + "</open-size>\n")
	}
	x.raw("  </data>\n")
}

// primaryFile reports whether primary metadata lists path, as createrepo
// decides: configuration files and executables, which dependencies name.
func primaryFile(path string) bool {
	return strings.HasPrefix(path, "/etc/") || strings.Contains(path, "bin/") || path == "/usr/lib/sendmail"
}

func writePrimary(x *xmlWriter, e hostedEntry) error {
	p := e.pkg
	x.raw(`<package type="rpm">` + "\n")
	x.elem("  ", "name", p.name)
	x.elem("  ", "arch", p.arch)
	x.version("  ", p)
	x.raw(`  <checksum type="sha256" pkgid="YES">` + e.file.Digest.Hex() + "</checksum>\n")
	x.elem("  ", "summary", p.summary)
	x.elem("  ", "description", p.description)
	x.elem("  ", "packager", p.packager)
	x.elem("  ", "url", p.url)
	x.raw(`  <time file="` + strconv.FormatInt(e.file.CreatedAt.Unix(), 10) + `" build="` + strconv.FormatInt(p.buildTime, 10) + `"/>` + "\n")
	x.raw(`  <size package="` + strconv.FormatInt(e.file.Size, 10) + `" installed="` + strconv.FormatInt(p.installedSize, 10) +
		`" archive="` + strconv.FormatInt(p.archiveSize, 10) + `"/>` + "\n")
	x.raw(`  <location href="`)
	x.attr(e.file.Path)
	x.raw(`"/>` + "\n  <format>\n")
	x.elem("    ", "rpm:license", p.license)
	x.elem("    ", "rpm:vendor", p.vendor)
	x.elem("    ", "rpm:group", p.group)
	x.elem("    ", "rpm:buildhost", p.buildHost)
	x.elem("    ", "rpm:sourcerpm", p.srcRPM)
	x.raw(`    <rpm:header-range start="` + strconv.FormatInt(p.headerStart, 10) + `" end="` + strconv.FormatInt(p.headerEnd, 10) + `"/>` + "\n")
	for _, l := range []struct {
		tag  string
		deps []dep
	}{{"provides", p.provides}, {"requires", p.requires}, {"conflicts", p.conflicts}, {"obsoletes", p.obsoletes}} {
		x.deps(l.tag, l.deps)
	}
	for _, f := range p.primaryFiles {
		x.file("    ", f)
	}
	x.raw("  </format>\n</package>\n")
	return nil
}

func writeFilelists(x *xmlWriter, e hostedEntry, files []rpmFile) {
	x.pkgStart(e)
	for _, f := range files {
		x.file("  ", f)
	}
	x.raw("</package>\n")
}

func writeOther(x *xmlWriter, e hostedEntry) error {
	x.pkgStart(e)
	for _, c := range e.pkg.changelogs {
		x.raw(`  <changelog author="`)
		x.attr(c.author)
		x.raw(`" date="` + strconv.FormatInt(c.date, 10) + `">`)
		x.text(c.text)
		x.raw("</changelog>\n")
	}
	x.raw("</package>\n")
	return nil
}

// xmlWriter writes metadata XML: markup verbatim, text and attribute
// values escaped.
type xmlWriter struct{ b []byte }

func (x *xmlWriter) raw(s string) { x.b = append(x.b, s...) }

// Bytes returns what was written.
func (x *xmlWriter) Bytes() []byte { return x.b }

// String returns what was written.
func (x *xmlWriter) String() string { return string(x.b) }

// text writes s escaped as character data. A character XML does not
// allow (most control characters) is written as U+FFFD.
func (x *xmlWriter) text(s string) { x.escape(s, false) }

// attr writes s escaped for a double-quoted attribute value.
func (x *xmlWriter) attr(s string) { x.escape(s, true) }

func (x *xmlWriter) escape(s string, attr bool) {
	for _, r := range s {
		switch {
		case r == '&':
			x.raw("&amp;")
		case r == '<':
			x.raw("&lt;")
		case r == '>':
			x.raw("&gt;")
		case attr && r == '"':
			x.raw("&quot;")
		case attr && (r == '\n' || r == '\r' || r == '\t'):
			x.raw("&#" + strconv.Itoa(int(r)) + ";")
		case r == '\n' || r == '\r' || r == '\t':
			x.b = append(x.b, byte(r))
		case r < 0x20 || r == 0xfffe || r == 0xffff:
			x.b = utf8.AppendRune(x.b, utf8.RuneError)
		default:
			x.b = utf8.AppendRune(x.b, r)
		}
	}
}

// elem writes <name>text</name> on a line, or <name/> for empty text.
func (x *xmlWriter) elem(indent, name, text string) {
	if text == "" {
		x.raw(indent + "<" + name + "/>\n")
		return
	}
	x.raw(indent + "<" + name + ">")
	x.text(text)
	x.raw("</" + name + ">\n")
}

// version writes p's <version>, its epoch "0" when it has none.
func (x *xmlWriter) version(indent string, p *rpmPackage) {
	x.raw(indent + `<version epoch="`)
	x.attr(cmp.Or(p.epoch, "0"))
	x.raw(`" ver="`)
	x.attr(p.ver)
	x.raw(`" rel="`)
	x.attr(p.rel)
	x.raw(`"/>` + "\n")
}

// pkgStart writes the <package> start of filelists and other metadata.
func (x *xmlWriter) pkgStart(e hostedEntry) {
	x.raw(`<package pkgid="` + e.file.Digest.Hex() + `" name="`)
	x.attr(e.pkg.name)
	x.raw(`" arch="`)
	x.attr(e.pkg.arch)
	x.raw(`">` + "\n")
	x.version("  ", e.pkg)
}

// deps writes one dependency list, nothing when it is empty.
func (x *xmlWriter) deps(tag string, deps []dep) {
	if len(deps) == 0 {
		return
	}
	x.raw("    <rpm:" + tag + ">\n")
	for _, d := range deps {
		x.raw(`      <rpm:entry name="`)
		x.attr(d.name)
		x.raw(`"`)
		if d.flags != "" {
			x.raw(` flags="` + d.flags + `" epoch="`)
			x.attr(d.epoch)
			x.raw(`" ver="`)
			x.attr(d.ver)
			x.raw(`"`)
			if d.rel != "" {
				x.raw(` rel="`)
				x.attr(d.rel)
				x.raw(`"`)
			}
		}
		if d.pre {
			x.raw(` pre="1"`)
		}
		x.raw("/>\n")
	}
	x.raw("    </rpm:" + tag + ">\n")
}

// file writes one <file>, typed dir or ghost.
func (x *xmlWriter) file(indent string, f rpmFile) {
	x.raw(indent + "<file")
	switch {
	case f.dir:
		x.raw(` type="dir"`)
	case f.ghost:
		x.raw(` type="ghost"`)
	}
	x.raw(">")
	x.text(f.path)
	x.raw("</file>\n")
}
