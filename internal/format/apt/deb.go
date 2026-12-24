package apt

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/decompress"
)

// Bounds on what reading a .deb's control file reads. A control archive
// holds the control file, the md5sums and the maintainer scripts: some
// KiB, rarely more than a few hundred.
const (
	// maxDebianBinary bounds the debian-binary member ("2.0\n").
	maxDebianBinary = 64
	// maxControlMember bounds the control.tar member as stored.
	maxControlMember = 4 << 20
	// maxControlFile bounds the control file itself.
	maxControlFile = 1 << 20
	// maxReservedMembers bounds the "_"-prefixed members dpkg skips
	// between debian-binary and the control archive.
	maxReservedMembers = 8
	// maxControlFields bounds the fields of one control file.
	maxControlFields = 256
)

// maxControlTar bounds the control archive once decompressed, so that a
// small compressed stream cannot expand without limit. A variable for tests.
var maxControlTar int64 = 16 << 20

// errDeb is wrapped by every error about an uploaded file that is not a
// .deb stowhouse can index. Its messages are safe to show the client.
var errDeb = errors.New("not a valid .deb")

func debErr(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errDeb, fmt.Sprintf(format, args...))
}

// arMagic starts every ar archive.
const arMagic = "!<arch>\n"

// arHeaderLen is the length of an ar member header.
const arHeaderLen = 60

// arReader reads the members of a common-format ar archive, the container
// of a .deb: an 8-byte magic, then members each with a 60-byte header and
// their data padded to an even length. It reads sequentially and never
// seeks, so it reads only as far as its caller asks.
type arReader struct {
	r    io.Reader
	left int64 // unread bytes of the current member
	pad  bool  // the current member is followed by a padding byte
}

// newArReader checks r's magic and returns a reader positioned before its
// first member.
func newArReader(r io.Reader) (*arReader, error) {
	var magic [len(arMagic)]byte
	if _, err := io.ReadFull(r, magic[:]); err != nil || string(magic[:]) != arMagic {
		return nil, debErr("not an ar archive")
	}
	return &arReader{r: r}, nil
}

// Next skips what is left of the current member and returns the name and
// size of the next one. The end of the archive is io.EOF.
func (a *arReader) Next() (string, int64, error) {
	skip := a.left
	if a.pad {
		skip++
	}
	if skip > 0 {
		if n, err := io.CopyN(io.Discard, a.r, skip); err != nil {
			// The padding byte of the last member may be missing.
			if n < a.left || !errors.Is(err, io.EOF) {
				return "", 0, debErr("truncated ar member")
			}
		}
	}
	a.left, a.pad = 0, false
	var h [arHeaderLen]byte
	n, err := io.ReadFull(a.r, h[:])
	switch {
	case n == 0 && errors.Is(err, io.EOF):
		return "", 0, io.EOF
	case err != nil:
		return "", 0, debErr("truncated ar header")
	case string(h[58:60]) != "`\n":
		return "", 0, debErr("bad ar header terminator")
	}
	name := strings.TrimRight(string(h[0:16]), " ")
	// GNU ar ends names with '/'; dpkg-deb does not, and accepts both.
	name = strings.TrimSuffix(name, "/")
	if name == "" || !printableASCII(name) || strings.ContainsRune(name, '/') {
		return "", 0, debErr("bad ar member name %q", name)
	}
	sizeField := strings.TrimRight(string(h[48:58]), " ")
	size, err := strconv.ParseInt(sizeField, 10, 64)
	if err != nil || size < 0 || sizeField == "" || sizeField[0] < '0' || sizeField[0] > '9' {
		return "", 0, debErr("bad ar member size %q", sizeField)
	}
	a.left, a.pad = size, size%2 == 1
	return name, size, nil
}

// Read reads the current member's data.
func (a *arReader) Read(p []byte) (int, error) {
	if a.left <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > a.left {
		p = p[:a.left]
	}
	n, err := a.r.Read(p)
	a.left -= int64(n)
	if errors.Is(err, io.EOF) && a.left > 0 {
		return n, debErr("truncated ar member")
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return n, err
	}
	if a.left == 0 {
		return n, io.EOF
	}
	return n, nil
}

func printableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] > '~' {
			return false
		}
	}
	return true
}

// readControlFile returns the control file of the .deb r reads, reading
// only up to the header of the member after the control archive (which
// must be data.tar.*): debian-binary (format 2.x), any reserved
// "_"-prefixed members, then control.tar, control.tar.gz, control.tar.xz
// or control.tar.zst (an xz dictionary or zstd window over 64 MiB is
// refused, package decompress). Everything is bounded (see the constants
// above); an error wraps errDeb.
func readControlFile(r io.Reader) ([]byte, error) {
	ar, err := newArReader(r)
	if err != nil {
		return nil, err
	}
	name, size, err := ar.Next()
	if err != nil || name != "debian-binary" || size > maxDebianBinary {
		return nil, debErr("the first member must be debian-binary")
	}
	ver, err := io.ReadAll(ar)
	if err != nil {
		return nil, err
	}
	if !bytes.HasPrefix(ver, []byte("2.")) || !bytes.HasSuffix(ver, []byte("\n")) {
		return nil, debErr("unsupported .deb format version %q", bytes.TrimSpace(ver))
	}
	for range maxReservedMembers + 1 {
		if name, size, err = ar.Next(); err != nil {
			return nil, debErr("no control archive")
		}
		if !strings.HasPrefix(name, "_") {
			break
		}
	}
	if size > maxControlMember {
		return nil, debErr("control archive is larger than %d bytes", maxControlMember)
	}
	var tr io.Reader
	switch name {
	case "control.tar":
		tr = ar
	case "control.tar.gz":
		zr, err := gzip.NewReader(ar)
		if err != nil {
			return nil, debErr("control.tar.gz is not gzip")
		}
		defer zr.Close()
		tr = zr
	case "control.tar.xz":
		// The xz check reads the member twice: it is buffered, bounded
		// by maxControlMember above.
		member, err := io.ReadAll(ar)
		if err != nil {
			return nil, debErr("control.tar.xz is truncated")
		}
		open := func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(member)), nil }
		if err := decompress.CheckXZ(open); err != nil {
			return nil, debErr("control.tar.xz: %v", err)
		}
		xr, err := decompress.NewXZReader(bytes.NewReader(member))
		if err != nil {
			return nil, debErr("control.tar.xz: %v", err)
		}
		defer xr.Close()
		tr = xr
	case "control.tar.zst":
		zr, err := decompress.NewZstdReader(ar)
		if err != nil {
			return nil, debErr("control.tar.zst: %v", err)
		}
		defer zr.Close()
		tr = zr
	default:
		return nil, debErr("expected the control archive after debian-binary, got %q", name)
	}
	control, err := controlFromTar(io.LimitReader(tr, maxControlTar+1))
	if err != nil {
		return nil, err
	}
	if name, _, err = ar.Next(); err != nil || !strings.HasPrefix(name, "data.tar") {
		return nil, debErr("no data archive after the control archive")
	}
	return control, nil
}

// controlFromTar returns the ./control file of a control archive.
func controlFromTar(r io.Reader) ([]byte, error) {
	lr := &countingReader{r: r}
	tr := tar.NewReader(lr)
	for {
		h, err := tr.Next()
		switch {
		case errors.Is(err, io.EOF):
			return nil, debErr("control archive has no control file")
		case lr.n > maxControlTar:
			return nil, debErr("control archive is larger than %d bytes uncompressed", maxControlTar)
		case err != nil:
			return nil, debErr("control archive does not read: %v", err)
		}
		if strings.TrimPrefix(h.Name, "./") != "control" {
			continue
		}
		if h.Typeflag != tar.TypeReg {
			return nil, debErr("control is not a regular file")
		}
		if h.Size > maxControlFile {
			return nil, debErr("control file is larger than %d bytes", maxControlFile)
		}
		b, err := io.ReadAll(tr)
		if err != nil || int64(len(b)) != h.Size {
			return nil, debErr("control file is truncated")
		}
		return b, nil
	}
}

// countingReader counts the bytes read through it.
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// control is a parsed binary package control file.
type control struct {
	// Package, Version (with its epoch) and Architecture are the
	// identifying fields.
	Package, Version, Architecture string
	// Description is the synopsis, the first line of Description.
	Description string
	// text is the control file normalized for a Packages stanza: each
	// field "Name: value" with its continuation lines, in the original
	// order, without the fields an index computes (computedFields), and
	// ending in a newline.
	text string
}

// computedFields are the fields a Packages stanza gets from the stored
// file, never from the control file.
var computedFields = map[string]bool{"filename": true, "size": true, "md5sum": true, "sha1": true, "sha256": true, "sha512": true}

// parseControl parses b, a binary package's control file: one deb822
// paragraph (blank lines around it are allowed), valid UTF-8 without
// control characters other than tab, field names of printable ASCII not
// starting with '#' or '-', no field given twice, and Package, Version
// and Architecture present and valid. An error wraps errDeb.
func parseControl(b []byte) (control, error) {
	var c control
	if !utf8.Valid(b) {
		return c, debErr("control file is not UTF-8")
	}
	lines := strings.Split(strings.Trim(string(b), "\n"), "\n")
	var out strings.Builder
	seen := map[string]bool{}
	skip := false // the current field is a computed one
	cur := ""     // the current field's lowercased name
	for i, l := range lines {
		for _, r := range l {
			if r < ' ' && r != '\t' || r == 0x7f {
				return c, debErr("control file line %d has a control character", i+1)
			}
		}
		if strings.TrimSpace(l) == "" {
			return c, debErr("control file has more than one paragraph (blank line %d)", i+1)
		}
		if l[0] == ' ' || l[0] == '\t' {
			if cur == "" {
				return c, debErr("control file line %d continues no field", i+1)
			}
			if !skip {
				out.WriteString(l + "\n")
			}
			continue
		}
		name, value, ok := strings.Cut(l, ":")
		key := strings.ToLower(name)
		switch {
		case !ok || name == "" || len(name) > 128 || !printableASCII(name) || name[0] == '#' || name[0] == '-':
			return c, debErr("control file line %d is not a field", i+1)
		case seen[key]:
			return c, debErr("control file field %s is given twice", name)
		case len(seen) == maxControlFields:
			return c, debErr("control file has more than %d fields", maxControlFields)
		}
		seen[key], cur, skip = true, key, computedFields[key]
		value = strings.TrimSpace(value)
		switch key {
		case "package":
			c.Package = value
		case "version":
			c.Version = value
		case "architecture":
			c.Architecture = value
		case "description":
			c.Description = value
		}
		if skip {
			continue
		}
		if value == "" {
			out.WriteString(name + ":\n")
		} else {
			out.WriteString(name + ": " + value + "\n")
		}
	}
	switch {
	case !validPackageName(c.Package):
		return c, debErr("control field Package %q is not a Debian package name", c.Package)
	case !validDebVersion(c.Version):
		return c, debErr("control field Version %q is not a Debian version", c.Version)
	case c.Architecture != "all" && !config.ValidAptArchitecture(c.Architecture):
		return c, debErr("control field Architecture %q is not a Debian architecture", c.Architecture)
	}
	c.text = out.String()
	return c, nil
}

// validPackageName reports whether s is a Debian package name: lowercase
// letters, digits and "+-.", at least two characters, starting with a
// letter or digit.
func validPackageName(s string) bool {
	if len(s) < 2 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case i > 0 && (c == '+' || c == '-' || c == '.'):
		default:
			return false
		}
	}
	return true
}

// validDebVersion reports whether s is a Debian version,
// [epoch:]upstream[-revision]: a decimal epoch, an upstream version
// starting with a digit of letters, digits and ".+~-" (a '-' only when
// there is a revision), and a revision of letters, digits and ".+~".
func validDebVersion(s string) bool {
	if s == "" || len(s) > 255 {
		return false
	}
	if epoch, rest, ok := strings.Cut(s, ":"); ok {
		if epoch == "" || strings.Trim(epoch, "0123456789") != "" {
			return false
		}
		s = rest
	}
	upstream := s
	if i := strings.LastIndexByte(s, '-'); i >= 0 {
		upstream = s[:i]
		if !versionChars(s[i+1:], false) {
			return false
		}
	}
	return upstream != "" && upstream[0] >= '0' && upstream[0] <= '9' && versionChars(upstream, true)
}

func versionChars(s string, hyphen bool) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.', c == '+', c == '~':
		case c == '-' && hyphen:
		default:
			return false
		}
	}
	return true
}

// noEpoch returns version without its epoch, as file names spell it.
func noEpoch(version string) string {
	if _, rest, ok := strings.Cut(version, ":"); ok {
		return rest
	}
	return version
}

// debFileName is the file name of a package: <package>_<version without
// epoch>_<architecture>.deb.
func debFileName(pkg, version, arch string) string {
	return pkg + "_" + noEpoch(version) + "_" + arch + ".deb"
}

// poolPath is where a hosted repository stores a package, Debian's pool
// layout: pool/<component>/<prefix>/<package>/<file name>, the prefix
// being the name's first letter, or its first four for a lib* package.
func poolPath(component, pkg, version, arch string) string {
	return poolDir(component, pkg) + "/" + debFileName(pkg, version, arch)
}

// poolDir is the directory of a package's files in component:
// pool/<component>/<prefix>/<package>.
func poolDir(component, pkg string) string {
	prefix := pkg[:1]
	if strings.HasPrefix(pkg, "lib") && len(pkg) > 3 {
		prefix = pkg[:4]
	}
	return "pool/" + component + "/" + prefix + "/" + pkg
}

// parseDebFileName splits name, an uploaded file's name, into the
// package, version (without epoch) and architecture it must hold.
func parseDebFileName(name string) (pkg, version, arch string, ok bool) {
	base, found := strings.CutSuffix(name, ".deb")
	parts := strings.Split(base, "_")
	if !found || len(parts) != 3 {
		return "", "", "", false
	}
	pkg, version, arch = parts[0], parts[1], parts[2]
	ok = validPackageName(pkg) && validDebVersion(version) && !strings.Contains(version, ":") &&
		(arch == "all" || config.ValidAptArchitecture(arch))
	return pkg, version, arch, ok
}

// HostedFilePath reports whether path, below the repository root, is
// where a hosted repository keeps the .deb of version (with or without
// an epoch) of pkg: poolPath of some component, whose file name names
// the package, the version and an architecture, or the file of a source
// package of that name (sourceFileName). The handler serves and
// authorizes a pool file as the package its file name names, and the
// index lists every .deb below pool/. A repository with several
// distributions keeps the files of all but the first below
// pool/<distribution>/<component>/ (ADR 0054). Bundle import and replication
// check a record's files with it.
func HostedFilePath(pkg, version, path string) bool {
	segs := strings.Split(path, "/")
	if len(segs) < 5 || len(segs) > 6 || segs[0] != "pool" || segs[1] == "" {
		return false
	}
	file := segs[len(segs)-1]
	if src, isDsc, ok := sourceFileName(file); ok {
		// A source package's file: the .dsc is named by the version, the
		// others by the upstream or Debian version they carry (a tarball
		// shared by several revisions is stored with one of them).
		if src != pkg || isDsc && file != dscFileName(pkg, version) {
			return false
		}
		if len(segs) == 5 {
			return path == poolDir(segs[1], pkg)+"/"+file
		}
		return segs[2] != "" && path == "pool/"+segs[1]+strings.TrimPrefix(poolDir(segs[2], pkg), "pool")+"/"+file
	}
	p, ver, arch, ok := parseDebFileName(file)
	if !ok || p != pkg || ver != noEpoch(version) {
		return false
	}
	if len(segs) == 5 {
		return path == poolPath(segs[1], p, ver, arch)
	}
	// pool/<distribution>/<component>/...: a distribution other than the
	// first of a repository with several (ADR 0054).
	return segs[2] != "" && path == "pool/"+segs[1]+strings.TrimPrefix(poolPath(segs[2], p, ver, arch), "pool")
}
