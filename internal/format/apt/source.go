package apt

import (
	"crypto/md5"  //nolint:gosec // The Files field of a Sources index is MD5, as dpkg-scansources writes it; nothing trusts it.
	"crypto/sha1" //nolint:gosec // Same: Checksums-Sha1.
	"crypto/sha256"
	"crypto/sha512"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/stowhouse/stowhouse/internal/config"
)

// Bounds on a .dsc, the control file of a source package.
const (
	// maxDscBytes bounds a stored .dsc. Real ones are a few KiB; one
	// listing hundreds of files is still far below it.
	maxDscBytes = 1 << 20
	// maxDscFiles bounds the files one .dsc lists.
	maxDscFiles = 256
)

// sourceFileSuffix matches the endings of the files of a source package
// other than the .dsc: a tarball (the upstream "orig", an additional
// "orig-<name>", the "debian" one, or a native package's own), its
// detached signature, or a Format 1.0 diff.
var sourceFileSuffix = regexp.MustCompile(`(\.tar\.(gz|xz|bz2|zst|lzma)(\.asc)?|\.diff\.gz)$`)

// sourceFileName returns the source package a file name belongs to, and
// whether name is the name of a file of a source package:
// "<source>_<rest>.dsc", or "<source>_<rest>" ending in a tarball or diff
// suffix. A source package's files are told from a binary package's by
// that (a .deb is parsed by parseDebFileName).
func sourceFileName(name string) (source string, isDsc, ok bool) {
	source, rest, found := strings.Cut(name, "_")
	if !found || rest == "" || !validPackageName(source) {
		return "", false, false
	}
	switch {
	case strings.HasSuffix(rest, ".dsc"):
		return source, true, len(rest) > len(".dsc")
	case sourceFileSuffix.MatchString(rest):
		return source, false, true
	}
	return "", false, false
}

// dscFileName is the file name of the .dsc of version (epoch dropped) of
// source.
func dscFileName(source, version string) string {
	return source + "_" + noEpoch(version) + ".dsc"
}

// sourceFile is a file a .dsc lists.
type sourceFile struct {
	name   string
	size   int64
	sha256 string // lowercase hex
}

// dsc is a parsed source package control file (.dsc).
type dsc struct {
	// Source and Version (with its epoch) identify the source package.
	Source, Version string
	// files are the files the .dsc lists besides itself, in its order.
	files []sourceFile
	// text is the Sources stanza minus its Directory: the .dsc's fields
	// in order, Package first (the .dsc's Source), each hash field listing
	// the .dsc itself first, ending in a newline.
	text string
}

// hashFields are the fields of a .dsc that list its files with a digest.
// Each lists the .dsc itself too in a Sources index.
var hashFields = map[string]bool{"files": true, "checksums-sha1": true, "checksums-sha256": true, "checksums-sha512": true}

// stripSignature returns the text of b, a .dsc, without the OpenPGP
// clearsign armor dpkg-buildpackage's signed ones carry. Lines the armor
// dash-escaped are unescaped. An unsigned file is returned as it is.
func stripSignature(b []byte) string {
	s := string(b)
	const begin, sig = "-----BEGIN PGP SIGNED MESSAGE-----", "-----BEGIN PGP SIGNATURE-----"
	if !strings.HasPrefix(s, begin) {
		return s
	}
	_, body, ok := strings.Cut(s, "\n\n")
	if !ok {
		return ""
	}
	if i := strings.Index(body, "\n"+sig); i >= 0 {
		body = body[:i+1]
	}
	lines := strings.Split(body, "\n")
	for i, l := range lines {
		lines[i] = strings.TrimPrefix(l, "- ")
	}
	return strings.Join(lines, "\n")
}

// parseDsc parses b, a source package's .dsc, as stored: one deb822
// paragraph (clearsigned or not), valid UTF-8 without control characters
// other than tab, no field given twice, Source, Version, Format and
// Checksums-Sha256 present, every listed file a plain name with a SHA-256.
// The Sources stanza it yields lists the .dsc itself, as dpkg-scansources
// does, with the hashes of b. An error wraps errDeb.
func parseDsc(b []byte) (dsc, error) {
	var d dsc
	if len(b) > maxDscBytes {
		return d, debErr("the .dsc is larger than %d bytes", maxDscBytes)
	}
	if !utf8.Valid(b) {
		return d, debErr("the .dsc is not UTF-8")
	}
	text := strings.Trim(stripSignature(b), "\n")
	if text == "" {
		return d, debErr("the .dsc has no fields")
	}
	type field struct{ key, name, value, raw string }
	var fields []field
	seen := map[string]bool{}
	for i, l := range strings.Split(text, "\n") {
		for _, r := range l {
			if r < ' ' && r != '\t' || r == 0x7f {
				return d, debErr(".dsc line %d has a control character", i+1)
			}
		}
		if strings.TrimSpace(l) == "" {
			return d, debErr("the .dsc has more than one paragraph (blank line %d)", i+1)
		}
		if l[0] == ' ' || l[0] == '\t' {
			if len(fields) == 0 {
				return d, debErr(".dsc line %d continues no field", i+1)
			}
			f := &fields[len(fields)-1]
			f.raw += l + "\n"
			f.value += "\n" + strings.TrimSpace(l)
			continue
		}
		name, value, ok := strings.Cut(l, ":")
		key := strings.ToLower(name)
		switch {
		case !ok || name == "" || len(name) > 128 || !printableASCII(name) || name[0] == '#' || name[0] == '-':
			return d, debErr(".dsc line %d is not a field", i+1)
		case seen[key]:
			return d, debErr(".dsc field %s is given twice", name)
		case len(seen) == maxControlFields:
			return d, debErr("the .dsc has more than %d fields", maxControlFields)
		}
		seen[key] = true
		fields = append(fields, field{key: key, name: name, value: strings.TrimSpace(value), raw: l + "\n"})
	}
	get := func(key string) string {
		for _, f := range fields {
			if f.key == key {
				return f.value
			}
		}
		return ""
	}
	d.Source, _, _ = strings.Cut(get("source"), " ")
	d.Version = get("version")
	switch {
	case !validPackageName(d.Source):
		return d, debErr("the .dsc has no valid Source field")
	case !validDebVersion(d.Version):
		return d, debErr("the .dsc has no valid Version field")
	case get("format") == "":
		return d, debErr("the .dsc has no Format field")
	case get("checksums-sha256") == "":
		return d, debErr("the .dsc has no Checksums-Sha256 field")
	}
	for line := range strings.SplitSeq(get("checksums-sha256"), "\n") {
		if line == "" {
			continue
		}
		parts := strings.Fields(line)
		var size int64
		var err error
		if len(parts) == 3 {
			size, err = strconv.ParseInt(parts[1], 10, 64)
		}
		if len(parts) != 3 || err != nil || size < 0 || !isSHA256Hex(parts[0]) || !config.ValidAptSegment(parts[2]) || strings.HasSuffix(parts[2], ".dsc") {
			return d, debErr("Checksums-Sha256 line %q is not \"<sha256> <size> <file name>\"", line)
		}
		if len(d.files) == maxDscFiles {
			return d, debErr("the .dsc lists more than %d files", maxDscFiles)
		}
		d.files = append(d.files, sourceFile{name: parts[2], size: size, sha256: parts[0]})
	}
	if len(d.files) == 0 {
		return d, debErr("the .dsc lists no files")
	}
	// The hashes of the .dsc itself, for the lines a Sources index adds.
	m, s1, s2, s5 := md5.Sum(b), sha1.Sum(b), sha256.Sum256(b), sha512.Sum512(b) //nolint:gosec // See the imports.
	self := map[string]string{
		"files":            fmt.Sprintf(" %x %d %s\n", m, len(b), dscFileName(d.Source, d.Version)),
		"checksums-sha1":   fmt.Sprintf(" %x %d %s\n", s1, len(b), dscFileName(d.Source, d.Version)),
		"checksums-sha256": fmt.Sprintf(" %x %d %s\n", s2, len(b), dscFileName(d.Source, d.Version)),
		"checksums-sha512": fmt.Sprintf(" %x %d %s\n", s5, len(b), dscFileName(d.Source, d.Version)),
	}
	var out strings.Builder
	out.WriteString("Package: " + d.Source + "\n")
	for _, f := range fields {
		switch {
		case f.key == "source" || f.key == "package" || f.key == "directory":
		case hashFields[f.key]:
			head, rest, _ := strings.Cut(f.raw, "\n")
			out.WriteString(head + "\n" + self[f.key] + rest)
		default:
			out.WriteString(f.raw)
		}
	}
	d.text = out.String()
	return d, nil
}

// lists returns what d lists for the file name, and whether it lists it.
func (d dsc) lists(name string) (sourceFile, bool) {
	for _, f := range d.files {
		if f.name == name {
			return f, true
		}
	}
	return sourceFile{}, false
}

// stanza is d's Sources paragraph for the .dsc stored at dscPath.
func (d dsc) stanza(dscPath string) string {
	return d.text + "Directory: " + path.Dir(dscPath) + "\n"
}
