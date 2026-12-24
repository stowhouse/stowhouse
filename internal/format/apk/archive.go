package apk

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"crypto/sha1" //nolint:gosec // The identity apk gives a package.
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/klauspost/compress/gzip"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/version"
)

// The bounds on what is read of a package. Its data segment is only
// hashed.
const (
	maxControlText    = 16 << 20
	maxControlEntries = 64
	maxPkginfo        = 1 << 20
	maxPkginfoLines   = 20_000
	// maxFieldBytes bounds a value that goes into a hosted index, and
	// maxListBytes all the dependencies there of one kind.
	maxFieldBytes = 2 << 10
	maxListBytes  = 256 << 10
)

const pkginfoName = ".PKGINFO"

// errPackage is wrapped by an error about a file that is no usable package.
var errPackage = errors.New("not a usable apk package")

func badPackage(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{errPackage}, args...)...)
}

// packageInfo is what a package says of itself in its .PKGINFO, and what it
// was found to be. As JSON it is the metadata of a hosted version, from
// which the index is made.
type packageInfo struct {
	Name             string   `json:"name"`
	Version          string   `json:"version"`
	Arch             string   `json:"arch"`
	Description      string   `json:"description,omitempty"`
	URL              string   `json:"url,omitempty"`
	License          string   `json:"license,omitempty"`
	Origin           string   `json:"origin,omitempty"`
	Maintainer       string   `json:"maintainer,omitempty"`
	Commit           string   `json:"commit,omitempty"`
	BuildDate        int64    `json:"build_date,omitempty"`
	InstalledSize    int64    `json:"installed_size,omitempty"`
	ProviderPriority int64    `json:"provider_priority,omitempty"`
	Depends          []string `json:"depends,omitempty"`
	Provides         []string `json:"provides,omitempty"`
	InstallIf        []string `json:"install_if,omitempty"`
	// Checksum is as an index states it, of the control segment. DataHash is
	// the SHA-256 of the data segment.
	Checksum string `json:"checksum"`
	DataHash string `json:"datahash"`
}

// segmentReader reads a package and hashes what is read of it. It hands out
// no byte its reader did not ask for, so that a gzip reader stops where the
// member does.
type segmentReader struct {
	r   *bufio.Reader
	h   hash.Hash
	err error // of the source, but for its end
	buf [512]byte
	at  int
}

func newSegmentReader(r io.Reader) *segmentReader {
	return &segmentReader{r: bufio.NewReaderSize(r, 64<<10)}
}

func (s *segmentReader) flush() {
	if s.h != nil {
		s.h.Write(s.buf[:s.at])
	}
	s.at = 0
}

// next hashes what follows with h.
func (s *segmentReader) next(h hash.Hash) {
	s.flush()
	s.h = h
}

func (s *segmentReader) failed(err error) error {
	if err != nil && !errors.Is(err, io.EOF) {
		s.err = err
	}
	return err
}

// peek returns the next n bytes, or fewer at the end.
func (s *segmentReader) peek(n int) []byte {
	b, err := s.r.Peek(n)
	_ = s.failed(err)
	return b
}

func (s *segmentReader) ReadByte() (byte, error) {
	b, err := s.r.ReadByte()
	if err != nil {
		return 0, s.failed(err)
	}
	if s.at == len(s.buf) {
		s.flush()
	}
	s.buf[s.at] = b
	s.at++
	return b, nil
}

func (s *segmentReader) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	s.flush()
	if s.h != nil {
		s.h.Write(p[:n])
	}
	return n, s.failed(err)
}

// readPackage reads a package to its end. It checks that it is what it says
// of itself: that its data segment has the SHA-256 its control segment
// states. The signature in it is not looked at: a client takes a package
// from a repository by the checksum of its control segment, which the index
// has and signs.
//
// An error that does not wrap errPackage is the reader's own.
func readPackage(r io.Reader) (*packageInfo, error) {
	src := newSegmentReader(r)
	info, err := readSegments(src)
	if src.err != nil {
		return nil, src.err
	}
	return info, err
}

func readSegments(src *segmentReader) (*packageInfo, error) {
	if bytes.Equal(src.peek(3), []byte("ADB")) {
		return nil, badPackage("it is a package of apk v3 (ADB); build it in the v2 format, which apk 3 reads too")
	}
	control := sha1.New() //nolint:gosec // As above.
	src.next(control)
	zr, err := gzip.NewReader(src)
	if err != nil {
		return nil, badPackage("%w", err)
	}
	signature, pkginfo, err := readControl(zr)
	if err == nil && signature {
		src.flush()
		control.Reset()
		if err = zr.Reset(src); err != nil {
			return nil, badPackage("no control segment after its signature: %w", err)
		}
		signature, pkginfo, err = readControl(zr)
		if err == nil && signature {
			err = badPackage("a second segment of signatures")
		}
	}
	if err != nil {
		return nil, err
	}
	data := sha256.New()
	src.next(data)
	info, err := parsePkginfo(pkginfo)
	if err != nil {
		return nil, err
	}
	info.Checksum = checksum(control.Sum(nil)).String()
	// A client that finds no gzip member here fails later, and less clearly.
	if !bytes.Equal(src.peek(2), []byte{0x1f, 0x8b}) {
		return nil, badPackage("no data segment")
	}
	if _, err := io.Copy(io.Discard, src); err != nil {
		return nil, err
	}
	src.flush()
	if sum := hex.EncodeToString(data.Sum(nil)); sum != info.DataHash {
		return nil, badPackage("its data segment has the SHA-256 %s, and its %s says %s", sum, pkginfoName, info.DataHash)
	}
	return info, nil
}

// readControl reads the gzip member zr is at the start of: the signatures
// of a package, or its control segment, whose .PKGINFO it returns.
func readControl(zr *gzip.Reader) (signature bool, pkginfo []byte, err error) {
	zr.Multistream(false)
	lr := &io.LimitedReader{R: zr, N: maxControlText}
	tr := tar.NewReader(lr)
	for n := 0; ; n++ {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		switch {
		case lr.N <= 0:
			return false, nil, badPackage("its control segment is larger than %d bytes", maxControlText)
		case err != nil:
			return false, nil, badPackage("%w", err)
		case n == maxControlEntries:
			return false, nil, badPackage("its control segment has more than %d files", maxControlEntries)
		}
		isSig := strings.HasPrefix(h.Name, signPrefix)
		if n == 0 {
			signature = isSig
		}
		switch {
		case isSig != signature:
			return false, nil, badPackage("a signature beside other files in one segment")
		case isSig:
			continue
		case h.Name == "" || h.Name[0] != '.' || strings.Contains(h.Name, "/"):
			// A client takes this for the start of the package's files, which
			// the checksum in the index would then not cover.
			return false, nil, badPackage("a file %.100q in its control segment", h.Name)
		case h.Name != pkginfoName:
			continue
		case pkginfo != nil:
			return false, nil, badPackage("two files %s in it", pkginfoName)
		case h.Typeflag != tar.TypeReg || h.Size > maxPkginfo:
			return false, nil, badPackage("its %s is no file of at most %d bytes", pkginfoName, maxPkginfo)
		}
		if pkginfo, err = io.ReadAll(tr); err != nil {
			return false, nil, badPackage("%s: %w", pkginfoName, err)
		}
		if pkginfo == nil {
			pkginfo = []byte{}
		}
	}
	// To the member's end, which its checksum follows.
	if _, err := io.Copy(io.Discard, lr); err != nil {
		return false, nil, badPackage("%w", err)
	}
	if lr.N <= 0 {
		return false, nil, badPackage("its control segment is larger than %d bytes", maxControlText)
	}
	if !signature && pkginfo == nil {
		return false, nil, badPackage("no %s in it", pkginfoName)
	}
	return signature, pkginfo, nil
}

// parsePkginfo reads a .PKGINFO: lines "<key> = <value>".
func parsePkginfo(b []byte) (*packageInfo, error) {
	bad := func(format string, args ...any) error {
		return badPackage("its "+pkginfoName+" "+format, args...)
	}
	if !utf8.Valid(b) || bytes.IndexByte(b, 0) >= 0 {
		return nil, bad("is not UTF-8 text")
	}
	p := &packageInfo{}
	single := map[string]*string{
		"pkgname": &p.Name, "pkgver": &p.Version, "arch": &p.Arch, "pkgdesc": &p.Description, "url": &p.URL, "license": &p.License,
		"origin": &p.Origin, "maintainer": &p.Maintainer, "commit": &p.Commit, "datahash": &p.DataHash,
	}
	numbers := map[string]*int64{"builddate": &p.BuildDate, "size": &p.InstalledSize, "provider_priority": &p.ProviderPriority}
	lists := map[string]*[]string{"depend": &p.Depends, "provides": &p.Provides, "install_if": &p.InstallIf}
	seen, lines := map[string]bool{}, 0
	for line := range strings.Lines(string(b)) {
		if lines++; lines > maxPkginfoLines {
			return nil, bad("has more than %d lines", maxPkginfoLines)
		}
		line = strings.TrimSuffix(line, "\n")
		key, value, ok := strings.Cut(line, " = ")
		if !ok || line[0] == '#' {
			continue
		}
		l, s, n := lists[key], single[key], numbers[key]
		if l == nil && s == nil && n == nil {
			continue
		}
		if strings.ContainsFunc(value, func(r rune) bool { return r < ' ' && r != '\t' }) {
			return nil, bad("has a %s with control characters", key)
		}
		if l != nil {
			*l = append(*l, strings.Fields(value)...)
			continue
		}
		if seen[key] {
			// Which of them counts depends on the reader.
			return nil, bad("has two lines %q", key)
		}
		seen[key] = true
		if len(value) > maxFieldBytes {
			return nil, bad("has a %s longer than %d bytes", key, maxFieldBytes)
		}
		if s != nil {
			*s = strings.TrimSpace(value)
			continue
		}
		v, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
		if err != nil || v < 0 {
			return nil, bad("has a %s %.50q, which is no number", key, value)
		}
		*n = v
	}
	for key, l := range lists {
		size := 0
		for _, d := range *l {
			size += len(d) + 1
		}
		if size > maxListBytes {
			return nil, bad("has more than %d bytes of %s", maxListBytes, key)
		}
	}
	sum, err := hex.DecodeString(p.DataHash)
	switch {
	case !validName(p.Name) || !version.ValidAPK(p.Version) || !validVersion(p.Version):
		return nil, bad("has the name %.100q and version %.100q, which apk does not accept", p.Name, p.Version)
	case !validArch(p.Arch):
		return nil, bad("has the architecture %.100q", p.Arch)
	case p.DataHash == "":
		return nil, bad("states no datahash, without which nothing vouches for the package's files")
	case err != nil || len(sum) != sha256.Size || hex.EncodeToString(sum) != p.DataHash:
		return nil, bad("has a datahash that is no SHA-256")
	}
	return p, nil
}

// record is the record of the package in the index of arch, for a file of
// size bytes.
func (p *packageInfo) record(arch string, size int64) string {
	var b strings.Builder
	line := func(field, value string) {
		b.WriteString(field)
		b.WriteByte(':')
		b.WriteString(value)
		b.WriteByte('\n')
	}
	optional := func(field, value string) {
		if value != "" {
			line(field, value)
		}
	}
	number := func(n int64) string {
		if n == 0 {
			return ""
		}
		return strconv.FormatInt(n, 10)
	}
	line("C", p.Checksum)
	line("P", p.Name)
	line("V", p.Version)
	line("A", arch)
	line("S", strconv.FormatInt(size, 10))
	line("I", strconv.FormatInt(p.InstalledSize, 10))
	line("T", p.Description)
	line("U", p.URL)
	line("L", p.License)
	optional("o", p.Origin)
	optional("m", p.Maintainer)
	optional("t", number(p.BuildDate))
	optional("c", p.Commit)
	optional("k", number(p.ProviderPriority))
	optional("D", strings.Join(p.Depends, " "))
	optional("p", strings.Join(p.Provides, " "))
	optional("i", strings.Join(p.InstallIf, " "))
	return b.String()
}

// fits returns why the package cannot be ref, or nil. One for every
// architecture may be kept in the directory of one.
func (p *packageInfo) fits(ref packageRef) error {
	switch {
	case p.Name != ref.name || p.Version != ref.version:
		return badPackage("its %s is of %s-%s, and the file is named %s", pkginfoName, p.Name, p.Version, ref.file())
	case p.Arch != ref.arch && p.Arch != noarch:
		return badPackage("its %s says it is for %s, and not for %s", pkginfoName, p.Arch, ref.arch)
	}
	return nil
}

// readStored reads the stored package d as an upload of it to ref.
func readStored(ctx context.Context, blobs blob.Store, d blob.Digest, ref packageRef) (*packageInfo, error) {
	rc, _, err := blobs.Get(ctx, d)
	if err != nil {
		return nil, fmt.Errorf("apk: reading %s: %w", d, err)
	}
	defer rc.Close()
	info, err := readPackage(rc)
	if err == nil {
		err = info.fits(ref)
	}
	if err != nil && !errors.Is(err, errPackage) {
		err = fmt.Errorf("apk: reading %s: %w", d, err)
	}
	if err != nil {
		return nil, err
	}
	return info, nil
}
