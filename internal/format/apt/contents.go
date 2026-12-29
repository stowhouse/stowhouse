package apt

import (
	"archive/tar"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/stowhouse/stowhouse/internal/decompress"
)

// Bounds on listing the files of a .deb for a Contents index. The data
// archive is the package's payload, so the bounds are far above those of
// the control archive; a package over one is left out of Contents (and
// logged), never of the Packages index.
const (
	// maxDataMember bounds the data.tar member as stored.
	maxDataMember = 1 << 30
	// maxContentsFiles bounds the entries listed for one package.
	maxContentsFiles = 200_000
	// maxContentsName bounds one file name of the listing.
	maxContentsName = 1024
)

// maxDataTar bounds the data archive once decompressed, tar headers
// included. It is a variable for the tests.
var maxDataTar int64 = 4 << 30

// errContents is wrapped by every error about a .deb whose files cannot be
// listed.
var errContents = errors.New("cannot list the package's files")

func contentsErr(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errContents, fmt.Sprintf(format, args...))
}

// dataMember opens the .deb open returns and positions it at its data
// archive member, which the returned reader reads and closes: the member's
// name (data.tar, data.tar.gz, ...) and size come with it.
func dataMember(open func() (io.ReadCloser, error)) (string, int64, io.ReadCloser, error) {
	rc, err := open()
	if err != nil {
		return "", 0, nil, err
	}
	fail := func(err error) (string, int64, io.ReadCloser, error) {
		_ = rc.Close()
		return "", 0, nil, err
	}
	ar, err := newArReader(rc)
	if err != nil {
		return fail(err)
	}
	// debian-binary, the control archive and the reserved members come
	// first (readControlFile checked them at upload).
	for range maxReservedMembers + 3 {
		name, size, err := ar.Next()
		if err != nil {
			return fail(contentsErr("no data archive"))
		}
		if strings.HasPrefix(name, "data.tar") {
			return name, size, struct {
				io.Reader
				io.Closer
			}{ar, rc}, nil
		}
	}
	return fail(contentsErr("no data archive"))
}

// listDebFiles returns the paths of the files, symbolic links and hard
// links the .deb open reads installs, without a leading "./" or "/", in
// archive order. The data archive may be uncompressed, gzip, bzip2, xz or
// zstd (an xz dictionary or zstd window over 64 MiB is refused, package
// decompress); it is read as a stream, never held in memory, within the
// bounds above. Names with a control character, a tab or invalid UTF-8
// are skipped: they cannot be written to a Contents file. An error wraps
// errContents.
func listDebFiles(open func() (io.ReadCloser, error)) ([]string, error) {
	name, size, member, err := dataMember(open)
	if err != nil {
		return nil, err
	}
	defer member.Close()
	if size > maxDataMember {
		return nil, contentsErr("the data archive is larger than %d bytes", int64(maxDataMember))
	}
	var tr io.Reader
	switch name {
	case "data.tar":
		tr = member
	case "data.tar.gz":
		zr, err := gzip.NewReader(member)
		if err != nil {
			return nil, contentsErr("data.tar.gz is not gzip")
		}
		defer zr.Close()
		tr = zr
	case "data.tar.bz2":
		tr = bzip2.NewReader(member)
	case "data.tar.xz":
		// The xz check reads the member twice: the blob is opened again.
		if err := decompress.CheckXZ(func() (io.ReadCloser, error) {
			_, _, m, err := dataMember(open)
			return m, err
		}); err != nil {
			return nil, contentsErr("data.tar.xz: %v", err)
		}
		xr, err := decompress.NewXZReader(member)
		if err != nil {
			return nil, contentsErr("data.tar.xz: %v", err)
		}
		defer xr.Close()
		tr = xr
	case "data.tar.zst":
		zr, err := decompress.NewZstdReader(member)
		if err != nil {
			return nil, contentsErr("data.tar.zst: %v", err)
		}
		defer zr.Close()
		tr = zr
	default:
		return nil, contentsErr("unsupported data archive %q", name)
	}
	lr := &countingReader{r: io.LimitReader(tr, maxDataTar+1)}
	r := tar.NewReader(lr)
	var files []string
	for {
		h, err := r.Next()
		switch {
		// First: a tar cut off inside a file's padding ends in io.EOF too.
		case lr.n > maxDataTar:
			return nil, contentsErr("the data archive is larger than %d bytes uncompressed", maxDataTar)
		case errors.Is(err, io.EOF):
			return files, nil
		case err != nil:
			return nil, contentsErr("the data archive does not read: %v", err)
		}
		switch h.Typeflag {
		case tar.TypeReg, tar.TypeSymlink, tar.TypeLink:
		default:
			continue
		}
		p := strings.TrimLeft(strings.TrimPrefix(h.Name, "./"), "/")
		if p == "" || p == "." || len(p) > maxContentsName || !utf8.ValidString(p) || strings.ContainsFunc(p, func(r rune) bool { return r < ' ' || r == 0x7f }) {
			continue
		}
		if len(files) == maxContentsFiles {
			return nil, contentsErr("the package has more than %d files", maxContentsFiles)
		}
		files = append(files, p)
	}
}

// contentsFile returns the Contents index of the packages: one line per
// installed file, "<file>\t<location>", sorted by file, where location is
// "<section>/<package>" (the package alone when it has no Section) and a
// file several packages install lists their locations, comma-separated.
func contentsFile(pkgs []contentsPackage) []byte {
	type loc = string
	byFile := map[string][]loc{}
	for _, p := range pkgs {
		l := p.name
		if p.section != "" {
			l = p.section + "/" + p.name
		}
		for _, f := range p.files {
			byFile[f] = append(byFile[f], l)
		}
	}
	names := make([]string, 0, len(byFile))
	for f := range byFile {
		names = append(names, f)
	}
	slices.Sort(names)
	var b bytes.Buffer
	for _, f := range names {
		locs := byFile[f]
		slices.Sort(locs)
		b.WriteString(f)
		b.WriteByte('\t')
		last := ""
		for i, l := range locs {
			if i > 0 && l == last {
				continue
			}
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(l)
			last = l
		}
		b.WriteByte('\n')
	}
	return b.Bytes()
}

// contentsPackage is a package's entry in a Contents index.
type contentsPackage struct {
	name, section string
	files         []string
}
