package conda

import (
	"archive/tar"
	"archive/zip"
	"cmp"
	"compress/bzip2"
	"context"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/decompress"
	"github.com/stowhouse/stowhouse/internal/version"
)

// Bounds of what is read of an uploaded package. An archive is read to its
// end: of two files with one name the last is the one a client extracts.
const (
	maxIndexJSON = 1 << 20
	// maxMetadata bounds what is stored of an info/index.json, so that its
	// record, with the file's digest and size, is within maxRecordBytes.
	maxMetadata = maxRecordBytes - 4096
	// maxInfoBytes bounds the decompressed info of a .conda file,
	// maxTarBytes a decompressed .tar.bz2, which takes a minute, and
	// maxPkgBytes the decompressed packages' files of a .conda, which are
	// read a hundred times as fast.
	maxInfoBytes  = 512 << 20
	maxTarBytes   = 1 << 30
	maxPkgBytes   = 16 << 30
	maxTarEntries = 200_000
	maxPkgEntries = 1 << 20
	// maxZipEntries bounds a .conda file, which has three, and
	// maxDirectoryBytes what is read of it to find them.
	maxZipEntries     = 64
	maxDirectoryBytes = 4 << 20

	indexJSON = "info/index.json"
	aboutJSON = "info/about.json"
)

// errPackage is wrapped by the errors that are about a package, not about
// the blob store it is read from.
var errPackage = errors.New("not a conda package that can be stored")

func badPackage(f string, args ...any) error {
	return fmt.Errorf("%w: %w", errPackage, fmt.Errorf(f, args...))
}

// packageInfo is what a package says of itself.
type packageInfo struct {
	build
	// subdir is the platform it says it is for, "" in an old package.
	subdir  string
	licence string
	// metadata is its info/index.json without what the channel states of
	// the file: the package's repodata record, but for digest and size.
	metadata []byte
	summary  string
	keywords []string
}

// readPackage reads the stored package d with extension ext.
func readPackage(ctx context.Context, blobs blob.Store, d blob.Digest, size int64, ext, stem string) (packageInfo, error) {
	var index, about []byte
	var err error
	if ext == ExtConda {
		index, about, err = readConda(ctx, blobs, d, size, stem)
	} else {
		index, about, err = readTarBz2(ctx, blobs, d)
	}
	if err != nil {
		return packageInfo{}, err
	}
	info, err := parseIndexJSON(index)
	if err != nil {
		return packageInfo{}, err
	}
	info.describe(about)
	return info, nil
}

// readTarBz2 returns info/index.json of a .tar.bz2 package and, if it is
// beside it, info/about.json.
func readTarBz2(ctx context.Context, blobs blob.Store, d blob.Digest) (index, about []byte, err error) {
	rc, _, err := blobs.Get(ctx, d)
	if err != nil {
		return nil, nil, fmt.Errorf("conda: reading %s: %w", d, err)
	}
	defer rc.Close()
	index, about, err = readTarBz2From(rc, false)
	if err != nil && !errors.Is(err, errPackage) {
		err = fmt.Errorf("conda: reading %s: %w", d, err)
	}
	return index, about, err
}

// readTarBz2From reads a .tar.bz2 package. With early it reads no further
// than its info directory, for a use that decides nothing.
func readTarBz2From(r io.Reader, early bool) (index, about []byte, err error) {
	src := &sourceReader{r: r}
	index, about, err = readInfo(bzip2.NewReader(src), maxTarBytes, early)
	if src.err != nil {
		return nil, nil, src.err
	}
	return index, about, err
}

// readConda is readTarBz2 of a .conda package: a zip file whose
// info-<stem>.tar.zst holds the info directory. The other archive in it is
// extracted to the same place and must have no info/index.json.
func readConda(ctx context.Context, blobs blob.Store, d blob.Digest, size int64, stem string) (index, about []byte, err error) {
	rg, ok := blobs.(blob.RangeGetter)
	if !ok {
		return nil, nil, errors.New("conda: the blob store cannot read a part of a file")
	}
	ra := &blobReaderAt{ctx: ctx, rg: rg, d: d, size: size, left: maxDirectoryBytes}
	info, files, err := openConda(ra, size, stem)
	if err == nil {
		ra.left = maxInfoBytes
		index, about, err = readInner(info)
	}
	if err == nil {
		ra.left, ra.step = size+pkgBlock, pkgBlock
		err = checkFiles(files)
	}
	if ra.err != nil {
		return nil, nil, fmt.Errorf("conda: reading %s: %w", d, ra.err)
	}
	if err != nil {
		return nil, nil, err
	}
	return index, about, nil
}

// readAbout returns info/about.json of the stored package d, which was
// checked when it was published: nothing but the info is read of a .conda.
func readAbout(ctx context.Context, blobs blob.Store, d blob.Digest, size int64, ext, stem string) ([]byte, error) {
	if ext == ExtTarBz2 {
		rc, _, err := blobs.Get(ctx, d)
		if err != nil {
			return nil, err
		}
		defer rc.Close()
		_, about, err := readTarBz2From(rc, true)
		return about, err
	}
	rg, ok := blobs.(blob.RangeGetter)
	if !ok {
		return nil, errors.New("the blob store cannot read a part of a file")
	}
	ra := &blobReaderAt{ctx: ctx, rg: rg, d: d, size: size, left: maxDirectoryBytes + maxInfoBytes}
	_, about, err := readZip(ra, size, stem)
	if ra.err != nil {
		return nil, ra.err
	}
	return about, err
}

// readZip reads the info of the .conda file in ra.
func readZip(ra io.ReaderAt, size int64, stem string) (index, about []byte, err error) {
	info, _, err := openConda(ra, size, stem)
	if err != nil {
		return nil, nil, err
	}
	return readInner(info)
}

// openConda returns the two archives in the .conda file in ra: the info
// directory, and the package's files.
func openConda(ra io.ReaderAt, size int64, stem string) (info, files *zip.File, err error) {
	zr, err := zip.NewReader(ra, size)
	if err != nil {
		return nil, nil, badPackage("a .conda file is a zip file: %w", err)
	}
	if len(zr.File) > maxZipEntries {
		return nil, nil, badPackage("%d files in a .conda file, which has three", len(zr.File))
	}
	names := []string{"info-" + stem + ".tar.zst", "pkg-" + stem + ".tar.zst"}
	want := map[string]*zip.File{names[0]: nil, names[1]: nil}
	third := ""
	for _, f := range zr.File {
		if prev, ok := want[f.Name]; ok {
			if prev != nil {
				return nil, nil, badPackage("two files %s in it", f.Name)
			}
			want[f.Name] = f
		} else if strings.HasSuffix(f.Name, ".tar.zst") {
			third = f.Name
		}
	}
	for _, name := range names {
		if want[name] == nil {
			return nil, nil, badPackage("no file %s in it", name)
		}
	}
	if third != "" {
		// Some clients extract every archive in it.
		return nil, nil, badPackage("a third archive %.200q in it", third)
	}
	return want[names[0]], want[names[1]], nil
}

// readInner reads the info archive of a .conda file.
func readInner(info *zip.File) (index, about []byte, err error) {
	rc, err := info.Open()
	if err != nil {
		return nil, nil, badPackage("%s: %w", info.Name, err)
	}
	defer rc.Close()
	zst, err := decompress.NewZstdReader(rc)
	if err != nil {
		return nil, nil, badPackage("%s: %w", info.Name, err)
	}
	defer zst.Close()
	return readInfo(zst, maxInfoBytes, false)
}

// checkFiles checks the archive of the files of a .conda package.
func checkFiles(files *zip.File) error {
	rc, err := files.Open()
	if err != nil {
		return badPackage("%s: %w", files.Name, err)
	}
	defer rc.Close()
	zst, err := decompress.NewZstdReader(rc)
	if err != nil {
		return badPackage("%s: %w", files.Name, err)
	}
	defer zst.Close()
	lr := &io.LimitedReader{R: zst, N: maxPkgBytes}
	tr := tar.NewReader(lr)
	for n := 0; ; n++ {
		h, err := tr.Next()
		switch {
		case lr.N <= 0:
			return badPackage("%s: more than %d bytes of files", files.Name, int64(maxPkgBytes))
		case errors.Is(err, io.EOF):
			return nil
		case err != nil:
			return badPackage("%s: %w", files.Name, err)
		case n == maxPkgEntries:
			return badPackage("%s: more than %d files", files.Name, maxPkgEntries)
		case extracted(h.Name) == indexJSON:
			return badPackage("%s has an %s too", files.Name, indexJSON)
		}
	}
}

// extracted is the path a client extracts the file name of an archive to.
func extracted(name string) string { return strings.TrimLeft(path.Clean(name), "/") }

// readInfo returns info/index.json and info/about.json of the tar file in
// r, which it reads to its end. With early it stops at the first file
// outside info/ once it has the first.
func readInfo(r io.Reader, limit int64, early bool) (index, about []byte, err error) {
	lr := &io.LimitedReader{R: r, N: limit}
	tr := tar.NewReader(lr)
	for n := 0; ; n++ {
		h, err := tr.Next()
		switch {
		case lr.N <= 0:
			if index != nil && early {
				return index, about, nil
			}
			if index == nil {
				return nil, nil, badPackage("no %s in the first %d bytes of its files", indexJSON, limit)
			}
			return nil, nil, badPackage("no end of its files in the first %d bytes; a .conda file may hold more", limit)
		case errors.Is(err, io.EOF):
			if index == nil {
				return nil, nil, badPackage("no %s in it", indexJSON)
			}
			return index, about, nil
		case err != nil:
			return nil, nil, badPackage("%w", err)
		case n == maxTarEntries:
			return nil, nil, badPackage("more than %d files", maxTarEntries)
		}
		name := extracted(h.Name)
		if early && index != nil && !strings.HasPrefix(name, "info/") {
			return index, about, nil
		}
		var dst *[]byte
		switch name {
		case indexJSON:
			dst = &index
		case aboutJSON:
			dst = &about
		default:
			continue
		}
		if h.Typeflag != tar.TypeReg {
			return nil, nil, badPackage("%s is not a regular file", name)
		}
		if *dst != nil {
			return nil, nil, badPackage("two files %s in it", name)
		}
		b, err := io.ReadAll(io.LimitReader(tr, maxIndexJSON+1))
		if err != nil {
			return nil, nil, badPackage("%s: %w", name, err)
		}
		if len(b) > maxIndexJSON {
			return nil, nil, badPackage("%s is larger than %d bytes", name, maxIndexJSON)
		}
		*dst = b
	}
}

// ofTheChannel are the members of a record that say something of the file
// or of where it is, which is the channel's to state and not the package's.
var ofTheChannel = []string{"sha256", "md5", "size", "fn", "url", "channel", "schannel", "base_url", "legacy_bz2_md5", "legacy_bz2_size"}

// parseIndexJSON reads an info/index.json. The members clients read must
// have the types they expect: conda fails for the whole channel on a
// record that does not.
func parseIndexJSON(b []byte) (packageInfo, error) {
	var x struct {
		Name        string         `json:"name"`
		Version     string         `json:"version"`
		Build       string         `json:"build"`
		BuildNumber uint64         `json:"build_number"`
		Depends     []string       `json:"depends"`
		Constrains  []string       `json:"constrains"`
		Subdir      string         `json:"subdir"`
		License     jsontext.Value `json:"license"`
		Timestamp   jsontext.Value `json:"timestamp"`
	}
	fields := map[string]jsontext.Value{}
	if err := jsonv2.Unmarshal(b, &fields); err != nil {
		return packageInfo{}, badPackage("its %s: %w", indexJSON, err)
	}
	if err := jsonv2.Unmarshal(b, &x); err != nil {
		return packageInfo{}, badPackage("its %s: %w", indexJSON, err)
	}
	p := packageInfo{build: build{name: x.Name, version: x.Version, build: x.Build}, subdir: x.Subdir, licence: parseLicence(x.License)}
	if !validName(x.Name) || !validPart(x.Version) || !validPart(x.Build) {
		return packageInfo{}, badPackage("its %s has name %.100q, version %.100q and build %.100q, which cannot name a package", indexJSON, x.Name, x.Version, x.Build)
	}
	if _, err := version.CompareConda(x.Version, x.Version); err != nil {
		return packageInfo{}, badPackage("its %s: %w", indexJSON, err)
	}
	if k := x.Timestamp.Kind(); len(x.Timestamp) > 0 && k != '0' && k != 'n' {
		return packageInfo{}, badPackage("its %s has a timestamp that is no number", indexJSON)
	}
	for _, key := range ofTheChannel {
		delete(fields, key)
	}
	// Clients differ in what they make of a missing list.
	if x.Depends == nil {
		fields["depends"] = jsontext.Value("[]")
	}
	fields["build_number"] = jsontext.Value(fmt.Sprint(x.BuildNumber))
	md, err := jsonv2.Marshal(fields, jsonv2.Deterministic(true))
	if err != nil {
		return packageInfo{}, badPackage("its %s: %w", indexJSON, err)
	}
	if len(md) > maxMetadata {
		return packageInfo{}, badPackage("its %s has more than %d bytes", indexJSON, maxMetadata)
	}
	if strings.Contains(string(md), `\u0000`) {
		return packageInfo{}, badPackage("its %s has a NUL character", indexJSON)
	}
	p.metadata = md
	return p, nil
}

// describe reads the summary and keywords of an info/about.json, for the
// package search. One that cannot be read describes nothing.
func (p *packageInfo) describe(about []byte) {
	var x struct {
		Summary  jsontext.Value `json:"summary"`
		Keywords jsontext.Value `json:"keywords"`
	}
	if len(about) == 0 || jsonv2.Unmarshal(about, &x) != nil {
		return
	}
	if x.Summary.Kind() == '"' {
		_ = jsonv2.Unmarshal(x.Summary, &p.summary)
	}
	if x.Keywords.Kind() == '[' && jsonv2.Unmarshal(x.Keywords, &p.keywords) != nil {
		p.keywords = nil
	}
}

// StoredLicences returns the licences a stored version's metadata
// declares.
func StoredLicences(metadata []byte) []string {
	var x struct {
		License jsontext.Value `json:"license"`
	}
	if jsonv2.Unmarshal(metadata, &x) != nil {
		return nil
	}
	return licences(parseLicence(x.License))
}

// storedRecord is the repodata record of a stored file: its package's
// metadata with the file's digest and size.
func storedRecord(metadata []byte, d blob.Digest, size int64) ([]byte, error) {
	fields := map[string]jsontext.Value{}
	if err := jsonv2.Unmarshal(metadata, &fields); err != nil {
		return nil, err
	}
	fields["sha256"] = jsontext.Value(`"` + d.Hex() + `"`)
	fields["size"] = jsontext.Value(fmt.Sprint(size))
	return jsonv2.Marshal(fields, jsonv2.Deterministic(true))
}

// sourceReader remembers an error of the reader it wraps, which the
// decoder reading it would otherwise report as damaged data.
type sourceReader struct {
	r   io.Reader
	err error
}

func (s *sourceReader) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		s.err = err
	}
	return n, err
}

// readBlock is how much of a file one read of blobReaderAt fetches, and
// pkgBlock how much when it reads the whole of a file.
const (
	readBlock = 256 << 10
	pkgBlock  = 4 << 20
)

// blobReaderAt reads a stored file in blocks, of which it keeps the last,
// and no more than left bytes in all.
type blobReaderAt struct {
	ctx   context.Context //nolint:containedctx // An io.ReaderAt has no context of its own; the reader lives for one call.
	rg    blob.RangeGetter
	d     blob.Digest
	size  int64
	left  int64
	step  int64 // how much a read fetches, 0 for readBlock
	at    int64 // where block starts
	block []byte
	// err is the store's first error.
	err error
}

func (b *blobReaderAt) ReadAt(p []byte, off int64) (int, error) {
	n := 0
	for n < len(p) {
		if off < 0 || off >= b.size {
			return n, io.EOF
		}
		if off < b.at || off >= b.at+int64(len(b.block)) {
			if err := b.fetch(off); err != nil {
				return n, err
			}
		}
		k := copy(p[n:], b.block[off-b.at:])
		n, off = n+k, off+int64(k)
	}
	return n, nil
}

func (b *blobReaderAt) fetch(at int64) error {
	step := cmp.Or(b.step, readBlock)
	at = at / step * step
	n := min(step, b.size-at)
	if b.left -= n; b.left < 0 {
		return errors.New("it needs more reads than the limit")
	}
	rc, _, err := b.rg.GetRange(b.ctx, b.d, at, n)
	if err == nil {
		defer rc.Close()
		buf := make([]byte, n)
		if _, err = io.ReadFull(rc, buf); err == nil {
			b.at, b.block = at, buf
			return nil
		}
	}
	if b.err == nil {
		b.err = err
	}
	return err
}
