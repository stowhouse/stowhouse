package pypi

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/format"
)

// Migration (ADR 0074) stores the distribution files of another index in a
// hosted repository. An upload states the core metadata of its release in
// the form; here it is read from the file itself.

// ReleaseContentType is the Content-Type of a stored distribution file.
const ReleaseContentType = fileContentType

const (
	// maxCoreMetadata bounds the METADATA or PKG-INFO read from a file.
	maxCoreMetadata = 4 << 20
	// maxSdistScan bounds the decompressed bytes read of an sdist before
	// its PKG-INFO, which every build tool writes first or nearly so.
	maxSdistScan = 256 << 20
	// maxCoreValues bounds the values of one repeated field.
	maxCoreValues = 4096
	// zipBlock is the unit a wheel is read in.
	zipBlock = 64 << 10
	// maxZipBlocks bounds the blocks of a wheel read for its directory and
	// its METADATA.
	maxZipBlocks = 1024
)

// NormalizeProject is PEP 503 project name normalisation, and whether name
// is a project name.
func NormalizeProject(name string) (string, bool) { return normalize(name), validProject(name) }

// ReleaseVersion returns the key a hosted repository keeps version ver
// under: PEP 440 versions that compare equal are one release.
func ReleaseVersion(ver string) (string, bool) { return canonicalVersion(ver) }

// ProjectOfFile guesses the project and version of a distribution file from
// its name alone.
func ProjectOfFile(filename string) (project, ver string, ok bool) {
	lower := strings.ToLower(filename)
	stem, sdist := trimSdistExtension(filename, lower)
	if !sdist {
		if !strings.HasSuffix(lower, ".whl") {
			return "", "", false
		}
		parts := strings.Split(filename, "-")
		if len(parts) < 5 {
			return "", "", false
		}
		stem = parts[0] + "-" + parts[1]
	}
	// The version is what follows the first '-' that leaves a PEP 440
	// version.
	for i := 1; i < len(stem)-1; i++ {
		if stem[i] != '-' {
			continue
		}
		if v, vok := canonicalVersion(stem[i+1:]); vok && validProject(stem[:i]) {
			return normalize(stem[:i]), v, true
		}
	}
	return "", "", false
}

// ReadReplayedMetadata returns the metadata a release is stored with when
// filename, the stored distribution file d of size bytes, is its first
// file, and its description. A file whose own metadata cannot be read (an
// egg-era archive without a PKG-INFO) has the project and version only: an
// upload's form need not agree with the file either. An error is the blob
// store's.
func ReadReplayedMetadata(ctx context.Context, blobs blob.Store, d blob.Digest, size int64, project, ver, filename string) ([]byte, format.Description, error) {
	raw, err := coreMetadata(ctx, blobs, d, size, filename, maxSdistScan)
	if err != nil {
		return nil, format.Description{}, err
	}
	form := newUploadForm()
	parseCoreMetadata(raw, form.fields)
	form.fields["name"], form.fields["version"] = []string{project}, []string{ver}
	return form.metadata(), form.describe(project, ver), nil
}

// coreMetadata returns the METADATA of a wheel or the PKG-INFO of an
// sdist, or nothing when the file has none that can be read, for an sdist
// in its first scan decompressed bytes.
func coreMetadata(ctx context.Context, blobs blob.Store, d blob.Digest, size int64, filename string, scan int64) ([]byte, error) {
	lower := strings.ToLower(filename)
	if strings.HasSuffix(lower, ".tar.gz") {
		rc, _, err := blobs.Get(ctx, d)
		if err != nil {
			return nil, fmt.Errorf("pypi: reading %s: %w", d, err)
		}
		defer rc.Close()
		er := &errReader{r: rc}
		b := sdistPKGInfo(er, scan)
		if er.err != nil {
			return nil, fmt.Errorf("pypi: reading %s: %w", d, er.err)
		}
		return b, nil
	}
	rg, ok := blobs.(blob.RangeGetter)
	if !ok {
		return nil, nil
	}
	ra := &blockReader{ctx: ctx, rg: rg, d: d, size: size, blocks: map[int64][]byte{}}
	zr, err := zip.NewReader(ra, size)
	if err != nil {
		return nil, ra.err
	}
	for _, f := range zr.File {
		dir, base, _ := strings.Cut(f.Name, "/")
		if (!strings.HasSuffix(dir, ".dist-info") || base != "METADATA") && (!strings.HasSuffix(lower, ".zip") || base != "PKG-INFO") {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, ra.err
		}
		b, err := io.ReadAll(io.LimitReader(rc, maxCoreMetadata+1))
		_ = rc.Close()
		if err != nil || len(b) > maxCoreMetadata {
			return nil, ra.err
		}
		return b, nil
	}
	return nil, ra.err
}

// sdistPKGInfo returns <root>/PKG-INFO of the .tar.gz in r, or nil when it
// is not in the first scan decompressed bytes.
func sdistPKGInfo(r io.Reader, scan int64) []byte {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return nil
	}
	tr := tar.NewReader(io.LimitReader(zr, scan))
	for {
		hdr, err := tr.Next()
		if err != nil {
			return nil
		}
		if _, base, _ := strings.Cut(strings.TrimPrefix(hdr.Name, "./"), "/"); base != "PKG-INFO" || hdr.Typeflag != tar.TypeReg {
			continue
		}
		b, err := io.ReadAll(io.LimitReader(tr, maxCoreMetadata+1))
		if err != nil || len(b) > maxCoreMetadata {
			return nil
		}
		return b
	}
}

// parseCoreMetadata adds the fields of raw, a core metadata file, to
// fields under the names an upload form gives them, up to the empty line
// that ends the headers. The description, which may be the whole README, is
// left out. Lines that are neither a field nor the continuation of one are
// passed over.
func parseCoreMetadata(raw []byte, fields map[string][]string) {
	names := map[string]string{"classifier": "classifiers", "project_url": "project_urls"}
	last := ""
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	sc.Buffer(nil, maxCoreMetadata+1)
	for sc.Scan() {
		line := strings.TrimSuffix(sc.Text(), "\r")
		if line == "" {
			return
		}
		if line[0] == ' ' || line[0] == '\t' {
			if vs := fields[last]; len(vs) > 0 {
				vs[len(vs)-1] += "\n" + strings.TrimSpace(line)
			}
			continue
		}
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			last = ""
			continue
		}
		key = strings.ReplaceAll(strings.ToLower(strings.TrimSpace(key)), "-", "_")
		if n, ok := names[key]; ok {
			key = n
		}
		last = key
		_, known := metadataFields[key]
		if !known || key == "description" || len(fields[key]) >= maxCoreValues {
			last = ""
			continue
		}
		fields[key] = append(fields[key], strings.ToValidUTF8(strings.TrimSpace(val), "\uFFFD"))
	}
}

// errReader keeps the first error of r that is not io.EOF, to tell a blob
// store that fails from an archive that is not one.
type errReader struct {
	r   io.Reader
	err error
}

func (e *errReader) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) && e.err == nil {
		e.err = err
	}
	return n, err
}

// errTooManyBlocks stops the reading of a wheel past maxZipBlocks.
var errTooManyBlocks = errors.New("pypi: the wheel's directory needs more reads than the limit")

// blockReader is an io.ReaderAt over a stored file that reads it in ranged
// blocks, each once.
type blockReader struct {
	ctx    context.Context //nolint:containedctx // An io.ReaderAt has no context of its own; the reader lives for one call.
	rg     blob.RangeGetter
	d      blob.Digest
	size   int64
	blocks map[int64][]byte
	// err is the store's first error.
	err error
}

func (b *blockReader) ReadAt(p []byte, off int64) (int, error) {
	n := 0
	for n < len(p) {
		if off < 0 || off >= b.size {
			return n, io.EOF
		}
		i := off / zipBlock
		block, ok := b.blocks[i]
		if !ok {
			if len(b.blocks) >= maxZipBlocks {
				return n, errTooManyBlocks
			}
			var err error
			if block, err = b.read(i); err != nil {
				if b.err == nil {
					b.err = fmt.Errorf("pypi: reading %s: %w", b.d, err)
				}
				return n, err
			}
			b.blocks[i] = block
		}
		k := copy(p[n:], block[off-i*zipBlock:])
		n, off = n+k, off+int64(k)
	}
	return n, nil
}

func (b *blockReader) read(i int64) ([]byte, error) {
	out := make([]byte, min(zipBlock, b.size-i*zipBlock))
	rc, _, err := b.rg.GetRange(b.ctx, b.d, i*zipBlock, int64(len(out)))
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	_, err = io.ReadFull(rc, out)
	return out, err
}
