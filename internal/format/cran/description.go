package cran

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"crypto/md5" //nolint:gosec // The MD5sum field of an index, which R checks a download against.
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// Bounds on what is read of an uploaded package. They are variables for
// the tests.
var (
	// maxScanBytes is how far into the unpacked archive DESCRIPTION is
	// looked for; R CMD build writes it among the first files.
	maxScanBytes int64 = 1 << 30
	// maxDescriptionBytes bounds the DESCRIPTION itself.
	maxDescriptionBytes int64 = 1 << 20
	// maxZipEntries bounds the files of a Windows binary.
	maxZipEntries = 200_000
)

// errPackage is wrapped by the errors that are about an uploaded file, not
// about reading it from the blob store.
var errPackage = errors.New("cran: not a usable package")

func badPackage(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errPackage, fmt.Sprintf(format, args...))
}

// storedFields are the DESCRIPTION fields kept with a hosted file: those
// of an index entry, and what describes the package in a search.
var storedFields = append([]string{"Title", "Description", "Date/Publication", "Packaged"}, indexFields...)

// Stored is what a hosted repository keeps of a package file.
type Stored struct {
	// Fields are the DESCRIPTION's storedFields.
	Fields map[string]string `json:"fields"`
	// MD5 is the file's MD5 in hex, the index's MD5sum.
	MD5 string `json:"md5"`
}

func readStoredMetadata(b []byte) Stored {
	var s Stored
	_ = json.Unmarshal(b, &s)
	return s
}

// record is the index entry of the stored file.
func (s Stored) record(name, vers string) *record {
	st := stanza{{"Package", name}, {"Version", vers}}
	for _, k := range indexFields[2:] {
		v := s.Fields[k]
		if k == "MD5sum" {
			v = s.MD5
		}
		if v != "" {
			st = append(st, field{key: k, value: clean(v)})
		}
	}
	return &record{name: name, version: vers, md5: s.MD5, licence: s.Fields["License"], fields: st}
}

// readDescription reads the DESCRIPTION of the package name from an
// archive's entries: next returns the name and content of each file until
// io.EOF.
func parseDescription(b []byte, f ref) (Stored, error) {
	var found stanza
	n := 0
	if err := parseDCF(b, 2, func(s stanza) { found = s; n++ }); err != nil {
		return Stored{}, badPackage("its DESCRIPTION cannot be read: %v", err)
	}
	if n != 1 {
		return Stored{}, badPackage("its DESCRIPTION is not one entry")
	}
	if p, v := found.get("Package"), found.get("Version"); p != f.name || v != f.version {
		return Stored{}, badPackage("its DESCRIPTION says it is %.100q %.100q, not %s %s as the file is named", p, v, f.name, f.version)
	}
	built := found.get("Built") != ""
	switch {
	case f.dir.source() && built:
		return Stored{}, badPackage("it is a binary package (its DESCRIPTION has Built), and %s takes source packages", f.dir.path)
	case !f.dir.source() && !built:
		return Stored{}, badPackage("it is a source package (its DESCRIPTION has no Built), and %s takes binary packages", f.dir.path)
	}
	s := Stored{Fields: map[string]string{}}
	for _, k := range storedFields {
		if v := found.get(k); v != "" {
			s.Fields[k] = v
		}
	}
	return s, nil
}

// readTar finds <name>/DESCRIPTION in a gzip-compressed tar.
func readTar(r io.Reader, name string) ([]byte, error) {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return nil, badPackage("it is not a gzip-compressed tar: %v", err)
	}
	limited := &io.LimitedReader{R: zr, N: maxScanBytes}
	tr := tar.NewReader(limited)
	want := name + "/DESCRIPTION"
	for {
		hdr, err := tr.Next()
		switch {
		case err != nil && limited.N <= 0:
			return nil, badPackage("no %s within the first %d bytes it unpacks to", want, maxScanBytes)
		case errors.Is(err, io.EOF):
			return nil, badPackage("it has no %s", want)
		case err != nil:
			return nil, badPackage("it is not a gzip-compressed tar: %v", err)
		}
		if strings.TrimPrefix(hdr.Name, "./") != want || hdr.Typeflag != tar.TypeReg {
			continue
		}
		if hdr.Size > maxDescriptionBytes {
			return nil, badPackage("its DESCRIPTION is larger than %d bytes", maxDescriptionBytes)
		}
		b, err := io.ReadAll(io.LimitReader(tr, maxDescriptionBytes+1))
		if err != nil {
			return nil, badPackage("its DESCRIPTION cannot be read: %v", err)
		}
		// The rest is unpacked as far as the bound goes, so that a file
		// cut short or damaged is not stored: gzip ends in a checksum.
		if _, err := io.Copy(io.Discard, limited); err != nil {
			return nil, badPackage("it is not a gzip-compressed tar: %v", err)
		}
		return b, nil
	}
}

// readZip finds <name>/DESCRIPTION in a zip.
func readZip(r io.ReaderAt, size int64, name string) ([]byte, error) {
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return nil, badPackage("it is not a zip: %v", err)
	}
	if len(zr.File) > maxZipEntries {
		return nil, badPackage("it has more than %d files", maxZipEntries)
	}
	want := name + "/DESCRIPTION"
	for _, f := range zr.File {
		if f.Name != want || !f.Mode().IsRegular() {
			continue
		}
		if f.UncompressedSize64 > uint64(maxDescriptionBytes) { //nolint:gosec // The bound is positive.
			return nil, badPackage("its DESCRIPTION is larger than %d bytes", maxDescriptionBytes)
		}
		rc, err := f.Open()
		if err != nil {
			return nil, badPackage("its DESCRIPTION cannot be read: %v", err)
		}
		defer rc.Close()
		// The size in the directory is the writer's claim: the read is
		// bounded by itself.
		b, err := io.ReadAll(io.LimitReader(rc, maxDescriptionBytes+1))
		if err != nil || int64(len(b)) > maxDescriptionBytes {
			return nil, badPackage("its DESCRIPTION cannot be read")
		}
		return b, nil
	}
	return nil, badPackage("it has no %s", want)
}

// errReader keeps the first error of r that is not io.EOF, which is the
// blob store's and not the archive's.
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

// readStored reads the stored package file d as f: its DESCRIPTION, which
// must name f's package and version, and its MD5.
func readStored(ctx context.Context, blobs blob.Store, d blob.Digest, f ref) (Stored, error) {
	rc, _, err := blobs.Get(ctx, d)
	if err != nil {
		return Stored{}, fmt.Errorf("cran: reading %s: %w", d, err)
	}
	defer rc.Close()
	sum := md5.New() //nolint:gosec // See the import.
	er := &errReader{r: rc}
	raw := io.TeeReader(er, sum)
	var desc []byte
	if f.dir.ext == extWindows {
		// A zip is read from its end.
		tmp, terr := os.CreateTemp("", "stowhouse-cran-*")
		if terr != nil {
			return Stored{}, fmt.Errorf("cran: temporary file: %w", terr)
		}
		defer tmp.Close()
		// Removed at once, so that nothing is left of it however this ends.
		if terr := os.Remove(tmp.Name()); terr != nil {
			return Stored{}, fmt.Errorf("cran: temporary file: %w", terr)
		}
		n, cerr := io.Copy(tmp, raw)
		if cerr != nil {
			return Stored{}, fmt.Errorf("cran: reading %s: %w", d, cerr)
		}
		desc, err = readZip(tmp, n, f.name)
	} else {
		desc, err = readTar(raw, f.name)
		// The rest of the file is its MD5's.
		if _, cerr := io.Copy(io.Discard, raw); cerr != nil && er.err == nil {
			er.err = cerr
		}
	}
	if er.err != nil {
		return Stored{}, fmt.Errorf("cran: reading %s: %w", d, er.err)
	}
	if err != nil {
		return Stored{}, err
	}
	s, err := parseDescription(desc, f)
	if err != nil {
		return Stored{}, err
	}
	s.MD5 = hex.EncodeToString(sum.Sum(nil))
	return s, nil
}
