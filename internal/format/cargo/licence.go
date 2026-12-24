package cargo

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// The licence rule (ADR 0031) needs a crate's declared licence, which the
// sparse index does not carry. It is the package.license key of the
// Cargo.toml inside the .crate file, which cargo normalizes when it
// packages a crate, so the download path reads it from the crate (fetched
// and verified against the index checksum as for serving it) when a
// licence rule asks. It is recorded once with the cached crate, for the
// licence report (ADR 0089).

// Bounds on reading a crate for its licence, so that a hostile archive
// costs little: the decompressed bytes read looking for Cargo.toml, and
// Cargo.toml itself.
var (
	maxCrateScanBytes int64 = 64 << 20
	maxManifestBytes  int64 = 1 << 20
)

// errNoManifest is wrapped when a crate has no readable Cargo.toml.
var errNoManifest = errors.New("cargo: crate has no Cargo.toml")

// crateLicences returns the declared licence of the .crate file r, whose
// files are under dir ("<name>-<version>"): its Cargo.toml's
// package.license, with the "/" separator crates.io once accepted read as
// OR, or nil when it has none (a crate may declare only a license-file).
func crateLicences(r io.Reader, dir string) ([]string, error) {
	doc, err := crateManifest(r, dir)
	if err != nil {
		return nil, err
	}
	lic, err := manifestLicence(doc)
	if err != nil {
		return nil, fmt.Errorf("cargo: %s/Cargo.toml: %w", dir, err)
	}
	if lic == "" {
		return nil, nil
	}
	if strings.Contains(lic, "/") {
		lic = strings.Join(strings.Split(lic, "/"), " OR ")
	}
	return []string{lic}, nil
}

// crateManifest returns the Cargo.toml under dir in the .crate file r.
func crateManifest(r io.Reader, dir string) (string, error) {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return "", fmt.Errorf("%w: %w", errNoManifest, err)
	}
	limited := &io.LimitedReader{R: zr, N: maxCrateScanBytes}
	tr := tar.NewReader(limited)
	want := dir + "/Cargo.toml"
	for {
		hdr, err := tr.Next()
		switch {
		case errors.Is(err, io.EOF):
			return "", fmt.Errorf("%w: no %s", errNoManifest, want)
		case err != nil && limited.N <= 0:
			return "", fmt.Errorf("%w: none in the first %d bytes", errNoManifest, maxCrateScanBytes)
		case err != nil:
			return "", fmt.Errorf("%w: %w", errNoManifest, err)
		}
		if hdr.Name != want || (hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA) { //nolint:staticcheck // TypeRegA is what old crates use.
			continue
		}
		b, err := io.ReadAll(io.LimitReader(tr, maxManifestBytes+1))
		switch {
		case err != nil:
			return "", fmt.Errorf("%w: %s: %w", errNoManifest, want, err)
		case int64(len(b)) > maxManifestBytes:
			return "", fmt.Errorf("%w: %s is larger than %d bytes", errNoManifest, want, maxManifestBytes)
		}
		return string(b), nil
	}
}

// storedLicences returns the declared licence of the stored .crate file d
// (see crateLicences). A crate whose Cargo.toml cannot be read is said to
// declare that, which is no licence anyone knows; an error is the blob
// store's.
func storedLicences(ctx context.Context, blobs blob.Store, d blob.Digest, dir string) ([]string, error) {
	rc, _, err := blobs.Get(ctx, d)
	if err != nil {
		return nil, fmt.Errorf("cargo: reading %s: %w", d, err)
	}
	defer rc.Close()
	r := &errReader{r: rc}
	l, err := crateLicences(r, dir)
	switch {
	case r.err != nil:
		return nil, fmt.Errorf("cargo: reading %s: %w", d, r.err)
	case err != nil:
		return []string{"(the crate's Cargo.toml cannot be read)"}, nil
	}
	return l, nil
}

// errReader keeps the first error of r that is not io.EOF.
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
