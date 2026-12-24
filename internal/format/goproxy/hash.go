package goproxy

import (
	"archive/zip"
	"context"
	"errors"
	"fmt"
	"io"

	"golang.org/x/mod/sumdb/dirhash"
	modzip "golang.org/x/mod/zip"
)

// errZipTooLarge is wrapped by hashZip's error for a zip whose files
// decompress to more than modzip.MaxZipFile bytes in total, the limit the
// go command applies when it extracts one. Real module zips never reach
// it; a zip bomb from a hostile upstream stops there instead of burning
// CPU.
var errZipTooLarge = errors.New("goproxy: module zip decompresses to more than the module zip limit")

// hashZip returns the "h1:" hash of a module zip, exactly as
// dirhash.HashZip(file, dirhash.Hash1) computes it and the go command
// checks it against go.sum and the checksum database: the SHA-256 of the
// sorted list of "<sha256 of content>  <file name>" lines of the zip's
// files. It differs from HashZip only in reading from r instead of a
// named file, in bounding the decompressed bytes it reads (errZipTooLarge)
// and in stopping when ctx ends.
func hashZip(ctx context.Context, r io.ReaderAt, size int64) (string, error) {
	z, err := zip.NewReader(r, size)
	if err != nil {
		return "", fmt.Errorf("goproxy: read module zip: %w", err)
	}
	// As in dirhash.HashZip: every entry's name is listed, and a duplicated
	// name opens the last entry of that name.
	files := make([]string, 0, len(z.File))
	byName := make(map[string]*zip.File, len(z.File))
	for _, f := range z.File {
		files = append(files, f.Name)
		byName[f.Name] = f
	}
	budget := &budgetReader{left: modzip.MaxZipFile}
	open := func(name string) (io.ReadCloser, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		f := byName[name]
		if f == nil {
			return nil, fmt.Errorf("goproxy: file %q not found in zip", name)
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		return budget.wrap(rc), nil
	}
	h, err := dirhash.Hash1(files, open)
	if err != nil {
		return "", fmt.Errorf("goproxy: hash module zip: %w", err)
	}
	return h, nil
}

// hashMod returns the "h1:" hash of a go.mod file of size bytes in r, as
// the go command computes it for the "<module> <version>/go.mod" line of
// go.sum: dirhash.Hash1 over the single file "go.mod".
func hashMod(r io.ReaderAt, size int64) (string, error) {
	open := func(string) (io.ReadCloser, error) {
		return io.NopCloser(io.NewSectionReader(r, 0, size)), nil
	}
	h, err := dirhash.Hash1([]string{"go.mod"}, open)
	if err != nil {
		return "", fmt.Errorf("goproxy: hash go.mod: %w", err)
	}
	return h, nil
}

// budgetReader shares one byte budget among the readers it wraps.
type budgetReader struct {
	left int64
}

func (b *budgetReader) wrap(rc io.ReadCloser) io.ReadCloser {
	return &budgeted{rc: rc, b: b}
}

type budgeted struct {
	rc io.ReadCloser
	b  *budgetReader
}

// Read reads at most one byte past the budget: content that ends exactly
// at it is fine, a byte beyond it is errZipTooLarge.
func (r *budgeted) Read(p []byte) (int, error) {
	if int64(len(p)) > r.b.left+1 {
		p = p[:r.b.left+1]
	}
	n, err := r.rc.Read(p)
	r.b.left -= int64(n)
	if r.b.left < 0 {
		return n, errZipTooLarge
	}
	return n, err
}

func (r *budgeted) Close() error { return r.rc.Close() }
