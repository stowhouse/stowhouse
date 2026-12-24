package terraform

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// errArchive is wrapped by the errors of an archive that cannot be stored
// for what is in it.
var errArchive = errors.New("not a usable archive")

func badArchive(msg string, args ...any) error {
	return fmt.Errorf("%w: "+msg, append([]any{errArchive}, args...)...)
}

// Bounds on an archive. Clients unpack it with no bound of their own, so
// one that unpacks to far more than a provider or a module is refused here.
const (
	maxEntries       = 50_000
	maxModuleBytes   = 1 << 30
	maxProviderBytes = 4 << 30
)

// checkStored reads the stored archive d and returns an error wrapping
// errArchive if it is not one of what f, a path of a hosted repository,
// names.
func checkStored(ctx context.Context, blobs blob.Store, d blob.Digest, f ref) error {
	rc, _, err := blobs.Get(ctx, d)
	if err != nil {
		return fmt.Errorf("terraform: reading the archive: %w", err)
	}
	defer rc.Close()
	if f.kind == kindModuleFile && f.archive == moduleTar {
		return checkModuleTar(rc)
	}
	// A zip is read from its end.
	tmp, err := os.CreateTemp("", "stowhouse-terraform-*")
	if err != nil {
		return fmt.Errorf("terraform: temporary file: %w", err)
	}
	defer tmp.Close()
	// Removed at once, so that nothing is left of it however this ends.
	if err := os.Remove(tmp.Name()); err != nil {
		return fmt.Errorf("terraform: temporary file: %w", err)
	}
	n, err := io.Copy(tmp, rc)
	if err != nil {
		return fmt.Errorf("terraform: reading the archive: %w", err)
	}
	if f.kind == kindModuleFile {
		return checkModuleZip(tmp, n)
	}
	return checkProviderZip(tmp, n, typeName(f.name))
}

// checkProviderZip checks the zip of a provider named typ. Clients take the
// first file at its root whose name starts with terraform-provider-<type>
// for the program.
func checkProviderZip(r io.ReaderAt, size int64, typ string) error {
	has := false
	err := readZip(r, size, maxProviderBytes, func(name string) {
		has = has || strings.HasPrefix(name, "terraform-provider-"+typ)
	})
	if err == nil && !has {
		err = badArchive("it has no file terraform-provider-%s* at its root, which is the program clients start", typ)
	}
	return err
}

// checkModuleZip checks the zip of a module.
func checkModuleZip(r io.ReaderAt, size int64) error {
	has := false
	err := readZip(r, size, maxModuleBytes, func(name string) { has = has || moduleSource(name) })
	if err == nil && !has {
		err = errNoModule
	}
	return err
}

var errNoModule = badArchive("it has no .tf file at its root: pack the files of the module, not the directory they are in")

// moduleSource reports whether name is a configuration file at the root of a
// module.
func moduleSource(name string) bool {
	if strings.Contains(name, "/") {
		return false
	}
	name = strings.TrimSuffix(name, ".json")
	return strings.HasSuffix(name, ".tf") || strings.HasSuffix(name, ".tofu")
}

// readZip calls file for each regular file of a zip.
func readZip(r io.ReaderAt, size int64, limit uint64, file func(name string)) error {
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return badArchive("%w", err)
	}
	if len(zr.File) > maxEntries {
		return badArchive("more than %d files", maxEntries)
	}
	names := map[string]bool{}
	var total uint64
	for _, f := range zr.File {
		name, err := entryName(f.Name, names)
		if err != nil {
			return err
		}
		mode := f.Mode()
		if mode.IsDir() {
			continue
		}
		if !mode.IsRegular() {
			return badArchive("%.200q is neither a file nor a directory", f.Name)
		}
		if total += f.UncompressedSize64; f.UncompressedSize64 > limit || total > limit {
			return badArchive("it unpacks to more than %d bytes", limit)
		}
		file(name)
	}
	return nil
}

// entryName returns the clean name of an entry, which must stay below the
// directory the archive is unpacked in, and be there once.
func entryName(name string, seen map[string]bool) (string, error) {
	clean := path.Clean(name)
	if strings.ContainsAny(name, "\\\x00") || !filepath.IsLocal(clean) {
		return "", badArchive("the name %.200q leads out of it", name)
	}
	if seen[clean] && !strings.HasSuffix(name, "/") {
		return "", badArchive("%.200q is in it twice", name)
	}
	seen[clean] = true
	return clean, nil
}

// checkModuleTar checks the gzip-compressed tar file of a module.
func checkModuleTar(r io.Reader) error {
	zr, err := gzip.NewReader(bufio.NewReader(r))
	if err != nil {
		return badArchive("%w", err)
	}
	defer zr.Close()
	lr := &io.LimitedReader{R: zr, N: maxModuleBytes}
	tr := tar.NewReader(lr)
	names, has := map[string]bool{}, false
	for n := 0; ; n++ {
		h, err := tr.Next()
		switch {
		case lr.N <= 0:
			return badArchive("it unpacks to more than %d bytes", int64(maxModuleBytes))
		case errors.Is(err, io.EOF):
			if !has {
				return errNoModule
			}
			return nil
		case err != nil:
			return badArchive("%w", err)
		case n == maxEntries:
			return badArchive("more than %d files", maxEntries)
		}
		switch h.Typeflag {
		case tar.TypeXGlobalHeader: // What git archive starts with.
			continue
		case tar.TypeReg, tar.TypeDir:
		case tar.TypeSymlink:
			t := path.Join(path.Dir(path.Clean(h.Name)), h.Linkname) //nolint:gosec // G305: nothing is extracted; this is the check.
			if path.IsAbs(h.Linkname) || !filepath.IsLocal(t) {
				return badArchive("the link %.200q leads out of it", h.Name)
			}
		default:
			return badArchive("%.200q is neither a file, a directory nor a symbolic link", h.Name)
		}
		name, err := entryName(h.Name, names)
		if err != nil {
			return err
		}
		has = has || h.Typeflag == tar.TypeReg && moduleSource(name)
	}
}
