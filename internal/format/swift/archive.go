package swift

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// errArchive is wrapped by the errors of a source archive that cannot be
// kept for what is in it.
var errArchive = errors.New("not a usable source archive")

func badArchive(msg string, args ...any) error {
	return fmt.Errorf("%w: "+msg, append([]any{errArchive}, args...)...)
}

// Bounds on a source archive. SwiftPM unpacks it with no bound of its own.
const (
	maxEntries       = 100_000
	maxUnpackedBytes = 4 << 30
	// maxManifestBytes bounds the manifests of a release together: they are
	// kept with it and served from there.
	maxManifestBytes = 1 << 20
	maxManifests     = 32
	maxLinkBytes     = 4096
)

// manifestRule matches the name of a manifest for one version of Swift,
// "Package@swift-<major>[.<minor>[.<patch>]].swift".
var manifestRule = regexp.MustCompile(`^Package@swift-(\d{1,4}(?:\.\d{1,4}){0,2})\.swift$`)

// toolsRule matches the first line of a manifest, which says which version
// of the tools it is for.
var toolsRule = regexp.MustCompile(`^//\s*swift-tools-version\s*:\s*(\d{1,4}(?:\.\d{1,4}){0,2})`)

// manifests are the manifests of a release by the version of Swift each is
// for, "" for Package.swift itself.
type manifests map[string]string

// filename is the name of the manifest for swift.
func filename(swift string) string {
	if swift == "" {
		return manifestName
	}
	return "Package@swift-" + swift + ".swift"
}

// toolsVersion is the version of the tools a manifest says it is for, ""
// if it does not say.
func toolsVersion(manifest string) string {
	line, _, _ := strings.Cut(manifest, "\n")
	if m := toolsRule.FindStringSubmatch(strings.TrimPrefix(line, "\ufeff")); m != nil {
		return m[1]
	}
	return ""
}

// others are the versions of Swift there is a manifest for beside swift, in
// order.
func (m manifests) others(swift string) []string {
	var out []string
	for v := range m {
		if v != swift {
			out = append(out, v)
		}
	}
	slices.Sort(out)
	return out
}

// readStored returns the manifests in the stored source archive d.
func readStored(ctx context.Context, blobs blob.Store, d blob.Digest) (manifests, error) {
	rc, _, err := blobs.Get(ctx, d)
	if err != nil {
		return nil, fmt.Errorf("swift: reading the source archive: %w", err)
	}
	defer rc.Close()
	return readSpooled(rc)
}

// readSpooled returns the manifests in the source archive r streams.
func readSpooled(r io.Reader) (manifests, error) {
	// A zip is read from its end.
	tmp, err := os.CreateTemp("", "stowhouse-swift-*")
	if err != nil {
		return nil, fmt.Errorf("swift: temporary file: %w", err)
	}
	defer tmp.Close()
	// Removed at once, so that nothing is left of it however this ends.
	if err := os.Remove(tmp.Name()); err != nil {
		return nil, fmt.Errorf("swift: temporary file: %w", err)
	}
	n, err := io.Copy(tmp, bufio.NewReader(r))
	if err != nil {
		return nil, fmt.Errorf("swift: reading the source archive: %w", err)
	}
	return readZip(tmp, n)
}

// readZip checks a source archive and returns its manifests: those at its
// root, or in the one directory that everything is in, which SwiftPM strips.
func readZip(r io.ReaderAt, size int64) (manifests, error) {
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return nil, badArchive("%w", err)
	}
	if len(zr.File) > maxEntries {
		return nil, badArchive("it has more than %d files", maxEntries)
	}
	files := make(map[string]*zip.File, len(zr.File))
	var total uint64
	top, single := "", true
	for _, f := range zr.File {
		name := path.Clean(f.Name)
		if strings.ContainsAny(f.Name, "\\\x00") || !filepath.IsLocal(name) {
			return nil, badArchive("the name %.200q leads out of it", f.Name)
		}
		dir := strings.HasSuffix(f.Name, "/")
		if files[name] != nil && !dir {
			return nil, badArchive("%.200q is in it twice", f.Name)
		}
		files[name] = f
		first, _, below := strings.Cut(name, "/")
		single = single && (below || dir) && (top == "" || top == first)
		top = first
		if total += f.UncompressedSize64; f.UncompressedSize64 > maxUnpackedBytes || total > maxUnpackedBytes {
			return nil, badArchive("it unpacks to more than %d bytes", int64(maxUnpackedBytes))
		}
		switch mode := f.Mode(); {
		case dir || mode.IsRegular():
		case mode&os.ModeSymlink != 0:
			if err := checkLink(f, name); err != nil {
				return nil, err
			}
		default:
			return nil, badArchive("%.200q is neither a file, a directory nor a link", f.Name)
		}
	}
	prefix := ""
	if single && top != "" {
		prefix = top + "/"
	}
	out := manifests{}
	left := int64(maxManifestBytes)
	for name, f := range files {
		base, ok := strings.CutPrefix(name, prefix)
		if !ok || strings.Contains(base, "/") || !f.Mode().IsRegular() {
			continue
		}
		swift := ""
		if base != manifestName {
			m := manifestRule.FindStringSubmatch(base)
			if m == nil {
				continue
			}
			swift = m[1]
		}
		if len(out) == maxManifests {
			return nil, badArchive("it has more than %d manifests", maxManifests)
		}
		b, err := readEntry(f, left)
		if err != nil {
			return nil, err
		}
		if !utf8.Valid(b) || bytes.IndexByte(b, 0) >= 0 {
			return nil, badArchive("%.200q is not text", f.Name)
		}
		left -= int64(len(b))
		out[swift] = string(b)
	}
	if _, ok := out[""]; !ok {
		return nil, badArchive("it has no %s at its root or in its single top directory", manifestName)
	}
	return out, nil
}

func readEntry(f *zip.File, limit int64) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, badArchive("%.200q: %w", f.Name, err)
	}
	defer rc.Close()
	b, err := io.ReadAll(io.LimitReader(rc, limit+1))
	if err != nil {
		return nil, badArchive("%.200q: %w", f.Name, err)
	}
	if int64(len(b)) > limit {
		return nil, badArchive("its manifests are larger than %d bytes together", int64(maxManifestBytes))
	}
	return b, nil
}

// checkLink checks that the symbolic link f, named name, stays in the
// archive.
func checkLink(f *zip.File, name string) error {
	rc, err := f.Open()
	if err != nil {
		return badArchive("%.200q: %w", f.Name, err)
	}
	defer rc.Close()
	b, err := io.ReadAll(io.LimitReader(rc, maxLinkBytes+1))
	if err != nil {
		return badArchive("%.200q: %w", f.Name, err)
	}
	target := string(b)
	if len(b) > maxLinkBytes || path.IsAbs(target) || strings.ContainsAny(target, "\\\x00") || !filepath.IsLocal(path.Join(path.Dir(name), target)) {
		return badArchive("the link %.200q leads out of it", f.Name)
	}
	return nil
}
