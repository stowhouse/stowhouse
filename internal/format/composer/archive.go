package composer

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/upstream"
	"github.com/stowhouse/stowhouse/internal/version"
)

// errArchive is wrapped by the errors of a zip that cannot be stored for
// what is in it.
var errArchive = errors.New("not a usable package")

func badArchive(msg string, args ...any) error {
	return fmt.Errorf("%w: "+msg, append([]any{errArchive}, args...)...)
}

// Bounds on a stored zip. Composer unpacks it with no bound of its own.
const (
	maxEntries       = 100_000
	maxUnpackedBytes = 4 << 30
	maxManifestBytes = 1 << 20
	maxLinkBytes     = 4096
	manifestName     = "composer.json"
)

// endOfZip is the signature of the record a zip ends with, whose last
// member is the zip's comment.
var endOfZip = []byte("PK\x05\x06")

const endOfZipSize = 22

// zipComment returns the comment of a zip.
func zipComment(r io.ReaderAt, size int64) (string, error) {
	b := make([]byte, min(size, endOfZipSize+1<<16))
	if _, err := r.ReadAt(b, size-int64(len(b))); err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	for i := len(b) - endOfZipSize; i >= 0; i-- {
		if bytes.HasPrefix(b[i:], endOfZip) && int(binary.LittleEndian.Uint16(b[i+20:])) == len(b)-i-endOfZipSize {
			return string(b[i+endOfZipSize:]), nil
		}
	}
	return "", fmt.Errorf("%w: it is not a zip", upstream.ErrIntegrity)
}

// checkCommit returns an error if the zip says it is of another commit than
// reference. git writes the commit an archive is of as the zip's comment,
// and GitHub and others serve what git writes.
func checkCommit(r io.ReaderAt, size int64, reference string) error {
	c, err := zipComment(r, size)
	if err != nil {
		return err
	}
	if commitRule.MatchString(c) && commitRule.MatchString(reference) && len(c) == len(reference) && c != reference {
		return fmt.Errorf("%w: it is of commit %s, and the repository says %s", upstream.ErrIntegrity, c, reference)
	}
	return nil
}

// readStored returns the composer.json of the stored zip d.
func readStored(ctx context.Context, blobs blob.Store, d blob.Digest) (members, error) {
	rc, _, err := blobs.Get(ctx, d)
	if err != nil {
		return nil, fmt.Errorf("composer: reading the package: %w", err)
	}
	defer rc.Close()
	// A zip is read from its end.
	tmp, err := os.CreateTemp("", "stowhouse-composer-*")
	if err != nil {
		return nil, fmt.Errorf("composer: temporary file: %w", err)
	}
	defer tmp.Close()
	// Removed at once, so that nothing is left of it however this ends.
	if err := os.Remove(tmp.Name()); err != nil {
		return nil, fmt.Errorf("composer: temporary file: %w", err)
	}
	n, err := io.Copy(tmp, rc)
	if err != nil {
		return nil, fmt.Errorf("composer: reading the package: %w", err)
	}
	return readZip(tmp, n)
}

// readZip checks a zip and returns its composer.json: the one at its root,
// or in the one directory that everything is in, which Composer strips.
func readZip(r io.ReaderAt, size int64) (members, error) {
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
	name := manifestName
	if single && top != "" {
		name = top + "/" + manifestName
	}
	f := files[name]
	if f == nil || !f.Mode().IsRegular() {
		return nil, badArchive("it has no %s at its root or in its single top directory", manifestName)
	}
	b, err := readEntry(f, maxManifestBytes)
	if err != nil {
		return nil, err
	}
	return readManifest(b)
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
		return nil, badArchive("%.200q is larger than %d bytes", f.Name, limit)
	}
	return b, nil
}

// checkLink checks that the symbolic link f, named name, stays in the zip.
func checkLink(f *zip.File, name string) error {
	b, err := readEntry(f, maxLinkBytes)
	if err != nil {
		return err
	}
	target := string(b)
	if path.IsAbs(target) || strings.ContainsAny(target, "\\\x00") || !filepath.IsLocal(path.Join(path.Dir(name), target)) {
		return badArchive("the link %.200q leads out of it", f.Name)
	}
	return nil
}

// kept are the members of a composer.json that say something of the package
// to those that install it: what Composer itself puts in a repository's
// metadata. The others are the project's own, such as its repositories and
// scripts.
var kept = []string{
	"type", "description", "keywords", "homepage", "license", "authors", "support", "funding", "abandoned", "extra",
	"require", "require-dev", "conflict", "provide", "replace", "suggest",
	"autoload", "autoload-dev", "include-path", "target-dir", "bin", "php-ext",
}

// links are the members that name other packages with a constraint each.
// Composer does not read any version of a package when one of these in one
// of them is something else.
var links = []string{"require", "require-dev", "conflict", "provide", "replace", "suggest"}

// readManifest returns what is kept of a composer.json, and its name and
// version.
func readManifest(b []byte) (members, error) {
	var all members
	if err := json.Unmarshal(b, &all); err != nil {
		return nil, badArchive("its %s: %w", manifestName, err)
	}
	m := members{}
	for _, k := range append([]string{"name", "version"}, kept...) {
		if raw := all[k]; len(raw) > 0 && string(raw) != "null" {
			m[k] = raw
		}
	}
	name := strings.ToLower(m.str("name"))
	if !validName(name) {
		return nil, badArchive("its %s has the name %.200q, which is not \"vendor/package\"", manifestName, name)
	}
	m["name"] = quoted(name)
	if m["version"] != nil && m.str("version") == "" {
		return nil, badArchive("the version in its %s is not a string", manifestName)
	}
	for _, k := range links {
		raw := m[k]
		if raw == nil {
			continue
		}
		var to map[string]string
		if string(raw) == "[]" { // An empty PHP array.
			delete(m, k)
		} else if err := json.Unmarshal(raw, &to); err != nil {
			return nil, badArchive("%s in its %s is not an object of strings", k, manifestName)
		}
	}
	if t := m["type"]; t != nil && m.str("type") == "" {
		return nil, badArchive("the type in its %s is not a string", manifestName)
	}
	if m.str("type") == "metapackage" {
		return nil, badArchive("its %s says it is a metapackage, which has no files", manifestName)
	}
	return m, nil
}

// checkManifest returns why a package with the manifest m cannot be stored
// as version vers of name, or nil.
func checkManifest(m members, name, vers string) error {
	if got := m.str("name"); got != name {
		return badArchive("its %s says it is %s, and not %s", manifestName, got, name)
	}
	if got := m.str("version"); got != "" && !sameVersion(got, vers) {
		return badArchive("its %s says it is version %.100q, and not %s", manifestName, got, vers)
	}
	return nil
}

// sameVersion reports whether Composer takes a and b for one version.
func sameVersion(a, b string) bool {
	x, err := version.NormalizeComposer(a)
	if err != nil {
		return false
	}
	y, err := version.NormalizeComposer(b)
	return err == nil && x == y
}

// metadata is what is stored of a version: the manifest without the version,
// which is the stored version's.
func (m members) metadata() ([]byte, error) {
	delete(m, "version")
	return json.Marshal(m)
}
