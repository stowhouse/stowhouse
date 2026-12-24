package conan

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/version"
)

// What other packages need to know of a repository's files: promotion,
// bundle import, the evaluation API, the licence report and search.

// ErrContent is wrapped by the errors of CheckStored that are about the
// files, not about the blob store.
var ErrContent = errContent

// storable reports whether t is the path of a file in a hosted repository.
func (t target) storable() bool { return t.kind == kindFile }

// HostedFilePath reports whether path, below the repository root, is where
// a hosted repository keeps a file of the version vers of name.
func HostedFilePath(name, vers, path string) bool {
	t := parsePath(path)
	c := t.coords()
	return t.storable() && t.path() == path && c.Name == name && c.Version == vers
}

// CachedPath returns where a proxy, or a hosted repository, serves what a
// proxy cached as filename of a version, as its coordinates have it.
func CachedPath(name, vers, filename string) (path string, ok bool) {
	r, rrev, ok := recipeOf(name, vers)
	if !ok || rrev == "" {
		return "", false
	}
	path = target{recipe: r, rrev: rrev}.revisionDir() + "/" + filename
	return path, HostedFilePath(name, vers, path)
}

// VersionPath returns the path that an install asks a repository of the
// version, as its coordinates have it: of the files of a recipe revision,
// or for the newest one when the version names none.
func VersionPath(name, vers string) (path string, ok bool) {
	r, rrev, ok := recipeOf(name, vers)
	if !ok {
		return "", false
	}
	if rrev == "" {
		return escapePath(r.dir()) + "/latest", true
	}
	return escapePath(target{recipe: r, rrev: rrev}.revisionDir()) + "/files", true
}

// CheckStored checks the files of a recipe revision, the version vers of
// name, by their paths in a hosted repository, against their manifests, as
// an upload is checked. It returns the metadata a hosted repository stores
// with the version.
func CheckStored(ctx context.Context, blobs blob.Store, name, vers string, files []meta.HostedFile) ([]byte, error) {
	units := map[string]map[string]meta.HostedFile{}
	at := map[string]target{}
	for _, f := range files {
		if !HostedFilePath(name, vers, f.Path) {
			return nil, mismatch("%.200q is not a path of %s %s", f.Path, name, vers)
		}
		t := parsePath(f.Path)
		dir := t.filesDir()
		if units[dir] == nil {
			units[dir] = map[string]meta.HostedFile{}
		}
		units[dir][t.file] = f
		at[dir] = t
	}
	var out []byte
	for _, dir := range slices.Sorted(maps.Keys(units)) {
		m, err := checkUnit(ctx, blobs, at[dir], units[dir])
		if err != nil {
			return nil, err
		}
		if at[dir].pkg == "" {
			out = m
		}
	}
	if out == nil {
		return nil, mismatch("%s %s has no %s", name, vers, recipeFile)
	}
	return out, nil
}

// checkUnit checks the files of a recipe revision, or of a binary's, by
// name: that they are all there and what the manifest says, and that this
// is the one of the revision. It returns the metadata of a recipe.
func checkUnit(ctx context.Context, blobs blob.Store, t target, files map[string]meta.HostedFile) ([]byte, error) {
	mf, ok := files[manifestFile]
	if !ok {
		return nil, mismatch("%s has no %s", t, manifestFile)
	}
	m, err := readManifest(ctx, blobs, mf)
	if err != nil {
		return nil, err
	}
	if err := m.checkRevision(revisionOf(t)); err != nil {
		return nil, err
	}
	need := recipeFile
	if t.pkg != "" {
		need = infoFile
	}
	if _, ok := files[need]; !ok {
		return nil, mismatch("%s has no %s", t, need)
	}
	for _, a := range m.archives(t.pkg != "") {
		if n := len(archivesIn(files, a)); n != 1 {
			return nil, mismatch("%s has %d files %s, and needs one", t, n, a)
		}
	}
	for _, a := range []string{exportArchive, sourceArchive, binaryArchive} {
		if len(archivesIn(files, a)) > 1 {
			return nil, mismatch("%s has more than one file %s", t, a)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		f := files[name]
		if err := m.checkFile(name, stored(ctx, blobs, f), f.Size); err != nil {
			return nil, fmt.Errorf("%s: %w", t, err)
		}
	}
	if t.pkg != "" {
		return nil, nil
	}
	return recipeMetadata(ctx, blobs, files[recipeFile])
}

func revisionOf(t target) string {
	if t.pkg != "" {
		return t.prev
	}
	return t.rrev
}

func archivesIn(files map[string]meta.HostedFile, archive string) []string {
	var out []string
	for _, s := range archiveSuffixes {
		if _, ok := files[archive+s]; ok {
			out = append(out, archive+s)
		}
	}
	return out
}

func stored(ctx context.Context, blobs blob.Store, f meta.HostedFile) opener {
	return func() (io.ReadCloser, error) {
		rc, _, err := blobs.Get(ctx, f.Digest)
		if err != nil {
			return nil, fmt.Errorf("conan: reading %s: %w", f.Path, err)
		}
		return rc, nil
	}
}

func readSmall(ctx context.Context, blobs blob.Store, f meta.HostedFile, limit int64) ([]byte, error) {
	if f.Size > limit {
		return nil, mismatch("%s has more than %d bytes", f.Path, limit)
	}
	rc, err := stored(ctx, blobs, f)()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	b, err := io.ReadAll(io.LimitReader(rc, limit))
	if err != nil {
		return nil, fmt.Errorf("conan: reading %s: %w", f.Path, err)
	}
	return b, nil
}

func readManifest(ctx context.Context, blobs blob.Store, f meta.HostedFile) (manifest, error) {
	b, err := readSmall(ctx, blobs, f, maxManifestBytes)
	if err != nil {
		return nil, err
	}
	return parseManifest(b)
}

// storedMetadata is what a hosted repository stores with a recipe
// revision, read from its conanfile.py.
type storedMetadata struct {
	Licences    []string `json:"licences,omitempty"`
	Description string   `json:"description,omitempty"`
	Topics      []string `json:"topics,omitempty"`
}

func recipeMetadata(ctx context.Context, blobs blob.Store, f meta.HostedFile) ([]byte, error) {
	b, err := readSmall(ctx, blobs, f, maxRecipeBytes)
	if err != nil {
		return nil, err
	}
	info := readRecipe(strings.ToValidUTF8(string(b), "?"))
	clean := func(s string) string { return strings.ReplaceAll(s, "\x00", "") }
	md := storedMetadata{Description: clean(info.description)}
	for _, l := range info.licences {
		md.Licences = append(md.Licences, clean(l))
	}
	for _, t := range info.topics {
		md.Topics = append(md.Topics, clean(t))
	}
	return json.Marshal(md)
}

func readMetadata(b []byte) storedMetadata {
	var md storedMetadata
	if json.Unmarshal(b, &md) != nil {
		return storedMetadata{}
	}
	return md
}

// StoredLicences returns the licences in a hosted version's metadata.
func StoredLicences(metadata []byte) []string { return readMetadata(metadata).Licences }

var (
	_ format.CachedPackager = Format{}
	_ format.Describer      = Format{}
)

// CachedPackage implements format.CachedPackager. The answer to a search
// is about the recipes of a name with whatever user and channel, and is
// taken for that of the one without.
func (Format) CachedPackage(_ config.Repository, key string) (names []string, fixed bool) {
	if name, ok := strings.CutPrefix(key, searchPath+"/"); ok {
		return []string{name}, false
	}
	path, _, _ := strings.Cut(key, "?")
	if t := parsePath(path); t.name != "" {
		return []string{t.packageName()}, false
	}
	return nil, false
}

// Describe implements format.Describer: that a recipe has revisions says
// its name. What it is for is only in the recipe.
func (Format) Describe(key string, _ func() (io.ReadCloser, error)) (format.Description, bool, error) {
	t := parsePath(key)
	if t.kind != kindRevisions || t.pkg != "" {
		return format.Description{}, false, nil
	}
	return format.Description{Name: t.packageName()}, true, nil
}

// validVersion reports whether a recipe can have the version v.
func validVersion(v string) bool {
	_, err := version.ParseConan(v)
	return err == nil && partRule.MatchString(v)
}

// JudgedFile reports whether path, in a hosted repository, is of a file
// that a publish is judged by: the recipe itself, or a binary's archive.
func JudgedFile(path string) bool {
	t := parsePath(path)
	return t.storable() && (t.file == recipeFile || archiveOf(t.file) == binaryArchive)
}

// ContentType is the type of the file at path, in a hosted repository.
func ContentType(path string) string { return contentType(parsePath(path).file) }

// WithoutPartial returns files, those a proxy cached of a recipe revision
// by their paths in a hosted repository, without the binaries of which not
// all are there: clients read a binary's conaninfo.txt alone to choose one.
func WithoutPartial(files []meta.HostedFile) []meta.HostedFile {
	has := map[string]int{}
	for _, f := range files {
		if t := parsePath(f.Path); t.file == manifestFile || t.file == infoFile || archiveOf(t.file) == binaryArchive {
			has[t.filesDir()]++
		}
	}
	return slices.DeleteFunc(slices.Clone(files), func(f meta.HostedFile) bool {
		t := parsePath(f.Path)
		return t.pkg != "" && has[t.filesDir()] < 3
	})
}
