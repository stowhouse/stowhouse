package swift

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/version"
)

// What other packages need to know of a repository's files: promotion, bundle
// import, the evaluation API, the web UI and search. A package is named by
// its identifier, "<scope>.<name>" in lowercase.

// ErrArchive is wrapped by the errors of ReadStored that are about the
// archive, not about the blob store.
var ErrArchive = errArchive

// refOf is the release vers of the package id, and whether there can be
// one.
func refOf(id, vers string) (ref, bool) {
	scope, name, ok := splitID(id)
	return ref{kind: kindArchive, scope: scope, name: name, version: vers}, ok && scope+"."+name == id && validVersion(vers)
}

// HostedFilePath reports whether path, below the repository root, is where a
// hosted repository keeps the source archive of release vers of id.
func HostedFilePath(id, vers, path string) bool {
	f, ok := refOf(id, vers)
	return ok && path == f.archivePath()
}

// UploadPath returns where the source archive of release vers of id is
// uploaded to, and downloaded from.
func UploadPath(id, vers string) (path string, ok bool) {
	f, ok := refOf(id, vers)
	return f.archivePath(), ok
}

// CachedPath returns where a proxy serves what it cached as filename of a
// release.
func CachedPath(id, vers, filename string) (path string, ok bool) {
	f, ok := refOf(id, vers)
	return f.archivePath(), ok && filename == f.archiveName()
}

// ReadStored checks that the stored archive d can be kept as a release, and
// returns the metadata a hosted repository stores with it: the manifests in
// it.
func ReadStored(ctx context.Context, blobs blob.Store, d blob.Digest) ([]byte, error) {
	m, err := readStored(ctx, blobs, d)
	if err != nil {
		return nil, err
	}
	return json.Marshal(storedRelease{Manifests: m})
}

// SameVersion reports whether the client takes the versions a and b for
// one: they differ at most in build metadata, what follows a '+'.
func SameVersion(a, b string) bool {
	c, err := version.CompareSemVer(a, b)
	return err == nil && c == 0
}

var (
	_ format.CachedPackager  = Format{}
	_ format.HostedDescriber = Format{}
)

// CachedPackage implements format.CachedPackager: the documents of a
// package are cached under "releases/<scope>/<name>" and
// "release/<scope>/<name>/<version>".
func (Format) CachedPackage(_ config.Repository, key string) (names []string, fixed bool) {
	kind, rest, _ := strings.Cut(key, "/")
	seg := strings.Split(rest, "/")
	switch {
	case kind == "releases" && len(seg) == 2, kind == "release" && len(seg) == 3:
		if validScope(seg[0]) && validName(seg[1]) {
			return []string{seg[0] + "." + seg[1]}, kind == "release"
		}
	}
	return nil, false
}

// DescribeHosted implements format.HostedDescriber: the release published
// last, with the description in its metadata.
func (Format) DescribeHosted(ctx context.Context, p format.HostedPackage) (format.Description, bool, error) {
	v, err := p.NewestVersion(ctx)
	if err != nil {
		return format.Description{}, false, err
	}
	return readRelease(v).describe(p.Name, v.Version), true, nil
}

// PartName and PartVersion are what CheckNames finds a problem with.
const (
	PartName    = "name"
	PartVersion = "version"
)

// CheckNames returns what is wrong with an identifier and a version that a
// person typed, by part.
func CheckNames(id, vers string) map[string]string {
	out := map[string]string{}
	if id == "" {
		out[PartName] = "Required."
	} else if _, _, ok := splitID(id); !ok {
		out[PartName] = "Not a package identifier: use <scope>.<name>, for example corp.networking."
	}
	if vers == "" {
		out[PartVersion] = "Required."
	} else if !validVersion(vers) {
		out[PartVersion] = "Not a version: use one such as 1.4.0 or 2.0.0-beta.1."
	}
	return out
}
