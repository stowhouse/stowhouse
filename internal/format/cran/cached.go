package cran

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
)

// What other packages need to know of a repository's files: promotion,
// bundle import, the evaluation API, the licence report, uploads in the
// browser and search.

// ErrPackage is wrapped by the errors of ReadStored that are about the
// package file, not about the blob store.
var ErrPackage = errPackage

// Coordinates are those of a hosted repository's version of name: the
// package's version, without what a binary is for.
func Coordinates(name, stored string) coord.Coordinates {
	vers, _ := SplitVersion(stored)
	return coord.Coordinates{Ecosystem: ecosystem, Name: name, Version: vers}
}

// HostedFilePath reports whether path, below the repository root, is where
// a hosted repository keeps the file of its version vers of name.
func HostedFilePath(name, vers, path string) bool {
	f := parsePath(path)
	return f.kind == kindFile && f.name == name && f.storedVersion() == vers
}

// SourcePath returns where the source package of version vers of name is
// stored and served.
func SourcePath(name, vers string) (string, bool) {
	if !validName(name) || !validVersion(vers) {
		return "", false
	}
	return ref{dir: dir{path: srcDir, ext: extSource}, name: name, version: vers}.path(), true
}

// StoredPath returns where the one file of a hosted repository's version
// vers of name is: a source package, or a binary for what the version
// names.
func StoredPath(name, vers string) (string, bool) {
	v, target := SplitVersion(vers)
	d, ok := dirOfTarget(target)
	if !ok || !validName(name) || !validVersion(v) {
		return "", false
	}
	return ref{dir: d, name: name, version: v}.path(), true
}

// UploadPath returns where file, named "<package>_<version>" with the
// ending of a source package, a Windows or a macOS binary, is uploaded to.
// rVersion is the "x.y" of R a binary was built for and platform the name
// of a macOS build ("big-sur-arm64", or "" for the directory without one);
// a source package needs neither.
func UploadPath(file, rVersion, platform string) (path, problem string) {
	var seg []string
	switch {
	case strings.HasSuffix(file, extSource):
		seg = []string{"src", "contrib"}
	case strings.HasSuffix(file, extWindows):
		seg = []string{"bin", "windows", "contrib", rVersion}
	case strings.HasSuffix(file, extMacOS) && platform == "":
		seg = []string{"bin", "macosx", "contrib", rVersion}
	case strings.HasSuffix(file, extMacOS):
		seg = []string{"bin", "macosx", platform, "contrib", rVersion}
	default:
		return "", "A package file ends in .tar.gz (source), .zip (Windows) or .tgz (macOS)."
	}
	d, rest, ok := parseDir(seg)
	if !ok || len(rest) != 0 {
		return "", "A binary package needs the version of R it was built for, as x.y (4.4), and a macOS platform is lowercase letters, digits and '-' (big-sur-arm64)."
	}
	f := parsePath(d.path + "/" + file)
	if f.kind != kindFile {
		return "", "A package file is named <package>_<version>" + d.ext + ", as R CMD build names it."
	}
	return f.path(), ""
}

// ReadStored checks that the stored file d can be kept at path, and
// returns the package, the version it is stored as and the metadata a
// hosted repository stores with it.
func ReadStored(ctx context.Context, blobs blob.Store, d blob.Digest, path string) (name, vers string, metadata []byte, err error) {
	f := parsePath(path)
	if f.kind != kindFile {
		return "", "", nil, badPackage("%.200q is not where a package file is kept", path)
	}
	s, err := readStored(ctx, blobs, d, f)
	if err != nil {
		return "", "", nil, err
	}
	metadata, err = json.Marshal(s)
	return f.name, f.storedVersion(), metadata, err
}

// StoredLicences returns the licences in a hosted version's metadata.
func StoredLicences(metadata []byte) []string {
	return Licences(readStoredMetadata(metadata).Fields["License"])
}

var _ format.HostedDescriber = Format{}

// DescribeHosted implements format.HostedDescriber: a package is described
// by the DESCRIPTION of its highest version.
func (Format) DescribeHosted(ctx context.Context, p format.HostedPackage) (format.Description, bool, error) {
	var recs []*record
	stored := map[*record]string{}
	for _, v := range p.Versions {
		vers, _ := SplitVersion(v.Version)
		if !validVersion(vers) {
			continue
		}
		r := &record{name: p.Name, version: vers}
		recs, stored[r] = append(recs, r), v.Version
	}
	best := highestOf(recs)
	if len(best) == 0 {
		return format.Description{}, false, nil
	}
	v, err := p.Version(ctx, stored[best[0]])
	if err != nil {
		return format.Description{}, false, err
	}
	return readStoredMetadata(v.Metadata).describe(p.Name, best[0].version), true, nil
}

// ArchivePath returns where a proxy serves a source package its upstream's
// index no longer lists.
func ArchivePath(name, vers string) string {
	return ref{kind: kindArchive, dir: dir{path: srcDir, ext: extSource}, name: name, version: vers}.asked()
}

// Place reads a path of a repository in CRAN's layout, as another
// repository manager keeps it: the package, the version a hosted
// repository stores the file as and where it stores it. An archived source
// package is stored in src/contrib. index is set for PACKAGES and its
// forms, which are written anew.
func Place(path string) (name, vers, target string, index, ok bool) {
	f := parsePath(strings.TrimPrefix(path, "/"))
	switch f.kind {
	case kindIndex, kindRDS:
		return "", "", "", true, true
	case kindFile, kindArchive:
		return f.name, f.storedVersion(), f.path(), false, true
	}
	return "", "", "", false, false
}

// ContentTypeOf is what the package file stored at path is served as.
func ContentTypeOf(path string) string { return parsePath(path).dir.contentType() }
