// Package cran serves repositories of R packages in the layout of CRAN, as
// R's install.packages and available.packages read them (ADR 0151): the
// index PACKAGES and PACKAGES.gz of src/contrib and of the directories of
// binary packages for Windows and macOS, the package files beside them,
// and src/contrib/Archive.
//
// A proxy reads the upstream's index, leaves out what policy refuses and
// writes it anew; a package file is served only as the index states it
// (MD5sum). A hosted repository takes package files by PUT, reads their
// DESCRIPTION and writes the index from what it stores. A group merges its
// members' indexes, a package from one member only.
//
// PACKAGES.rds, R's serialization of the same index, is not served: R
// falls back to PACKAGES.gz.
package cran

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/version"
)

const ecosystem = config.FormatCRAN

// Format implements format.Format, format.HostedFormat and
// format.GroupFormat.
type Format struct{}

// Name implements format.Format.
func (Format) Name() string { return config.FormatCRAN }

// NewHandler implements format.Format.
func (Format) NewHandler(repo config.Repository, deps format.Deps) (http.Handler, error) {
	return New(repo, deps)
}

// NewHostedHandler implements format.HostedFormat.
func (Format) NewHostedHandler(repo config.Repository, deps format.Deps) (http.Handler, error) {
	return NewHosted(repo, deps)
}

// NewGroupHandler implements format.GroupFormat.
func (Format) NewGroupHandler(repo config.Repository, deps format.Deps) (http.Handler, error) {
	return NewGroup(repo, deps)
}

func wrongFormat(repo config.Repository) error {
	return fmt.Errorf("cran: repository %s has format %q", repo.Name, repo.Format)
}

const (
	indexFile = "PACKAGES"
	srcDir    = "src/contrib"
	// archiveDir is where CRAN keeps the versions its index no longer
	// lists, below src/contrib.
	archiveDir = "Archive"

	extSource  = ".tar.gz"
	extWindows = ".zip"
	extMacOS   = ".tgz"

	// IndexContentType is what PACKAGES is served as.
	IndexContentType = "text/plain; charset=utf-8"
	// GzipContentType is what PACKAGES.gz is served as.
	GzipContentType = "application/gzip"
	// SourceContentType is what a .tar.gz and a .tgz are served as.
	SourceContentType = "application/gzip"
	// ZipContentType is what a Windows binary is served as.
	ZipContentType = "application/zip"

	immutableCaching = "private, max-age=31536000, immutable"

	maxNameBytes = 128
)

var (
	// nameRule is R's rule for a package name; R also asks for two
	// characters, which a few old packages do not have.
	nameRule = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9.]*$`)
	// rVersionRule is the "x.y" of R a directory of binaries is for.
	rVersionRule = regexp.MustCompile(`^[0-9]{1,2}\.[0-9]{1,2}$`)
	// platformRule is a macOS build's name: "big-sur-arm64". It has no
	// '.' or '_', which separate it in a stored version.
	platformRule = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
)

func validName(s string) bool {
	return len(s) <= maxNameBytes && nameRule.MatchString(s) && !strings.HasSuffix(s, ".")
}

func validVersion(s string) bool {
	_, err := version.ParseCRAN(s)
	return err == nil
}

// dir is a directory with an index: src/contrib, or one of binaries.
type dir struct {
	// path is below the repository root, without slashes at its ends.
	path string
	// ext is what its package files end in.
	ext string
	// target names what its binaries are for, "" for sources:
	// "windows-4.4", "macosx-4.4", "macosx.big-sur-arm64-4.4".
	target string
}

func (d dir) source() bool { return d.target == "" }

func (d dir) contentType() string {
	if d.ext == extWindows {
		return ZipContentType
	}
	return SourceContentType
}

// parseDir reads the directory seg starts with and returns the segments
// after it.
func parseDir(seg []string) (d dir, rest []string, ok bool) {
	switch {
	case len(seg) >= 2 && seg[0] == "src" && seg[1] == "contrib":
		return dir{path: srcDir, ext: extSource}, seg[2:], true
	case len(seg) >= 4 && seg[0] == "bin" && seg[1] == "windows" && seg[2] == "contrib" && rVersionRule.MatchString(seg[3]):
		return dir{path: strings.Join(seg[:4], "/"), ext: extWindows, target: "windows-" + seg[3]}, seg[4:], true
	case len(seg) >= 4 && seg[0] == "bin" && seg[1] == "macosx" && seg[2] == "contrib" && rVersionRule.MatchString(seg[3]):
		return dir{path: strings.Join(seg[:4], "/"), ext: extMacOS, target: "macosx-" + seg[3]}, seg[4:], true
	case len(seg) >= 5 && seg[0] == "bin" && seg[1] == "macosx" && seg[2] != "contrib" && platformRule.MatchString(seg[2]) && seg[3] == "contrib" && rVersionRule.MatchString(seg[4]):
		return dir{path: strings.Join(seg[:5], "/"), ext: extMacOS, target: "macosx." + seg[2] + "-" + seg[4]}, seg[5:], true
	}
	return dir{}, nil, false
}

// dirOfTarget is the directory of the binaries for target.
func dirOfTarget(target string) (dir, bool) {
	var seg []string
	switch os, rest, _ := strings.Cut(target, "-"); {
	case target == "":
		seg = []string{"src", "contrib"}
	case os == "windows" || os == "macosx":
		seg = []string{"bin", os, "contrib", rest}
	case strings.HasPrefix(os, "macosx."):
		// The platform has '-' in it: the R version is after the last.
		i := strings.LastIndexByte(target, '-')
		seg = []string{"bin", "macosx", target[len("macosx."):i], "contrib", target[i+1:]}
	default:
		return dir{}, false
	}
	d, rest, ok := parseDir(seg)
	return d, ok && len(rest) == 0 && d.target == target
}

type kind int

const (
	kindNone kind = iota
	// kindIndex is PACKAGES or PACKAGES.gz of a directory.
	kindIndex
	// kindRDS is PACKAGES.rds, which is not served.
	kindRDS
	// kindFile is a package file in its directory, and kindArchive a
	// source package below src/contrib/Archive/<name>/.
	kindFile
	kindArchive
)

// ref is what a request path names.
type ref struct {
	kind kind
	dir  dir
	// gz is whether the index is asked for compressed.
	gz            bool
	name, version string
}

func (f ref) coords() coord.Coordinates {
	return coord.Coordinates{Ecosystem: ecosystem, Name: f.name, Version: f.version}
}

// file is the package file's name.
func (f ref) file() string { return f.name + "_" + f.version + f.dir.ext }

// path is where the file is in its directory, which is where a hosted
// repository stores it: an archived one too.
func (f ref) path() string { return f.dir.path + "/" + f.file() }

// asked is the path a client asked for.
func (f ref) asked() string {
	if f.kind == kindArchive {
		return f.dir.path + "/" + archiveDir + "/" + f.name + "/" + f.file()
	}
	return f.path()
}

// storedVersion is the version a hosted repository keeps the file as: a
// source package's own, and a binary's with what it is for after a '_',
// which no version of R has.
func (f ref) storedVersion() string {
	if f.dir.source() {
		return f.version
	}
	return f.version + "_" + f.dir.target
}

// SplitVersion splits a hosted repository's version into the package's
// and what a binary is for ("" for a source package).
func SplitVersion(stored string) (vers, target string) {
	vers, target, _ = strings.Cut(stored, "_")
	return vers, target
}

// parseFile reads "<name>_<version><ext>".
func parseFile(file, ext string) (name, vers string, ok bool) {
	base, ok := strings.CutSuffix(file, ext)
	if !ok {
		return "", "", false
	}
	name, vers, ok = strings.Cut(base, "_")
	return name, vers, ok && validName(name) && validVersion(vers)
}

// parsePath reads a path below the repository root.
func parsePath(p string) ref {
	if p == "" || len(p) > 512 {
		return ref{}
	}
	d, rest, ok := parseDir(strings.Split(p, "/"))
	if !ok {
		return ref{}
	}
	f := ref{dir: d}
	switch {
	case len(rest) == 1 && rest[0] == indexFile:
		f.kind = kindIndex
	case len(rest) == 1 && rest[0] == indexFile+".gz":
		f.kind, f.gz = kindIndex, true
	case len(rest) == 1 && rest[0] == indexFile+".rds":
		f.kind = kindRDS
	case len(rest) == 1:
		if f.name, f.version, ok = parseFile(rest[0], d.ext); ok {
			f.kind = kindFile
		}
	case len(rest) == 3 && d.source() && rest[0] == archiveDir:
		if f.name, f.version, ok = parseFile(rest[2], d.ext); ok && f.name == rest[1] {
			f.kind = kindArchive
		}
	}
	return f
}

// relPath returns the request's path below mount.
func relPath(r *http.Request, mount string) (string, bool) {
	p, ok := strings.CutPrefix(r.URL.Path, mount)
	if !ok || strings.Contains(p, "//") {
		return "", false
	}
	return p, true
}

const rdsMessage = "not found: PACKAGES.rds is not served; R reads PACKAGES.gz or PACKAGES instead"

func notServed(w http.ResponseWriter, p string) {
	format.WriteTextError(w, http.StatusNotFound, "not found: "+fmt.Sprintf("%.200q", p)+" is not a path of an R package repository: src/contrib/PACKAGES, src/contrib/<package>_<version>.tar.gz, src/contrib/Archive/<package>/..., bin/windows/contrib/<R x.y>/... and bin/macosx/[<platform>/]contrib/<R x.y>/... are")
}

// licenceNames maps the names of R's licence database, as a DESCRIPTION
// spells them, to SPDX identifiers. A name with a version takes the
// version from it: see spdxOf.
var licenceNames = map[string]string{
	"mit": "MIT", "mit license": "MIT", "bsd_2_clause": "BSD-2-Clause", "bsd_3_clause": "BSD-3-Clause", "bsd 2-clause license": "BSD-2-Clause", "bsd 3-clause license": "BSD-3-Clause",
	"apache license 2.0": "Apache-2.0", "apache license": "Apache-2.0", "apache-2.0": "Apache-2.0", "artistic-2.0": "Artistic-2.0", "artistic license 2.0": "Artistic-2.0",
	"cc0": "CC0-1.0", "cc by 4.0": "CC-BY-4.0", "cc by-sa 4.0": "CC-BY-SA-4.0", "cc by-nc 4.0": "CC-BY-NC-4.0", "cc by-nc-sa 4.0": "CC-BY-NC-SA-4.0",
	"mpl-2.0": "MPL-2.0", "mpl-1.1": "MPL-1.1", "mozilla public license 2.0": "MPL-2.0", "eupl-1.2": "EUPL-1.2", "bsl-1.0": "BSL-1.0", "cecill-2": "CECILL-2.0", "isc": "ISC", "zlib": "Zlib",
	"gpl-2": "GPL-2.0-only", "gpl-3": "GPL-3.0-only", "lgpl-2": "LGPL-2.0-only", "lgpl-2.1": "LGPL-2.1-only", "lgpl-3": "LGPL-3.0-only", "agpl-3": "AGPL-3.0-only",
}

// versioned are the families R writes with a version in parentheses,
// "GPL (>= 2)", with the SPDX names of their versions.
var versioned = map[string]map[string]string{
	"gpl":  {"2": "GPL-2.0", "2.0": "GPL-2.0", "3": "GPL-3.0", "3.0": "GPL-3.0"},
	"lgpl": {"2": "LGPL-2.0", "2.0": "LGPL-2.0", "2.1": "LGPL-2.1", "3": "LGPL-3.0", "3.0": "LGPL-3.0"},
	"agpl": {"3": "AGPL-3.0", "3.0": "AGPL-3.0"},
}

var versionedRule = regexp.MustCompile(`^([a-z]+) ?\((>=|==|=) ?([0-9.]+)\)$`)

// spdxOf maps one alternative of a License field to an SPDX identifier,
// "" for one this table does not know.
func spdxOf(s string) string {
	// "+ file LICENSE" adds a text, a copyright holder for MIT and BSD:
	// the licence is the one named.
	if i := strings.Index(s, "+"); i >= 0 && strings.HasPrefix(strings.TrimSpace(strings.ToLower(s[i+1:])), "file ") {
		s = s[:i]
	}
	s = strings.ToLower(strings.Join(strings.Fields(s), " "))
	if id, ok := licenceNames[s]; ok {
		return id
	}
	if m := versionedRule.FindStringSubmatch(s); m != nil {
		if id, ok := versioned[m[1]][m[3]]; ok {
			if m[2] == ">=" {
				return id + "-or-later"
			}
			return id + "-only"
		}
	}
	return ""
}

// Licences returns what a License field declares for the licence rule: one
// SPDX expression when every alternative ("GPL-2 | GPL-3") is known, the
// field as it is otherwise, which no allow-list has, and nothing for an
// empty one.
func Licences(field string) []string {
	field = strings.TrimSpace(field)
	if field == "" {
		return nil
	}
	var ids []string
	for alt := range strings.SplitSeq(field, "|") {
		id := spdxOf(alt)
		if id == "" {
			return []string{strings.Join(strings.Fields(field), " ")}
		}
		ids = append(ids, id)
	}
	return []string{strings.Join(ids, " OR ")}
}
