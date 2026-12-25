package inspect

import (
	"path"
	"strings"
)

// kind is what a file is taken for by its path.
type kind int

const (
	kindOther kind = iota
	// kindArchive is a file to open and walk.
	kindArchive
	kindDpkg
	kindAPK
	kindOSRelease
	kindPython
	kindNPM
	kindDotnet
	kindComposer
	kindGemspec
	// kindJarMeta is a file inside a Java archive that says what the
	// archive is: its manifest or a pom.properties.
	kindJarMeta
)

// javaArchiveExts are the extensions of Java archives: zip archives that
// name their own Maven coordinates.
var javaArchiveExts = []string{".jar", ".war", ".ear", ".par", ".sar", ".nar", ".hpi", ".jpi", ".kar"}

// archiveExts are the extensions of the other archives opened when found
// inside an artifact.
var archiveExts = []string{".zip", ".whl", ".egg", ".nupkg", ".tar", ".tgz", ".tar.gz", ".tar.zst", ".tar.bz2", ".tbz2", ".crate", ".gem"}

func hasExt(p string, exts []string) bool {
	lower := strings.ToLower(path.Base(p))
	for _, e := range exts {
		if strings.HasSuffix(lower, e) && len(lower) > len(e) {
			return true
		}
	}
	return false
}

func isJavaArchive(p string) bool { return hasExt(p, javaArchiveExts) }

// innermost returns the part of p inside its innermost archive.
func innermost(p string) string {
	if i := strings.LastIndex(p, "!/"); i >= 0 {
		return p[i+2:]
	}
	return p
}

// kindOf says what the file at p is taken for. Package databases are known
// by their place in a file system, which is the same inside an archive of
// one.
func kindOf(p string) kind {
	in := innermost(p)
	dir, base := path.Split(in)
	dir = strings.TrimSuffix(dir, "/")
	switch {
	case in == "var/lib/dpkg/status", dir == "var/lib/dpkg/status.d" && !strings.HasSuffix(base, ".md5sums"):
		return kindDpkg
	case in == "lib/apk/db/installed":
		return kindAPK
	case in == "etc/os-release", in == "usr/lib/os-release":
		return kindOSRelease
	case base == "METADATA" && strings.HasSuffix(dir, ".dist-info"),
		base == "PKG-INFO" && strings.HasSuffix(dir, ".egg-info"),
		strings.HasSuffix(base, ".egg-info"):
		return kindPython
	case base == "package.json" && npmPackageDir(dir):
		return kindNPM
	case strings.HasSuffix(base, ".deps.json"):
		return kindDotnet
	case base == "installed.json" && (dir == "composer" || strings.HasSuffix(dir, "/composer")):
		return kindComposer
	case strings.HasSuffix(base, ".gemspec") && path.Base(dir) == "specifications":
		return kindGemspec
	case isJavaArchive(in), hasExt(in, archiveExts):
		return kindArchive
	}
	return kindOther
}

// npmPackageDir reports whether dir is the directory of an installed npm
// package: node_modules/<name> or node_modules/@<scope>/<name>. A
// package.json deeper inside a package is a fixture or a module marker.
func npmPackageDir(dir string) bool {
	segs := strings.Split(dir, "/")
	n := len(segs)
	switch {
	case n >= 2 && segs[n-2] == "node_modules" && !strings.HasPrefix(segs[n-1], "@"):
		return true
	case n >= 3 && segs[n-3] == "node_modules" && strings.HasPrefix(segs[n-2], "@"):
		return true
	}
	return false
}
