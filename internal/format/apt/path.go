package apt

import (
	"strings"

	"github.com/stowhouse/stowhouse/internal/config"
)

// routeKind is what a request path below the mount names.
type routeKind int

const (
	// routeRelease is dists/<dist>/InRelease, Release or Release.gpg.
	routeRelease routeKind = iota + 1
	// routeIndex is another file below dists/<dist>/: an index the
	// Release lists, by path or by hash.
	routeIndex
	// routeDeb is a binary package: below pool/, or anywhere in a flat
	// repository.
	routeDeb
	// routeSource is a file of a source package (a .dsc or a tarball):
	// any other file below pool/, or in a flat repository any file that
	// is neither a release file nor a .deb. In a flat directory such a
	// path is first looked up in the Release (routeIndex).
	routeSource
)

// suite is one signed tree of the archive: a distribution below dists/, or
// a directory of a flat repository. Its Release lists its index files.
type suite struct {
	// name is the distribution ("bookworm", "bookworm/updates") or the
	// flat directory as configured ("." or "stable").
	name string
	// root is the suite's path below the archive root, with its trailing
	// slash: "dists/bookworm/", "stable/", or "" for the flat directory
	// that is the archive root.
	root string
	// flat marks a flat directory: one Packages and one Sources file
	// beside the Release, of every architecture.
	flat bool
}

// distSuite is the suite of the distribution dist.
func distSuite(dist string) suite { return suite{name: dist, root: "dists/" + dist + "/"} }

// flatSuite is the suite of the flat directory dir (config.AptFlatRoot or
// a relative path).
func flatSuite(dir string) suite {
	if dir == config.AptFlatRoot {
		return suite{name: dir, flat: true}
	}
	return suite{name: dir, root: dir + "/", flat: true}
}

// label names the suite in messages and logs: "dists/bookworm", "the flat
// directory stable".
func (s suite) label() string {
	if s.flat {
		return "the flat directory " + s.name
	}
	return "dists/" + s.name
}

// route is a parsed request path.
type route struct {
	kind routeKind
	// suite is the distribution or flat directory (routeRelease,
	// routeIndex).
	suite suite
	// file is the path below the suite's root (routeRelease, routeIndex),
	// or the path below the archive root, "pool/...", (routeDeb,
	// routeSource).
	file string
	// arch is a .deb's architecture from its file name, "" when the name
	// does not follow <package>_<version>_<arch>.deb.
	arch string
}

// maxPathBytes bounds a request path below the mount, and so every path
// served (validRelPath allows no longer one).
const maxPathBytes = 1024

// debSuffixes are the binary package file name endings served.
var debSuffixes = []string{".deb", ".udeb", ".ddeb"}

// safePath returns rest, the decoded request path below the repository's
// mount, without its leading slash and split in segments, when every
// segment is a safe path segment (config.ValidAptSegment) and the path is
// within maxPathBytes.
func safePath(rest string) (string, []string, bool) {
	p, ok := strings.CutPrefix(rest, "/")
	if !ok || p == "" || len(p) > maxPathBytes {
		return "", nil, false
	}
	segs := strings.Split(p, "/")
	for _, s := range segs {
		if !config.ValidAptSegment(s) {
			return "", nil, false
		}
	}
	return p, segs, true
}

// isRelease reports whether file is a release file name.
func isRelease(file string) bool {
	return file == inReleaseFile || file == releaseFile || file == releaseSigFile
}

// debName returns the architecture of the binary package file name, and
// whether it is one (it ends in one of debSuffixes).
func debName(name string) (arch string, ok bool) {
	for _, suf := range debSuffixes {
		if base, ok := strings.CutSuffix(name, suf); ok {
			return debArch(base), true
		}
	}
	return "", false
}

// parseFlatPath parses rest, the decoded request path below the mount of
// a flat repository, against its directories. The directory is matched by
// its full segments, longest first, the archive root last. A release file
// of a directory and a .deb anywhere are what they look like; any other
// path inside a directory is routeIndex (the handler falls back to a
// source package file when the Release does not list it), and outside
// every directory routeSource.
func parseFlatPath(rest string, dirs []suite) (route, bool) {
	p, segs, ok := safePath(rest)
	if !ok {
		return route{}, false
	}
	var dir suite
	found := false
	for _, d := range dirs {
		if strings.HasPrefix(p, d.root) && (!found || len(d.root) > len(dir.root)) {
			dir, found = d, true
		}
	}
	if found && isRelease(p[len(dir.root):]) {
		return route{kind: routeRelease, suite: dir, file: p[len(dir.root):]}, true
	}
	if arch, ok := debName(segs[len(segs)-1]); ok {
		return route{kind: routeDeb, file: p, arch: arch}, true
	}
	if found {
		return route{kind: routeIndex, suite: dir, file: p[len(dir.root):]}, true
	}
	return route{kind: routeSource, file: p}, true
}

// parsePath parses rest, the decoded request path below the repository's
// mount ("/dists/bookworm/InRelease"), against the configured
// distributions. Every segment must be a safe path segment
// (config.ValidAptSegment); a distribution is matched by its full
// segments, longest first, so "bookworm/updates" wins over "bookworm".
// Below pool/ a binary package name is routeDeb and any other file
// routeSource.
func parsePath(rest string, dists []string) (route, bool) {
	p, segs, ok := safePath(rest)
	if !ok {
		return route{}, false
	}
	switch segs[0] {
	case "dists":
		best := ""
		for _, d := range dists {
			if len(d) > len(best) && strings.HasPrefix(p, "dists/"+d+"/") {
				best = d
			}
		}
		if best == "" {
			return route{}, false
		}
		file := strings.TrimPrefix(p, "dists/"+best+"/")
		if isRelease(file) {
			return route{kind: routeRelease, suite: distSuite(best), file: file}, true
		}
		return route{kind: routeIndex, suite: distSuite(best), file: file}, true
	case "pool":
		if len(segs) < 3 {
			return route{}, false
		}
		if arch, ok := debName(segs[len(segs)-1]); ok {
			return route{kind: routeDeb, file: p, arch: arch}, true
		}
		return route{kind: routeSource, file: p}, true
	}
	return route{}, false
}

// debArch returns the architecture of a .deb file name without its
// suffix: the part after the second '_' of <package>_<version>_<arch>,
// or "" when there are not exactly three parts.
func debArch(base string) string {
	parts := strings.Split(base, "_")
	if len(parts) != 3 || parts[2] == "" {
		return ""
	}
	return parts[2]
}
