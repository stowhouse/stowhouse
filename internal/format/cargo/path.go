package cargo

import (
	"errors"
	"strings"

	"github.com/stowhouse/stowhouse/internal/version"
)

// maxNameLen is crates.io's limit on a crate name.
const maxNameLen = 64

// maxVersionLen bounds a version in a request path or index line. SemVer
// sets no limit; crates.io's longest versions are far shorter.
const maxVersionLen = 256

// routeKind is what a request below the mount path asks for.
type routeKind int

const (
	routeConfig   routeKind = iota // /config.json
	routeIndex                     // /<index path of a crate>
	routeDownload                  // /api/v1/crates/<crate>/<version>/download
)

// route is a parsed request path.
type route struct {
	kind routeKind
	// name is the crate: lowercase for routeIndex (cargo lowercases index
	// paths), as cargo substituted it into the dl template (the name as
	// published) for routeDownload.
	name string
	// version is the requested version (routeDownload only).
	version string
}

// errNoRoute is returned by parsePath for a path this handler does not
// serve.
var errNoRoute = errors.New("cargo: no such route")

// downloadPrefix and downloadSuffix frame a download path, the shape of
// crates.io's own download endpoint. config.json's dl template points here.
const (
	downloadPrefix = "/api/v1/crates/"
	downloadSuffix = "/download"
)

// parsePath parses rest, the escaped request path after the mount prefix
// (starting with '/'). Every accepted path names a valid crate (validName)
// and, for a download, a valid SemVer version; no accepted path contains a
// percent escape, so the escaped and decoded forms are the same.
//
// An index path must be the canonical lowercase path of its crate, as
// cargo builds it (indexPath): "1/<n>", "2/<n>", "3/<c>/<n>" or
// "<ab>/<cd>/<n>". Any other spelling is not found, so one crate has one
// cache key.
func parsePath(rest string) (route, error) {
	if strings.ContainsRune(rest, '%') {
		return route{}, errNoRoute
	}
	if rest == "/config.json" {
		return route{kind: routeConfig}, nil
	}
	if r, ok := strings.CutPrefix(rest, downloadPrefix); ok {
		r, ok = strings.CutSuffix(r, downloadSuffix)
		if !ok {
			return route{}, errNoRoute
		}
		name, vers, ok := strings.Cut(r, "/")
		if !ok || !validName(name) || !validVersion(vers) {
			return route{}, errNoRoute
		}
		return route{kind: routeDownload, name: name, version: vers}, nil
	}
	p, ok := strings.CutPrefix(rest, "/")
	if !ok {
		return route{}, errNoRoute
	}
	i := strings.LastIndexByte(p, '/')
	if i < 0 {
		return route{}, errNoRoute
	}
	name := p[i+1:]
	if !validName(name) || name != strings.ToLower(name) || indexPath(name) != p {
		return route{}, errNoRoute
	}
	return route{kind: routeIndex, name: name}, nil
}

// validName reports whether s is a valid crate name by crates.io's rules:
// 1 to 64 ASCII letters, digits, '-' and '_', starting with a letter.
func validName(s string) bool {
	if s == "" || len(s) > maxNameLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		case i > 0 && (c >= '0' && c <= '9' || c == '-' || c == '_'):
		default:
			return false
		}
	}
	return true
}

// validVersion reports whether s is a SemVer 2.0.0 version (cargo's
// version syntax) of at most maxVersionLen bytes, spelled canonically:
// without the whitespace, 'v' or '=' version.ParseSemVer tolerates.
func validVersion(s string) bool {
	if len(s) > maxVersionLen {
		return false
	}
	v, err := version.ParseSemVer(s)
	return err == nil && v.String() == s
}

// prefix is the index directory of crate name, in name's own case: "1" or
// "2" for one- and two-character names, "3/<first character>" for three,
// "<first two>/<next two>" otherwise. It is the {prefix} marker of a dl
// template.
func prefix(name string) string {
	switch len(name) {
	case 1:
		return "1"
	case 2:
		return "2"
	case 3:
		return "3/" + name[:1]
	default:
		return name[:2] + "/" + name[2:4]
	}
}

// indexPath is the path of crate name's index file relative to the index
// root: the lowercase prefix and the lowercase name.
func indexPath(name string) string {
	n := strings.ToLower(name)
	return prefix(n) + "/" + n
}
