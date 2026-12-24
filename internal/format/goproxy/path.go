package goproxy

import (
	"errors"
	"net/url"
	"strings"

	"golang.org/x/mod/module"
)

// routeKind says what a request path asks for.
type routeKind int

const (
	// routeList is /<module>/@v/list.
	routeList routeKind = iota + 1
	// routeInfo is /<module>/@v/<version>.info.
	routeInfo
	// routeMod is /<module>/@v/<version>.mod.
	routeMod
	// routeZip is /<module>/@v/<version>.zip.
	routeZip
	// routeLatest is /<module>/@latest.
	routeLatest
	// routeSumDB is /sumdb/<name>/<path>, the checksum database proxy.
	routeSumDB
)

// route is a parsed request path, relative to the repository mount.
type route struct {
	kind routeKind
	// module is the decoded module path and escModule its case-encoded
	// form, for every kind but routeSumDB.
	module, escModule string
	// version is the decoded version, for routeInfo, routeMod and
	// routeZip, and escVersion its case-encoded form. For routeMod and
	// routeZip it is a canonical version valid for module; for routeInfo
	// it may also be a query (a branch, tag or commit), which canonical
	// then reports false for.
	version, escVersion string
	canonical           bool
	// sumdbName and sumdbPath are set for routeSumDB: the database name
	// and the rest of the path, starting with '/' ("/supported",
	// "/latest", "/lookup/...", "/tile/...").
	sumdbName, sumdbPath string
}

var errBadPath = errors.New("goproxy: not a repository path")

// maxQueryLen bounds a non-canonical version query (a branch name or
// commit hash) in an .info request.
const maxQueryLen = 256

// sumdbPrefix starts a checksum database proxy path. No module path can
// start with it: a module path's first element contains a dot.
const sumdbPrefix = "/sumdb/"

// parsePath parses the escaped request path below the repository mount
// (starting with '/'). It accepts the GOPROXY protocol
// (https://go.dev/ref/mod#goproxy-protocol):
//
//	/<module>/@v/list
//	/<module>/@v/<version>.info
//	/<module>/@v/<version>.mod
//	/<module>/@v/<version>.zip
//	/<module>/@latest
//	/sumdb/<name>/<path>
//
// Module paths and versions are case-encoded ('!' followed by the
// lowercase letter for each uppercase one), as the go command sends them;
// the go command also percent-encodes the '!' ("%21"), so the path is
// percent-decoded first. A path is accepted only in the canonical case
// encoding, for a module path module.CheckPath accepts; a .mod or
// .zip version must be canonical (module.CanonicalVersion) and valid for
// the module path's major version (module.Check). An .info version may
// instead be a query the upstream proxy resolves, such as a branch name:
// the go command sends those for `go get module@<branch>`.
func parsePath(escaped string) (route, error) {
	p, err := url.PathUnescape(escaped)
	if err != nil || !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "%\\") {
		return route{}, errBadPath
	}
	if rest, ok := strings.CutPrefix(p, sumdbPrefix); ok {
		name, sub, ok := strings.Cut(rest, "/")
		if !ok || name == "" || sub == "" {
			return route{}, errBadPath
		}
		return route{kind: routeSumDB, sumdbName: name, sumdbPath: "/" + sub}, nil
	}
	if esc, ok := strings.CutSuffix(p[1:], "/@latest"); ok {
		mod, err := modulePath(esc)
		if err != nil {
			return route{}, err
		}
		return route{kind: routeLatest, module: mod, escModule: esc}, nil
	}
	i := strings.LastIndex(p, "/@v/")
	if i < 1 {
		return route{}, errBadPath
	}
	esc, file := p[1:i], p[i+len("/@v/"):]
	mod, err := modulePath(esc)
	if err != nil {
		return route{}, err
	}
	rt := route{module: mod, escModule: esc}
	if file == "list" {
		rt.kind = routeList
		return rt, nil
	}
	var escVer string
	switch {
	case strings.HasSuffix(file, ".info"):
		rt.kind, escVer = routeInfo, strings.TrimSuffix(file, ".info")
	case strings.HasSuffix(file, ".mod"):
		rt.kind, escVer = routeMod, strings.TrimSuffix(file, ".mod")
	case strings.HasSuffix(file, ".zip"):
		rt.kind, escVer = routeZip, strings.TrimSuffix(file, ".zip")
	default:
		return route{}, errBadPath
	}
	ver, err := module.UnescapeVersion(escVer)
	if err != nil || ver == "" || strings.Contains(ver, "/") {
		return route{}, errBadPath
	}
	if e, err := module.EscapeVersion(ver); err != nil || e != escVer {
		return route{}, errBadPath
	}
	rt.version, rt.escVersion = ver, escVer
	rt.canonical = canonicalFor(mod, ver)
	switch {
	case rt.canonical:
	case rt.kind != routeInfo, len(ver) > maxQueryLen, !isQuery(ver):
		return route{}, errBadPath
	}
	return rt, nil
}

// modulePath decodes and checks a case-encoded module path.
func modulePath(esc string) (string, error) {
	mod, err := module.UnescapePath(esc)
	if err != nil {
		return "", errBadPath
	}
	if module.CheckPath(mod) != nil {
		return "", errBadPath
	}
	if e, err := module.EscapePath(mod); err != nil || e != esc {
		return "", errBadPath
	}
	return mod, nil
}

// canonicalFor reports whether ver is a canonical version that module
// path mod can have: "v1.2.3", a pre-release or pseudo-version, or
// "v2.0.0+incompatible" for a path without a major version suffix, but
// not "v1.2" or "v2.0.0" for a path without "/v2".
func canonicalFor(mod, ver string) bool {
	return module.CanonicalVersion(ver) == ver && module.Check(mod, ver) == nil
}

// isQuery reports whether q is a plausible version query for an upstream
// proxy to resolve: a branch, tag or commit name made of letters, digits
// and "-._+~". Anything else is refused before it reaches upstream.
func isQuery(q string) bool {
	if q == "" || q[0] == '-' || q[0] == '.' {
		return false
	}
	for i := 0; i < len(q); i++ {
		c := q[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '-', c == '.', c == '_', c == '+', c == '~':
		default:
			return false
		}
	}
	return true
}

// upstreamPath is a GOPROXY path below the upstream base URL for the
// case-encoded module path esc and suffix ("@v/list", "@latest",
// "@v/<escaped version>.zip").
func upstreamPath(esc, suffix string) string { return "/" + esc + "/" + suffix }
