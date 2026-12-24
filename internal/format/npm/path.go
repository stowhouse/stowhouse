package npm

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// routeKind says what a request path asks for.
type routeKind int

const (
	routePackument routeKind = iota + 1
	routeTarball
	routePing
	routeAttestations
	routeKeys
)

// route is a parsed request path, relative to the repository mount.
type route struct {
	kind routeKind
	// name is the package name, "@scope/pkg" for a scoped package. Set for
	// routePackument and routeTarball.
	name string
	// file is the tarball file name, for routeTarball.
	file string
	// version is the version of routeAttestations.
	version string
}

var errBadPath = errors.New("npm: not a registry path")

// maxNameLength is the npm registry's limit on a package name, scope
// included.
const maxNameLength = 214

// parsePath parses the escaped request path below the repository mount
// (starting with "/"). It accepts the forms npm clients send:
//
//	/<name>                       packument
//	/@<scope>/<name>              packument, scoped
//	/@<scope>%2f<name>            packument, scoped (any case of %2f)
//	/<name>/-/<file>.tgz          tarball
//	/@<scope>/<name>/-/<file>.tgz tarball, scoped (also with %2f)
//	/-/ping                       registry ping
//	/-/npm/v1/attestations/<name>@<version>
//	                              a version's attestations (the name
//	                              scoped as "@scope/pkg" or "@scope%2fpkg")
//	/-/npm/v1/keys                the registry's signing keys
//
// Every other path fails with errBadPath, npm's other "/-/" endpoints
// included: the handlers match whoami, search and audit before they parse,
// and the server answers login and logout (ADR 0069). A first segment of "-", escaped or not, is
// always that API namespace, so the legacy package named "-" cannot be
// proxied.
func parsePath(escaped string) (route, error) {
	p, ok := strings.CutPrefix(escaped, "/")
	if !ok || p == "" {
		return route{}, errBadPath
	}
	segs := strings.Split(p, "/")
	first, err := url.PathUnescape(segs[0])
	if err != nil {
		return route{}, errBadPath
	}
	if first == "-" {
		if len(segs) == 2 && segs[1] == "ping" {
			return route{kind: routePing}, nil
		}
		if len(segs) == 4 && segs[1] == "npm" && segs[2] == "v1" && segs[3] == "keys" {
			return route{kind: routeKeys}, nil
		}
		if len(segs) > 4 && segs[1] == "npm" && segs[2] == "v1" && segs[3] == "attestations" {
			return parseAttestationsPath(segs[4:])
		}
		return route{}, errBadPath
	}
	name, rest := first, segs[1:]
	if strings.HasPrefix(first, "@") && !strings.Contains(first, "/") {
		if len(rest) == 0 {
			return route{}, errBadPath
		}
		pkg, err := url.PathUnescape(rest[0])
		if err != nil {
			return route{}, errBadPath
		}
		name, rest = first+"/"+pkg, rest[1:]
	}
	if err := validName(name); err != nil {
		return route{}, err
	}
	switch {
	case len(rest) == 0:
		return route{kind: routePackument, name: name}, nil
	case len(rest) == 2 && rest[0] == "-":
		file, err := url.PathUnescape(rest[1])
		if err != nil || !strings.HasSuffix(file, ".tgz") || strings.ContainsAny(file, "/\\") {
			return route{}, errBadPath
		}
		return route{kind: routeTarball, name: name, file: file}, nil
	}
	return route{}, errBadPath
}

// parseAttestationsPath parses the segments after /-/npm/v1/attestations/:
// "<name>@<version>", one segment, or two for "@scope/pkg@<version>".
func parseAttestationsPath(segs []string) (route, error) {
	spec, err := url.PathUnescape(strings.Join(segs, "/"))
	if err != nil {
		return route{}, errBadPath
	}
	i := strings.LastIndexByte(spec, '@')
	if i <= 0 {
		return route{}, errBadPath
	}
	name, ver := spec[:i], spec[i+1:]
	if ver == "" || strings.ContainsAny(ver, "/\\") {
		return route{}, errBadPath
	}
	if err := validName(name); err != nil {
		return route{}, err
	}
	return route{kind: routeAttestations, name: name, version: ver}, nil
}

// attestationsPath is the path, below a repository's mount, of a
// version's attestations: "/-/npm/v1/attestations/@scope%2fpkg@<version>".
func attestationsPath(name, version string) string {
	return "/-/npm/v1/attestations/" + escapedName(name) + "@" + url.PathEscape(version)
}

// validName checks a package name: an optional "@scope/" and a package
// part, each 1+ characters of letters, digits and "-._~!*'()" not starting
// with '.', and at most maxNameLength bytes in total. Legacy registry names
// with capitals or "!*'()" are accepted; everything that could change a URL
// or a file path ("/", "\", "%", whitespace, "..") is not.
func validName(name string) error {
	if len(name) > maxNameLength {
		return fmt.Errorf("%w: name longer than %d bytes", errBadPath, maxNameLength)
	}
	pkg := name
	if rest, ok := strings.CutPrefix(name, "@"); ok {
		scope, p, found := strings.Cut(rest, "/")
		if !found || !validPart(scope) {
			return fmt.Errorf("%w: bad scope in %q", errBadPath, name)
		}
		pkg = p
	}
	if !validPart(pkg) {
		return fmt.Errorf("%w: bad package name %q", errBadPath, name)
	}
	return nil
}

func validPart(s string) bool {
	if s == "" || s[0] == '.' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte("-._~!*'()", c) >= 0:
		default:
			return false
		}
	}
	return true
}

// baseName is the package part of a name: "pkg" for "@scope/pkg".
func baseName(name string) string {
	if i := strings.LastIndexByte(name, '/'); i >= 0 {
		return name[i+1:]
	}
	return name
}

// tarballFile is the conventional tarball file name for a version:
// "<basename>-<version>.tgz".
func tarballFile(name, version string) string {
	return baseName(name) + "-" + version + ".tgz"
}

// versionFromFile extracts the version from a tarball file name of name,
// the inverse of tarballFile.
func versionFromFile(name, file string) (string, bool) {
	v, ok := strings.CutPrefix(file, baseName(name)+"-")
	if !ok {
		return "", false
	}
	v, ok = strings.CutSuffix(v, ".tgz")
	return v, ok && v != ""
}

// escapedName is name as one escaped URL path segment, the form the npm
// registry documents for packument requests: "@scope%2fpkg".
func escapedName(name string) string {
	if rest, ok := strings.CutPrefix(name, "@"); ok {
		scope, pkg, _ := strings.Cut(rest, "/")
		return "@" + url.PathEscape(scope) + "%2f" + url.PathEscape(pkg)
	}
	return url.PathEscape(name)
}

// namePath is name as URL path segments, the form npm uses in tarball URLs:
// "@scope/pkg".
func namePath(name string) string {
	if rest, ok := strings.CutPrefix(name, "@"); ok {
		scope, pkg, _ := strings.Cut(rest, "/")
		return "@" + url.PathEscape(scope) + "/" + url.PathEscape(pkg)
	}
	return url.PathEscape(name)
}
