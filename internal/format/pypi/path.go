package pypi

import (
	"errors"
	"net/url"
	"strings"
)

// routeKind says what a request path asks for.
type routeKind int

const (
	// routeRoot is /simple/, the list of every project.
	routeRoot routeKind = iota + 1
	// routeProject is /simple/<project>/.
	routeProject
	// routeRedirect is a project page under a name that is not the
	// normalised one, or without the trailing slash: answered 301 to the
	// canonical URL, as PyPI does.
	routeRedirect
	// routeFile is a distribution file or its PEP 658 metadata.
	routeFile
	// routeIntegrity is a distribution file's provenance object (PEP
	// 740's Integrity API).
	routeIntegrity
	// routeJSON is the JSON API's document of a project, or of one of its
	// versions (ADR 0104).
	routeJSON
)

// route is a parsed request path, relative to the repository mount.
type route struct {
	kind routeKind
	// project is the normalised project name, for every kind but routeRoot.
	project string
	// version and file are set for routeFile and routeIntegrity: the
	// version as the file name spells it, and the distribution file name.
	// For routeJSON version is the one asked for as the client spells it,
	// "" for the project's document.
	version, file string
	// metadata is set for routeFile when the request is for the file's
	// core metadata (<file>.metadata, PEP 658).
	metadata bool
}

var errBadPath = errors.New("pypi: not a repository path")

// metadataSuffix is what PEP 658 appends to a distribution file URL for its
// core metadata.
const metadataSuffix = ".metadata"

// parsePath parses the escaped request path below the repository mount
// (starting with "/"). It accepts:
//
//	/simple/                                  project list
//	/simple/<project>/                        project page
//	/simple/<project>                         redirect to the page
//	/files/<project>/<version>/<file>         distribution file
//	/files/<project>/<version>/<file>.metadata  its core metadata
//	/integrity/<project>/<version>/<file>/provenance  its provenance (PEP 740)
//	/pypi/<project>/json                      the JSON API's project document
//	/pypi/<project>/<version>/json            and that of one version
//
// A project name is letters, digits, '.', '_' and '-' (PEP 508), starting
// and ending with a letter or digit. File URLs are written by this handler
// with the normalised project name and a version and file name taken from
// the upstream index; other spellings are not found. The JSON API takes any
// spelling of a project and a version, as PyPI's does, without a redirect.
func parsePath(escaped string) (route, error) {
	p, ok := strings.CutPrefix(escaped, "/")
	if !ok {
		return route{}, errBadPath
	}
	segs := strings.Split(p, "/")
	switch {
	case len(segs) == 2 && segs[0] == "simple" && segs[1] == "":
		return route{kind: routeRoot}, nil
	case len(segs) == 2 && segs[0] == "simple", len(segs) == 3 && segs[0] == "simple" && segs[2] == "":
		name, err := url.PathUnescape(segs[1])
		if err != nil || !validProject(name) {
			return route{}, errBadPath
		}
		norm := normalize(name)
		if len(segs) == 2 || norm != name {
			return route{kind: routeRedirect, project: norm}, nil
		}
		return route{kind: routeProject, project: norm}, nil
	case len(segs) == 4 && segs[0] == "files":
		rt, err := fileRoute(routeFile, segs[1:])
		if err != nil {
			return route{}, err
		}
		if f, ok := strings.CutSuffix(rt.file, metadataSuffix); ok {
			rt.file, rt.metadata = f, true
		}
		return checkFileVersion(rt)
	case len(segs) == 5 && segs[0] == "integrity" && segs[4] == "provenance":
		rt, err := fileRoute(routeIntegrity, segs[1:4])
		if err != nil {
			return route{}, err
		}
		return checkFileVersion(rt)
	case (len(segs) == 3 || len(segs) == 4) && segs[0] == "pypi" && segs[len(segs)-1] == "json":
		name, err := url.PathUnescape(segs[1])
		if err != nil || !validProject(name) {
			return route{}, errBadPath
		}
		rt := route{kind: routeJSON, project: normalize(name)}
		if len(segs) == 4 {
			if rt.version, err = url.PathUnescape(segs[2]); err != nil || !safeVersion(rt.version) {
				return route{}, errBadPath
			}
		}
		return rt, nil
	}
	return route{}, errBadPath
}

// fileRoute is the route of kind for the escaped project, version and
// file name segments, whose project must be a normalised name.
func fileRoute(kind routeKind, segs []string) (route, error) {
	var parts [3]string
	for i, s := range segs {
		u, err := url.PathUnescape(s)
		if err != nil {
			return route{}, errBadPath
		}
		parts[i] = u
	}
	project, ver, file := parts[0], parts[1], parts[2]
	if !validProject(project) || normalize(project) != project {
		return route{}, errBadPath
	}
	return route{kind: kind, project: project, version: ver, file: file}, nil
}

// checkFileVersion returns rt, or refuses it when its file name is not a
// distribution of its project at its version.
func checkFileVersion(rt route) (route, error) {
	if v, ok := fileVersion(rt.project, rt.file); !ok || v != rt.version {
		return route{}, errBadPath
	}
	return rt, nil
}

// validProject checks a project name against PEP 508's name grammar.
func validProject(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		alnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		switch {
		case alnum:
		case (c == '.' || c == '_' || c == '-') && i > 0 && i < len(s)-1:
		default:
			return false
		}
	}
	return true
}

// projectPath is the path of a project page below the mount.
func projectPath(project string) string { return "/simple/" + project + "/" }

// filePath is the path of a distribution file below the mount.
func filePath(project, ver, file string) string {
	return "/files/" + project + "/" + url.PathEscape(ver) + "/" + url.PathEscape(file)
}

// integrityPath is the path of a distribution file's provenance object
// (PEP 740's Integrity API) below the mount, and below an upstream index's
// base URL.
func integrityPath(project, ver, file string) string {
	return "/integrity/" + project + "/" + url.PathEscape(ver) + "/" + url.PathEscape(file) + "/provenance"
}

// jsonPath is the path of the JSON API's document of one version of a
// project below the mount, and below an upstream index's base URL.
func jsonPath(project, ver string) string {
	return "/pypi/" + project + "/" + url.PathEscape(ver) + "/json"
}
