package maven

import (
	"errors"
	"strings"
)

// maxSegmentLen bounds one path segment: a file name, an artifactId, a
// version or one segment of a groupId. It is the longest file name common
// filesystems store, so no real repository has a longer one.
const maxSegmentLen = 255

// metadataFile is the name of an artifact's version list.
const metadataFile = "maven-metadata.xml"

// snapshotSuffix ends every SNAPSHOT version.
const snapshotSuffix = "-SNAPSHOT"

// routeKind is what a request below the mount path asks for.
type routeKind int

const (
	routeMetadata routeKind = iota // <group path>/<artifactId>/maven-metadata.xml[.<checksum>]
	routeFile                      // <group path>/<artifactId>/<version>/<file>[.<checksum>]
	// routeSnapshotMetadata is a SNAPSHOT version's own metadata:
	// <group path>/<artifactId>/<version>-SNAPSHOT/maven-metadata.xml[.<checksum>].
	routeSnapshotMetadata
)

// checksums are the checksum file extensions Maven and Gradle request, in
// the order they are matched.
var checksums = []string{"sha1", "md5", "sha256", "sha512"}

// route is a parsed request path.
type route struct {
	kind routeKind
	// group is the dotted groupId, artifact the artifactId.
	group, artifact string
	// version is the requested version (routeFile only).
	version string
	// file is the file name without the checksum extension: a file of the
	// version (routeFile) or metadataFile.
	file string
	// checksum is the checksum algorithm requested ("sha1", "md5",
	// "sha256" or "sha512"), or "" for the file itself.
	checksum string
}

// dir is the artifact's directory below the repository root:
// "<group path>/<artifactId>".
func (rt route) dir() string {
	return strings.ReplaceAll(rt.group, ".", "/") + "/" + rt.artifact
}

// filePath is the path of file below the repository root, in the version's
// directory for routeFile and routeSnapshotMetadata and the artifact's for
// routeMetadata.
func (rt route) filePath(file string) string {
	if rt.version == "" {
		return rt.dir() + "/" + file
	}
	return rt.dir() + "/" + rt.version + "/" + file
}

// errNoRoute is returned by parsePath for a path this handler does not
// serve.
var errNoRoute = errors.New("maven: no such route")

// parsePath parses rest, the escaped request path after the mount prefix
// (starting with '/'), for a proxy repository without SNAPSHOTs
// (Handler.parse): parseRoute, without the SNAPSHOT routes.
func parsePath(rest string) (route, error) {
	rt, err := parseRoute(rest)
	if err != nil || rt.kind == routeSnapshotMetadata || isSnapshot(rt.version) {
		return route{}, errNoRoute
	}
	return rt, nil
}

// parseRoute parses rest, the escaped request path after the mount
// prefix (starting with '/'). No accepted path contains a percent escape,
// an empty segment, "." or "..", so the escaped and decoded forms are the
// same and none can step out of the artifact's directory upstream.
//
// The last segment is the file. When it is maven-metadata.xml (or one of
// its checksums) the segment before it is the artifactId and the rest the
// groupId, unless that segment is a SNAPSHOT version (no artifactId ends
// in -SNAPSHOT): then it is that version's own metadata, and the segments
// before it are the artifactId and the groupId. Otherwise the file belongs
// to a version: the segments before it are the version, the artifactId
// and the groupId, and its name must start with "<artifactId>-<version>"
// followed by '.' or '-' (a classifier), or, for a SNAPSHOT version, may
// spell the version as a timestamped build (parseSnapshotFile).
func parseRoute(rest string) (route, error) {
	p, ok := strings.CutPrefix(rest, "/")
	if !ok || strings.ContainsRune(p, '%') {
		return route{}, errNoRoute
	}
	segs := strings.Split(p, "/")
	n := len(segs)
	if n < 3 {
		return route{}, errNoRoute
	}
	rt := route{file: segs[n-1]}
	for _, ext := range checksums {
		if base, ok := strings.CutSuffix(rt.file, "."+ext); ok {
			rt.file, rt.checksum = base, ext
			break
		}
	}
	var groupSegs []string
	switch {
	case rt.file == metadataFile && isSnapshot(segs[n-2]):
		if n < 4 || !validVersion(segs[n-2]) {
			return route{}, errNoRoute
		}
		rt.kind = routeSnapshotMetadata
		rt.version, rt.artifact = segs[n-2], segs[n-3]
		groupSegs = segs[:n-3]
	case rt.file == metadataFile:
		rt.kind = routeMetadata
		rt.artifact = segs[n-2]
		groupSegs = segs[:n-2]
	default:
		if n < 4 {
			return route{}, errNoRoute
		}
		rt.kind = routeFile
		rt.version, rt.artifact = segs[n-2], segs[n-3]
		groupSegs = segs[:n-3]
		if !validVersion(rt.version) {
			return route{}, errNoRoute
		}
		if _, ok := parseSnapshotFile(rt.file, rt.artifact, rt.version); !ok && !validFileName(rt.file, rt.artifact, rt.version) {
			return route{}, errNoRoute
		}
	}
	if !validArtifactID(rt.artifact) {
		return route{}, errNoRoute
	}
	for _, s := range groupSegs {
		if !validGroupSegment(s) {
			return route{}, errNoRoute
		}
	}
	rt.group = strings.Join(groupSegs, ".")
	return rt, nil
}

// isSnapshot reports whether v is a SNAPSHOT version.
func isSnapshot(v string) bool { return strings.HasSuffix(v, snapshotSuffix) }

// validGroupSegment reports whether s can be one dot-separated part of a
// groupId: 1 to maxSegmentLen ASCII letters, digits, '-' and '_'.
func validGroupSegment(s string) bool {
	return validChars(s, "-_")
}

// validArtifactID reports whether s is an artifactId Maven accepts
// (letters, digits, '-', '_' and '.'), not starting with '.'.
// One ending in -SNAPSHOT is refused, so a SNAPSHOT version's metadata
// path is never read as an artifact's.
func validArtifactID(s string) bool {
	return validChars(s, "-_.") && s[0] != '.' && !isSnapshot(s)
}

// validVersion reports whether s is a version stowhouse serves: letters,
// digits, '-', '_', '.' and '+', not starting with '.'. Maven accepts any
// string as a version; these are the characters released versions use,
// and a path segment of them is safe in a URL, a cache key and a policy
// coordinate.
func validVersion(s string) bool {
	return validChars(s, "-_.+") && s[0] != '.'
}

// validFileName reports whether file is the name of a file of version v
// of artifact a: "<a>-<v>" followed by '.' or '-' and at least one more
// character, made of the characters a version may use, and not itself a
// checksum file (so a checksum of a checksum is not served).
func validFileName(file, a, v string) bool {
	rest, ok := strings.CutPrefix(file, a+"-"+v)
	if !ok || len(rest) < 2 || (rest[0] != '.' && rest[0] != '-') || !validChars(file, "-_.+") {
		return false
	}
	for _, ext := range checksums {
		if strings.HasSuffix(file, "."+ext) {
			return false
		}
	}
	return true
}

// validChars reports whether s is 1 to maxSegmentLen bytes of ASCII
// letters, digits and the bytes in extra.
func validChars(s, extra string) bool {
	if s == "" || len(s) > maxSegmentLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte(extra, c) >= 0:
		default:
			return false
		}
	}
	return true
}

// HostedFilePath reports whether path, below the repository root, is
// where a hosted repository keeps a file of version of the package name
// ("groupId:artifactId"): a path the handler serves as a file of that
// version of that artifact (parseRoute), so its directory spells the
// coordinates and its name starts with "<artifactId>-<version>" (or, for
// a SNAPSHOT version, spells a timestamped build of it). A checksum's
// path is not one: checksums are computed, never stored. Bundle import
// and replication check a record's files with it, since the handler
// serves, authorizes and counts a file as the artifact its path spells.
func HostedFilePath(name, version, path string) bool {
	rt, err := parseRoute("/" + path)
	return err == nil && rt.kind == routeFile && rt.checksum == "" && packageName(rt) == name && rt.version == version
}
