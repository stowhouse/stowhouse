package maven

import "strings"

// CachedFilePath is the path of file, a file of version ver of the
// artifact pkg ("<groupId>:<artifactId>"), below the repository root: the
// same in a proxy, whose cache a promotion copies it out of (ADR 0035),
// and in a hosted repository, with the Content-Type a hosted repository
// stores it with. ok is false when a hosted repository would not take a
// deploy of it: a name, version or file its paths do not spell, or a
// checksum file.
func CachedFilePath(pkg, ver, file string) (path, contentTyp string, ok bool) {
	group, artifact, found := strings.Cut(pkg, ":")
	if !found || strings.Contains(artifact, ":") {
		return "", "", false
	}
	rt := route{group: group, artifact: artifact, version: ver}
	path = rt.filePath(file)
	got, err := parseRoute("/" + path)
	if err != nil || got.kind != routeFile || got.checksum != "" || got.file != file ||
		got.group != group || got.artifact != artifact || got.version != ver {
		return "", "", false
	}
	return path, contentType(file), true
}
