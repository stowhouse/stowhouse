package maven

// Migration (ADR 0074) replays the files of another Maven repository, whose
// layout is a hosted repository's.

// RepositoryFile is what a path below a Maven repository's root names.
type RepositoryFile struct {
	// Name is the "<groupId>:<artifactId>" a file belongs to, Version its
	// version and ContentType what a hosted repository stores it with.
	Name, Version, ContentType string
	// Generated marks a checksum file or a maven-metadata.xml, which a
	// hosted repository computes itself; the other fields are empty.
	Generated bool
}

// ParseRepositoryFile reads path. ok is false when a hosted repository
// would not take a deploy of it.
func ParseRepositoryFile(path string) (f RepositoryFile, ok bool) {
	rt, err := parseRoute("/" + path)
	switch {
	case err != nil:
		return RepositoryFile{}, false
	case rt.kind != routeFile || rt.checksum != "":
		return RepositoryFile{Generated: true}, true
	}
	return RepositoryFile{Name: packageName(rt), Version: rt.version, ContentType: contentType(rt.file)}, true
}
