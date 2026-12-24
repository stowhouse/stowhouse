package maven

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// SNAPSHOT versions (hosted repositories, ADR 0049). Maven 3 and Gradle
// deploy a SNAPSHOT version "1.0-SNAPSHOT" as timestamped builds: every
// deploy uploads its files to the directory 1.0-SNAPSHOT under names that
// spell the version "1.0-<yyyyMMdd.HHmmss>-<build number>", the build
// number one more than the newest in the version's own metadata
// (<g>/<a>/1.0-SNAPSHOT/maven-metadata.xml), which the client reads
// first. Resolving 1.0-SNAPSHOT reads the same metadata and takes the file
// name from its <snapshotVersions>. Files named with the plain SNAPSHOT
// version (a non-unique deploy, as Maven 2 could make) are stored and
// served by name too, but are listed in no <snapshotVersions>.

// timestampLayout is the layout of a timestamped build's timestamp (UTC).
const timestampLayout = "20060102.150405"

// maxBuildDigits bounds a build number: nine digits fit an int on every
// platform, and no build counter reaches them.
const maxBuildDigits = 9

// snapshotFile is the name of a timestamped build's file, parsed.
type snapshotFile struct {
	// timestamp is "yyyyMMdd.HHmmss"; build the build number.
	timestamp string
	build     int
	// classifier ("" for none) and extension ("jar", "pom", "jar.asc")
	// say which file of the build it is.
	classifier, extension string
}

// value is the version the file name spells, of SNAPSHOT version v:
// "1.0-20261127.120000-3" for "1.0-SNAPSHOT".
func (s snapshotFile) value(v string) string {
	return strings.TrimSuffix(v, snapshotSuffix) + "-" + s.timestamp + "-" + strconv.Itoa(s.build)
}

// newer reports whether s is a later build than o: a higher build number,
// or the same with a later timestamp.
func (s snapshotFile) newer(o snapshotFile) bool {
	if s.build != o.build {
		return s.build > o.build
	}
	return s.timestamp > o.timestamp
}

// parseSnapshotFile parses file as the file of a timestamped build of
// artifact a's SNAPSHOT version v: "<a>-<v without -SNAPSHOT>-<timestamp>-<build>"
// followed by ".<extension>" or "-<classifier>.<extension>". The timestamp
// must be a valid time in timestampLayout and the build number 1 to
// maxBuildDigits digits without a leading zero. The name is made of the
// characters a version may use and is not a checksum file. ok is false for
// anything else, including every file of a version that is not a
// SNAPSHOT.
func parseSnapshotFile(file, a, v string) (snapshotFile, bool) {
	base, ok := strings.CutSuffix(v, snapshotSuffix)
	if !ok || !validChars(file, "-_.+") {
		return snapshotFile{}, false
	}
	for _, ext := range checksums {
		if strings.HasSuffix(file, "."+ext) {
			return snapshotFile{}, false
		}
	}
	rest, ok := strings.CutPrefix(file, a+"-"+base+"-")
	if !ok || len(rest) < len(timestampLayout)+2 {
		return snapshotFile{}, false
	}
	var s snapshotFile
	s.timestamp, rest = rest[:len(timestampLayout)], rest[len(timestampLayout):]
	if _, err := time.Parse(timestampLayout, s.timestamp); err != nil || rest[0] != '-' {
		return snapshotFile{}, false
	}
	rest = rest[1:]
	n := 0
	for n < len(rest) && rest[n] >= '0' && rest[n] <= '9' {
		n++
	}
	if n == 0 || n > maxBuildDigits || rest[0] == '0' {
		return snapshotFile{}, false
	}
	s.build, _ = strconv.Atoi(rest[:n])
	s.classifier, s.extension, ok = splitClassifier(rest[n:])
	if !ok {
		return snapshotFile{}, false
	}
	return s, true
}

// splitClassifier splits what follows the version in a file name:
// ".<extension>" or "-<classifier>.<extension>", the classifier without a
// '.', the extension neither starting nor ending with one.
func splitClassifier(tail string) (classifier, extension string, ok bool) {
	switch {
	case strings.HasPrefix(tail, "."):
		extension = tail[1:]
	case strings.HasPrefix(tail, "-"):
		var found bool
		classifier, extension, found = strings.Cut(tail[1:], ".")
		if !found || classifier == "" {
			return "", "", false
		}
	default:
		return "", "", false
	}
	if extension == "" || extension[0] == '.' || extension[len(extension)-1] == '.' {
		return "", "", false
	}
	return classifier, extension, true
}

// snapshotMetadata renders the version-level maven-metadata.xml of rt's
// SNAPSHOT version from its stored files: <snapshot> names the newest
// timestamped build, <snapshotVersions> the newest build of each
// classifier and extension (sorted by extension, then classifier), each
// <updated> when that file was stored, and <lastUpdated> when the newest
// file was. It depends on the stored files alone, so every replica
// renders the same bytes.
func snapshotMetadata(rt route, files []meta.HostedFile) *metadata {
	m := &metadata{groupID: rt.group, artifactID: rt.artifact, version: rt.version, hasVersioning: true}
	type kind struct{ classifier, extension string }
	type build struct {
		file snapshotFile
		at   time.Time
	}
	best := map[kind]build{}
	var newestBuild snapshotFile
	for _, f := range files {
		if stamp := f.CreatedAt.UTC().Format(lastUpdatedLayout); stamp > m.lastUpdated {
			m.lastUpdated = stamp
		}
		sf, ok := parseSnapshotFile(f.Path[strings.LastIndexByte(f.Path, '/')+1:], rt.artifact, rt.version)
		if !ok {
			continue
		}
		k := kind{sf.classifier, sf.extension}
		if b, ok := best[k]; !ok || sf.newer(b.file) {
			best[k] = build{sf, f.CreatedAt}
		}
		if !m.hasSnapshot || sf.newer(newestBuild) {
			m.hasSnapshot, newestBuild = true, sf
		}
	}
	if m.hasSnapshot {
		m.snapshotTimestamp, m.snapshotBuild = newestBuild.timestamp, strconv.Itoa(newestBuild.build)
	}
	kinds := make([]kind, 0, len(best))
	for k := range best {
		kinds = append(kinds, k)
	}
	slices.SortFunc(kinds, func(a, b kind) int {
		if c := strings.Compare(a.extension, b.extension); c != 0 {
			return c
		}
		return strings.Compare(a.classifier, b.classifier)
	})
	for _, k := range kinds {
		b := best[k]
		m.snapshotVersions = append(m.snapshotVersions, snapshotVersion{
			classifier: k.classifier, extension: k.extension,
			value: b.file.value(rt.version), updated: b.at.UTC().Format(lastUpdatedLayout),
		})
	}
	return m
}

// SnapshotBuild names one timestamped build of a SNAPSHOT version: what
// every file of one deploy shares.
type SnapshotBuild struct {
	// Timestamp is "yyyyMMdd.HHmmss" (UTC); Number the build number.
	Timestamp string
	Number    int
}

// Newer reports whether b is a later build than o, in the order the
// version's metadata picks its newest build: a higher build number, or the
// same with a later timestamp.
func (b SnapshotBuild) Newer(o SnapshotBuild) bool {
	return snapshotFile{timestamp: b.Timestamp, build: b.Number}.newer(snapshotFile{timestamp: o.Timestamp, build: o.Number})
}

// Version is the version the build's files spell, of SNAPSHOT version v:
// "1.0-20261127.120000-3" for "1.0-SNAPSHOT".
func (b SnapshotBuild) Version(v string) string {
	return snapshotFile{timestamp: b.Timestamp, build: b.Number}.value(v)
}

// HostedVersionFile says which file of version of the package name
// ("<groupId>:<artifactId>") the hosted file at path is: its classifier
// ("" for none) and extension ("jar", "pom", "jar.asc"), and the
// timestamped build it belongs to, the zero SnapshotBuild for a release's
// and for one named with the plain SNAPSHOT version. ok is false for a
// name that is neither.
func HostedVersionFile(path, name, version string) (classifier, extension string, build SnapshotBuild, ok bool) {
	file, artifact := path[strings.LastIndexByte(path, '/')+1:], name[strings.LastIndexByte(name, ':')+1:]
	if sf, ok := parseSnapshotFile(file, artifact, version); ok {
		return sf.classifier, sf.extension, SnapshotBuild{Timestamp: sf.timestamp, Number: sf.build}, true
	}
	tail, ok := strings.CutPrefix(file, artifact+"-"+version)
	if !ok {
		return "", "", SnapshotBuild{}, false
	}
	classifier, extension, ok = splitClassifier(tail)
	return classifier, extension, SnapshotBuild{}, ok
}

// ServesVersion reports whether the hosted repository repo serves version:
// maven.version_policy may leave out SNAPSHOTs, or everything else, also
// of what is stored.
func ServesVersion(repo config.Repository, version string) bool {
	return versionPolicy(repo.MavenVersionPolicy()).serves(version)
}

// SnapshotBuildOf returns the timestamped build the hosted file at path
// belongs to, for a file of version of the package name
// ("<groupId>:<artifactId>"), and which file of the build it is: kind is
// "<classifier>.<extension>" (".pom", "sources.jar"), what the version's
// metadata lists one newest build of, so two files of a version have the
// same kind exactly when one <snapshotVersion> covers both. ok is false
// for a file of a version that is not a SNAPSHOT and for a file not named
// as a timestamped build (a non-unique "<a>-1.0-SNAPSHOT.jar"), which
// retention's keep_snapshot_builds therefore never deletes.
func SnapshotBuildOf(path, name, version string) (b SnapshotBuild, kind string, ok bool) {
	sf, ok := parseSnapshotFile(path[strings.LastIndexByte(path, '/')+1:], name[strings.LastIndexByte(name, ':')+1:], version)
	if !ok {
		return SnapshotBuild{}, "", false
	}
	// A classifier holds no '.', so the pair is spelled without ambiguity.
	return SnapshotBuild{Timestamp: sf.timestamp, Number: sf.build}, sf.classifier + "." + sf.extension, true
}
