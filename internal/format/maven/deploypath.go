package maven

import "strings"

// The parts of a deploy path DeployPath can refuse.
const (
	DeployGroup    = "group"
	DeployArtifact = "artifact"
	DeployVersion  = "version"
)

// CheckCoordinates returns the parts of a groupId, an artifactId and a
// version that a repository path cannot spell (DeployGroup, DeployArtifact,
// DeployVersion), none when all are usable.
func CheckCoordinates(group, artifact, version string) []string {
	var bad []string
	for _, s := range strings.Split(group, ".") {
		if !validGroupSegment(s) {
			bad = append(bad, DeployGroup)
			break
		}
	}
	if !validArtifactID(artifact) {
		bad = append(bad, DeployArtifact)
	}
	if !validVersion(version) {
		bad = append(bad, DeployVersion)
	}
	return bad
}

// DeployPath returns the path mvn deploy sends a file of version of
// group:artifact to, given the name the file has on disk: a name that
// starts with "<artifactId>-<version>" is kept, and pom.xml becomes the
// version's POM, "<artifactId>-<version>.pom". It reports false for any
// other name, for a checksum (the server computes them), and for
// coordinates CheckCoordinates refuses.
func DeployPath(group, artifact, version, file string) (string, bool) {
	if file == "pom.xml" {
		file = artifact + "-" + version + ".pom"
	}
	if len(CheckCoordinates(group, artifact, version)) > 0 {
		return "", false
	}
	path := strings.ReplaceAll(group, ".", "/") + "/" + artifact + "/" + version + "/" + file
	return path, HostedFilePath(group+":"+artifact, version, path)
}
