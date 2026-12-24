package maven

import (
	"slices"
	"testing"
)

func TestDeployPath(t *testing.T) {
	for _, tt := range []struct{ group, artifact, version, file, want string }{
		{"com.example", "app", "1.0", "app-1.0.jar", "com/example/app/1.0/app-1.0.jar"},
		{"com.example", "app", "1.0", "app-1.0-sources.jar", "com/example/app/1.0/app-1.0-sources.jar"},
		{"com.example", "app", "1.0", "pom.xml", "com/example/app/1.0/app-1.0.pom"},
		{"junit", "junit", "4.13", "junit-4.13.pom", "junit/junit/4.13/junit-4.13.pom"},
		{"g", "a", "1-SNAPSHOT", "a-1-SNAPSHOT.jar", "g/a/1-SNAPSHOT/a-1-SNAPSHOT.jar"},
		{"g", "a", "1.0", "a-1.1.jar", ""},
		{"g", "a", "1.0", "a-1.0.jar.sha1", ""},
		{"g", "a", "1.0", "maven-metadata.xml", ""},
		{"g", "a", "1.0", "a-1.0/../../x.jar", ""},
		{"g", "a", "1.0", "", ""},
		{"g/h", "a", "1.0", "a-1.0.jar", ""},
		{"g..h", "a", "1.0", "a-1.0.jar", ""},
		{"", "a", "1.0", "a-1.0.jar", ""},
		{"g", "..", "1.0", "..-1.0.jar", ""},
		{"g", "a", "..", "a-...jar", ""},
		{"g", "a", "1%2e0", "a-1%2e0.jar", ""},
	} {
		got, ok := DeployPath(tt.group, tt.artifact, tt.version, tt.file)
		if ok != (tt.want != "") || ok && got != tt.want {
			t.Errorf("DeployPath(%q, %q, %q, %q) = %q, %t, want %q", tt.group, tt.artifact, tt.version, tt.file, got, ok, tt.want)
		}
	}
	if got := CheckCoordinates("", "", ""); !slices.Equal(got, []string{DeployGroup, DeployArtifact, DeployVersion}) {
		t.Errorf("empty coordinates: %q", got)
	}
	if got := CheckCoordinates("com.example", "app", "1.0"); got != nil {
		t.Errorf("good coordinates: %q", got)
	}
}
