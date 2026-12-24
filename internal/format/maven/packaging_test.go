package maven

import (
	"errors"
	"strings"
	"testing"
)

func TestPackagingOf(t *testing.T) {
	const head = `<?xml version="1.0" encoding="UTF-8"?><project xmlns="http://maven.apache.org/POM/4.0.0">`
	for name, tc := range map[string]struct{ pom, want string }{
		"default":       {head + `<modelVersion>4.0.0</modelVersion></project>`, "jar"},
		"empty":         {head + `<packaging> </packaging></project>`, "jar"},
		"war":           {head + `<artifactId>a</artifactId><packaging> war </packaging><build/></project>`, "war"},
		"no namespace":  {`<project><packaging>pom</packaging></project>`, "pom"},
		"nested only":   {head + `<build><plugins><plugin><configuration><packaging>ear</packaging></configuration></plugin></plugins></build></project>`, "jar"},
		"nested first":  {head + `<profiles><profile><packaging>ear</packaging></profile></profiles><packaging>maven-plugin</packaging></project>`, "maven-plugin"},
		"property":      {head + `<packaging>${packaging.type}</packaging></project>`, ""},
		"not a POM":     {`<metadata><packaging>jar</packaging></metadata>`, ""},
		"not XML":       {`PK` + "\x03\x04", ""},
		"empty file":    {``, ""},
		"truncated":     {head + `<modelVersion>4.0.0</modelVersion>`, ""},
		"element child": {head + `<packaging><x>jar</x></packaging></project>`, ""},
	} {
		got, err := PackagingOf(strings.NewReader(tc.pom))
		if got != tc.want || (err == nil) != (tc.want != "") || (err != nil && !errors.Is(err, errMalformed)) {
			t.Errorf("%s: PackagingOf = %q, %v; want %q", name, got, err, tc.want)
		}
	}
}

func TestSnapshotBuildComplete(t *testing.T) {
	for _, tc := range []struct {
		packaging string
		kinds     string
		want      bool
	}{
		{"jar", ".pom .jar", true},
		{"jar", ".jar .pom sources.jar .pom.asc", true},
		{"jar", ".pom", false},
		{"jar", ".jar", false},
		{"jar", ".pom sources.jar", false},
		{"jar", ".pom .war", false},
		{"jar", ".pom .jar.asc", false},
		{"pom", ".pom", true},
		{"pom", "site.xml", false},
		{"maven-plugin", ".pom .jar", true},
		{"ejb", ".pom .jar client.jar", true},
		{"bundle", ".pom .jar", true},
		{"war", ".pom .war", true},
		{"ear", ".pom .ear", true},
		{"rar", ".pom .jar", false},
		{"aar", ".pom .aar", true},
		{"takari-jar", ".pom .jar", true},
		{"aar", ".pom .module .pom.asc .module.asc sources.jar", false},
		{"aar", ".pom .aar.asc", false},
		{"aar", ".pom .aar.sigstore.json", false},
		{"aar", ".aar", false},
	} {
		if got := SnapshotBuildComplete(tc.packaging, strings.Fields(tc.kinds)); got != tc.want {
			t.Errorf("SnapshotBuildComplete(%q, %q) = %v, want %v", tc.packaging, tc.kinds, got, tc.want)
		}
	}
}
