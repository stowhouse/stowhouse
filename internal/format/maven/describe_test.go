package maven

import (
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

func TestDescribeCached(t *testing.T) {
	arts := func(files ...string) []meta.Artifact { // "version file"
		var out []meta.Artifact
		for _, f := range files {
			v, name, _ := strings.Cut(f, " ")
			out = append(out, meta.Artifact{ArtifactKey: meta.ArtifactKey{Repo: "central", Filename: name,
				Coordinates: coord.Coordinates{Ecosystem: "maven", Name: "org.example:lib", Version: v}}})
		}
		return out
	}
	for _, tt := range []struct {
		name                 string
		arts                 []meta.Artifact
		pom                  string
		version, description string
		fails                bool
	}{
		{"description", arts("1.9 a.jar", "1.10 a.pom", "1.10 a.jar"), `<project><name>N</name><build><description>no</description></build><description> Two
			lines </description></project>`, "1.10", "Two lines", false},
		{"name", arts("1.0 a.pom"), `<project><name>N</name></project>`, "1.0", "N", false},
		{"properties", arts("1.0 a.pom"), `<project><name>${project.artifactId}</name><description>${x}</description></project>`, "1.0", "", false},
		{"nothing said", arts("1.0 a.pom"), `<project/>`, "1.0", "", false},
		{"release before snapshot", arts("2.0-SNAPSHOT a.pom", "1.0 a.jar"), "unused", "1.0", "", false},
		{"release before a build of a snapshot", arts("2.0-20261127.120000-3 a.pom", "1.0 a.jar"), "unused", "1.0", "", false},
		{"builds alone", arts("2.0-20261127.120000-3 a.pom", "2.0-20261126.120000-2 a.pom"), `<project><name>N</name></project>`, "2.0-20261127.120000-3", "N", false},
		{"snapshots alone", arts("2.0-SNAPSHOT a.jar"), "unused", "2.0-SNAPSHOT", "", false},
		{"not a POM", arts("1.0 a.pom"), `<html></html>`, "1.0", "", true},
		{"cut short", arts("1.0 a.pom"), `<project><name>N</na`, "1.0", "", true},
		{"empty", arts("1.0 a.pom"), ``, "1.0", "", true},
	} {
		d, err := Format{}.DescribeCached(tt.arts, func(a meta.Artifact) (io.ReadCloser, error) {
			if !strings.HasSuffix(a.Filename, ".pom") {
				t.Errorf("%s: %s was opened", tt.name, a.Filename)
			}
			return io.NopCloser(strings.NewReader(tt.pom)), nil
		})
		if (err != nil) != tt.fails || d.Name != "org.example:lib" || d.Version != tt.version || d.Description != tt.description {
			t.Errorf("%s: %+v, %v", tt.name, d, err)
		}
	}
	gone := errors.New("gone")
	if d, err := (Format{}).DescribeCached(arts("1.0 a.pom"), func(meta.Artifact) (io.ReadCloser, error) { return nil, gone }); !errors.Is(err, gone) || d.Version != "1.0" {
		t.Errorf("a POM that cannot be read: %+v, %v", d, err)
	}
}
