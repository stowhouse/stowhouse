package oci

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
)

func TestDescribeCached(t *testing.T) {
	const blank = `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]%s}`
	annotated := func(kv string) string { return fmt.Sprintf(blank, `,"annotations":{`+kv+`}`) }
	subject := `,"subject":{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:` + strings.Repeat("ab", 32) + `","size":2}`
	plain := fmt.Sprintf(blank, "")
	for _, tt := range []struct {
		name                 string
		bodies               []string
		version, description string
		fails                bool
	}{
		{"annotated", []string{annotated(`"org.opencontainers.image.version":"1.2","org.opencontainers.image.title":"T","org.opencontainers.image.description":"D"`)}, "1.2", "D", false},
		{"title alone", []string{plain, annotated(`"org.opencontainers.image.title":"T"`)}, "", "T", false},
		{"nothing said", []string{plain}, "", "", false},
		{"attached manifest", []string{fmt.Sprintf(blank, subject+`,"annotations":{"org.opencontainers.image.title":"Signature"}`), plain}, "", "", false},
		{"past the bound", append(slices.Repeat([]string{plain}, maxDescribedManifests), annotated(`"org.opencontainers.image.title":"T"`)), "", "", false},
		{"not a manifest", []string{"{"}, "", "", true},
	} {
		var arts []meta.Artifact
		for i := range tt.bodies {
			arts = append(arts, meta.Artifact{ArtifactKey: meta.ArtifactKey{Repo: "hub", Coordinates: coords("team/app", blob.Sum([]byte(tt.bodies[i]))), Filename: manifestFile}, Size: int64(i)})
		}
		d, err := Format{}.DescribeCached(arts, func(a meta.Artifact) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader(tt.bodies[a.Size])), nil
		})
		if (err != nil) != tt.fails || d.Name != "team/app" || d.Version != tt.version || d.Description != tt.description {
			t.Errorf("%s: %+v, %v", tt.name, d, err)
		}
	}
	gone := errors.New("gone")
	if d, err := (Format{}).DescribeCached([]meta.Artifact{{ArtifactKey: manifestKey("team/app", blob.Sum([]byte("x")))}}, func(meta.Artifact) (io.ReadCloser, error) { return nil, gone }); !errors.Is(err, gone) || d.Name != "team/app" {
		t.Errorf("a manifest that cannot be read: %+v, %v", d, err)
	}
	if (Format{}).DescribesCached(meta.ArtifactKey{Filename: blobFile}) || !(Format{}).DescribesCached(meta.ArtifactKey{Filename: manifestFile}) {
		t.Error("an image is described from its manifests, not its blobs")
	}
}
