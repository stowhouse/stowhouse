package rpm

import (
	"bytes"
	"io"
	"testing"

	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

func TestDescribeCached(t *testing.T) {
	art := func(file string) meta.Artifact {
		return meta.Artifact{ArtifactKey: meta.ArtifactKey{Repo: "fedora", Filename: file, Coordinates: coord.Coordinates{Ecosystem: "rpm", Name: "hello", Version: "2.12-1.noarch"}}}
	}
	for file, want := range map[string]bool{"Packages/h/hello.rpm#sha256=ab": true, "Packages/h/hello.rpm#sha1=ab": true,
		"drpms/hello.drpm#sha256=ab": false, "ab-primary.xml.gz": false} {
		if got := (Format{}).DescribesCached(art(file).ArtifactKey); got != want {
			t.Errorf("DescribesCached(%s) = %v", file, got)
		}
	}
	body := helloRPM(t)
	want, err := readRPM(bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	open := func(meta.Artifact) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
	arts := []meta.Artifact{art("Packages/h/hello.rpm#sha256=ab")}
	if d, err := (Format{}).DescribeCached(arts, open); err != nil || d.Name != "hello" || d.Version != "2.12-1.noarch" || d.Description != want.summary || d.Description == "" {
		t.Errorf("rpm: %+v, %v", d, err)
	}
	body = []byte("not an rpm")
	if d, err := (Format{}).DescribeCached(arts, open); err == nil || d.Name != "hello" || d.Version != "2.12-1.noarch" {
		t.Errorf("not an rpm: %+v, %v", d, err)
	}
}
