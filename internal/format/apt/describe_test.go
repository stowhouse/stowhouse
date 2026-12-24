package apt

import (
	"bytes"
	"io"
	"testing"

	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

func TestDescribeCached(t *testing.T) {
	art := func(name, version, file string) meta.Artifact {
		return meta.Artifact{ArtifactKey: meta.ArtifactKey{Repo: "debian", Filename: file, Coordinates: coord.Coordinates{Ecosystem: "apt", Name: name, Version: version}}}
	}
	deb := art("hello", "2.10-3", "pool/main/h/hello/hello_2.10-3_amd64.deb#sha256=ab")
	dsc := art("hello", "2.10-3", "pool/main/h/hello/hello_2.10-3.dsc#sha256=ab")
	index := art("dists/bookworm/main/binary-amd64/Packages.gz", "sha256:ab", "Packages.gz")
	for a, want := range map[*meta.Artifact]bool{&deb: true, &dsc: true, &index: false} {
		if got := (Format{}).DescribesCached(a.ArtifactKey); got != want {
			t.Errorf("DescribesCached(%s) = %v", a.Filename, got)
		}
	}
	opened := 0
	body := fakeupstream.MinimalDeb(t, "hello", "2.10-3", "amd64")
	open := func(meta.Artifact) (io.ReadCloser, error) { opened++; return io.NopCloser(bytes.NewReader(body)), nil }
	if d, err := (Format{}).DescribeCached([]meta.Artifact{deb, dsc}, open); err != nil || d.Name != "hello" || d.Version != "2.10-3" || d.Description != "test package" {
		t.Errorf("deb: %+v, %v", d, err)
	}
	if d, err := (Format{}).DescribeCached([]meta.Artifact{dsc, deb}, open); err != nil || d.Version != "2.10-3" || d.Description != "" || opened != 1 {
		t.Errorf("source package: %+v, %v, %d files opened", d, err, opened)
	}
	body = []byte("not a deb")
	if d, err := (Format{}).DescribeCached([]meta.Artifact{deb}, open); err == nil || d.Name != "hello" || d.Version != "2.10-3" {
		t.Errorf("not a deb: %+v, %v", d, err)
	}
}
