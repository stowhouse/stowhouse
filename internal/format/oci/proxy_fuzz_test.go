package oci

import (
	"errors"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// FuzzParseUpstreamManifest checks that an upstream manifest either parses
// to one of the four media types stowhouse serves, or fails with an
// *Error the proxy can show the client.
func FuzzParseUpstreamManifest(f *testing.F) {
	d := blob.Sum([]byte("x")).String()
	for _, s := range []string{
		`{"schemaVersion":2,"config":{"mediaType":"c","digest":"` + d + `","size":1},"layers":[]}`,
		`{"schemaVersion":2,"manifests":[{"mediaType":"m","digest":"` + d + `","size":1}]}`,
		`{"schemaVersion":2,"manifests":null}`,
		`{"schemaVersion":2,"mediaType":"` + MediaTypeDockerManifest + `","config":{"mediaType":"c","digest":"` + d + `","size":1},"layers":[]}`,
		`{"schemaVersion":1,"name":"x"}`,
		`{"mediaType":"a","mediaType":"b"}`,
		`{}`, `null`, `[]`, ``,
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, body string) {
		m, err := parseUpstreamManifest([]byte(body))
		if err != nil {
			if _, ok := errors.AsType[*Error](err); !ok {
				t.Fatalf("error %v is not an *Error", err)
			}
			return
		}
		switch m.MediaType {
		case MediaTypeImageManifest, MediaTypeDockerManifest, MediaTypeImageIndex, MediaTypeDockerManifestList:
		default:
			t.Fatalf("media type %q", m.MediaType)
		}
	})
}

// FuzzFilterReferrers checks that a referrers response is refused, or
// filtered to an OCI index holding only descriptors of the asked
// artifact type.
func FuzzFilterReferrers(f *testing.F) {
	d := blob.Sum([]byte("x")).String()
	idx := `{"schemaVersion":2,"mediaType":"` + MediaTypeImageIndex + `","manifests":[{"mediaType":"m","digest":"` + d + `","size":1,"artifactType":"a"},{"mediaType":"m","digest":"` + d + `","size":2}]}`
	f.Add(idx, "a")
	f.Add(idx, "")
	f.Add(`{"schemaVersion":2,"manifests":[]}`, "b")
	f.Add(`{"schemaVersion":2,"mediaType":"`+MediaTypeDockerManifestList+`","manifests":[]}`, "")
	f.Add(`nope`, "")
	f.Fuzz(func(t *testing.T, body, artifactType string) {
		out, err := filterReferrers([]byte(body), artifactType)
		if err != nil {
			return
		}
		m, err := ParseManifest(MediaTypeImageIndex, out)
		if err != nil {
			t.Fatalf("filtered referrers %s do not parse: %v", out, err)
		}
		for _, c := range m.Manifests {
			if artifactType != "" && c.ArtifactType != artifactType {
				t.Fatalf("descriptor of type %q kept by filter %q", c.ArtifactType, artifactType)
			}
		}
	})
}
