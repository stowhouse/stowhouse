package oci

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
)

var (
	dCfg   = blob.Sum([]byte("config"))
	dL1    = blob.Sum([]byte("layer1"))
	dL2    = blob.Sum([]byte("layer2"))
	dChild = blob.Sum([]byte("child"))
	dSubj  = blob.Sum([]byte("subject"))
)

func desc(mt string, d blob.Digest) string {
	return fmt.Sprintf(`{"mediaType":%q,"digest":%q,"size":7}`, mt, d)
}

func TestParseManifestImage(t *testing.T) {
	body := `{"schemaVersion":2,"mediaType":"` + MediaTypeImageManifest + `","config":` + desc("application/vnd.oci.image.config.v1+json", dCfg) +
		`,"layers":[` + desc("l", dL1) + `,` + desc("l", dL2) + `,` + desc("l", dL1) + `],"subject":` + desc(MediaTypeImageManifest, dSubj) +
		`,"annotations":{"a":"b"}}`
	for _, ct := range []string{"", MediaTypeImageManifest, MediaTypeImageManifest + "; charset=utf-8"} {
		m, err := ParseManifest(ct, []byte(body))
		if err != nil {
			t.Fatalf("ParseManifest(%q): %v", ct, err)
		}
		if m.MediaType != MediaTypeImageManifest || m.IsIndex() || m.Config.Digest != dCfg || len(m.Layers) != 3 ||
			m.Subject != dSubj || m.ArtifactType != "application/vnd.oci.image.config.v1+json" || m.Layers[0].Size != 7 {
			t.Errorf("ParseManifest(%q) = %+v", ct, m)
		}
		wantRefs := []meta.OCIRef{{Kind: meta.OCIRefBlob, Digest: dCfg}, {Kind: meta.OCIRefBlob, Digest: dL1}, {Kind: meta.OCIRefBlob, Digest: dL2}}
		if !slices.Equal(m.Refs(), wantRefs) {
			t.Errorf("Refs = %v", m.Refs())
		}
	}
	// artifactType wins over the config's media type.
	m, err := ParseManifest(MediaTypeImageManifest, []byte(`{"schemaVersion":2,"artifactType":"application/vnd.example+type","config":`+
		desc("application/vnd.oci.empty.v1+json", dCfg)+`,"layers":[]}`))
	if err != nil || m.ArtifactType != "application/vnd.example+type" || len(m.Layers) != 0 {
		t.Errorf("artifact = %+v, %v", m, err)
	}
	// A Docker manifest, its media type from the body.
	m, err = ParseManifest("", []byte(`{"schemaVersion":2,"mediaType":"`+MediaTypeDockerManifest+`","config":`+
		desc("application/vnd.docker.container.image.v1+json", dCfg)+`,"layers":[`+desc("l", dL1)+`]}`))
	if err != nil || m.MediaType != MediaTypeDockerManifest {
		t.Errorf("docker = %+v, %v", m, err)
	}
}

func TestParseManifestIndex(t *testing.T) {
	for _, mt := range []string{MediaTypeImageIndex, MediaTypeDockerManifestList} {
		body := `{"schemaVersion":2,"mediaType":"` + mt + `","artifactType":"x/y","manifests":[` + desc(MediaTypeImageManifest, dChild) + `,` +
			desc(MediaTypeImageManifest, dChild) + `]}`
		m, err := ParseManifest(mt, []byte(body))
		if err != nil {
			t.Fatalf("%s: %v", mt, err)
		}
		if !m.IsIndex() || m.Config != nil || len(m.Manifests) != 2 || m.ArtifactType != "x/y" ||
			!slices.Equal(m.Refs(), []meta.OCIRef{{Kind: meta.OCIRefManifest, Digest: dChild}}) {
			t.Errorf("%s = %+v", mt, m)
		}
	}
	m, err := ParseManifest(MediaTypeImageIndex, []byte(`{"schemaVersion":2,"manifests":[]}`))
	if err != nil || len(m.Manifests) != 0 || m.Refs() != nil {
		t.Errorf("empty index = %+v, %v", m, err)
	}
}

func TestParseManifestErrors(t *testing.T) {
	img := func(extra string) string {
		return `{"schemaVersion":2,"config":` + desc("c", dCfg) + `,"layers":[]` + extra + `}`
	}
	for name, tc := range map[string]struct {
		ct, body, code string
	}{
		"too large":          {MediaTypeImageManifest, `{"x":"` + strings.Repeat("a", MaxManifestBytes) + `"}`, CodeSizeInvalid},
		"not JSON":           {MediaTypeImageManifest, `{`, CodeManifestInvalid},
		"not an object":      {MediaTypeImageManifest, `[1]`, CodeManifestInvalid},
		"duplicate member":   {MediaTypeImageManifest, `{"schemaVersion":2,"schemaVersion":2}`, CodeManifestInvalid},
		"invalid UTF-8":      {MediaTypeImageManifest, "{\"schemaVersion\":2,\"artifactType\":\"\xff\"}", CodeManifestInvalid},
		"bad content type":   {"not a type;;", img(""), CodeManifestInvalid},
		"type mismatch":      {MediaTypeImageIndex, `{"schemaVersion":2,"mediaType":"` + MediaTypeImageManifest + `","manifests":[]}`, CodeManifestInvalid},
		"no schema version":  {MediaTypeImageManifest, `{"config":` + desc("c", dCfg) + `}`, CodeManifestInvalid},
		"schema version 1":   {MediaTypeImageManifest, `{"schemaVersion":1}`, CodeManifestInvalid},
		"no media type":      {"", img(""), CodeManifestInvalid},
		"schema 1 type":      {"application/vnd.docker.distribution.manifest.v1+prettyjws", `{"schemaVersion":2}`, CodeManifestInvalid},
		"artifact manifest":  {"application/vnd.oci.artifact.manifest.v1+json", `{"schemaVersion":2}`, CodeManifestInvalid},
		"index with config":  {MediaTypeImageIndex, `{"schemaVersion":2,"manifests":[],"config":` + desc("c", dCfg) + `}`, CodeManifestInvalid},
		"index with layers":  {MediaTypeImageIndex, `{"schemaVersion":2,"manifests":[],"layers":[]}`, CodeManifestInvalid},
		"index no manifests": {MediaTypeImageIndex, `{"schemaVersion":2}`, CodeManifestInvalid},
		"index bad child":    {MediaTypeImageIndex, `{"schemaVersion":2,"manifests":[{"mediaType":"m","size":1}]}`, CodeManifestInvalid},
		"image manifests":    {MediaTypeImageManifest, img(`,"manifests":[]`), CodeManifestInvalid},
		"image no config":    {MediaTypeImageManifest, `{"schemaVersion":2,"layers":[]}`, CodeManifestInvalid},
		"config no type":     {MediaTypeImageManifest, `{"schemaVersion":2,"config":{"digest":"` + dCfg.String() + `","size":1}}`, CodeManifestInvalid},
		"config no size":     {MediaTypeImageManifest, `{"schemaVersion":2,"config":{"mediaType":"c","digest":"` + dCfg.String() + `"}}`, CodeManifestInvalid},
		"negative size":      {MediaTypeImageManifest, `{"schemaVersion":2,"config":{"mediaType":"c","digest":"` + dCfg.String() + `","size":-1}}`, CodeManifestInvalid},
		"bad digest":         {MediaTypeImageManifest, `{"schemaVersion":2,"config":{"mediaType":"c","digest":"sha256:x","size":1}}`, CodeManifestInvalid},
		"sha512 layer":       {MediaTypeImageManifest, img(``)[:len(img(``))-len(`,"layers":[]}`)] + `,"layers":[{"mediaType":"l","digest":"sha512:` + strings.Repeat("a", 128) + `","size":1}]}`, CodeUnsupported},
		"bad layer":          {MediaTypeImageManifest, `{"schemaVersion":2,"config":` + desc("c", dCfg) + `,"layers":[{"mediaType":"l","size":1}]}`, CodeManifestInvalid},
		"bad subject":        {MediaTypeImageManifest, img(`,"subject":{"mediaType":"m","digest":"x","size":1}`), CodeManifestInvalid},
		"wrong field type":   {MediaTypeImageManifest, `{"schemaVersion":"2"}`, CodeManifestInvalid},
	} {
		_, err := ParseManifest(tc.ct, []byte(tc.body))
		var e *Error
		if !errors.As(err, &e) || e.Code != tc.code {
			t.Errorf("%s: %v, want %s", name, err, tc.code)
		}
	}
}
