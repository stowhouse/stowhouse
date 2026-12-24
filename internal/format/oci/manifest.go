package oci

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"mime"
	"net/http"
	"strings"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// Manifest media types stowhouse stores. Docker's schema 1 manifests
// (signed, deprecated since 2017) and the withdrawn OCI artifact manifest
// are refused.
const (
	MediaTypeImageManifest      = "application/vnd.oci.image.manifest.v1+json"
	MediaTypeImageIndex         = "application/vnd.oci.image.index.v1+json"
	MediaTypeDockerManifest     = "application/vnd.docker.distribution.manifest.v2+json"
	MediaTypeDockerManifestList = "application/vnd.docker.distribution.manifest.list.v2+json"
)

// MaxManifestBytes bounds a manifest: the spec asks registries to accept
// at least 4 MiB, and nothing real comes near it.
const MaxManifestBytes = 4 << 20

// Descriptor is a parsed content descriptor.
type Descriptor struct {
	MediaType    string
	Digest       blob.Digest
	Size         int64
	ArtifactType string
}

// Manifest is a parsed image manifest or index: what stowhouse needs to
// index it.
type Manifest struct {
	// MediaType is one of the four media types above.
	MediaType string
	// ArtifactType is the artifact type the referrers API reports: the
	// manifest's artifactType, or for an image manifest without one its
	// config's media type.
	ArtifactType string
	// Subject is the digest of the manifest's subject, or zero.
	Subject blob.Digest
	// Config and Layers are an image manifest's blobs; Config is nil for
	// an index.
	Config *Descriptor
	Layers []Descriptor
	// Manifests are an index's children.
	Manifests []Descriptor
	// Annotations are the manifest's own annotations, which the referrers
	// API reports; nil for none.
	Annotations map[string]string
}

// IsIndex reports whether m is an index (OCI or Docker).
func (m Manifest) IsIndex() bool {
	return m.MediaType == MediaTypeImageIndex || m.MediaType == MediaTypeDockerManifestList
}

// Refs returns what m references, each once: its config and layers as
// blobs (an image may repeat a layer), an index's children as manifests.
func (m Manifest) Refs() []meta.OCIRef {
	var out []meta.OCIRef
	seen := map[meta.OCIRef]bool{}
	add := func(kind string, d blob.Digest) {
		r := meta.OCIRef{Kind: kind, Digest: d}
		if !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	if m.Config != nil {
		add(meta.OCIRefBlob, m.Config.Digest)
	}
	for _, l := range m.Layers {
		add(meta.OCIRefBlob, l.Digest)
	}
	for _, c := range m.Manifests {
		add(meta.OCIRefManifest, c.Digest)
	}
	return out
}

// rawDescriptor and rawManifest are the JSON shapes. Fields stowhouse does
// not index (a descriptor's annotations, platform, urls, data) are ignored.
type rawDescriptor struct {
	MediaType    string `json:"mediaType"`
	Digest       string `json:"digest"`
	Size         *int64 `json:"size"`
	ArtifactType string `json:"artifactType"`
}

type rawManifest struct {
	SchemaVersion *int              `json:"schemaVersion"`
	MediaType     string            `json:"mediaType"`
	ArtifactType  string            `json:"artifactType"`
	Config        *rawDescriptor    `json:"config"`
	Layers        []rawDescriptor   `json:"layers"`
	Manifests     []rawDescriptor   `json:"manifests"`
	Subject       *rawDescriptor    `json:"subject"`
	Annotations   map[string]string `json:"annotations"`
}

// memberNames are the member names of a JSON object that a client may read,
// each with the members of the object (or of the objects of the array) it
// holds, nil when those are not checked.
type memberNames map[string]memberNames

// manifestMembers are the members of a manifest or an index, of the
// descriptors in it and of their platforms, as the OCI image spec and
// Docker's schema 2 name them. Annotations are a map, whose keys no
// decoder folds.
var manifestMembers = func() memberNames {
	platform := memberNames{"architecture": nil, "os": nil, "os.version": nil, "os.features": nil, "variant": nil, "features": nil}
	descriptor := memberNames{"mediaType": nil, "digest": nil, "size": nil, "urls": nil, "annotations": nil, "data": nil,
		"platform": platform, "artifactType": nil}
	return memberNames{"schemaVersion": nil, "mediaType": nil, "artifactType": nil, "annotations": nil,
		"config": descriptor, "layers": descriptor, "manifests": descriptor, "subject": descriptor}
}()

// checkSpelling reads one JSON value from dec and refuses an object member
// that is a known one in another spelling ("Layers", "layer\u017f").
// encoding/json v1, which most container clients decode with, takes such a
// member for the known one, the last in the object winning, where this
// package would ignore it as unknown. It folds names as strings.EqualFold
// does, after unescaping them. Members that are no spelling of a known one
// are ignored, as the spec asks.
func checkSpelling(dec *jsontext.Decoder, known memberNames) error {
	switch dec.PeekKind() {
	case '[':
		if _, err := dec.ReadToken(); err != nil {
			return err
		}
		for dec.PeekKind() != ']' {
			if err := checkSpelling(dec, known); err != nil {
				return err
			}
		}
	case '{':
		if _, err := dec.ReadToken(); err != nil {
			return err
		}
		for dec.PeekKind() != '}' {
			tok, err := dec.ReadToken()
			if err != nil {
				return err
			}
			name := tok.String()
			inner, ok := known[name]
			if !ok {
				for k := range known {
					if strings.EqualFold(k, name) {
						return invalidManifest("member " + quote(name) + " must be spelled " + quote(k) + ": clients that ignore case read it as that member")
					}
				}
			}
			if inner == nil {
				err = dec.SkipValue()
			} else {
				err = checkSpelling(dec, inner)
			}
			if err != nil {
				return err
			}
		}
	default:
		return dec.SkipValue()
	}
	_, err := dec.ReadToken()
	return err
}

// ParseManifest parses body, a manifest sent or stored with Content-Type
// contentType ("" when unknown). The media type is contentType's, or the
// body's mediaType member when contentType is empty; when both are given
// they must agree. The JSON is decoded strictly: a duplicated member is
// refused, and so is a member that differs from a known one only in case
// (checkSpelling). So stowhouse never indexes a different manifest than a
// client reads from the same bytes, whether the client matches member
// names exactly or, as encoding/json v1 does, without regard to case.
// Other unknown members are ignored.
//
// Every error is an *Error: SIZE_INVALID (413) over MaxManifestBytes,
// otherwise MANIFEST_INVALID (400), or UNSUPPORTED (400) for a descriptor
// whose digest is not SHA-256.
func ParseManifest(contentType string, body []byte) (Manifest, error) {
	if len(body) > MaxManifestBytes {
		return Manifest{}, errorf(http.StatusRequestEntityTooLarge, CodeSizeInvalid, "manifest larger than 4 MiB")
	}
	var raw rawManifest
	if err := json.Unmarshal(body, &raw); err != nil {
		return Manifest{}, invalidManifest("not a JSON manifest object")
	}
	if err := checkSpelling(jsontext.NewDecoder(bytes.NewReader(body)), manifestMembers); err != nil {
		var e *Error
		if !errors.As(err, &e) {
			e = invalidManifest("not a JSON manifest object")
		}
		return Manifest{}, e
	}
	mt := raw.MediaType
	if contentType != "" {
		ct, _, err := mime.ParseMediaType(contentType)
		switch {
		case err != nil:
			return Manifest{}, invalidManifest("Content-Type " + quote(contentType) + " is not a media type")
		case mt != "" && mt != ct:
			return Manifest{}, invalidManifest("Content-Type " + quote(ct) + " does not match the manifest's mediaType " + quote(mt))
		}
		mt = ct
	}
	m := Manifest{MediaType: mt, ArtifactType: raw.ArtifactType}
	if len(raw.Annotations) > 0 {
		m.Annotations = raw.Annotations
	}
	switch {
	case raw.SchemaVersion == nil || *raw.SchemaVersion != 2:
		return Manifest{}, invalidManifest("schemaVersion must be 2")
	case mt == "":
		return Manifest{}, invalidManifest("no media type: send a Content-Type or a mediaType member")
	case mt != MediaTypeImageManifest && mt != MediaTypeImageIndex && mt != MediaTypeDockerManifest && mt != MediaTypeDockerManifestList:
		return Manifest{}, invalidManifest("unsupported manifest media type " + quote(mt))
	}
	var err error
	if m.IsIndex() {
		if raw.Config != nil || raw.Layers != nil {
			return Manifest{}, invalidManifest("an index has no config or layers")
		}
		if raw.Manifests == nil {
			return Manifest{}, invalidManifest("an index needs a manifests member")
		}
		if m.Manifests, err = descriptors("manifests", raw.Manifests); err != nil {
			return Manifest{}, err
		}
	} else {
		if raw.Manifests != nil {
			return Manifest{}, invalidManifest("an image manifest has no manifests member")
		}
		if raw.Config == nil {
			return Manifest{}, invalidManifest("an image manifest needs a config")
		}
		cfg, err := descriptor("config", *raw.Config)
		if err != nil {
			return Manifest{}, err
		}
		m.Config = &cfg
		if m.Layers, err = descriptors("layers", raw.Layers); err != nil {
			return Manifest{}, err
		}
		if m.ArtifactType == "" {
			m.ArtifactType = cfg.MediaType
		}
	}
	if raw.Subject != nil {
		s, err := descriptor("subject", *raw.Subject)
		if err != nil {
			return Manifest{}, err
		}
		m.Subject = s.Digest
	}
	return m, nil
}

func descriptors(field string, raw []rawDescriptor) ([]Descriptor, error) {
	out := make([]Descriptor, 0, len(raw))
	for _, r := range raw {
		d, err := descriptor(field, r)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, nil
}

func descriptor(field string, r rawDescriptor) (Descriptor, error) {
	switch {
	case r.MediaType == "":
		return Descriptor{}, invalidManifest("a descriptor in " + field + " has no mediaType")
	case r.Size == nil || *r.Size < 0:
		return Descriptor{}, invalidManifest("a descriptor in " + field + " has no valid size")
	}
	d, err := ParseDigest(r.Digest)
	var e *Error
	if errors.As(err, &e) && e.Code == CodeDigestInvalid {
		return Descriptor{}, invalidManifest("a descriptor in " + field + " has an invalid digest " + quote(r.Digest))
	}
	if err != nil {
		return Descriptor{}, err
	}
	return Descriptor{MediaType: r.MediaType, Digest: d, Size: *r.Size, ArtifactType: r.ArtifactType}, nil
}

func invalidManifest(msg string) *Error {
	return errorf(http.StatusBadRequest, CodeManifestInvalid, msg)
}
