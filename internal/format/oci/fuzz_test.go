package oci

import (
	stdjson "encoding/json"
	"encoding/json/v2"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
)

var fuzzTime = time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC)

// FuzzParseRoute checks that a route parses to a valid name and a known
// kind, or fails with an *Error, and never yields a reference with '/'.
func FuzzParseRoute(f *testing.F) {
	for _, s := range []string{
		"library/nginx/manifests/latest", "a/blobs/sha256:abc", "a/tags/list", "a/blobs/uploads/", "a/blobs/uploads/x",
		"a/referrers/sha256:x", "a/manifests/manifests/x", "a%2Fb/manifests/x", "A/manifests/x", "", "/", "a//b",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		rt, err := ParseRoute(s)
		if err != nil {
			if _, ok := errors.AsType[*Error](err); !ok {
				t.Fatalf("ParseRoute(%q) error %v is not an *Error", s, err)
			}
			return
		}
		if !ValidName(rt.Name) || rt.Kind < KindManifest || rt.Kind > KindReferrers || strings.Contains(rt.Reference, "/") {
			t.Fatalf("ParseRoute(%q) = %+v", s, rt)
		}
	})
}

// FuzzParseReference checks that a reference is a valid tag or a SHA-256
// digest that round-trips, or fails with an *Error.
func FuzzParseReference(f *testing.F) {
	for _, s := range []string{"latest", "v1.0", blob.Sum(nil).String(), "sha512:abc", "sha256:", ":", "-x", "a+b:c"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		r, err := ParseReference(s)
		if err != nil {
			if _, ok := errors.AsType[*Error](err); !ok {
				t.Fatalf("ParseReference(%q) error %v is not an *Error", s, err)
			}
			return
		}
		switch {
		case r.Tag != "" && (!ValidTag(r.Tag) || r.Tag != s || !r.Digest.IsZero()):
			t.Fatalf("ParseReference(%q) = %+v", s, r)
		case r.Tag == "" && r.Digest.String() != s:
			t.Fatalf("ParseReference(%q) = digest %s, not the input back", s, r.Digest)
		}
	})
}

// FuzzParseManifest checks that a manifest parses to one stowhouse can
// index (a known media type, non-zero distinct references the store
// accepts) and that encoding/json v1, which most container clients decode
// with, reads as the same manifest, or fails with an *Error.
func FuzzParseManifest(f *testing.F) {
	d := blob.Sum([]byte("x")).String()
	for _, s := range []string{
		`{"schemaVersion":2,"mediaType":"` + MediaTypeImageManifest + `","config":{"mediaType":"c","digest":"` + d + `","size":1},"layers":[]}`,
		`{"schemaVersion":2,"mediaType":"` + MediaTypeImageIndex + `","manifests":[{"mediaType":"m","digest":"` + d + `","size":1}]}`,
		`{"schemaVersion":2,"config":{"mediaType":"c","digest":"sha512:aa","size":1}}`,
		`{"schemaVersion":2,"schemaVersion":2}`,
		`{"schemaVersion":2,"config":{"mediaType":"c","digest":"` + d + `","size":1,"Size":2},"Layers":[],"layer\u017f":[]}`,
		`{"schemaVersion":2,"config":{"mediaType":"c","digest":"` + d + `","size":1},"annotations":{"A":"b"},"x":{"Config":1}}`,
		`{}`, `null`, `[]`, ``,
	} {
		f.Add("", s)
		f.Add(MediaTypeImageManifest, s)
	}
	f.Fuzz(func(t *testing.T, contentType, body string) {
		m, err := ParseManifest(contentType, []byte(body))
		if err != nil {
			if _, ok := errors.AsType[*Error](err); !ok {
				t.Fatalf("ParseManifest error %v is not an *Error", err)
			}
			return
		}
		var exact, folded rawManifest
		if err := json.Unmarshal([]byte(body), &exact); err != nil {
			t.Fatal(err)
		}
		if err := stdjson.Unmarshal([]byte(body), &folded); err != nil {
			t.Fatalf("encoding/json v1 does not decode an accepted manifest: %v", err)
		}
		if !reflect.DeepEqual(exact, folded) {
			t.Fatalf("encoding/json v1 reads %+v, stowhouse %+v", folded, exact)
		}
		switch m.MediaType {
		case MediaTypeImageManifest, MediaTypeDockerManifest:
			if m.Config == nil || m.Manifests != nil {
				t.Fatalf("image manifest %+v", m)
			}
		case MediaTypeImageIndex, MediaTypeDockerManifestList:
			if m.Config != nil || m.Layers != nil {
				t.Fatalf("index %+v", m)
			}
		default:
			t.Fatalf("media type %q", m.MediaType)
		}
		p := meta.OCIManifestPut{Manifest: meta.OCIManifest{Repo: "r", Name: "n", Digest: blob.Sum([]byte(body)), MediaType: m.MediaType,
			ArtifactType: m.ArtifactType, Subject: m.Subject}, Refs: m.Refs(), Actor: "a", Time: fuzzTime}
		if _, err := p.Normalize(); err != nil {
			t.Fatalf("store refuses a parsed manifest: %v", err)
		}
	})
}

// FuzzParseContentRange checks that a chunk's Content-Range parses to
// non-negative inclusive offsets in order, with a length that does not
// overflow, whose canonical form parses back to the same, or not at all.
func FuzzParseContentRange(f *testing.F) {
	for _, s := range []string{"0-9", "bytes 5-9/10", "bytes 5-9/*", "9-5", "-1-2", "0-99999999999999999999", "", "bytes 1-2/", "0-9223372036854775807"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		start, end, ok := parseContentRange(s)
		if !ok {
			return
		}
		if start < 0 || end < start || end-start+1 <= 0 {
			t.Fatalf("parseContentRange(%q) = %d, %d", s, start, end)
		}
		canon := strconv.FormatInt(start, 10) + "-" + strconv.FormatInt(end, 10)
		if s2, e2, ok := parseContentRange(canon); !ok || s2 != start || e2 != end {
			t.Fatalf("parseContentRange(%q) = %d, %d, %v after %q", canon, s2, e2, ok, s)
		}
	})
}
