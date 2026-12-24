package oci

import (
	"errors"
	"testing"
)

func TestParseRoute(t *testing.T) {
	for in, want := range map[string]Route{
		"app/manifests/latest":                 {Name: "app", Kind: KindManifest, Reference: "latest"},
		"library/nginx/manifests/sha256:abc":   {Name: "library/nginx", Kind: KindManifest, Reference: "sha256:abc"},
		"library/nginx/manifests/sha256%3Aabc": {Name: "library/nginx", Kind: KindManifest, Reference: "sha256:abc"},
		"a/manifests/manifests/v1":             {Name: "a/manifests", Kind: KindManifest, Reference: "v1"},
		"a/blobs/blobs/sha256:x":               {Name: "a/blobs", Kind: KindBlob, Reference: "sha256:x"},
		"app/blobs/sha256:x":                   {Name: "app", Kind: KindBlob, Reference: "sha256:x"},
		"app/tags/list":                        {Name: "app", Kind: KindTags},
		"tags/tags/list":                       {Name: "tags", Kind: KindTags},
		"app/blobs/uploads/":                   {Name: "app", Kind: KindUploads},
		"app/blobs/uploads":                    {Name: "app", Kind: KindUploads},
		"app/blobs/uploads/0f3c":               {Name: "app", Kind: KindUploads, Reference: "0f3c"},
		"app/referrers/sha256:x":               {Name: "app", Kind: KindReferrers, Reference: "sha256:x"},
	} {
		got, err := ParseRoute(in)
		if err != nil || got != want {
			t.Errorf("ParseRoute(%q) = %+v, %v; want %+v", in, got, err, want)
		}
	}
	for in, code := range map[string]string{
		"":                         CodeNameUnknown,
		"app":                      CodeNameUnknown,
		"app/manifests/":           CodeNameUnknown,
		"app/blobs/":               CodeNameUnknown,
		"app/referrers/":           CodeNameUnknown,
		"manifests/latest":         CodeNameUnknown,
		"app/tags":                 CodeNameUnknown,
		"app/other/x":              CodeNameUnknown,
		"app%2Fx/manifests/latest": CodeNameUnknown,
		"app/manifests/a%2Fb":      CodeNameUnknown,
		"app/manifests/%zz":        CodeNameUnknown,
		"App/manifests/latest":     CodeNameInvalid,
		"a//b/manifests/latest":    CodeNameInvalid,
		"/manifests/latest":        CodeNameInvalid,
		"a/blobs/uploads/x/y":      CodeNameUnknown,
	} {
		_, err := ParseRoute(in)
		var e *Error
		if !errors.As(err, &e) || e.Code != code {
			t.Errorf("ParseRoute(%q) = %v, want %s", in, err, code)
		}
	}
}
