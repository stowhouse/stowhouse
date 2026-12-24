package oci

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
)

func TestValidName(t *testing.T) {
	for _, s := range []string{"a", "library/nginx", "acme/team/app", "a.b/c_d/e__f/g-h", strings.Repeat("a", MaxNameLen)} {
		if !ValidName(s) {
			t.Errorf("ValidName(%q) = false", s)
		}
	}
	for _, s := range []string{"", "/a", "a/", "a//b", "A/b", "a/b:c", "a/.b", strings.Repeat("a", MaxNameLen+1)} {
		if ValidName(s) {
			t.Errorf("ValidName(%q) = true", s)
		}
	}
}

func TestValidTag(t *testing.T) {
	for _, s := range []string{"latest", "1.0", "v1.2.3-rc.1", "_x", "A", strings.Repeat("a", 128)} {
		if !ValidTag(s) {
			t.Errorf("ValidTag(%q) = false", s)
		}
	}
	for _, s := range []string{"", ".x", "-x", "a/b", "a:b", "a b", strings.Repeat("a", 129), "é"} {
		if ValidTag(s) {
			t.Errorf("ValidTag(%q) = true", s)
		}
	}
}

func TestParseDigest(t *testing.T) {
	d := blob.Sum([]byte("x"))
	if got, err := ParseDigest(d.String()); err != nil || got != d {
		t.Errorf("ParseDigest(%s) = %s, %v", d, got, err)
	}
	for in, code := range map[string]string{
		"":                                   CodeDigestInvalid,
		"sha256":                             CodeDigestInvalid,
		"sha256:":                            CodeDigestInvalid,
		":abc":                               CodeDigestInvalid,
		"sha256:" + strings.ToUpper(d.Hex()): CodeDigestInvalid,
		"sha256:abc":                         CodeDigestInvalid,
		"sha256:" + strings.Repeat("0", 64):  CodeDigestInvalid,
		"SHA256:" + d.Hex():                  CodeDigestInvalid,
		"sha256+:" + d.Hex():                 CodeDigestInvalid,
		"sha+256:" + d.Hex():                 CodeUnsupported,
		"sha512:" + strings.Repeat("a", 128): CodeUnsupported,
		"blake3:abc=_-":                      CodeUnsupported,
		"sha256:a/b":                         CodeDigestInvalid,
		"sha256:" + d.Hex() + "!":            CodeDigestInvalid,
	} {
		_, err := ParseDigest(in)
		var e *Error
		if !errors.As(err, &e) || e.Code != code || e.Status != http.StatusBadRequest {
			t.Errorf("ParseDigest(%q) = %v, want %s", in, err, code)
		}
	}
}

func TestParseReference(t *testing.T) {
	d := blob.Sum([]byte("x"))
	if r, err := ParseReference("latest"); err != nil || r.Tag != "latest" || !r.Digest.IsZero() {
		t.Errorf("tag = %+v, %v", r, err)
	}
	if r, err := ParseReference(d.String()); err != nil || r.Tag != "" || r.Digest != d {
		t.Errorf("digest = %+v, %v", r, err)
	}
	var e *Error
	if _, err := ParseReference("bad tag"); !errors.As(err, &e) || e.Code != CodeManifestUnknown || e.Status != http.StatusNotFound {
		t.Errorf("bad tag = %v", err)
	}
	if _, err := ParseReference("sha256:x"); !errors.As(err, &e) || e.Code != CodeDigestInvalid {
		t.Errorf("bad digest = %v", err)
	}
	if _, err := ParseReference("sha512:" + strings.Repeat("a", 128)); !errors.As(err, &e) || e.Code != CodeManifestUnknown || e.Status != http.StatusNotFound {
		t.Errorf("sha512 digest = %v", err)
	}
}

func TestQuote(t *testing.T) {
	if got := quote("a\xffb"); got != `"a?b"` {
		t.Errorf("quote = %s", got)
	}
	if got := quote(strings.Repeat("x", 300)); len(got) != 205 || !strings.HasSuffix(got, `..."`) {
		t.Errorf("long quote = %s", got)
	}
}
