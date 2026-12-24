package auth

import (
	"encoding/base64"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/oidc"
)

func basic(s string) string { return "Basic " + base64.StdEncoding.EncodeToString([]byte(s)) }

func TestExtract(t *testing.T) {
	const tok = "stw_AbC-d_e"
	tests := []struct {
		name    string
		headers []string // Authorization values; nil means none
		want    string
		err     error
	}{
		{name: "none", err: ErrNoCredentials},
		{name: "empty", headers: []string{""}, err: ErrNoCredentials},
		{name: "blank", headers: []string{"   "}, err: ErrNoCredentials},
		{name: "bearer (npm _authToken)", headers: []string{"Bearer " + tok}, want: tok},
		{name: "bearer lowercase", headers: []string{"bearer " + tok}, want: tok},
		{name: "bearer uppercase", headers: []string{"BEARER " + tok}, want: tok},
		{name: "bearer extra spaces", headers: []string{"Bearer   " + tok + "  "}, want: tok},
		{name: "bearer empty", headers: []string{"Bearer "}, want: "", err: ErrMalformed},
		{name: "bearer token with space", headers: []string{"Bearer a b"}, err: ErrMalformed},
		{name: "basic user:token (pip, uv, go)", headers: []string{basic("user:" + tok)}, want: tok},
		{name: "basic scheme case", headers: []string{"bAsIc " + base64.StdEncoding.EncodeToString([]byte("u:"+tok))}, want: tok},
		{name: "basic empty user", headers: []string{basic(":" + tok)}, want: tok},
		{name: "basic token as user", headers: []string{basic(tok + ":")}, want: tok},
		{name: "basic password with colon", headers: []string{basic("u:a:b")}, want: "a:b"},
		{name: "basic unpadded", headers: []string{"Basic " + base64.RawStdEncoding.EncodeToString([]byte("u:"+tok))}, want: tok},
		{name: "basic no colon", headers: []string{basic(tok)}, err: ErrMalformed},
		{name: "basic both empty (containers/image with no credentials)", headers: []string{basic(":")}, err: ErrNoCredentials},
		{name: "basic bad base64", headers: []string{"Basic !!!not-base64"}, err: ErrMalformed},
		{name: "basic url alphabet", headers: []string{"Basic " + base64.URLEncoding.EncodeToString([]byte("u:\xfb\xff"))}, err: ErrMalformed},
		{name: "basic control char in token", headers: []string{basic("u:a\x01b")}, err: ErrMalformed},
		{name: "basic empty", headers: []string{"Basic "}, err: ErrMalformed},
		{name: "raw token (cargo)", headers: []string{tok}, want: tok},
		{name: "raw token trimmed", headers: []string{" " + tok + " "}, want: tok},
		{name: "unknown scheme", headers: []string{"Token " + tok}, err: ErrMalformed},
		{name: "digest scheme", headers: []string{`Digest username="u"`}, err: ErrMalformed},
		{name: "two headers", headers: []string{"Bearer " + tok, "Bearer " + tok}, err: ErrMalformed},
		{name: "non-ascii raw", headers: []string{"stw_é"}, err: ErrMalformed},
		{name: "token too long", headers: []string{"Bearer " + strings.Repeat("a", MaxTokenLength+1)}, err: ErrMalformed},
		{name: "token at limit", headers: []string{"Bearer " + strings.Repeat("a", MaxTokenLength)}, want: strings.Repeat("a", MaxTokenLength)},
		{name: "header too long", headers: []string{"Bearer " + strings.Repeat("a", maxHeaderLength)}, err: ErrMalformed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := http.Header{}
			for _, v := range tt.headers {
				h.Add("Authorization", v)
			}
			got, err := Extract(h)
			if !errors.Is(err, tt.err) || (tt.err == nil && err != nil) {
				t.Fatalf("Extract err = %v, want %v", err, tt.err)
			}
			if got != tt.want {
				t.Errorf("Extract = %q, want %q", got, tt.want)
			}
		})
	}
}

// FuzzExtract checks Extract never panics, always classifies a header, and
// only ever returns a token that ValidToken accepts or that is shaped
// like a workload JWT.
func FuzzExtract(f *testing.F) {
	for _, s := range []string{
		"Bearer stw_x", basic("u:stw_x"), basic("stw_x:"), "stw_x", "Basic", "Basic =", "bearer  ", "", "Basic " + strings.Repeat("A", 100), "Bearer eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0." + strings.Repeat("c", 2000),
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, v string) {
		tok, err := Extract(http.Header{"Authorization": {v}})
		switch {
		case err == nil:
			if !ValidToken(tok) && !oidc.LooksLikeJWT(tok) {
				t.Fatalf("Extract(%q) returned invalid token %q", v, tok)
			}
		case errors.Is(err, ErrNoCredentials), errors.Is(err, ErrMalformed):
			if tok != "" {
				t.Fatalf("Extract(%q) returned a token with error %v", v, err)
			}
		default:
			t.Fatalf("Extract(%q) unexpected error %v", v, err)
		}
	})
}

func TestNewToken(t *testing.T) {
	re := regexp.MustCompile(`^` + TokenPattern + `$`)
	seen := map[string]bool{}
	for range 100 {
		tok, err := NewToken()
		if err != nil {
			t.Fatal(err)
		}
		if !re.MatchString(tok) || !ValidToken(tok) || !strings.HasPrefix(tok, TokenPrefix) {
			t.Fatalf("token %q does not match %s", tok, TokenPattern)
		}
		if seen[tok] {
			t.Fatalf("duplicate token %q", tok)
		}
		seen[tok] = true
	}
}

func TestHash(t *testing.T) {
	// printf %s stw_test | shasum -a 256
	const want = "20074d791628491f53e27978449c716bbd438add8f62f80fdcac5847e4c9f9b2"
	if got := Hash("stw_test"); got != want {
		t.Fatalf("Hash = %q, want %q", got, want)
	}
}

func TestValidToken(t *testing.T) {
	for _, tt := range []struct {
		in   string
		want bool
	}{
		{"stw_abc", true}, {"x", true}, {"a:b", true}, {"", false}, {"a b", false}, {"a\tb", false},
		{"a\x7f", false}, {"é", false}, {strings.Repeat("a", MaxTokenLength), true}, {strings.Repeat("a", MaxTokenLength+1), false},
	} {
		if got := ValidToken(tt.in); got != tt.want {
			t.Errorf("ValidToken(%q) = %t, want %t", tt.in, got, tt.want)
		}
	}
}
