package wasmpolicy

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestParseOutput(t *testing.T) {
	t.Parallel()
	until := time.Date(2026, 12, 1, 0, 0, 0, 500, time.UTC)
	for in, want := range map[string]Output{
		`{"verdict":"allow"}`:                     {Verdict: "allow"},
		` {"verdict":"hold","reason":""} ` + "\n": {Verdict: "hold"},
		`{"verdict":"deny","reason":"refusé: name","valid_until":"2026-12-01T00:00:00.0000005Z"}`: {
			Verdict: "deny", Reason: "refusé: name", ValidUntil: until,
		},
		`{"verdict":"deny","reason":null,"valid_until":null}`: {Verdict: "deny"},
		`{"verdict":"allow","reason":"` + strings.Repeat("r", MaxReasonBytes) + `"}`: {
			Verdict: "allow", Reason: strings.Repeat("r", MaxReasonBytes),
		},
	} {
		got, err := ParseOutput([]byte(in))
		if err != nil || got.Verdict != want.Verdict || got.Reason != want.Reason || !got.ValidUntil.Equal(want.ValidUntil) {
			t.Errorf("ParseOutput(%.60q) = %+v, %v; want %+v", in, got, err, want)
		}
	}
}

func TestParseOutputRejects(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		strings.Repeat(" ", MaxOutputBytes+1):    "65537 bytes, over the limit of 65536",
		"{\"verdict\":\"allow\xff\"}":            "not valid UTF-8",
		``:                                       "EOF",
		`not json`:                               "invalid character",
		`[]`:                                     "cannot unmarshal array",
		`{"verdict":"allow","extra":1}`:          `unknown field "extra"`,
		`{"verdict":"allow"} {}`:                 "data after the JSON object",
		`{"verdict":"allow"}x`:                   "data after the JSON object",
		`{}`:                                     "no verdict",
		`{"verdict":null}`:                       "no verdict",
		`{"verdict":"Allow"}`:                    `verdict "Allow" is not allow, deny or hold`,
		`{"verdict":1}`:                          "cannot unmarshal number",
		`{"verdict":"deny","reason":"a\nb"}`:     "control or format character U+000A",
		`{"verdict":"deny","reason":"a\u007fb"}`: "control or format character U+007F",
		`{"verdict":"deny","reason":"a\u0085b"}`: "control or format character U+0085",
		`{"verdict":"deny","reason":7}`:          "cannot unmarshal number",
		// Format characters: a bidi override, a zero-width space, a byte
		// order mark (built from code points to keep them out of the source).
		reasonWith(0x202e):                        "control or format character U+202E",
		reasonWith(0x200b):                        "control or format character U+200B",
		reasonWith(0xfeff):                        "control or format character U+FEFF",
		`{"verdict":"deny","valid_until":"soon"}`: "valid_until: parsing time",
		`{"verdict":"deny","valid_until":1}`:      "cannot unmarshal number",
		`{"verdict":"allow","reason":"` + strings.Repeat("r", MaxReasonBytes+1) + `"}`: "reason of 1025 bytes, over the limit of 1024",
	} {
		_, err := ParseOutput([]byte(in))
		if !errors.Is(err, ErrMalformedOutput) || !strings.Contains(err.Error(), want) {
			t.Errorf("ParseOutput(%.60q) = %v, want an ErrMalformedOutput containing %q", in, err, want)
		}
	}
}

// reasonWith is an output whose reason holds the code point c.
func reasonWith(c rune) string {
	return `{"verdict":"deny","reason":"a` + string(c) + `b"}`
}

func TestOneLine(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		in   string
		n    int
		want string
	}{
		{"", 10, ""},
		{"  panic: x\n\n\tgoroutine 1\n", 100, "panic: x goroutine 1"},
		{"abcdef", 3, "abc..."},
		{"aé", 2, "a..."}, // é is two bytes; the cut does not split it
		{"a\xffb", 10, "a?b"},
	} {
		if got := oneLine(tc.in, tc.n); got != tc.want {
			t.Errorf("oneLine(%q, %d) = %q, want %q", tc.in, tc.n, got, tc.want)
		}
	}
}
