package wasmpolicy

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"
)

// FuzzParseOutput checks that ParseOutput, which reads what an untrusted
// plugin wrote to its memory, never panics, that what it accepts keeps
// its promises (a known verdict, a bounded reason of printable UTF-8), and
// that an accepted output encodes back to one that parses the same.
func FuzzParseOutput(f *testing.F) {
	for _, s := range []string{
		`{"verdict":"allow"}`,
		`{"verdict":"deny","reason":"name matches internal-*","valid_until":"2026-12-01T00:00:00Z"}`,
		`{"verdict":"hold","reason":null}`,
		`{"verdict":"allow"} trailing`,
		`{"verdict":"allow","x":1}`,
		`{"verdict":"deny","reason":"\u0000"}`,
		`{"verdict":"deny","reason":"a\u202eb"}`,
		`{"verdict":"deny","valid_until":"2026-13-01T00:00:00Z"}`,
		`[`,
		``,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		out, err := ParseOutput(b)
		if err != nil {
			return
		}
		if out.Verdict != "allow" && out.Verdict != "deny" && out.Verdict != "hold" {
			t.Fatalf("accepted verdict %q", out.Verdict)
		}
		if len(out.Reason) > MaxReasonBytes || !utf8.ValidString(out.Reason) ||
			strings.ContainsFunc(out.Reason, func(r rune) bool {
				return r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || unicode.Is(unicode.Cf, r)
			}) {
			t.Fatalf("accepted reason %q", out.Reason)
		}
		doc := map[string]string{"verdict": out.Verdict, "reason": out.Reason}
		if !out.ValidUntil.IsZero() {
			doc["valid_until"] = out.ValidUntil.Format(time.RFC3339Nano)
		}
		again, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		back, err := ParseOutput(again)
		if err != nil || back.Verdict != out.Verdict || back.Reason != out.Reason || !back.ValidUntil.Equal(out.ValidUntil) {
			t.Fatalf("round trip of %+v: %+v, %v", out, back, err)
		}
	})
}
