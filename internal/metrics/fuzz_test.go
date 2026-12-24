package metrics

import (
	"bytes"
	"strings"
	"testing"
)

// FuzzLabelEscaping checks that any label value and help text survive the
// exposition: the output parses strictly and the value reads back as
// written (invalid UTF-8 replaced by U+FFFD), and so does the help text.
func FuzzLabelEscaping(f *testing.F) {
	for _, s := range []string{"", "plain", `a\b`, `q"q`, "n\nl", `\n`, `\\"`, "\xff", "}", `",x="y`, "é"} {
		f.Add(s, s)
	}
	f.Fuzz(func(t *testing.T, value, help string) {
		r := NewRegistry()
		r.NewCounterVec("fuzz_total", help, "v", "w").With(value, "fixed").Inc()
		var b bytes.Buffer
		r.WriteTo(&b)
		e, err := parseExposition(b.String())
		if err != nil {
			t.Fatalf("output does not parse: %v\n%q", err, b.String())
		}
		want := strings.ToValidUTF8(value, "\uFFFD")
		if v, ok := e.value("fuzz_total", map[string]string{"v": want, "w": "fixed"}); !ok || v != 1 {
			t.Fatalf("value %q did not round-trip as %q:\n%s", value, want, b.String())
		}
		if got := e.families["fuzz_total"].help; got != strings.ToValidUTF8(help, "\uFFFD") {
			t.Fatalf("help %q read back as %q", help, got)
		}
	})
}
