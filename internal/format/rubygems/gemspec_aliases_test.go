package rubygems

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
)

// A small gemspec can name one large value many times over.
func TestParseGemspecBoundsAliases(t *testing.T) {
	head := "--- !ruby/object:Gem::Specification\nname: big\nversion: !ruby/object:Gem::Version\n  version: 1.0.0\nplatform: ruby\n"
	text := strings.Repeat("a", 1<<20)
	var keys, reqs strings.Builder
	for range 50_000 {
		keys.WriteString("  k: v\n")
		reqs.WriteString("    - - '='\n      - '1'\n")
	}
	list := func(name, first, alias string, n int) string {
		return name + ":\n" + first + strings.Repeat("- *"+alias+"\n", n)
	}
	for name, spec := range map[string]string{
		"text":   list("authors", "- &a "+text+"\n", "a", 50_000),
		"binary": list("authors", "- &a !binary "+base64.StdEncoding.EncodeToString([]byte(text))+"\n", "a", 50_000),
		"mapping": list("dependencies", "- &d !ruby/object:Gem::Dependency\n"+keys.String()+
			"  name: x\n  requirement: !ruby/object:Gem::Requirement\n    requirements: []\n", "d", 50_000),
		"requirements": list("dependencies", "- &d !ruby/object:Gem::Dependency\n  name: x\n  requirement: !ruby/object:Gem::Requirement\n    requirements:\n"+
			reqs.String(), "d", 50_000),
	} {
		t.Run(name, func(t *testing.T) {
			started := time.Now()
			_, err := parseGemspec([]byte(head + spec))
			if !errors.Is(err, errGem) || !strings.Contains(err.Error(), "repeats") {
				t.Errorf("parseGemspec = %.300v; want it refused for what it repeats", err)
			}
			if d := time.Since(started); d > 30*time.Second {
				t.Errorf("it took %v", d)
			}
		})
	}
}
