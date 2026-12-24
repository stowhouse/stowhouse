package config

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"go.yaml.in/yaml/v3"
)

// FuzzParse checks that Parse never panics, that whatever it accepts passes
// Validate, and that an accepted configuration survives a marshal and
// re-parse unchanged, so defaults are idempotent and every value Parse
// produces is one it accepts.
func FuzzParse(f *testing.F) {
	example, err := os.ReadFile(filepath.Join("..", "..", "examples", "stowhouse.yaml"))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(example)
	f.Add([]byte(minimal))
	f.Add([]byte(hostedBase))
	f.Add([]byte(retentionBase))
	f.Add([]byte(minimal + "osv: {enabled: false}\n"))
	f.Add([]byte(minimal + "    upstream: {<<: &u {timeout: 1d2h}, url: 'http://x'}\n"))
	f.Add([]byte("version: 1\nfile_definitions_enabled: true\nstorage: {blob: {type: s3, s3: {region: r, bucket: bkt}}}\n"))
	f.Add([]byte("a: &a [*a]\n"))
	f.Add([]byte(""))

	f.Fuzz(func(t *testing.T, data []byte) {
		cfg, err := Parse(bytes.NewReader(data))
		if err != nil {
			return
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Parse accepted a config Validate rejects: %v", err)
		}
		out, err := yaml.Marshal(cfg)
		if err != nil {
			t.Fatalf("Marshal: %v", err)
		}
		again, err := Parse(bytes.NewReader(out))
		if err != nil {
			t.Fatalf("re-Parse of marshalled config: %v\n%s", err, out)
		}
		out2, err := yaml.Marshal(again)
		if err != nil {
			t.Fatalf("Marshal: %v", err)
		}
		if !bytes.Equal(out, out2) {
			t.Fatalf("round trip changed the config:\n%s\n---\n%s", out, out2)
		}
	})
}

// FuzzParseRuleJSON checks that ParseRuleJSON, the parser of runtime rules
// from the admin API, never panics, and that a rule it accepts, parameter
// block included, survives MarshalRuleJSON and a re-parse unchanged.
func FuzzParseRuleJSON(f *testing.F) {
	withTestRuleTypes(f)
	f.Add([]byte(`{"name": "week", "type": "min-age", "min_age": "7d"}`))
	f.Add([]byte(`{"name": "a", "type": "osv-malicious", "on_error": "fail-open", "dry_run": true}`))
	f.Add([]byte(`{"name": "b", "type": "test-block", "test_block": {"allow": ["MIT"], "limit": 2, "items": [{"name": "x"}], "tags": {"k": "v"}}}`))
	f.Add([]byte(`{"name": "c", "test_block": {}, "test_other": {"on": true}}`))
	f.Add([]byte(`{"name": "d", "test_block": {"inner": {"name": "y"}}, "test_block": {}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := ParseRuleJSON(data)
		if err != nil {
			return
		}
		b, err := MarshalRuleJSON(r)
		if err != nil {
			t.Fatalf("MarshalRuleJSON of a parsed rule: %v", err)
		}
		back, err := ParseRuleJSON(b)
		if err != nil {
			t.Fatalf("re-parse of %s: %v", b, err)
		}
		if !reflect.DeepEqual(normalizeRule(back), normalizeRule(r)) {
			t.Fatalf("round trip changed the rule:\n%+v\n%+v\n%s", r, back, b)
		}
	})
}

// normalizeRule maps the empty collections of a test parameter block to
// nil, which its omitempty encoding does not tell apart.
func normalizeRule(r Rule) Rule {
	if p, ok := r.Params.(*testParams); ok {
		c := *p
		if len(c.Allow) == 0 {
			c.Allow = nil
		}
		if len(c.Items) == 0 {
			c.Items = nil
		}
		if len(c.Tags) == 0 {
			c.Tags = nil
		}
		r.Params = &c
	}
	return r
}
