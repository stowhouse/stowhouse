package config

import (
	"encoding/json"
	"math"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

const wasmHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestWASMRuleParse(t *testing.T) {
	cfg := mustParse(t, minimal+`
policy:
  rules:
    - name: plugin
      type: wasm
      on_error: fail-open
      wasm:
        module: /plugins/deny.wasm
        sha256: `+wasmHash+`
        config:
          deny: ["internal-*"]
          nested: {n: 1, ok: true}
        timeout: 20ms
        max_memory_pages: 256
        max_instances: 3
        stage_invariant: true
        inputs: [scan]
`)
	r, _ := cfg.Rule("plugin")
	p, ok := r.Params.(*WASMParams)
	if !ok {
		t.Fatalf("params = %#v", r.Params)
	}
	if p.Module != "/plugins/deny.wasm" || p.SHA256 != wasmHash || p.Timeout.Std() != 20*time.Millisecond || p.MaxMemoryPages != 256 || p.MaxInstances != 3 ||
		!p.StageInvariant || !p.WantsInput(WASMInputScan) {
		t.Errorf("params = %+v", p)
	}
	b, err := p.ConfigJSON()
	if want := `{"deny":["internal-*"],"nested":{"n":1,"ok":true}}`; err != nil || string(b) != want {
		t.Errorf("ConfigJSON = %s, %v; want %s", b, err, want)
	}

	// The parameters, the config included, are in the hashed parameter
	// JSON, so changing the plugin's config misses the decision cache.
	params, err := RuleParamsJSON(r)
	if err != nil || !strings.Contains(string(params), `"config":{"deny":["internal-*"]`) || !strings.Contains(string(params), wasmHash) ||
		!strings.Contains(string(params), `"stage_invariant":true`) || !strings.Contains(string(params), `"inputs":["scan"]`) {
		t.Errorf("RuleParamsJSON = %s, %v", params, err)
	}
	// A copy (what policy.New keeps) has the same parameters.
	c, err := CloneRule(r)
	if err != nil || !reflect.DeepEqual(c, r) {
		t.Errorf("CloneRule = %+v, %v", c, err)
	}
}

func TestWASMConfigJSON(t *testing.T) {
	if b, err := (&WASMParams{}).ConfigJSON(); b != nil || err != nil {
		t.Errorf("unset config = %s, %v", b, err)
	}
	if b, err := (&WASMParams{Config: "on"}).ConfigJSON(); string(b) != `"on"` || err != nil {
		t.Errorf("scalar config = %s, %v", b, err)
	}
	if _, err := (&WASMParams{Config: map[string]any{"x": math.NaN()}}).ConfigJSON(); err == nil {
		t.Error("NaN has no JSON form")
	}
}

func TestWASMRuleValidate(t *testing.T) {
	for name, tt := range map[string]struct {
		block string
		want  string
	}{
		"missing block":    {"", "policy.rules[0].wasm: required for type wasm (module and sha256)"},
		"missing module":   {"wasm: {sha256: " + wasmHash + "}", "policy.rules[0].wasm.module: required"},
		"relative module":  {"wasm: {module: p.wasm, sha256: " + wasmHash + "}", `policy.rules[0].wasm.module: must be an absolute path, got "p.wasm"`},
		"missing sha256":   {"wasm: {module: /p.wasm}", `policy.rules[0].wasm.sha256: must be the module's SHA-256 as 64 lowercase hex digits, got ""`},
		"uppercase sha256": {"wasm: {module: /p.wasm, sha256: " + strings.ToUpper(wasmHash) + "}", "policy.rules[0].wasm.sha256: must be"},
		"short sha256":     {"wasm: {module: /p.wasm, sha256: abc}", "policy.rules[0].wasm.sha256: must be"},
		"config without JSON": {"wasm: {module: /p.wasm, sha256: " + wasmHash + ", config: {x: .nan}}",
			"policy.rules[0].wasm.config: must have a JSON form"},
		"negative timeout": {"wasm: {module: /p.wasm, sha256: " + wasmHash + ", timeout: -1s}", "policy.rules[0].wasm.timeout: must not be negative"},
		"too many pages": {"wasm: {module: /p.wasm, sha256: " + wasmHash + ", max_memory_pages: 65537}",
			"policy.rules[0].wasm.max_memory_pages: must be at most 65536 (4 GiB), got 65537"},
		"negative instances": {"wasm: {module: /p.wasm, sha256: " + wasmHash + ", max_instances: -2}", "policy.rules[0].wasm.max_instances: must not be negative"},
		"negative pages":     {"wasm: {module: /p.wasm, sha256: " + wasmHash + ", max_memory_pages: -1}", "cannot unmarshal !!int `-1` into uint32"},
		"unknown field":      {"wasm: {module: /p.wasm, sha256: " + wasmHash + ", memory: 1}", "field memory not found in type config.WASMParams"},
		"unknown input": {"wasm: {module: /p.wasm, sha256: " + wasmHash + ", inputs: [scan, sbom]}",
			`policy.rules[0].wasm.inputs[1]: must be one of scan, got "sbom"`},
		"input twice": {"wasm: {module: /p.wasm, sha256: " + wasmHash + ", inputs: [scan, scan]}",
			`policy.rules[0].wasm.inputs[1]: "scan" is listed twice`},
		"block on another type": {"wasm: {module: /p.wasm, sha256: " + wasmHash + "}",
			"policy.rules[0].wasm: set only for type wasm"},
	} {
		t.Run(name, func(t *testing.T) {
			typ := RuleWASM
			if name == "block on another type" {
				typ = RuleOSVMalicious
			}
			rule := "    - name: a\n      type: " + typ + "\n"
			if tt.block != "" {
				rule += "      " + tt.block + "\n"
			}
			_, err := Parse(strings.NewReader(minimal + "\npolicy:\n  rules:\n" + rule))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want it to contain %q", err, tt.want)
			}
		})
	}
	// Defaults are left to the runtime: zero timeout and pages are valid.
	cfg, err := Parse(strings.NewReader(minimal + "\npolicy:\n  rules:\n    - name: a\n      type: wasm\n      wasm: {module: /p.wasm, sha256: " + wasmHash + "}\n"))
	if err != nil {
		t.Fatalf("minimal wasm rule: %v", err)
	}
	// The optional keys left unset stay out of the hashed parameters, so
	// rules written before they existed keep their rule set hash.
	r, _ := cfg.Rule("a")
	if params, err := RuleParamsJSON(r); err != nil || strings.Contains(string(params), "stage_invariant") || strings.Contains(string(params), "inputs") {
		t.Errorf("RuleParamsJSON = %s, %v", params, err)
	}
}

// TestWASMRuleFileOnly checks the runtime rules API refuses a wasm rule:
// it would let an admin make every node read a file of their choosing.
func TestWASMRuleFileOnly(t *testing.T) {
	cfg := mustParse(t, runtimeBase)
	_, err := cfg.MergeRuntimeRule(Rule{Name: "plugin", Type: RuleWASM, Params: &WASMParams{Module: "/p.wasm", SHA256: wasmHash}})
	if !slices.Equal(fieldPaths(err), []string{"type"}) || !strings.Contains(err.Error(), "only rules in the configuration file may load a WASM module") {
		t.Errorf("MergeRuntimeRule = %v", err)
	}
	if _, err := cfg.MergeRuntimeRule(Rule{Name: "x", Type: RuleOSVMalicious}); err != nil {
		t.Errorf("other types are still allowed at runtime: %v", err)
	}
	// The types a runtime rule is told it may have leave wasm out; the
	// file's still list it.
	if got := RuntimeRuleTypes(); slices.Contains(got, RuleWASM) || !slices.Contains(RuleTypes(), RuleWASM) {
		t.Errorf("RuntimeRuleTypes() = %v, RuleTypes() = %v", got, RuleTypes())
	}
	for _, typ := range []string{"", "vibes"} {
		_, err := cfg.MergeRuntimeRule(Rule{Name: "x", Type: typ})
		if err == nil || strings.Contains(err.Error(), RuleWASM) {
			t.Errorf("runtime rule of type %q: %v", typ, err)
		}
	}
	if _, err := Parse(strings.NewReader(minimal + "\npolicy:\n  rules:\n    - name: a\n      type: vibes\n")); err == nil || !strings.Contains(err.Error(), "wasm") {
		t.Errorf("file rule of an unknown type: %v", err)
	}
}

func TestWASMParamsJSONField(t *testing.T) {
	// The block's JSON form, as the rules API and the UI show a rule.
	r := Rule{Name: "p", Type: RuleWASM, OnError: FailClosed, Params: &WASMParams{Module: "/p.wasm", SHA256: wasmHash, Config: map[string]any{"a": 1}}}
	s, err := MarshalRuleParamsJSON(r)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil || m["module"] != "/p.wasm" || m["sha256"] != wasmHash {
		t.Errorf("MarshalRuleParamsJSON = %s, %v", s, err)
	}
}
