package config

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
)

// RuleWASM is the rule type of a WebAssembly policy plugin (ADR 0033).
const RuleWASM = "wasm"

// WASMMaxMemoryPages is the largest max_memory_pages: WebAssembly's 4 GiB.
const WASMMaxMemoryPages = 65536

// WASMInputScan is the wasm.inputs value that gives the plugin the
// version's scan results (ADR 0033, as amended).
const WASMInputScan = "scan"

// WASMInputs are the values wasm.inputs accepts.
var WASMInputs = []string{WASMInputScan}

// WASMParams is the wasm: block of a rule of type RuleWASM.
type WASMParams struct {
	// Module is the absolute path of the plugin's .wasm file on every
	// node. Required.
	Module string `yaml:"module"`
	// SHA256 is the module file's SHA-256 as 64 lowercase hex digits.
	// Required: a node refuses to load a module whose hash differs.
	SHA256 string `yaml:"sha256"`
	// Config is handed to the plugin as the input's config value: any
	// YAML value that has a JSON form (a mapping, a list, a scalar other
	// than .nan or .inf). Optional; null when unset.
	Config any `yaml:"config,omitempty"`
	// Timeout bounds one evaluation. Zero means the default, 50ms.
	Timeout Duration `yaml:"timeout,omitempty"`
	// MaxMemoryPages caps the plugin's memory, in 64 KiB pages. Zero
	// means the default, 512 (32 MiB). At most WASMMaxMemoryPages.
	MaxMemoryPages uint32 `yaml:"max_memory_pages,omitempty"`
	// MaxInstances caps the plugin instances this rule runs at once for
	// one repository; further evaluations wait, within the timeout. Zero
	// means the default, the number of CPUs Go uses (GOMAXPROCS).
	MaxInstances int `yaml:"max_instances,omitempty"`
	// StageInvariant declares that the rule answers the same at the
	// metadata and artifact stages, so that a listing's cached decision
	// still serves the download. The host then judges the artifact stage
	// as the metadata stage. Default false.
	StageInvariant bool `yaml:"stage_invariant,omitempty"`
	// Inputs are the optional inputs the plugin is given, each one of
	// WASMInputs, at most once. Empty means none.
	Inputs []string `yaml:"inputs,omitempty"`
}

// WantsInput reports whether Inputs names input.
func (p *WASMParams) WantsInput(input string) bool { return slices.Contains(p.Inputs, input) }

// ConfigJSON returns Config as JSON, or nil when it is unset.
func (p *WASMParams) ConfigJSON() (json.RawMessage, error) {
	if p.Config == nil {
		return nil, nil
	}
	b, err := json.Marshal(p.Config)
	if err != nil {
		return nil, fmt.Errorf("config: wasm config has no JSON form: %w", err)
	}
	return b, nil
}

// wasmFileOnly is why a runtime rule may not be of type RuleWASM.
const wasmFileOnly = "only rules in the configuration file may load a WASM module: " +
	"a runtime rule could otherwise make every node read a file its admin names"

func init() {
	RegisterRuleType(RuleType{
		Name:      RuleWASM,
		Block:     "wasm",
		NewParams: func() any { return &WASMParams{} },
		FileOnly:  wasmFileOnly,
		Validate:  validateWASM,
	})
}

func validateWASM(r Rule, add func(path, msg string)) {
	p, _ := r.Params.(*WASMParams)
	if p == nil {
		add("wasm", "required for type "+RuleWASM+" (module and sha256)")
		return
	}
	switch {
	case p.Module == "":
		add("wasm.module", "required: the absolute path of the plugin's .wasm file")
	case !filepath.IsAbs(p.Module):
		add("wasm.module", fmt.Sprintf("must be an absolute path, got %q", p.Module))
	}
	if !isSHA256Hex(p.SHA256) {
		add("wasm.sha256", fmt.Sprintf("must be the module's SHA-256 as 64 lowercase hex digits, got %q", p.SHA256))
	}
	if _, err := p.ConfigJSON(); err != nil {
		add("wasm.config", "must have a JSON form (no NaN or infinite numbers)")
	}
	if p.Timeout < 0 {
		add("wasm.timeout", "must not be negative")
	}
	if p.MaxInstances < 0 {
		add("wasm.max_instances", "must not be negative")
	}
	if p.MaxMemoryPages > WASMMaxMemoryPages {
		add("wasm.max_memory_pages", fmt.Sprintf("must be at most %d (4 GiB), got %d", WASMMaxMemoryPages, p.MaxMemoryPages))
	}
	for i, in := range p.Inputs {
		switch {
		case !slices.Contains(WASMInputs, in):
			add(fmt.Sprintf("wasm.inputs[%d]", i), fmt.Sprintf("must be one of %s, got %q", strings.Join(WASMInputs, ", "), in))
		case slices.Index(p.Inputs, in) < i:
			add(fmt.Sprintf("wasm.inputs[%d]", i), fmt.Sprintf("%q is listed twice", in))
		}
	}
}

func isSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
