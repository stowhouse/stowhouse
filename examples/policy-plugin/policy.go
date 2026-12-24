// Command policy-plugin is an example stowhouse policy plugin: it denies
// package names that match a list of patterns from the rule's config.
//
//   - name: no-internal-names
//     type: wasm
//     on_error: fail-closed
//     wasm:
//     module: /etc/stowhouse/plugins/deny-names.wasm
//     sha256: <sha256sum of the file>
//     config:
//     deny: ["internal-*", "@corp/*"]
//
// It is a dependency-confusion guard: names that only ever exist in a
// private registry are refused from a public one. Patterns use path.Match
// syntax and are matched against the whole package name.
//
// policy.go holds the policy and builds for any platform, so it can be
// tested with go test; main.go holds the WebAssembly glue.
package main

import (
	"encoding/json"
	"fmt"
	"path"
)

// input is the part of stowhouse's ABI v1 input this plugin reads. A
// plugin decodes only the fields it needs; stowhouse may add fields.
type input struct {
	Stage       string `json:"stage"`
	Coordinates struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
		Version   string `json:"version"`
	} `json:"coordinates"`
	Config struct {
		Deny []string `json:"deny"`
	} `json:"config"`
}

// output is ABI v1's output. valid_until is left out: this verdict does
// not change with time.
type output struct {
	Verdict string `json:"verdict"`
	Reason  string `json:"reason,omitempty"`
}

// decide judges one ABI v1 input document and returns the output
// document. A document it cannot read is answered with output stowhouse
// rejects, so the rule's on_error decides, as it does for a trap.
func decide(doc []byte) []byte {
	var in input
	if err := json.Unmarshal(doc, &in); err != nil {
		return []byte(`{"error": "unreadable input"}`)
	}
	o := output{Verdict: "allow", Reason: "name matches no denied pattern"}
	for _, p := range in.Config.Deny {
		ok, err := path.Match(p, in.Coordinates.Name)
		if err != nil {
			return []byte(`{"error": "bad pattern"}`)
		}
		if ok {
			o = output{Verdict: "deny", Reason: fmt.Sprintf("name %s matches denied pattern %q", in.Coordinates.Name, p)}
			break
		}
	}
	b, _ := json.Marshal(o)
	return b
}

func main() {}
