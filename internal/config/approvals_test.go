package config

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestApprovalsParse(t *testing.T) {
	cfg := mustParse(t, depconfBase+`
policy:
  rules:
    - {name: age, type: min-age, min_age: 7d}
  approvals:
    - id: pi-1-10
      repository: npm-proxy
      ecosystem: npm
      package: "@earendil-works/pi-*"
      versions: ["1.10.0"]
      rules: [age]
      reason: managed installer lockfile pins it
      expires: 2026-12-24T00:00:00Z
    - {id: everywhere, repository: "*", package: "acme-*", rules: [age, runtime-rule], reason: ours, expires: 2027-01-01T00:00:00Z}
    - {id: sec-1, repository: "*", package: lodash, advisory: CVE-2021-23337, known_exploited: true, reason: not reachable, expires: 2027-01-01T00:00:00Z}
`)
	want := []Approval{
		{ID: "pi-1-10", Repository: "npm-proxy", Ecosystem: "npm", Package: "@earendil-works/pi-*", Versions: []string{"1.10.0"},
			Rules: []string{"age"}, Reason: "managed installer lockfile pins it", Expires: time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)},
		{ID: "everywhere", Repository: AllRepositories, Package: "acme-*", Rules: []string{"age", "runtime-rule"},
			Reason: "ours", Expires: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)},
		{ID: "sec-1", Repository: AllRepositories, Package: "lodash", Advisory: "CVE-2021-23337", KnownExploited: true,
			Reason: "not reachable", Expires: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)},
	}
	if !reflect.DeepEqual(cfg.Policy.Approvals, want) {
		t.Fatalf("approvals = %#v", cfg.Policy.Approvals)
	}
}

func TestApprovalsValidate(t *testing.T) {
	_, err := Parse(strings.NewReader(depconfBase + `
policy:
  approvals:
    - {id: ok, repository: npm-proxy, package: left-pad, rules: [age], reason: fine, expires: 2027-01-01T00:00:00Z}
    - {id: ok, repository: "bad name", package: "a**", versions: ["1 0"], rules: [], reason: " "}
    - {id: "", repository: "*", ecosystem: "n pm", package: x, rules: ["bad rule"], reason: r, expires: 2027-01-01T00:00:00Z}
    - {id: nul, repository: "*", ecosystem: PyPI, package: x, rules: [age], reason: "approved\0ticket", expires: 2027-01-01T00:00:00Z}
    - {id: fmt, repository: "*", ecosystem: crates.io, package: x, rules: [age], reason: r, expires: 2027-01-01T00:00:00Z}
    - {id: rpm, repository: "*", ecosystem: rpm, package: x, rules: [age], reason: r, expires: 2027-01-01T00:00:00Z}
`))
	if err == nil {
		t.Fatal("invalid approvals parsed")
	}
	got := fieldPaths(err)
	for _, want := range []string{
		"policy.approvals[1].id", "policy.approvals[1].repository", "policy.approvals[1].package",
		"policy.approvals[1].versions[0]", "policy.approvals[1].rules", "policy.approvals[1].reason",
		"policy.approvals[1].expires", "policy.approvals[2].id", "policy.approvals[2].ecosystem",
		"policy.approvals[2].rules[0]",
		"policy.approvals[3].ecosystem", "policy.approvals[3].reason", "policy.approvals[4].ecosystem",
	} {
		if !slices.Contains(got, want) {
			t.Errorf("no error at %s; got %v", want, got)
		}
	}
	for _, p := range got {
		if strings.HasPrefix(p, "policy.approvals[0]") || strings.HasPrefix(p, "policy.approvals[5]") {
			t.Errorf("valid approval refused at %s", p)
		}
	}
}

// ValidateApproval holds one approval to the rules of the file's, with
// paths relative to it, for the runtime store.
func TestValidateApproval(t *testing.T) {
	ok := Approval{ID: "sec-1", Repository: AllRepositories, Package: "@acme/*", Versions: []string{"1.0.0"}, Rules: []string{"min-age"},
		Reason: "pinned", Expires: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}
	if err := ValidateApproval(ok); err != nil {
		t.Fatalf("valid approval: %v", err)
	}
	bad := Approval{ID: "Bad Id", Repository: "", Ecosystem: "ruby", Package: "", Versions: []string{"1 0"}, Rules: []string{"Bad Rule"}, Reason: " "}
	err := ValidateApproval(bad)
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid approval: %v, want ErrInvalid", err)
	}
	for _, path := range []string{"config: id:", "config: repository:", "config: ecosystem:", "config: package:", "config: versions[0]:",
		"config: rules[0]:", "config: reason:", "config: expires:"} {
		if !strings.Contains(err.Error(), path) {
			t.Errorf("error lacks %q:\n%v", path, err)
		}
	}
	waiver := ok
	waiver.Rules, waiver.Advisory, waiver.KnownExploited = nil, "CVE-2024-1234", true
	if err := ValidateApproval(waiver); err != nil {
		t.Errorf("valid waiver: %v", err)
	}
	for path, edit := range map[string]func(*Approval){
		"config: rules:":           func(a *Approval) { a.Rules = []string{"cves"} },
		"config: advisory:":        func(a *Approval) { a.Advisory = "CVE 1" },
		"config: known_exploited:": func(a *Approval) { a.Advisory, a.Rules = "", []string{"cves"} },
		"config: reason:":          func(a *Approval) { a.Reason = "" },
		"config: expires:":         func(a *Approval) { a.Expires = time.Time{} },
	} {
		a := waiver
		edit(&a)
		if err := ValidateApproval(a); err == nil || !strings.Contains(err.Error(), path) {
			t.Errorf("%+v: %v, want an error at %s", a, err, path)
		}
	}
	noRules := ok
	noRules.Rules = nil
	if err := ValidateApproval(noRules); err == nil || !strings.Contains(err.Error(), "config: rules: must name at least one rule") {
		t.Errorf("no rules: %v", err)
	}
}
