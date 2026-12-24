package ui_test

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
)

// TestRuleFormPackageList makes a package-list rule in the rule form, whose
// type list and parameters field come from the registry.
func TestRuleFormPackageList(t *testing.T) {
	e := newEnv(t, true)
	admin, csrf := e.signIn(t, "alice", "admins")
	expect(t, "new rule form", e.get(t, "/ui/policies/new", admin), http.StatusOK, `<option value="package-list">`, "package_list:")
	form := url.Values{"csrf": {csrf}, "name": {"banned"}, "type": {config.RulePackageList}, "on_error": {"fail-closed"},
		"params": {`{"deny": [{"ecosystem": "oci", "packages": ["evil"], "versions": ["<1.0.0"]}]}`}}
	expect(t, "range without a version order", e.post(t, "/ui/policies/new", form, admin), http.StatusBadRequest,
		`id="params-error"`, "package_list.deny[0].versions: stowhouse has no version order for oci")
	form.Set("params", `{"deny": [{"ecosystem": "npm", "packages": ["evil"], "versions": ["<1.0.0"]}]}`)
	if r := e.post(t, "/ui/policies/new", form, admin); r.code != http.StatusSeeOther {
		t.Fatalf("create = %d\n%s", r.code, r.body)
	}
	got, err := e.srv.Admin().GetRule(t.Context(), "banned")
	if p, _ := got.Config.Params.(*config.PackageList); err != nil || p == nil || len(p.Deny) != 1 || p.Deny[0].Versions[0] != "<1.0.0" {
		t.Fatalf("stored rule = %+v, %v", got, err)
	}
}
