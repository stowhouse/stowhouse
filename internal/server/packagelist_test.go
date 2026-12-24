package server

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
)

// TestPackageListRule serves npm and PyPI proxies under one package-list
// rule: a denied version leaves the listing and its download is refused,
// other versions of the package stay, and another spelling of a denied
// PyPI project is refused too.
func TestPackageListRule(t *testing.T) {
	w := newWorld(t)
	cfg := w.config(t, "public")
	cfg.Policy.Rules = append(cfg.Policy.Rules, config.Rule{Name: "banned", Type: config.RulePackageList, OnError: config.FailClosed,
		Params: &config.PackageList{Deny: []config.PackageListEntry{
			{Ecosystem: config.FormatNPM, Packages: []string{"left-pad"}, Versions: []string{">=1.2.0, <1.3.0"}, Reason: "SEC-7"},
			{Ecosystem: config.FormatPyPI, Packages: []string{"fresh-*"}},
		}}})
	for i := range cfg.Repositories {
		if n := cfg.Repositories[i].Name; n == "npm" || n == "pypi" {
			cfg.Repositories[i].Policy = []string{"banned"}
		}
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	r := start(t, fakeOptions(cfg, newFakeStore()))
	r.waitReady(t)

	code, body := r.get(t, "/repository/npm/left-pad")
	if code != http.StatusOK || strings.Contains(body, "left-pad-1.2.0.tgz") || !strings.Contains(body, "left-pad-1.3.0.tgz") || !strings.Contains(body, "left-pad-1.1.3.tgz") {
		t.Errorf("listing = %d, want 1.2.0 dropped and 1.1.3 and 1.3.0 kept", code)
	}
	if code, body := r.get(t, "/repository/npm/left-pad/-/left-pad-1.2.0.tgz"); code != http.StatusForbidden || !strings.Contains(body, "banned") || !strings.Contains(body, "SEC-7") {
		t.Errorf("denied download = %d %.300s", code, body)
	}
	if code, body := r.get(t, "/repository/npm/left-pad/-/left-pad-1.3.0.tgz"); code != http.StatusOK {
		t.Errorf("allowed download = %d %.300s", code, body)
	}
	for _, name := range []string{"fresh-lib", "Fresh_Lib"} {
		if code, body := r.get(t, "/repository/pypi/simple/"+name+"/"); code == http.StatusOK && strings.Contains(body, ".whl") {
			t.Errorf("denied project listed as %s: %d %.300s", name, code, body)
		}
	}
	if code, body := r.get(t, "/repository/pypi/files/fresh-lib/1.0.0/fresh_lib-1.0.0-py3-none-any.whl"); code != http.StatusForbidden || !strings.Contains(body, "banned") {
		t.Errorf("denied file = %d %.300s", code, body)
	}
}
