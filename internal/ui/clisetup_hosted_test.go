package ui_test

import (
	"html"
	"net/http"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
)

// TestCLISetupHostedGoAndCargo checks the page of a hosted go and a hosted
// cargo repository (ADR 0053): the repository beside the client's other
// sources, publishing where it is taken, and none in a read-only one.
func TestCLISetupHostedGoAndCargo(t *testing.T) {
	e := newEnv(t, true)
	viewer, _ := e.signIn(t, "victor", "viewers")
	h := config.DefaultHosted()
	ro := config.Hosted{Deployment: config.DeployReadOnly, MaxUploadBytes: 1 << 20}
	for _, repo := range []config.Repository{
		{Name: "go-int", Format: config.FormatGo, Type: config.TypeHosted, Hosted: &h},
		{Name: "crates.int", Format: config.FormatCargo, Type: config.TypeHosted, Hosted: &h},
		{Name: "crates-ro", Format: config.FormatCargo, Type: config.TypeHosted, Hosted: &ro},
	} {
		if _, err := e.srv.Admin().Create(t.Context(), "alice", repo); err != nil {
			t.Fatalf("create %s: %v", repo.Name, err)
		}
	}
	body := func(repo string) string {
		r := e.get(t, "/ui/cli-setup?repo="+repo, viewer)
		if r.code != http.StatusOK {
			t.Fatalf("%s = %d", repo, r.code)
		}
		return html.UnescapeString(r.body)
	}
	g := body("go-int")
	for _, want := range []string{"export GOPROXY=" + e.url + "/repository/go-int\n", "export GONOSUMDB=", "Do not use GOPRIVATE",
		"-T module.zip", e.url + "/repository/go-int/example.com/your/module/@v/v1.2.3.zip", " login token password <YOUR_TOKEN>"} {
		if !strings.Contains(g, want) {
			t.Errorf("go-int: no %q\n%s", want, g)
		}
	}
	c := body("crates.int")
	for _, want := range []string{"[registries.crates-int]\nindex = \"sparse+" + e.url + "/repository/crates.int/\"",
		`registry = "crates-int"`, "cargo publish --registry crates-int", "CARGO_REGISTRIES_CRATES_INT_TOKEN"} {
		if !strings.Contains(c, want) {
			t.Errorf("crates.int: no %q\n%s", want, c)
		}
	}
	if strings.Contains(c, "replace-with") {
		t.Errorf("a hosted cargo repository replaces crates.io\n%s", c)
	}
	if ro := body("crates-ro"); strings.Contains(ro, "cargo publish") || !strings.Contains(ro, "[registries.crates-ro]") {
		t.Errorf("a read-only repository's page\n%s", ro)
	}
}
