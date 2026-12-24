package config

import (
	"strings"
	"testing"
)

// TestPyPISettings: the block belongs to a pypi proxy, survives a clone and
// a runtime repository's encoding, and is absent by default.
func TestPyPISettings(t *testing.T) {
	src := func(repo string) string { return hostedBase + "  - " + repo + "\n" }
	cfg := mustParse(t, src(`{name: py, format: pypi, type: proxy, upstream: {url: "https://pypi.org"}, pypi: {project_list: true}}`))
	r, _ := cfg.Repository("py")
	if r.PyPI == nil || !r.PyPI.ProjectList {
		t.Fatalf("pypi = %+v", r.PyPI)
	}
	c := r.Clone()
	c.PyPI.ProjectList = false
	if !r.PyPI.ProjectList {
		t.Error("Clone shares the pypi block")
	}
	merged, err := mustParse(t, hostedBase).MergeRuntimeRepository(r)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := MarshalRepositoriesYAML([]Repository{merged}); err != nil || !strings.Contains(string(out), "project_list: true") {
		t.Errorf("yaml %v:\n%s", err, out)
	}
	for _, repo := range []string{
		`{name: py, format: npm, type: proxy, upstream: {url: "https://r.example"}, pypi: {project_list: true}}`,
		`{name: py, format: pypi, type: hosted, pypi: {project_list: true}}`,
	} {
		_, err := Parse(strings.NewReader(src(repo)))
		if err == nil || !strings.Contains(err.Error(), ".pypi: set only when") {
			t.Errorf("%s: %v", repo, err)
		}
	}
}
