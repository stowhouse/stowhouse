package ui

import (
	"testing"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/config"
)

// TestRemoteFormKeepsPyPI: the form has no field for a pypi proxy's project
// list, so an edit keeps it.
func TestRemoteFormKeepsPyPI(t *testing.T) {
	base := admin.Repository{Name: "py", Config: config.Repository{Name: "py", Format: config.FormatPyPI, Type: config.TypeProxy,
		Upstream: config.Upstream{URL: "https://up.example"}, PyPI: &config.PyPISettings{ProjectList: true}}}
	got, errs := formFromRepository(base).spec(nil, &base)
	if len(errs) != 0 {
		t.Fatal(errs)
	}
	if got.PyPI == nil || !got.PyPI.ProjectList {
		t.Fatalf("pypi = %+v, want it kept", got.PyPI)
	}
}
