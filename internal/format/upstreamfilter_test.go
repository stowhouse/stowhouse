package format

import (
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
)

func TestUpstreamFilter(t *testing.T) {
	l := func(s ...string) []string { return s }
	for _, tc := range []struct {
		name, format     string
		include, exclude []string
		names            []string
		refused          bool
	}{
		{"no patterns", config.FormatNPM, nil, nil, l("x"), false},
		{"excluded", config.FormatNPM, nil, l("@acme/*"), l("@acme/x"), true},
		{"not excluded", config.FormatNPM, nil, l("@acme/*"), l("acme"), false},
		{"npm case", config.FormatNPM, nil, l("@Acme/x"), l("@acme/X"), true},
		{"npm include case", config.FormatNPM, l("@Acme/x"), nil, l("@acme/X"), false},
		{"exclude wins", config.FormatNPM, l("@acme/*"), l("@acme/x"), l("@acme/x"), true},
		{"included", config.FormatNPM, l("@acme/*", "y"), l("@acme/x"), l("y"), false},
		{"not included", config.FormatNPM, l("@acme/*"), nil, l("lodash"), true},
		{"pypi", config.FormatPyPI, nil, l("acme-lib"), l("Acme__Lib"), true},
		{"cargo", config.FormatCargo, nil, l("acme-lib"), l("Acme_lib"), true},
		{"nuget", config.FormatNuGet, l("acme.*"), nil, l("Acme.Core"), false},
		// A case-insensitive host serves either spelling.
		{"go other case", config.FormatGo, nil, l("github.com/acme/*"), l("github.com/ACME/x"), true},
		{"go pattern case", config.FormatGo, nil, l("github.com/Acme/*"), l("github.com/acme/x"), true},
		{"go include is exact", config.FormatGo, l("github.com/acme/*"), nil, l("github.com/ACME/x"), true},
		{"go major version is another path", config.FormatGo, nil, l("example.com/m"), l("example.com/m/v2"), false},
		{"go subtree", config.FormatGo, nil, l("example.com/m/**"), l("example.com/m/v2"), true},
		{"maven", config.FormatMaven, nil, l("com.acme:*"), l("com.acme:x"), true},
		{"second name excluded", config.FormatOCI, nil, l("library/*"), l("alpine", "library/alpine"), true},
		{"second name included", config.FormatOCI, l("alpine"), nil, l("library/alpine", "alpine"), false},
	} {
		repo := config.Repository{Format: tc.format}
		repo.Upstream.Include, repo.Upstream.Exclude = tc.include, tc.exclude
		if reason, refused := NewUpstreamFilter(repo).Refusal(tc.names...); refused != tc.refused || refused != (reason != "") {
			t.Errorf("%s: refused = %v (%q), want %v", tc.name, refused, reason, tc.refused)
		}
	}
}
