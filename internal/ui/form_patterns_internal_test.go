package ui

import (
	"slices"
	"testing"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/config"
)

// TestRemoteFormKeepsPatterns checks an edit through the form, which has
// no field for them, keeps a runtime proxy's upstream.include and
// upstream.exclude: dropping them would open it to what they keep out.
func TestRemoteFormKeepsPatterns(t *testing.T) {
	base := &admin.Repository{Name: "npm", Config: config.Repository{Name: "npm", Format: config.FormatNPM, Type: config.TypeProxy,
		Upstream: config.Upstream{URL: "https://up.example", Include: []string{"@acme/*"}, Exclude: []string{"@acme/secret"}}}}
	got, errs := remoteForm{URL: "https://up.example"}.spec(nil, base)
	if len(errs) != 0 {
		t.Fatalf("errors: %v", errs)
	}
	if !slices.Equal(got.Upstream.Include, []string{"@acme/*"}) || !slices.Equal(got.Upstream.Exclude, []string{"@acme/secret"}) {
		t.Errorf("patterns = %q, %q, want them kept", got.Upstream.Include, got.Upstream.Exclude)
	}
	if &got.Upstream.Exclude[0] == &base.Config.Upstream.Exclude[0] {
		t.Error("the edit aliases the stored patterns")
	}
}
