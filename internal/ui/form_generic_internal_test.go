package ui

import (
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/config"
)

// TestRemoteFormKeepsGeneric: the form has no field for a generic proxy's
// pinned checksums and immutable paths, so an edit keeps them.
func TestRemoteFormKeepsGeneric(t *testing.T) {
	base := admin.Repository{Name: "raw", Config: config.Repository{Name: "raw", Format: config.FormatGeneric, Type: config.TypeProxy,
		Upstream: config.Upstream{URL: "https://up.example"},
		Generic:  &config.GenericSettings{Immutable: []string{"v*/**"}, Checksums: map[string]string{"a": strings.Repeat("0", 64)}}}}
	got, errs := formFromRepository(base).spec(nil, &base)
	if len(errs) != 0 {
		t.Fatal(errs)
	}
	if got.Generic == nil || len(got.Generic.Immutable) != 1 || len(got.Generic.Checksums) != 1 {
		t.Fatalf("generic = %+v, want it kept", got.Generic)
	}
	got.Generic.Checksums["b"] = ""
	if len(base.Config.Generic.Checksums) != 1 {
		t.Error("the edit shares the stored repository's map")
	}
}
