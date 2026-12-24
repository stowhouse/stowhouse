package ui

import (
	"testing"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/config"
)

// TestRemoteFormKeepsMaven: the form has no field for a maven proxy's
// block, so an edit through it must keep the stored one, not reset it to
// the defaults.
func TestRemoteFormKeepsMaven(t *testing.T) {
	base := admin.Repository{Name: "snaps", Config: config.Repository{Name: "snaps", Format: config.FormatMaven, Type: config.TypeProxy,
		Upstream: config.Upstream{URL: "https://repo.example.com/snapshots"},
		Maven:    &config.MavenSettings{RequireChecksums: false, VersionPolicy: config.MavenMixed}}}
	got, errs := formFromRepository(base).spec(nil, &base)
	if len(errs) != 0 {
		t.Fatal(errs)
	}
	if got.Maven == nil || *got.Maven != *base.Config.Maven {
		t.Fatalf("maven = %+v, want it kept", got.Maven)
	}
	got.Maven.VersionPolicy = config.MavenRelease
	if base.Config.Maven.VersionPolicy != config.MavenMixed {
		t.Error("the edit shares the stored repository's block")
	}
}
