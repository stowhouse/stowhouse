package config

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestUpgradeFromPreviousMinors loads examples/stowhouse.yaml as the last
// minor releases shipped it (testdata/upgrade, taken from the v0.8.0 to
// v0.13.0 tags, and the file v0.14.0 ships). The files must load unchanged in
// this build, with the same repositories and the values they set, and must read as schema
// version 1 with no migration step: the freeze rule (ADR 0061) is that a file
// valid for a previous minor stays valid. A change that rejects one of them
// is a break of the rule, not a reason to edit the fixture.
func TestUpgradeFromPreviousMinors(t *testing.T) {
	repos := []struct{ name, format, typ string }{
		{"npm", FormatNPM, TypeProxy}, {"pypi", FormatPyPI, TypeProxy}, {"go", FormatGo, TypeProxy},
		{"cargo", FormatCargo, TypeProxy}, {"debian", "apt", TypeProxy}, {"debs", "apt", TypeHosted},
		{"rocky9-baseos", "rpm", TypeProxy}, {"rpms", "rpm", TypeHosted}, {"maven", FormatMaven, TypeProxy},
		{"npm-internal", FormatNPM, TypeHosted}, {"files", FormatGeneric, TypeHosted},
		{"images", FormatOCI, TypeHosted}, {"npm-all", FormatNPM, TypeGroup},
	}
	for _, rel := range []string{"v0.8.0", "v0.9.0", "v0.10.0", "v0.11.0", "v0.12.0", "v0.13.0", "v0.14.0"} {
		t.Run(rel, func(t *testing.T) {
			cfg, err := Load(filepath.Join("testdata", "upgrade", "stowhouse-"+rel+".yaml"))
			if err != nil {
				t.Fatalf("the example of %s no longer loads: %v", rel, err)
			}
			if cfg.Version != SchemaVersion {
				t.Errorf("version = %d, want %d: a file of %s needs no migration", cfg.Version, SchemaVersion, rel)
			}
			byName := map[string]Repository{}
			for _, r := range cfg.Repositories {
				byName[r.Name] = r
			}
			for _, want := range repos {
				got, ok := byName[want.name]
				if !ok || got.Format != want.format || got.Type != want.typ {
					t.Errorf("repository %s = %s/%s (present %v), want %s/%s", want.name, got.Format, got.Type, ok, want.format, want.typ)
				}
			}
			if cfg.Server.ShutdownDrainDelay.Std() != 5*time.Second || cfg.Server.Listen != ":8080" {
				t.Errorf("server = %+v", cfg.Server)
			}
			if got := byName["pypi"].Upstream.MaxStale.Std(); got != 72*time.Hour {
				t.Errorf("pypi max_stale = %v, want 72h", got)
			}
			if len(cfg.Policy.Rules) < 4 || len(cfg.Auth.Tokens) < 2 || len(cfg.Auth.Federation) < 1 {
				t.Errorf("rules %d, tokens %d, federation %d", len(cfg.Policy.Rules), len(cfg.Auth.Tokens), len(cfg.Auth.Federation))
			}
		})
	}
}

// TestUpgradeUnknownKeyStillRefused keeps the other half of the freeze: the
// loader stays strict, so a key of a later release is an error for an older
// binary rather than ignored (rolling back after using a new key is a
// deliberate edit, not a silent downgrade).
func TestUpgradeUnknownKeyStillRefused(t *testing.T) {
	if _, err := Parse(strings.NewReader(minimal + "future_key: 1\n")); err == nil {
		t.Fatal("an unknown key was accepted")
	}
}
