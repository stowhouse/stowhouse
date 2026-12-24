package main

import (
	"crypto/fips140"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
)

func TestFIPSState(t *testing.T) {
	const module = "v1.26.0-cd900eea"
	for name, tc := range map[string]struct {
		s       fipsState
		text    string
		refused string
	}{
		"normal build":             {fipsState{}, "", ""},
		"normal build, mode on":    {fipsState{enabled: true}, "FIPS 140-3 mode on, Go Cryptographic Module not a frozen version", ""},
		"normal build, only":       {fipsState{enabled: true, enforced: true}, "FIPS 140-3 mode only, Go Cryptographic Module not a frozen version", "is for tests"},
		"variant":                  {fipsState{module: module, enabled: true}, "FIPS 140-3 mode on, Go Cryptographic Module " + module, ""},
		"variant, only":            {fipsState{module: module, enabled: true, enforced: true}, "FIPS 140-3 mode only, Go Cryptographic Module " + module, "is for tests"},
		"variant, mode turned off": {fipsState{module: module}, "FIPS 140-3 mode off, Go Cryptographic Module " + module, "GODEBUG turns it off"},
	} {
		if got := tc.s.String(); got != tc.text {
			t.Errorf("%s: %q, want %q", name, got, tc.text)
		}
		err := tc.s.check()
		if (err != nil) != (tc.refused != "") || err != nil && !strings.Contains(err.Error(), tc.refused) {
			t.Errorf("%s: check: %v, want %q", name, err, tc.refused)
		}
	}
}

func TestFIPSNotes(t *testing.T) {
	cfg := &config.Config{}
	on := fipsState{enabled: true}
	if n := on.notes(cfg); len(n) != 0 {
		t.Errorf("without local users: %q", n)
	}
	cfg.UI.Enabled, cfg.UI.LocalUsers.Enabled = true, true
	if n := on.notes(cfg); len(n) != 1 || !strings.Contains(n[0], "Argon2") {
		t.Errorf("with local users: %q", n)
	}
	if n := (fipsState{}).notes(cfg); len(n) != 0 {
		t.Errorf("with the mode off: %q", n)
	}
}

// TestVersionStringFIPS runs in both builds (make test-fips).
func TestVersionStringFIPS(t *testing.T) {
	if got := strings.Contains(versionString(), "FIPS 140-3 mode on"); got != fips140.Enabled() && !fips140.Enforced() {
		t.Errorf("%q, and the mode is on: %t", versionString(), fips140.Enabled())
	}
}
