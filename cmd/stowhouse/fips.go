package main

import (
	"crypto/fips140"
	"errors"
	"log/slog"
	"runtime/debug"

	"github.com/stowhouse/stowhouse/internal/config"
)

// FIPS 140-3 mode (ADR 0124, docs/fips.md).
//
// `make build-fips` builds with GOFIPS140, which links a frozen version of the
// Go Cryptographic Module and turns the mode on. These functions say what the
// process runs with; none of them says that anything is validated.

// fipsState is what this process knows about the mode.
type fipsState struct {
	// module is the GOFIPS140 the binary was built with, such as
	// "v1.26.0-cd900eea", or "" for the normal build.
	module string
	// enabled is whether the mode is on. The module's integrity check has
	// passed then: a process that fails it does not start.
	enabled bool
	// enforced is GODEBUG=fips140=only.
	enforced bool
}

func readFIPS() fipsState {
	s := fipsState{enabled: fips140.Enabled(), enforced: fips140.Enforced()}
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, b := range bi.Settings {
			if b.Key == "GOFIPS140" && b.Value != "off" {
				s.module = b.Value
			}
		}
	}
	return s
}

// String is what `stowhouse version`, /version, the start log and the web UI
// add to the version, "" for a normal build in its normal mode.
func (s fipsState) String() string {
	if s.module == "" && !s.enabled {
		return ""
	}
	mode, module := "off", s.module
	switch {
	case s.enforced:
		mode = "only"
	case s.enabled:
		mode = "on"
	}
	if module == "" {
		module = "not a frozen version"
	}
	return "FIPS 140-3 mode " + mode + ", Go Cryptographic Module " + module
}

// check refuses the modes a server must not run in.
func (s fipsState) check() error {
	switch {
	case s.enforced:
		// Every upload computes the SHA-1 that npm and others state.
		return errors.New("GODEBUG=fips140=only is for tests: the checksums of package formats (SHA-1, MD5) panic in it; use fips140=on (docs/fips.md)")
	case s.module != "" && !s.enabled:
		return errors.New("this binary is built for FIPS 140-3 mode and GODEBUG turns it off; remove fips140=off, or run the normal build (docs/fips.md)")
	}
	return nil
}

// notes names the functions cfg turns on that protect something with an
// algorithm outside the module. What a repository does by its format is in
// docs/fips.md.
func (s fipsState) notes(cfg *config.Config) []string {
	if !s.enabled || !cfg.UI.Enabled || !cfg.UI.LocalUsers.Enabled {
		return nil
	}
	return []string{"ui.local_users: passwords are hashed with Argon2 and codes of two-step sign-in use HMAC-SHA-1, both outside the Go Cryptographic Module"}
}

func (s fipsState) log(l *slog.Logger, cfg *config.Config) {
	for _, n := range s.notes(cfg) {
		l.Warn("FIPS 140-3 mode: outside the module", "function", n)
	}
}
