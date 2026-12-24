package scan

import (
	"bytes"
	"fmt"
	"log/slog"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
)

// withProbe stands probe in for the kernel's Landlock for the test.
func withProbe(t *testing.T, probe func() (int, error)) {
	t.Helper()
	old := probeLandlock
	probeLandlock = probe
	t.Cleanup(func() { probeLandlock = old })
}

// TestSandboxUnavailable (ADR 0051): without Landlock, required fails
// driver construction, auto warns once and runs unconfined (through the
// helper on Linux, directly elsewhere), and off never probes.
func TestSandboxUnavailable(t *testing.T) {
	probes := 0
	withProbe(t, func() (int, error) {
		probes++
		return 0, fmt.Errorf("%w: test kernel", errLandlockUnavailable)
	})
	cfg := fakeConfig(t, config.ScanDriverTrivy, "ok", "")
	cfg.Scanners = append(cfg.Scanners, config.Scanner{Name: "second", Driver: config.ScanDriverGrype, Path: cfg.Scanners[0].Path})

	cfg.Sandbox = config.ScanSandboxRequired
	if _, err := NewDrivers(cfg, nil); err == nil || !strings.Contains(err.Error(), "scan.sandbox is required but landlock is unavailable") {
		t.Errorf("required without Landlock: %v", err)
	}

	cfg.Sandbox = config.ScanSandboxAuto
	var logs bytes.Buffer
	ds, err := NewDrivers(cfg, slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(logs.String(), "without a file system and network sandbox"); n != 1 {
		t.Errorf("%d warnings, want 1: %s", n, logs.String())
	}
	sb := ds[0].(*execDriver).sandbox
	if (sb != nil) != (runtime.GOOS == "linux") || sb != ds[1].(*execDriver).sandbox {
		t.Errorf("auto without Landlock on %s: sandbox %+v", runtime.GOOS, sb)
	}

	probes = 0
	cfg.Sandbox = config.ScanSandboxOff
	if ds, err := NewDrivers(cfg, nil); err != nil || ds[0].(*execDriver).sandbox != nil || probes != 0 {
		t.Errorf("off: %v, %d probes", err, probes)
	}
}

// TestSandboxRequiredOffLinux: a kernel answering is not enough off Linux,
// where there is no helper.
func TestSandboxRequiredOffLinux(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("Linux has the helper")
	}
	withProbe(t, func() (int, error) { return 6, nil })
	cfg := fakeConfig(t, config.ScanDriverTrivy, "ok", "")
	cfg.Sandbox = config.ScanSandboxRequired
	if _, err := NewDrivers(cfg, nil); err == nil {
		t.Error("required off Linux succeeded")
	}
}

// TestSandboxCommand: the helper's argument vector carries the operator's
// paths and ports, the run's directory and the caches its environment
// names, and parses back into the same policy and scanner command.
func TestSandboxCommand(t *testing.T) {
	sb := &sandbox{self: "/bin/stowhouse", required: true, read: []string{"/etc/custom"}, write: []string{"/var/cache/x"}, ports: []int{443, 4954}}
	env := []string{"PATH=/usr/bin", "TRIVY_CACHE_DIR=/var/cache/trivy/", "GRYPE_DB_CACHE_DIR=relative", "XDG_CONFIG_HOME=/cfg", "XDG_CACHE_HOME=/run/1/.cache"}
	path, args := sb.command("/run/1", env, "/opt/trivy", []string{"sbom", "--quiet", "/run/1/sbom.json"})
	if path != "/bin/stowhouse" || args[0] != SandboxCommand {
		t.Fatalf("command = %s %v", path, args)
	}
	p, argv, err := parseSandboxArgs(args[1:])
	if err != nil {
		t.Fatal(err)
	}
	if !p.required || !slices.Equal(p.read, []string{"/etc/custom", "/cfg"}) ||
		!slices.Equal(p.write, []string{"/var/cache/x", "/run/1", "/var/cache/trivy", "/run/1/.cache"}) ||
		!slices.Equal(p.ports, []uint16{443, 4954}) {
		t.Errorf("policy = %+v", p)
	}
	if !slices.Equal(argv, []string{"/opt/trivy", "sbom", "--quiet", "/run/1/sbom.json"}) {
		t.Errorf("scanner argv = %v", argv)
	}
	// A scanner argument that looks like a helper flag stays the scanner's.
	if _, argv, err := parseSandboxArgs([]string{"--", "/opt/grype", "-read", "x"}); err != nil || len(argv) != 3 {
		t.Errorf("argv = %v, %v", argv, err)
	}
	for _, bad := range [][]string{nil, {"--"}, {"--", "trivy"}, {"-connect", "0", "--", "/t"}, {"-connect", "65536", "--", "/t"}, {"-read", "rel", "--", "/t"}, {"-bogus", "--", "/t"}} {
		if _, _, err := parseSandboxArgs(bad); err == nil {
			t.Errorf("parseSandboxArgs(%q) succeeded", bad)
		}
	}
}

// TestSandboxMainFails: a helper that cannot run the scanner exits 126 and
// says why on standard error.
func TestSandboxMainFails(t *testing.T) {
	var stderr bytes.Buffer
	if code := SandboxMain([]string{"--", "relative"}, &stderr); code != 126 || !strings.Contains(stderr.String(), "usage: stowhouse "+SandboxCommand) {
		t.Errorf("SandboxMain = %d, %q", code, stderr.String())
	}
}
