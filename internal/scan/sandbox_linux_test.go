//go:build linux

package scan

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/stowhouse/stowhouse/internal/config"
)

// requireLandlock skips a test on a kernel (or seccomp profile) without
// Landlock and returns the ABI version.
func requireLandlock(t *testing.T) int {
	t.Helper()
	abi, err := landlockABI()
	if err != nil {
		t.Skipf("no Landlock: %v", err)
	}
	return abi
}

// confined runs the confine fake in a required sandbox with checks and
// returns its report, one "check=result" per check.
func confined(t *testing.T, cfg config.Scan, checks ...string) map[string]string {
	t.Helper()
	t.Setenv("TRIVY_FAKE_CHECKS", strings.Join(checks, ","))
	_, err := driverOf(t, cfg).Scan(context.Background(), []byte(`{"bomFormat":"CycloneDX"}`))
	if err == nil || !strings.Contains(err.Error(), "exit status 1") {
		t.Fatalf("confine fake: %v", err)
	}
	_, report, _ := strings.Cut(err.Error(), "exit status 1: ")
	got := map[string]string{}
	for f := range strings.FieldsSeq(report) {
		k, v, _ := strings.Cut(f, "=")
		got[k] = v
	}
	return got
}

// TestSandboxConfinesFiles (ADR 0051): a sandboxed scanner reads its
// document, the allowed paths and its run's TMPDIR, and is denied a file
// elsewhere, a write outside its run and the parent's /proc environ and
// mem, and holds no capability, whatever stowhouse runs with.
func TestSandboxConfinesFiles(t *testing.T) {
	requireLandlock(t)
	outside := t.TempDir()
	secret := filepath.Join(outside, "secret")
	allowed := t.TempDir()
	allowedFile := filepath.Join(allowed, "ca.pem")
	for _, f := range []string{secret, allowedFile} {
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := fakeConfig(t, config.ScanDriverTrivy, "confine", "")
	cfg.Sandbox = config.ScanSandboxRequired
	cfg.SandboxAllowRead = []string{allowed}
	got := confined(t, cfg, "r:sbom", "r:"+allowedFile, "w:tmp", "r:"+secret, "w:"+filepath.Join(outside, "planted"),
		"r:parent-environ", "r:parent-mem", "caps:held")
	want := map[string]string{
		"r:sbom": "ok", "r:" + allowedFile: "ok", "w:tmp": "ok",
		"r:" + secret: "denied", "w:" + filepath.Join(outside, "planted"): "denied",
		"r:parent-environ": "denied", "r:parent-mem": "denied",
		// No capability, or CAP_SYS_ADMIN and CAP_PERFMON would pass the
		// check that guards the two files above, whatever the domain.
		"caps:held": "ok",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q (report %v)", k, got[k], v, got)
		}
	}
	if _, err := os.Stat(filepath.Join(outside, "planted")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the scanner wrote outside its run: %v", err)
	}
}

// TestSandboxConfinesNetwork: with Landlock ABI 4, a sandboxed scanner
// connects to the allowed TCP ports only.
func TestSandboxConfinesNetwork(t *testing.T) {
	if abi := requireLandlock(t); abi < landlockNetABI {
		t.Skipf("Landlock ABI %d does not restrict TCP", abi)
	}
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	addr := ln.Addr().String()
	port := ln.Addr().(*net.TCPAddr).Port
	cfg := fakeConfig(t, config.ScanDriverTrivy, "confine", "")
	cfg.Sandbox = config.ScanSandboxRequired
	cfg.SandboxAllowConnectPorts = []int{443}
	if got := confined(t, cfg, "c:"+addr); got["c:"+addr] != "denied" {
		t.Errorf("connect to an unlisted port: %v", got)
	}
	cfg.SandboxAllowConnectPorts = []int{443, port}
	if got := confined(t, cfg, "c:"+addr); got["c:"+addr] != "ok" {
		t.Errorf("connect to a listed port (%d): %v", port, got)
	}
}

// TestSandboxScan: a sandboxed scan whose report lies in an allowed path
// succeeds, and a sandboxed scanner that times out is killed with its
// process group as an unconfined one is.
func TestSandboxScan(t *testing.T) {
	requireLandlock(t)
	cfg := fakeConfig(t, config.ScanDriverTrivy, "ok", "trivy-report.json")
	cfg.Sandbox = config.ScanSandboxRequired
	cfg.SandboxAllowRead = []string{mustAbs(t, "testdata")}
	if rep, err := driverOf(t, cfg).Scan(context.Background(), []byte(`{"bomFormat":"CycloneDX"}`)); err != nil || len(rep.Findings) != 5 {
		t.Fatalf("sandboxed scan = %+v, %v", rep, err)
	}

	cfg = fakeConfig(t, config.ScanDriverTrivy, "spawn", "")
	cfg.Sandbox = config.ScanSandboxRequired
	pidDir := t.TempDir()
	cfg.SandboxAllowWrite = []string{pidDir}
	t.Setenv("TRIVY_FAKE_PID", filepath.Join(pidDir, "pid"))
	cfg.Timeout = config.Duration(time.Second)
	if _, err := driverOf(t, cfg).Scan(context.Background(), []byte("{}")); !errors.Is(err, ErrTimeout) {
		t.Fatalf("err = %v, want ErrTimeout", err)
	}
	raw, err := os.ReadFile(filepath.Join(pidDir, "pid")) //nolint:gosec // The test's own file.
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	waitGone(t, pid)
}

// TestLandlockRestrictThread confines one locked thread in this process,
// so the rule building is covered here and not only in the re-executed
// helper: the thread reads an allowed directory and file and is denied
// the rest. The goroutine never unlocks, so the runtime ends the confined
// thread with it.
func TestLandlockRestrictThread(t *testing.T) {
	abi := requireLandlock(t)
	if landlockHandledFS(abi)&landlockFSV1 != landlockFSV1 {
		t.Fatalf("ABI %d handles %#x, not every ABI 1 right", abi, landlockHandledFS(abi))
	}
	allowed, outside := t.TempDir(), t.TempDir()
	file := filepath.Join(t.TempDir(), "ca.pem")
	for _, f := range []string{filepath.Join(allowed, "a"), filepath.Join(outside, "b"), file} {
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	p := sandboxPolicy{read: []string{allowed, file, filepath.Join(outside, "missing")}, write: []string{t.TempDir()}, ports: []uint16{443}}
	type result struct {
		restrict          error
		allowed, file, in error
	}
	done := make(chan result)
	go func() {
		runtime.LockOSThread()
		var r result
		// As sandboxExec does first: an unprivileged thread may only
		// confine itself with no_new_privs set.
		if r.restrict = unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); r.restrict == nil {
			r.restrict = landlockRestrict(p, "/bin/true")
		}
		if r.restrict == nil {
			_, r.allowed = os.ReadFile(filepath.Join(allowed, "a")) //nolint:gosec // The test's own files.
			_, r.file = os.ReadFile(file)                           //nolint:gosec // As above.
			_, r.in = os.ReadFile(filepath.Join(outside, "b"))      //nolint:gosec // As above.
		}
		done <- r
	}()
	r := <-done
	if r.restrict != nil {
		t.Fatal(r.restrict)
	}
	if r.allowed != nil || r.file != nil {
		t.Errorf("allowed reads: %v, %v", r.allowed, r.file)
	}
	if !errors.Is(r.in, fs.ErrPermission) {
		t.Errorf("read outside = %v, want permission denied", r.in)
	}
}

// TestScannerReadPaths: a scanner directly under / opens only itself.
func TestScannerReadPaths(t *testing.T) {
	if got := scannerReadPaths("/opt/scanners/trivy"); !slices.Equal(got, []string{"/opt/scanners"}) {
		t.Errorf("got %v", got)
	}
	if got := scannerReadPaths("/trivy"); !slices.Equal(got, []string{"/trivy"}) {
		t.Errorf("got %v", got)
	}
}
