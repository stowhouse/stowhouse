package scan

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// fakeConfig configures one scanner of driver kind that runs this test
// binary as the fake scanner (TestMain) in mode, printing out.
func fakeConfig(t *testing.T, kind, mode, out string) config.Scan {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	prefix := config.ScanEnvPrefix(kind)
	t.Setenv(prefix+"FAKE_MODE", mode)
	if out != "" {
		t.Setenv(prefix+"FAKE_OUT", filepath.Join(mustAbs(t, "testdata"), out))
	}
	return config.Scan{Timeout: config.Duration(30 * time.Second), MaxOutputBytes: 1 << 20, TempDir: t.TempDir(),
		Scanners: []config.Scanner{{Name: "fake-" + kind, Driver: kind, Path: self, Args: []string{"--quiet"}}}}
}

func mustAbs(t *testing.T, p string) string {
	t.Helper()
	a, err := filepath.Abs(p)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func driverOf(t *testing.T, cfg config.Scan) Driver {
	t.Helper()
	ds, err := NewDrivers(cfg, nil)
	if err != nil || len(ds) != 1 {
		t.Fatalf("NewDrivers = %v, %v", ds, err)
	}
	return ds[0]
}

func TestExecTrivy(t *testing.T) {
	ctx := context.Background()
	d := driverOf(t, fakeConfig(t, config.ScanDriverTrivy, "ok", "trivy-report.json"))
	if d.Name() != "fake-trivy" || d.Kind() != config.ScanDriverTrivy {
		t.Errorf("driver = %s/%s", d.Name(), d.Kind())
	}
	rep, err := d.Scan(ctx, []byte(`{"bomFormat":"CycloneDX"}`))
	if err != nil || len(rep.Findings) != 5 || rep.ScannerVersion != "0.58.1" {
		t.Fatalf("scan = %+v, %v", rep, err)
	}
	// The temporary document is removed.
	if left, _ := os.ReadDir(d.(*execDriver).tempDir); len(left) != 0 {
		t.Errorf("left behind %v", left)
	}
	d = driverOf(t, fakeConfig(t, config.ScanDriverTrivy, "ok", "trivy-version.json"))
	if v, err := d.DBVersion(ctx); err != nil || v != "2@2026-11-20T06:13:57Z" {
		t.Errorf("DBVersion = %q, %v", v, err)
	}
}

func TestExecGrype(t *testing.T) {
	ctx := context.Background()
	d := driverOf(t, fakeConfig(t, config.ScanDriverGrype, "ok", "grype-report.json"))
	rep, err := d.Scan(ctx, []byte(`{"spdxVersion":"SPDX-2.3"}`))
	if err != nil || len(rep.Findings) != 3 {
		t.Fatalf("scan = %+v, %v", rep, err)
	}
	d = driverOf(t, fakeConfig(t, config.ScanDriverGrype, "ok", "grype-db-status.json"))
	if v, err := d.DBVersion(ctx); err != nil || v != "v6.0.2@2026-11-20T01:31:45Z" {
		t.Errorf("DBVersion = %q, %v", v, err)
	}
}

func TestExecReportRefused(t *testing.T) {
	// The fake prints the database status where a report is expected.
	d := driverOf(t, fakeConfig(t, config.ScanDriverGrype, "ok", "grype-db-status.json"))
	if _, err := d.Scan(context.Background(), []byte("{}")); !errors.Is(err, ErrInvalid) {
		t.Errorf("scan = %v, want ErrInvalid", err)
	}
	d = driverOf(t, fakeConfig(t, config.ScanDriverTrivy, "ok", "grype-report.json"))
	if _, err := d.DBVersion(context.Background()); err != nil {
		t.Errorf("a version without a database is unknown, not an error: %v", err)
	}
	d = driverOf(t, fakeConfig(t, config.ScanDriverGrype, "ok", "trivy-report.json"))
	if _, err := d.DBVersion(context.Background()); !errors.Is(err, ErrInvalid) {
		t.Errorf("DBVersion = %v, want ErrInvalid", err)
	}
}

func TestExecFailure(t *testing.T) {
	d := driverOf(t, fakeConfig(t, config.ScanDriverTrivy, "fail", ""))
	_, err := d.Scan(context.Background(), []byte("{}"))
	if err == nil || !strings.Contains(err.Error(), "exit status 3") || !strings.Contains(err.Error(), "noise FATAL database locked") {
		t.Fatalf("err = %v", err)
	}
	if len(err.Error()) > maxStderr+200 {
		t.Errorf("error of %d bytes; stderr is not bounded", len(err.Error()))
	}
	// A binary that does not exist fails without stderr.
	cfg := fakeConfig(t, config.ScanDriverTrivy, "ok", "")
	cfg.Scanners[0].Path = "/nonexistent/trivy"
	if _, err := driverOf(t, cfg).DBVersion(context.Background()); err == nil {
		t.Error("missing binary ran")
	}
}

func TestExecEnvironment(t *testing.T) {
	t.Setenv("STOWHOUSE_POSTGRES_DSN", "postgres://secret")
	t.Setenv("PASSED_THROUGH", "yes")
	t.Setenv("GRYPE_LEAK", "no")
	cfg := fakeConfig(t, config.ScanDriverTrivy, "env", "")
	cfg.Scanners[0].Env = []string{"PASSED_THROUGH"}
	_, err := driverOf(t, cfg).Scan(context.Background(), []byte("{}"))
	if err == nil {
		t.Fatal("env mode succeeded")
	}
	msg := err.Error()
	for _, want := range []string{"TRIVY_FAKE_MODE=env", "PASSED_THROUGH=yes", "PATH="} {
		if !strings.Contains(msg, want) {
			t.Errorf("scanner environment lacks %s: %s", want, msg)
		}
	}
	for _, leak := range []string{"secret", "GRYPE_LEAK"} {
		if strings.Contains(msg, leak) {
			t.Errorf("scanner environment has %s: %s", leak, msg)
		}
	}
	// HOME never passes, even when named: each run gets its own.
	env := scannerEnv([]string{"HOME=/h", "TMPDIR=/t", "noequals", "X=1"}, "TRIVY_", []string{"HOME"})
	if !slices.Equal(env, []string{"TMPDIR=/t"}) {
		t.Errorf("scannerEnv = %v", env)
	}
	// Variables that would change the output, configuration, exit code or
	// ignore list are stripped, by prefix or when named.
	env = scannerEnv([]string{"TRIVY_FORMAT=table", "TRIVY_OUTPUT=/x", "TRIVY_TEMPLATE=x", "TRIVY_EXIT_CODE=1",
		"TRIVY_IGNOREFILE=/x", "TRIVY_CONFIG=/x", "TRIVY_SEVERITY=HIGH", "GRYPE_OUTPUT=table", "GRYPE_FILE=/x",
		"GRYPE_FAIL_ON_SEVERITY=high", "GRYPE_CONFIG=/x", "TRIVY_IGNORE_POLICY=/p", "GRYPE_IGNORE_STATES=wont-fix", "GRYPE_EXCLUDE=x",
		"GRYPE_ONLY_FIXED=true"}, "TRIVY_", []string{"GRYPE_OUTPUT", "GRYPE_FILE", "GRYPE_FAIL_ON_SEVERITY", "GRYPE_CONFIG",
		"GRYPE_IGNORE_STATES", "GRYPE_EXCLUDE", "GRYPE_ONLY_FIXED"})
	if !slices.Equal(env, []string{"TRIVY_SEVERITY=HIGH"}) {
		t.Errorf("scannerEnv kept a fixed variable: %v", env)
	}
}

// childEnv runs the fake scanner of kind in env mode, whose environment
// the failed run reports, and returns the variables the child saw.
func childEnv(t *testing.T, cfg config.Scan) map[string]string {
	t.Helper()
	_, err := driverOf(t, cfg).Scan(context.Background(), []byte("{}"))
	if err == nil {
		t.Fatal("env mode succeeded")
	}
	msg := err.Error()
	got := map[string]string{}
	for _, kv := range strings.Fields(msg[strings.Index(msg, "exit status 1")+len("exit status 1"):]) {
		if k, v, ok := strings.Cut(kv, "="); ok {
			got[strings.TrimPrefix(k, ": ")] = v
		}
	}
	return got
}

// inside reports whether path is dir or beneath it.
func inside(dir, path string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// TestExecHomeIsolation: the scanner's HOME and XDG directories are inside
// the private directory of the run, whatever HOME the service account has,
// so its configuration there cannot reach a scan.
func TestExecHomeIsolation(t *testing.T) {
	for _, kind := range []string{config.ScanDriverTrivy, config.ScanDriverGrype} {
		t.Run(kind, func(t *testing.T) {
			home := t.TempDir()
			for _, f := range []string{".grype.yaml", ".trivy.yaml"} {
				if err := os.WriteFile(filepath.Join(home, f), []byte("ignore: [{vulnerability: CVE-1}]\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("HOME", home)
			t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg-config"))
			cfg := fakeConfig(t, kind, "env", "")
			got := childEnv(t, cfg)
			if got["HOME"] == "" || inside(home, got["HOME"]) || !inside(cfg.TempDir, got["HOME"]) || got["HOME"] == cfg.TempDir {
				t.Errorf("HOME = %q; want a directory beneath %s, not %s", got["HOME"], cfg.TempDir, home)
			}
			for _, name := range []string{"XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME"} {
				if !inside(got["HOME"], got[name]) || got[name] == got["HOME"] {
					t.Errorf("%s = %q; want a directory beneath HOME %s", name, got[name], got["HOME"])
				}
			}
			for _, f := range []string{".grype.yaml", ".trivy.yaml"} {
				if _, err := os.Stat(filepath.Join(got["HOME"], f)); err == nil {
					t.Errorf("%s of the external home is in the scanner's home", f)
				}
			}
			// Another run gets another home.
			if again := childEnv(t, cfg); again["HOME"] == got["HOME"] {
				t.Errorf("two runs shared HOME %s", got["HOME"])
			}
		})
	}
}

// TestExecExplicitCache: a cache the operator sets (TRIVY_CACHE_DIR,
// GRYPE_DB_CACHE_DIR, an XDG variable named in env) reaches the scanner
// unchanged, and the run's own XDG directories fill only what is unset.
func TestExecExplicitCache(t *testing.T) {
	cache := t.TempDir()
	t.Setenv("TRIVY_CACHE_DIR", cache)
	t.Setenv("GRYPE_DB_CACHE_DIR", cache)
	t.Setenv("XDG_CACHE_HOME", cache)
	cfg := fakeConfig(t, config.ScanDriverTrivy, "env", "")
	cfg.Scanners[0].Env = []string{"XDG_CACHE_HOME"}
	got := childEnv(t, cfg)
	if got["TRIVY_CACHE_DIR"] != cache || got["XDG_CACHE_HOME"] != cache {
		t.Errorf("explicit cache changed: TRIVY_CACHE_DIR=%q XDG_CACHE_HOME=%q, want %q", got["TRIVY_CACHE_DIR"], got["XDG_CACHE_HOME"], cache)
	}
	if _, ok := got["GRYPE_DB_CACHE_DIR"]; ok {
		t.Error("a Trivy scanner got GRYPE_DB_CACHE_DIR")
	}
	if !inside(cfg.TempDir, got["XDG_CONFIG_HOME"]) || !inside(cfg.TempDir, got["XDG_DATA_HOME"]) || !inside(cfg.TempDir, got["HOME"]) {
		t.Errorf("unset XDG directories and HOME are not in the run directory: %v", got)
	}

	cfg = fakeConfig(t, config.ScanDriverGrype, "env", "")
	if got = childEnv(t, cfg); got["GRYPE_DB_CACHE_DIR"] != cache || !inside(cfg.TempDir, got["XDG_CACHE_HOME"]) {
		t.Errorf("grype env: GRYPE_DB_CACHE_DIR=%q XDG_CACHE_HOME=%q", got["GRYPE_DB_CACHE_DIR"], got["XDG_CACHE_HOME"])
	}
}

func TestExecTimeout(t *testing.T) {
	cfg := fakeConfig(t, config.ScanDriverTrivy, "hang", "")
	cfg.Timeout = config.Duration(200 * time.Millisecond)
	start := time.Now()
	_, err := driverOf(t, cfg).Scan(context.Background(), []byte("{}"))
	if !errors.Is(err, ErrTimeout) {
		t.Errorf("err = %v, want ErrTimeout", err)
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Errorf("a hung scanner took %s to stop", took)
	}
}

// TestExecTimeoutKillsGroup: a timeout kills the scanner's whole process
// group, so a helper it started does not outlive it.
func TestExecTimeoutKillsGroup(t *testing.T) {
	cfg := fakeConfig(t, config.ScanDriverTrivy, "spawn", "")
	pidFile := filepath.Join(t.TempDir(), "pid")
	t.Setenv("TRIVY_FAKE_PID", pidFile)
	cfg.Timeout = config.Duration(time.Second)
	if _, err := driverOf(t, cfg).Scan(context.Background(), []byte("{}")); !errors.Is(err, ErrTimeout) {
		t.Fatalf("err = %v, want ErrTimeout", err)
	}
	raw, err := os.ReadFile(pidFile) //nolint:gosec // The test's own file.
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	waitGone(t, pid)
}

// waitGone fails the test unless the scanner's helper pid is gone within
// 10s.
func waitGone(t *testing.T, pid int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		// The helper, killed and reparented, is gone once reaped.
		if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
			return
		}
		if time.Now().After(deadline) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			t.Fatalf("helper %d outlived the timed-out scanner", pid)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestKillGroupGone: killing a group that has already exited is
// os.ErrProcessDone, so a scan that finishes as its context is cancelled
// is not counted a failure.
func TestKillGroupGone(t *testing.T) {
	cmd := exec.CommandContext(context.Background(), "/bin/sh", "-c", "exit 0")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	if err := killGroup(cmd.Process.Pid); !errors.Is(err, os.ErrProcessDone) {
		t.Errorf("killGroup of an exited group = %v, want os.ErrProcessDone", err)
	}
}

func TestExecOutputBound(t *testing.T) {
	cfg := fakeConfig(t, config.ScanDriverTrivy, "flood", "")
	_, err := driverOf(t, cfg).Scan(context.Background(), []byte("{}"))
	if !errors.Is(err, ErrOutputTooLarge) {
		t.Errorf("err = %v, want ErrOutputTooLarge", err)
	}
}

func TestExecTempFile(t *testing.T) {
	// The scanner runs in a private directory of its own (0700) holding
	// the document (0600), and both are gone afterwards.
	cfg := fakeConfig(t, config.ScanDriverTrivy, "probe", "")
	_, err := driverOf(t, cfg).Scan(context.Background(), []byte("{}"))
	if err == nil {
		t.Fatal("probe mode succeeded")
	}
	var cwd, file string
	var fileMode, dirMode os.FileMode
	_, report, found := strings.Cut(err.Error(), "cwd=")
	if !found {
		t.Fatalf("no probe output in %q", err)
	}
	if _, serr := fmt.Sscanf("cwd="+report, "cwd=%s file=%s filemode=%o dirmode=%o", &cwd, &file, &fileMode, &dirMode); serr != nil {
		t.Fatalf("probe output %q: %v", report, serr)
	}
	// The temporary directory may sit behind a symbolic link (/tmp on macOS).
	resolved, _ := filepath.EvalSymlinks(cfg.TempDir)
	if cwd != filepath.Dir(file) && cwd != filepath.Join(resolved, filepath.Base(filepath.Dir(file))) {
		t.Errorf("scanner ran in %s, not the document's directory %s", cwd, filepath.Dir(file))
	}
	if filepath.Dir(filepath.Dir(file)) != cfg.TempDir || !strings.HasPrefix(filepath.Base(filepath.Dir(file)), "stowhouse-scan-") {
		t.Errorf("document %s is not in a private directory under %s", file, cfg.TempDir)
	}
	if fileMode != 0o600 || dirMode != 0o700 {
		t.Errorf("modes: file %o, directory %o; want 600 and 700", fileMode, dirMode)
	}
	if _, err := os.Stat(filepath.Dir(file)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the scan directory outlived the scan: %v", err)
	}
	if left, _ := os.ReadDir(cfg.TempDir); len(left) != 0 {
		t.Errorf("left in the temporary directory: %v", left)
	}
	// The version command runs in a private directory too, also removed.
	cfg = fakeConfig(t, config.ScanDriverTrivy, "ok", "trivy-version.json")
	if _, err := driverOf(t, cfg).DBVersion(context.Background()); err != nil {
		t.Fatal(err)
	}
	if left, _ := os.ReadDir(cfg.TempDir); len(left) != 0 {
		t.Errorf("left after the version command: %v", left)
	}

	cfg = fakeConfig(t, config.ScanDriverTrivy, "ok", "trivy-report.json")
	cfg.TempDir = filepath.Join(t.TempDir(), "missing")
	if _, err := driverOf(t, cfg).Scan(context.Background(), []byte("{}")); err == nil || !strings.Contains(err.Error(), "temporary file") {
		t.Errorf("err = %v", err)
	}
	// An empty document makes the fake refuse its file.
	cfg = fakeConfig(t, config.ScanDriverTrivy, "ok", "trivy-report.json")
	if _, err := driverOf(t, cfg).Scan(context.Background(), nil); err == nil || !strings.Contains(err.Error(), "exit status 4") {
		t.Errorf("empty document: %v", err)
	}
}

func TestNewDriversUnknown(t *testing.T) {
	if _, err := NewDrivers(config.Scan{Scanners: []config.Scanner{{Name: "x", Driver: "clair", Path: "/x"}}}, nil); err == nil {
		t.Error("unknown driver accepted")
	}
}

func TestBuffers(t *testing.T) {
	called := false
	b := &boundedBuffer{limit: 4, exceeded: func() { called = true }}
	if n, err := b.Write([]byte("abcd")); n != 4 || err != nil || b.over() {
		t.Fatalf("write within = %d, %v", n, err)
	}
	if _, err := b.Write([]byte("e")); !errors.Is(err, ErrOutputTooLarge) || !called || !b.over() || string(b.Bytes()) != "abcd" {
		t.Errorf("write past = %v, called %v", err, called)
	}
	tb := &tailBuffer{limit: 5}
	_, _ = tb.Write([]byte("hello "))
	_, _ = tb.Write([]byte("wor\x00ld\xff"))
	if got := tb.String(); got != "r ld" {
		t.Errorf("tail = %q, want %q", got, "r ld")
	}
	if s := errorText(errors.New("a\x00b\xff" + strings.Repeat("c", meta.MaxScanErrorBytes))); len(s) > meta.MaxScanErrorBytes || strings.ContainsRune(s, 0) || !strings.HasPrefix(s, "ab") {
		t.Errorf("errorText = %d bytes", len(s))
	}
}
