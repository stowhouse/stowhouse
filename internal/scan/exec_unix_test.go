//go:build unix

package scan

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
)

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
