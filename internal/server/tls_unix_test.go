//go:build unix

package server

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// TestTLSFilesPipe checks a pipe named as the key is refused and does not
// block. It is here for Mkfifo, which only Unix has.
func TestTLSFilesPipe(t *testing.T) {
	certPEM, keyPEM := testutil.NewCA(t).Issue(t, time.Now().Add(time.Hour), "stowhouse.example")
	dir := t.TempDir()
	both := filepath.Join(dir, "both.pem")
	if err := os.WriteFile(both, append(append([]byte{}, keyPEM...), certPEM...), 0o600); err != nil {
		t.Fatal(err)
	}
	pipe := filepath.Join(dir, "pipe")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := DescribeTLS(config.TLS{CertFile: both, KeyFile: pipe}); err == nil || !strings.Contains(err.Error(), "is not a regular file") {
		t.Errorf("a pipe: %v", err)
	}
}
