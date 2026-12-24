package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
)

// TestCheckConfigTLS checks check-config reads the files of server.tls,
// describes the certificate and refuses a pair the server would not start
// with (ADR 0093).
func TestCheckConfigTLS(t *testing.T) {
	example, err := os.ReadFile(filepath.Join("..", "..", "examples", "stowhouse.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	ca, dir := testutil.NewCA(t), t.TempDir()
	certPEM, keyPEM := ca.Issue(t, time.Now().Add(time.Hour), "stowhouse.example.com")
	_, other := ca.Issue(t, time.Now().Add(time.Hour))
	crt, key := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	file := filepath.Join(dir, "c.yaml")
	writeFile(t, crt, string(certPEM))
	writeFile(t, file, strings.Replace(string(example), "\nserver:\n", "\nserver:\n  tls: {cert_file: "+crt+", key_file: "+key+"}\n", 1))
	for _, tc := range []struct {
		key  []byte
		code int
		want string
	}{
		{keyPEM, 0, "# server.tls: certificate for localhost, stowhouse.example.com, 127.0.0.1, valid until "},
		{other, 1, "stowhouse: server.tls: cert_file " + crt + " with key_file " + key + ": "},
	} {
		writeFile(t, key, string(tc.key))
		var out, errOut bytes.Buffer
		if code := run([]string{"check-config", "-config", file}, strings.NewReader(""), &out, &errOut); code != tc.code || !strings.Contains(out.String()+errOut.String(), tc.want) {
			t.Errorf("exit %d, want %d and %q:\n%.400s%s", code, tc.code, tc.want, out.String(), errOut.String())
		}
	}
}
