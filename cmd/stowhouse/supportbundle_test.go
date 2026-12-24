package main

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func runSupportBundle(args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = run(append([]string{"support-bundle"}, args...), strings.NewReader(""), &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestSupportBundleFile(t *testing.T) {
	const password = "s3cr3t-never-printed"
	t.Setenv("STATUS_TEST_DSN", "postgres://u:"+password+"@127.0.0.1:1/db")
	cfg := statusConfig(t, "public")
	base := []string{"-config", cfg, "-server", "http://127.0.0.1:1"}
	dir := t.TempDir()
	out := filepath.Join(dir, "support.zip")
	code, stdout, stderr := runSupportBundle(append(base, "-out", out)...)
	if code != 0 || stdout != "" || !strings.Contains(stderr, "schema.json is left out") || !strings.Contains(stderr, "Read it before you send it") {
		t.Fatalf("exit %d, stdout %q, stderr %s", code, stdout, stderr)
	}
	if strings.Contains(stderr, password) {
		t.Errorf("the password is printed: %s", stderr)
	}
	fi, err := os.Stat(out)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, want 0600", fi.Mode())
	}
	before, err := os.ReadFile(out) //nolint:gosec // In t.TempDir.
	if err != nil {
		t.Fatal(err)
	}
	if _, err := zip.NewReader(bytes.NewReader(before), int64(len(before))); err != nil {
		t.Error(err)
	}

	// Never over anything that is there, a dangling link included.
	link := filepath.Join(dir, "link.zip")
	if err := os.Symlink(filepath.Join(dir, "target.zip"), link); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{out, link, dir} {
		if code, _, stderr := runSupportBundle(append(base, "-out", path)...); code != 1 || !strings.Contains(stderr, "file exists") {
			t.Errorf("-out %s: exit %d, %s", path, code, stderr)
		}
	}
	if after, err := os.ReadFile(out); err != nil || !bytes.Equal(before, after) { //nolint:gosec // In t.TempDir.
		t.Errorf("the existing file changed (%v)", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "target.zip")); err == nil {
		t.Error("the bundle was written through a link")
	}

	if code, stdout, _ := runSupportBundle(append(base, "-out", "-")...); code != 0 || !strings.HasPrefix(stdout, "PK") {
		t.Errorf("-out -: exit %d, stdout %.10q", code, stdout)
	}
	if code, _, stderr := runSupportBundle(base...); code != 2 || !strings.Contains(stderr, "usage: stowhouse support-bundle") {
		t.Errorf("without -out: exit %d, %s", code, stderr)
	}
	if code, _, stderr := runSupportBundle(append(base, "-out", filepath.Join(dir, "x.zip"), "-metrics-token-env", "STOWHOUSE_TEST_UNSET")...); code != 1 || !strings.Contains(stderr, "STOWHOUSE_TEST_UNSET") {
		t.Errorf("an unset token variable: exit %d, %s", code, stderr)
	}
}
