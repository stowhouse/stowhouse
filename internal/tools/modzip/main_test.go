package main

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	const gomod = "module example.com/acme/client\n\ngo 1.26.0\n"
	dir, out := t.TempDir(), filepath.Join(t.TempDir(), "client_1.2.3")
	for name, body := range map[string]string{"go.mod": gomod, "client.go": "package client\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var stderr bytes.Buffer
	if code := run([]string{"-dir", dir, "-version", "v1.2.3", "-out", out}, &stderr); code != 0 {
		t.Fatalf("run = %d, stderr %s", code, stderr.String())
	}
	if got, err := os.ReadFile(out + ".mod"); err != nil || string(got) != gomod { //nolint:gosec // The test's own file.
		t.Errorf("go.mod = %q, %v", got, err)
	}
	z, err := zip.OpenReader(out + ".zip")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = z.Close() }()
	var names []string
	for _, f := range z.File {
		names = append(names, f.Name)
	}
	slices.Sort(names)
	if want := []string{"example.com/acme/client@v1.2.3/client.go", "example.com/acme/client@v1.2.3/go.mod"}; !slices.Equal(names, want) {
		t.Errorf("zip holds %q, want %q", names, want)
	}
}

func TestRunRefuses(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/acme/client\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "x")
	for _, tt := range []struct {
		name string
		args []string
		code int
		want string
	}{
		{"no version", []string{"-dir", dir, "-out", out}, 2, "Usage"},
		{"no v", []string{"-dir", dir, "-version", "1.2.3", "-out", out}, 1, "modzip:"},
		{"a major version the path lacks", []string{"-dir", dir, "-version", "v2.0.0", "-out", out}, 1, "has to end in /v2"},
		{"no module", []string{"-dir", t.TempDir(), "-version", "v1.2.3", "-out", out}, 1, "go.mod"},
	} {
		var stderr bytes.Buffer
		if code := run(tt.args, &stderr); code != tt.code || !strings.Contains(stderr.String(), tt.want) {
			t.Errorf("%s: run = %d, stderr %q; want %d with %q", tt.name, code, stderr.String(), tt.code, tt.want)
		}
	}
}
