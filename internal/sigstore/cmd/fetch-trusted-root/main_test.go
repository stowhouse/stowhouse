package main

import (
	"bytes"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/testutil/fakesigstore"
)

func TestRun(t *testing.T) {
	fs, err := fakesigstore.New()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := fs.TrustedRootJSON()
	if err != nil {
		t.Fatal(err)
	}
	repo, err := fakesigstore.NewTUFRepository(raw)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(repo)
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	out := filepath.Join(dir, "trusted_root.json")

	var stderr bytes.Buffer
	if code := run([]string{"-out", out, "-tuf-url", srv.URL}, &stderr, repo.Root); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	if got, err := os.ReadFile(out); err != nil || !bytes.Equal(got, raw) {
		t.Errorf("written root differs (err %v)", err)
	}

	for _, tt := range []struct {
		name string
		args []string
		code int
		want string
	}{
		{"no out", []string{"-tuf-url", srv.URL}, 2, "-out is required"},
		{"bad flag", []string{"-nope"}, 2, "flag provided but not defined"},
		{"wrong TUF root", []string{"-out", out, "-tuf-url", srv.URL}, 1, "fetch-trusted-root: sigstore: tuf"},
		{"unwritable out", []string{"-out", filepath.Join(dir, "missing", "x.json"), "-tuf-url", srv.URL}, 1, "no such file"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var stderr bytes.Buffer
			root := repo.Root
			if tt.name == "wrong TUF root" {
				root = nil // The public-good TUF root does not sign the fake repository.
			}
			if code := run(tt.args, &stderr, root); code != tt.code || !strings.Contains(stderr.String(), tt.want) {
				t.Errorf("exit %d, stderr %q; want %d and %q", code, stderr.String(), tt.code, tt.want)
			}
		})
	}
}
