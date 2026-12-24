package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// importTarget points the commands at a new, empty store and blob store.
func importTarget(t *testing.T) *testutil.Store {
	t.Helper()
	store := testutil.NewStore()
	dir := t.TempDir()
	oldMeta, oldBlobs := openMeta, openBlobs
	openMeta = func(context.Context, config.Metadata) (meta.Store, error) { return store, nil }
	// Each command closes its blob store: a new one on the same directory.
	openBlobs = func(ctx context.Context, _ config.Blob) (blob.Store, error) { return blob.NewFS(ctx, dir) }
	t.Cleanup(func() { openMeta, openBlobs = oldMeta, oldBlobs })
	return store
}

// lockHeld is a store whose import lock another process holds.
type lockHeld struct{ meta.Store }

func (lockHeld) TryLock(context.Context, string) (func(), bool, error) { return nil, false, nil }

// TestCLIImport exports a bundle, imports it into another installation,
// imports it again (nothing written) and checks the usage errors.
func TestCLIImport(t *testing.T) {
	cfg, pub := bundleEnv(t)
	out := filepath.Join(t.TempDir(), "b.tar")
	if code, _, errOut := runCLI(t, "", "export", "-config", cfg, "-out", out, "-signing-key-env", "STOWHOUSE_TEST_BUNDLE_KEY", "-repos", "npm-internal"); code != 0 {
		t.Fatalf("export: exit %d: %s", code, errOut)
	}
	target := importTarget(t)
	code, stdout, errOut := runCLI(t, "", "import", "-config", cfg, "-trusted-key", pub, "-skip-publish-policy", out)
	if code != 0 || !strings.Contains(stdout, "hosted_version: 1 written") || !strings.Contains(stdout, "signed by") {
		t.Fatalf("import: exit %d: %s %s", code, stdout, errOut)
	}
	if _, err := target.GetHostedVersion(t.Context(), "npm-internal", "pkg", "1.0.0"); err != nil {
		t.Errorf("imported version: %v", err)
	}
	code, stdout, errOut = runCLI(t, "", "import", "-config", cfg, "-trusted-key", pub, "-on-conflict", "skip", out)
	if code != 0 || !strings.Contains(stdout, "hosted_version: 0 written, 1 identical") {
		t.Errorf("repeat: exit %d: %s %s", code, stdout, errOut)
	}

	old := openMeta
	openMeta = func(context.Context, config.Metadata) (meta.Store, error) { return lockHeld{target}, nil }
	if code, _, errOut := runCLI(t, "", "import", "-config", cfg, "-trusted-key", pub, out); code != 3 {
		t.Errorf("locked: exit %d: %s", code, errOut)
	}
	openMeta = old

	dir := t.TempDir()
	notPEM := filepath.Join(dir, "not.pem")
	writeFile(t, notPEM, "not a key")
	tampered := filepath.Join(dir, "tampered.tar")
	b, err := os.ReadFile(out) //nolint:gosec // A test path.
	if err != nil {
		t.Fatal(err)
	}
	b[len(b)/2] ^= 1
	writeFile(t, tampered, string(b))
	for name, tc := range map[string]struct {
		args []string
		code int
	}{
		"no file":                     {[]string{"import", "-config", cfg, "-trusted-key", pub}, 2},
		"no key":                      {[]string{"import", "-config", cfg, out}, 2},
		"no config":                   {[]string{"import", "-trusted-key", pub, out}, 2},
		"bad flag":                    {[]string{"import", "-nope"}, 2},
		"bad mode":                    {[]string{"import", "-config", cfg, "-trusted-key", pub, "-on-conflict", "merge", out}, 2},
		"federation alone":            {[]string{"import", "-config", cfg, "-trusted-key", pub, "-import-federation", out}, 2},
		"skip credential check alone": {[]string{"import", "-config", cfg, "-trusted-key", pub, "-skip-credential-env-check", out}, 2},
		"missing config":              {[]string{"import", "-config", filepath.Join(dir, "none.yaml"), "-trusted-key", pub, out}, 1},
		"bad key":                     {[]string{"import", "-config", cfg, "-trusted-key", notPEM, out}, 1},
		"missing key file":            {[]string{"import", "-config", cfg, "-trusted-key", filepath.Join(dir, "none.pub"), out}, 1},
		"missing bundle":              {[]string{"import", "-config", cfg, "-trusted-key", pub, filepath.Join(dir, "none.tar")}, 1},
		"tampered":                    {[]string{"import", "-config", cfg, "-trusted-key", pub, tampered}, 1},
		"unsigned refused":            {[]string{"import", "-config", cfg, "-allow-unsigned", out}, 1},
	} {
		if code, _, errOut := runCLI(t, "", tc.args...); code != tc.code {
			t.Errorf("%s: exit %d, want %d: %s", name, code, tc.code, errOut)
		}
	}
}
