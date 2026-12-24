package main

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/testutil/fakesigstore"
)

// withStaging adds a second hosted npm repository to the configuration at
// cfg, which an import can rename into.
func withStaging(t *testing.T, cfg string) {
	t.Helper()
	b, err := os.ReadFile(cfg) //nolint:gosec // A test path.
	if err != nil {
		t.Fatal(err)
	}
	s := strings.Replace(string(b), "  - name: npm-internal\n", "  - name: npm-staging\n    format: npm\n    type: hosted\n  - name: npm-internal\n", 1)
	if s == string(b) {
		t.Fatal("npm-internal not found in the example configuration")
	}
	writeFile(t, cfg, s)
}

// TestCLIExportGroup exports a group by name: it is expanded to its
// members, and the command says so.
func TestCLIExportGroup(t *testing.T) {
	cfg, pub := bundleEnv(t)
	out := filepath.Join(t.TempDir(), "b.tar")
	code, _, errOut := runCLI(t, "", "export", "-config", cfg, "-out", out, "-signing-key-env", "STOWHOUSE_TEST_BUNDLE_KEY", "-repos", "npm-all")
	if code != 0 || !strings.Contains(errOut, `group "npm-all" expanded to its members npm-internal,npm`) {
		t.Fatalf("export: exit %d: %s", code, errOut)
	}
	if code, stdout, errOut := runCLI(t, "", "bundle", "verify", "-trusted-key", pub, out); code != 0 || !strings.Contains(stdout, "hosted_version v1") {
		t.Errorf("verify: exit %d: %s %s", code, stdout, errOut)
	}
}

// TestCLIIncrementalAndMap exports a bundle and an increment on it, and
// imports the bundle under another repository name, then the increment.
func TestCLIIncrementalAndMap(t *testing.T) {
	cfg, pub := bundleEnv(t)
	withStaging(t, cfg)
	dir := t.TempDir()
	base, inc := filepath.Join(dir, "base.tar"), filepath.Join(dir, "inc.tar")
	args := []string{"export", "-config", cfg, "-signing-key-env", "STOWHOUSE_TEST_BUNDLE_KEY", "-repos", "npm-internal"}
	if code, _, errOut := runCLI(t, "", append(args, "-out", base)...); code != 0 {
		t.Fatalf("export: exit %d: %s", code, errOut)
	}
	code, _, errOut := runCLI(t, "", append(args, "-out", inc, "-since", base)...)
	if code != 0 || !strings.Contains(errOut, "incremental on") || !strings.Contains(errOut, "unchanged and left out") {
		t.Fatalf("incremental export: exit %d: %s", code, errOut)
	}
	code, stdout, errOut := runCLI(t, "", "bundle", "verify", "-trusted-key", pub, inc)
	if code != 0 || !strings.Contains(stdout, "incremental on bundle") || strings.Contains(stdout, "hosted_version") {
		t.Errorf("verify: exit %d: %s %s", code, stdout, errOut)
	}
	for name, since := range map[string]string{"missing": filepath.Join(dir, "none.tar"), "not a bundle": cfg} {
		if code, _, errOut := runCLI(t, "", append(args, "-out", filepath.Join(dir, name+".tar"), "-since", since)...); code != 1 || !strings.Contains(errOut, "-since") && name != "missing" {
			t.Errorf("-since %s: exit %d: %s", name, code, errOut)
		}
	}

	target := importTarget(t)
	code, stdout, errOut = runCLI(t, "", "import", "-config", cfg, "-trusted-key", pub, "-skip-publish-policy", "-map", "npm-internal=npm-staging", base)
	if code != 0 || !strings.Contains(stdout, "hosted_version: 1 written") {
		t.Fatalf("import -map: exit %d: %s %s", code, stdout, errOut)
	}
	if _, err := target.GetHostedVersion(t.Context(), "npm-staging", "pkg", "1.0.0"); err != nil {
		t.Errorf("version in the destination: %v", err)
	}
	if _, err := target.GetHostedVersion(t.Context(), "npm-internal", "pkg", "1.0.0"); err == nil {
		t.Error("version in the source's repository name")
	}
	// The increment is empty and its blobs are held: it imports, and says
	// it builds on a bundle the renamed import finished.
	code, stdout, errOut = runCLI(t, "", "import", "-config", cfg, "-trusted-key", pub, "-skip-publish-policy", "-map", "npm-internal=npm-staging", inc)
	if code != 1 || !strings.Contains(errOut, "holds no records for") {
		t.Errorf("an empty increment names no repository to map: exit %d: %s %s", code, stdout, errOut)
	}
	code, stdout, errOut = runCLI(t, "", "import", "-config", cfg, "-trusted-key", pub, "-skip-publish-policy", inc)
	if code != 0 || !strings.Contains(stdout, `incremental on bundle "`) {
		t.Errorf("import increment: exit %d: %s %s", code, stdout, errOut)
	}
}

// TestCLIKeylessAndMapUsage checks the setup errors of the new flags.
func TestCLIKeylessAndMapUsage(t *testing.T) {
	cfg, pub := bundleEnv(t)
	dir := t.TempDir()
	out := filepath.Join(dir, "b.tar")
	bad := filepath.Join(dir, "ids.json")
	writeFile(t, bad, `[{"issuer":"https://x.test"}]`)
	in := filepath.Join(dir, "in.tar")
	writeFile(t, in, "not a bundle")
	for name, tc := range map[string]struct {
		args []string
		code int
	}{
		"keyless unset token":       {[]string{"export", "-config", cfg, "-out", out, "-sigstore-token-env", "STOWHOUSE_TEST_UNSET"}, 1},
		"keyless and unsigned":      {[]string{"export", "-config", cfg, "-out", out, "-unsigned", "-sigstore-token-env", "X"}, 2},
		"fulcio without token":      {[]string{"export", "-config", cfg, "-out", out, "-unsigned", "-fulcio-url", "https://f.test"}, 2},
		"verify identity bad pair":  {[]string{"bundle", "verify", "-trusted-identity", "noequals", in}, 1},
		"verify identity file bad":  {[]string{"bundle", "verify", "-trusted-identities", bad, in}, 1},
		"verify identity file none": {[]string{"bundle", "verify", "-trusted-identities", filepath.Join(dir, "none.json"), in}, 1},
		"verify root missing":       {[]string{"bundle", "verify", "-trusted-identity", "https://x.test=y", "-sigstore-trusted-root", filepath.Join(dir, "none.json"), in}, 1},
		"verify identity only":      {[]string{"bundle", "verify", "-trusted-identity", "https://x.test=y", in}, 1},
		"import map bad":            {[]string{"import", "-config", cfg, "-trusted-key", pub, "-map", "nosrcdst", in}, 2},
		"import map twice":          {[]string{"import", "-config", cfg, "-trusted-key", pub, "-map", "a=b", "-map", "a=c", in}, 2},
		"import identity bad":       {[]string{"import", "-config", cfg, "-trusted-identity", "noequals", in}, 1},
	} {
		if code, _, errOut := runCLI(t, "", tc.args...); code != tc.code {
			t.Errorf("%s: exit %d, want %d: %s", name, code, tc.code, errOut)
		}
	}
}

// TestCLIVerifyKeyless verifies a bundle signed keylessly (by the fake
// sigstore) under the identity and trusted root the operator names.
func TestCLIVerifyKeyless(t *testing.T) {
	cfg, _ := bundleEnv(t)
	dir := t.TempDir()
	unsigned := filepath.Join(dir, "u.tar")
	if code, _, errOut := runCLI(t, "", "export", "-config", cfg, "-out", unsigned, "-unsigned", "-repos", "npm-internal"); code != 0 {
		t.Fatalf("export: exit %d: %s", code, errOut)
	}
	fake, err := fakesigstore.New()
	if err != nil {
		t.Fatal(err)
	}
	id := fakesigstore.GitHubRun("acme/mirror", ".github/workflows/export.yml", "refs/heads/main")
	rootFile := filepath.Join(dir, "trusted_root.json")
	rootJSON, err := fake.TrustedRootJSON()
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, rootFile, string(rootJSON))

	// Replace the empty bundle.sig by a keyless signature of bundle.json.
	f, err := os.Open(unsigned) //nolint:gosec // A test path.
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var out bytes.Buffer
	tr, tw := tar.NewReader(f), tar.NewWriter(&out)
	var manifest []byte
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		switch h.Name {
		case "bundle.json":
			manifest = data
		case "bundle.sig":
			sb, err := fake.SignBlob(id, manifest, fakesigstore.Options{})
			if err != nil {
				t.Fatal(err)
			}
			data = []byte(`{"signatures":[{"alg":"sigstore","bundle":` + string(sb) + `}]}`)
		}
		h.Size = int64(len(data))
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	signed := filepath.Join(dir, "k.tar")
	writeFile(t, signed, out.String())

	pair := id.Issuer + "=" + id.Subject
	code, stdout, errOut := runCLI(t, "", "bundle", "verify", "-trusted-identity", pair, "-sigstore-trusted-root", rootFile, signed)
	if code != 0 || !strings.Contains(stdout, "signed by sigstore:"+id.Subject) {
		t.Fatalf("verify: exit %d: %s %s", code, stdout, errOut)
	}
	idFile := filepath.Join(dir, "ids.json")
	writeFile(t, idFile, `[{"issuer":"`+id.Issuer+`","subject_regex":"https://github.com/acme/mirror/.*"}]`)
	if code, _, errOut := runCLI(t, "", "bundle", "verify", "-trusted-identities", idFile, "-sigstore-trusted-root", rootFile, signed); code != 0 {
		t.Errorf("verify by regex: exit %d: %s", code, errOut)
	}
	for name, args := range map[string][]string{
		"other identity":   {"bundle", "verify", "-trusted-identity", id.Issuer + "=https://example.test/other", "-sigstore-trusted-root", rootFile, signed},
		"public-good root": {"bundle", "verify", "-trusted-identity", pair, signed},
		"no identity":      {"bundle", "verify", "-allow-unsigned", signed},
	} {
		if code, _, errOut := runCLI(t, "", args...); code != 1 || !strings.Contains(errOut, "refused") {
			t.Errorf("%s: exit %d: %s", name, code, errOut)
		}
	}
}
