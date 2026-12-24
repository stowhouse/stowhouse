package npm

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// npmRun runs npm in dir against registry with a private cache and config,
// a clean environment (no proxy variables, no user .npmrc) and lifecycle
// scripts disabled.
func npmRun(t *testing.T, npm, dir, registry string, args ...string) (string, error) {
	t.Helper()
	home := t.TempDir()
	userconfig := filepath.Join(home, ".npmrc")
	if err := os.WriteFile(userconfig, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	args = append(args,
		"--registry", registry+"/",
		"--cache", filepath.Join(home, "cache"),
		"--userconfig", userconfig,
		"--ignore-scripts", "--no-audit", "--no-fund", "--no-update-notifier",
		"--fetch-retries", "0", "--loglevel", "http")
	cmd := exec.CommandContext(t.Context(), npm, args...) //nolint:gosec // Test runs the npm found on PATH.
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home, "TMPDIR=" + home, "NO_COLOR=1"}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func writeJSON(t *testing.T, path string, v any) {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestNPMClient installs fixture packages with the real npm through a
// stowhouse repository, then checks that refused packages fail with the
// policy reason in npm's output, both through the packument and through a
// lockfile that names the refused tarball directly.
func TestNPMClient(t *testing.T) {
	npm := testutil.LookClient(t, "npm")
	e := newEnv(t, envOptions{
		rules: []config.Rule{osvRule(), minAge(24 * time.Hour)},
		malicious: []meta.MaliciousRecord{{
			Ecosystem: "npm", Name: "left-pad", ID: "MAL-2099-7", Summary: "test advisory",
			Ranges: []meta.Range{{Type: "SEMVER", Events: []meta.Event{{Introduced: "0"}}}},
		}},
	})

	t.Run("install", func(t *testing.T) {
		dir := t.TempDir()
		writeJSON(t, filepath.Join(dir, "package.json"), map[string]any{
			"name": "app", "version": "1.0.0", "private": true,
			"dependencies": map[string]string{
				"is-number":                     "^7.0.0",
				"@types/ms":                     "2.1.0",
				"@isaacs/string-locale-compare": "^1.1.0",
			},
		})
		out, err := npmRun(t, npm, dir, e.repoURL, "install")
		if err != nil {
			t.Fatalf("npm install: %v\n%s", err, out)
		}
		for pkg, want := range map[string]string{
			"is-number": "7.0.0", "@types/ms": "2.1.0", "@isaacs/string-locale-compare": "1.1.0",
		} {
			var m struct{ Version string }
			b, err := os.ReadFile(filepath.Join(dir, "node_modules", pkg, "package.json")) //nolint:gosec // Test path.
			if err != nil {
				t.Fatalf("%s not installed: %v\n%s", pkg, err, out)
			}
			if err := json.Unmarshal(b, &m); err != nil || m.Version != want {
				t.Errorf("%s version %q, want %s", pkg, m.Version, want)
			}
		}
		lock, err := os.ReadFile(filepath.Join(dir, "package-lock.json")) //nolint:gosec // Test path.
		if err != nil || !strings.Contains(string(lock), e.repoURL+"/is-number/-/is-number-7.0.0.tgz") {
			t.Errorf("lockfile does not resolve through stowhouse: %v\n%s", err, lock)
		}
	})

	t.Run("refused package", func(t *testing.T) {
		dir := t.TempDir()
		writeJSON(t, filepath.Join(dir, "package.json"), map[string]any{
			"name": "app", "version": "1.0.0", "private": true,
			"dependencies": map[string]string{"left-pad": "^1.3.0"},
		})
		out, err := npmRun(t, npm, dir, e.repoURL, "install")
		if err == nil {
			t.Fatalf("npm install of a refused package succeeded\n%s", out)
		}
		if !strings.Contains(out, "403") || !strings.Contains(out, "MAL-2099-7") {
			t.Errorf("npm output lacks the refusal reason:\n%s", out)
		}
	})

	t.Run("refused tarball from lockfile", func(t *testing.T) {
		var doc struct {
			Versions map[string]struct {
				Dist struct{ Integrity string } `json:"dist"`
			} `json:"versions"`
		}
		if err := json.Unmarshal(readFixture(t, "upstream/left-pad.json"), &doc); err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		writeJSON(t, filepath.Join(dir, "package.json"), map[string]any{
			"name": "app", "version": "1.0.0", "private": true,
			"dependencies": map[string]string{"left-pad": "1.3.0"},
		})
		writeJSON(t, filepath.Join(dir, "package-lock.json"), map[string]any{
			"name": "app", "version": "1.0.0", "lockfileVersion": 3, "requires": true,
			"packages": map[string]any{
				"": map[string]any{"name": "app", "version": "1.0.0", "dependencies": map[string]string{"left-pad": "1.3.0"}},
				"node_modules/left-pad": map[string]any{
					"version":   "1.3.0",
					"resolved":  e.repoURL + "/left-pad/-/left-pad-1.3.0.tgz",
					"integrity": doc.Versions["1.3.0"].Dist.Integrity,
				},
			},
		})
		out, err := npmRun(t, npm, dir, e.repoURL, "ci")
		if err == nil {
			t.Fatalf("npm ci of a refused tarball succeeded\n%s", out)
		}
		if !strings.Contains(out, "left-pad@1.3.0 is refused by stowhouse policy rule osv") ||
			!strings.Contains(out, "MAL-2099-7") {
			t.Errorf("npm output lacks the refusal reason:\n%s", out)
		}
	})
}
