package pypi

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// clientEnv is the environment the Python clients run in: a private home
// and cache, no user or site configuration, no proxy variables, no
// interpreter downloads and no prompts, so the tests depend on nothing but
// the stowhouse test server.
func clientEnv(home string) []string {
	return append([]string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + home,
		"TMPDIR=" + home,
		"NO_COLOR=1",
		"UV_CACHE_DIR=" + filepath.Join(home, "uv-cache"),
		"UV_NO_CONFIG=1",
		"UV_PYTHON_DOWNLOADS=never",
		"UV_NO_PROGRESS=1",
		"PIP_CONFIG_FILE=" + os.DevNull,
		"PIP_NO_INPUT=1",
		"PIP_DISABLE_PIP_VERSION_CHECK=1",
		"PYTHONNOUSERSITE=1",
	}, testutil.LoaderEnv()...)
}

func run(t *testing.T, name string, args ...string) (string, error) {
	t.Helper()
	home := t.TempDir()
	cmd := exec.CommandContext(t.Context(), name, args...) //nolint:gosec // Test runs the client found on PATH.
	cmd.Dir = home
	cmd.Env = clientEnv(home)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// refusedSixEnv is a repository where six 1.17.0 is malicious, so the
// resolvers must pick 1.16.0.
func refusedSixEnv(t *testing.T) *env {
	return newEnv(t, envOptions{
		rules:     []config.Rule{osvRule()},
		malicious: []meta.MaliciousRecord{malVersions("six", "MAL-2099-6", "1.17.0")},
	})
}

// auditHas reports whether the audit log has a refusal of coords whose
// reason contains want.
func auditHas(t *testing.T, e *env, coords, want string) bool {
	t.Helper()
	for _, l := range e.audit.Lines(t) {
		reason, _ := l["reason"].(string)
		if l["coords"] == coords && l["decision"] == "deny" && strings.Contains(reason, want) {
			return true
		}
	}
	return false
}

func installed(t *testing.T, dir, distInfo string) bool {
	t.Helper()
	_, err := os.Stat(filepath.Join(dir, distInfo))
	return err == nil
}

// TestUVClient installs and downloads fixture packages with the real uv
// through a stowhouse repository, then checks that a refused version is not
// resolvable and that a direct download of its file is refused, with the
// policy reason in the audit log. (uv prints the 403 status, not the body.)
func TestUVClient(t *testing.T) {
	uv := testutil.LookClient(t, "uv")
	python := testutil.LookClient(t, "python3")
	e := refusedSixEnv(t)
	index := e.repoURL + "/simple/"

	t.Run("install", func(t *testing.T) {
		target := t.TempDir()
		out, err := run(t, uv, "pip", "install", "--no-cache", "--python", python, "--target", target,
			"--index-url", index, "six", "iniconfig")
		if err != nil {
			t.Fatalf("uv pip install: %v\n%s", err, out)
		}
		if !installed(t, target, "six-1.16.0.dist-info") || !installed(t, target, "iniconfig-2.1.0.dist-info") {
			t.Errorf("not installed as expected:\n%s", out)
		}
	})

	t.Run("refused version", func(t *testing.T) {
		out, err := run(t, uv, "pip", "install", "--no-cache", "--python", python, "--target", t.TempDir(),
			"--index-url", index, "six==1.17.0")
		if err == nil {
			t.Fatalf("uv installed a refused version\n%s", out)
		}
		if !strings.Contains(out, "six==1.17.0") {
			t.Errorf("uv output does not name the version:\n%s", out)
		}
		if !auditHas(t, e, "pypi:six@1.17.0", "MAL-2099-6") {
			t.Errorf("audit log lacks the refusal: %s", e.audit.String())
		}
	})

	t.Run("refused file by URL", func(t *testing.T) {
		file := e.repoURL + "/files/six/1.17.0/six-1.17.0-py2.py3-none-any.whl"
		out, err := run(t, uv, "pip", "install", "--no-cache", "--python", python, "--target", t.TempDir(),
			"six @ "+file)
		if err == nil {
			t.Fatalf("uv installed a refused file\n%s", out)
		}
		if !strings.Contains(out, "403") {
			t.Errorf("uv output lacks the 403:\n%s", out)
		}
	})
}

// TestPipClient does the same with pip, in a fresh virtual environment.
func TestPipClient(t *testing.T) {
	python := testutil.LookClient(t, "python3")
	e := refusedSixEnv(t)
	index := e.repoURL + "/simple/"
	venv := filepath.Join(t.TempDir(), "venv")
	if out, err := run(t, python, "-m", "venv", venv); err != nil {
		t.Fatalf("python3 -m venv: %v\n%s", err, out)
	}
	pip := filepath.Join(venv, "bin", "pip")
	if _, err := os.Stat(pip); err != nil {
		pip = filepath.Join(venv, "Scripts", "pip.exe")
	}

	t.Run("download", func(t *testing.T) {
		dest := t.TempDir()
		out, err := run(t, pip, "download", "--no-cache-dir", "--only-binary", ":all:", "-d", dest,
			"--index-url", index, "six", "iniconfig<2.1")
		if err != nil {
			t.Fatalf("pip download: %v\n%s", err, out)
		}
		for _, f := range []string{"six-1.16.0-py2.py3-none-any.whl", "iniconfig-2.0.0-py3-none-any.whl"} {
			if !installed(t, dest, f) {
				t.Errorf("%s not downloaded:\n%s", f, out)
			}
		}
	})

	t.Run("install target", func(t *testing.T) {
		target := t.TempDir()
		out, err := run(t, pip, "install", "--no-cache-dir", "--target", target, "--index-url", index, "six")
		if err != nil {
			t.Fatalf("pip install: %v\n%s", err, out)
		}
		if !installed(t, target, "six-1.16.0.dist-info") {
			t.Errorf("six 1.16.0 not installed:\n%s", out)
		}
	})

	t.Run("refused version", func(t *testing.T) {
		out, err := run(t, pip, "download", "--no-cache-dir", "-d", t.TempDir(), "--index-url", index, "six==1.17.0")
		if err == nil {
			t.Fatalf("pip downloaded a refused version\n%s", out)
		}
		if !strings.Contains(out, "six==1.17.0") {
			t.Errorf("pip output does not name the version:\n%s", out)
		}
	})

	t.Run("refused file by URL", func(t *testing.T) {
		file := e.repoURL + "/files/six/1.17.0/six-1.17.0-py2.py3-none-any.whl"
		out, err := run(t, pip, "download", "--no-cache-dir", "-d", t.TempDir(), file)
		if err == nil {
			t.Fatalf("pip downloaded a refused file\n%s", out)
		}
		if !strings.Contains(out, "403") {
			t.Errorf("pip output lacks the 403:\n%s", out)
		}
		if !auditHas(t, e, "pypi:six@1.17.0", "MAL-2099-6") {
			t.Errorf("audit log lacks the refusal: %s", e.audit.String())
		}
	})
}
