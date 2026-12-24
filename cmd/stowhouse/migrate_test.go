package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// TestCLIMigrate plans, applies and repeats a migration from the command
// line, and looks for the source's password in everything it wrote.
func TestCLIMigrate(t *testing.T) {
	const secret = "s3cret-pass"
	cfg, _ := bundleEnv(t)
	b, err := os.ReadFile(cfg) //nolint:gosec // A test path.
	if err != nil {
		t.Fatal(err)
	}
	cfg = testFile(t, filepath.Join(t.TempDir(), "migrate.yaml"), string(b)+"runtime_repositories: {enabled: true}\n")
	target := importTarget(t)
	src := fakeupstream.NewNexus(t)
	src.AddRepo("npm-old", "npm", "hosted", nil)
	src.AddRepo("files-old", "raw", "hosted", nil)
	src.AddRepo("nuget-old", "nuget", "hosted", nil)
	npm := fakeupstream.NewNPM(t)
	npm.Add(t, "leftpad", "1.0.0", nil, time.Date(2023, 1, 1, 0, 0, 0, 0, time.UTC))
	src.PutNPM(t, "npm-old", npm)
	src.Put(t, "files-old", fakeupstream.LegacyFile{Path: "a/b.txt", Body: []byte("x")}, fakeupstream.LegacyFile{Path: "a/\x1b[2J b", Body: []byte("x")})
	src.RequireAuth("admin", secret, false)
	t.Setenv("MIGRATE_USER", "admin")
	t.Setenv("MIGRATE_PASS", secret)
	report, defs := filepath.Join(t.TempDir(), "report"), filepath.Join(t.TempDir(), "defs.yaml")
	base := []string{"migrate", "nexus", "-config", cfg, "-url", src.URL, "-user-env", "MIGRATE_USER", "-password-env", "MIGRATE_PASS"}

	code, plan, errOut := runCLI(t, "", append(base, "-report", report, "-repositories-out", defs)...)
	if code != 0 || !strings.Contains(plan, "PLAN, nothing was changed") || !strings.Contains(plan, `create "npm-old" ("npm" "hosted") as npm-old, npm hosted`) ||
		!strings.Contains(plan, "NuGet") || strings.Contains(plan, "\x1b") {
		t.Fatalf("plan: exit %d\n%s\n%s", code, plan, errOut)
	}
	if rs, _, err := target.ListRuntimeRepositories(t.Context()); err != nil || len(rs) != 0 {
		t.Fatalf("the plan created %d repositories, %v", len(rs), err)
	}
	out, err := os.ReadFile(defs) //nolint:gosec // A test path.
	if err != nil || !strings.Contains(string(out), "npm-old") {
		t.Errorf("definitions: %v\n%s", err, out)
	}

	code, applied, errOut2 := runCLI(t, "", append(base, "-apply", "-skip-publish-policy", "-report", report)...)
	if code != 0 || !strings.Contains(applied, "1 copied") || !strings.Contains(applied, "1 dist-tags") {
		t.Fatalf("apply: exit %d\n%s\n%s", code, applied, errOut2)
	}
	if _, err := target.GetHostedVersion(t.Context(), "npm-old", "leftpad", "1.0.0"); err != nil {
		t.Error(err)
	}
	lines, err := os.ReadFile(report) //nolint:gosec // A test path.
	if err != nil || !strings.Contains(string(lines), `"path":"leftpad/-/leftpad-1.0.0.tgz","status":"copied"`) {
		t.Errorf("report: %v\n%s", err, lines)
	}
	code, again, _ := runCLI(t, "", append(base, "-apply")...)
	if code != 0 || !strings.Contains(again, "1 already held, 0 copied") {
		t.Errorf("again: exit %d\n%s", code, again)
	}
	for _, s := range []string{plan, errOut, applied, errOut2, again, string(lines), string(out)} {
		if strings.Contains(s, secret) {
			t.Error("output holds the source's password")
		}
	}

	src.Put(t, "files-old", fakeupstream.LegacyFile{Path: "a/b.txt", Body: []byte("changed")})
	if code, out, _ := runCLI(t, "", append(base, "-apply")...); code != 1 || !strings.Contains(out, "1 conflicts") {
		t.Errorf("conflict: exit %d\n%s", code, out)
	}

	old := openMeta
	openMeta = func(context.Context, config.Metadata) (meta.Store, error) { return lockHeld{target}, nil }
	if code, _, errOut := runCLI(t, "", append(base, "-apply")...); code != 3 {
		t.Errorf("locked: exit %d: %s", code, errOut)
	}
	openMeta = old
}

func TestCLIMigrateCredentialsFile(t *testing.T) {
	src := fakeupstream.NewArtifactory(t)
	src.RequireAuth("admin", "a:b", false)
	src.SetAPI("api/security/users", []map[string]any{{"name": "ci", "realm": "internal", "email": "ci@corp.example"}})
	src.SetAPI("api/v2/security/permissions", []map[string]any{{"name": "p"}})
	src.SetAPI("api/v2/security/permissions/p", map[string]any{"repo": map[string]any{"repositories": []string{"npm-local"},
		"actions": map[string]any{"users": map[string]any{"ci": []string{"read", "write"}}}}})
	file := testFile(t, filepath.Join(t.TempDir(), "creds"), "admin:a:b\n")
	code, out, errOut := runCLI(t, "", "migrate", "artifactory", "-people", "-url", src.URL, "-credentials-file", file)
	if code != 0 || !strings.Contains(out, `user "ci" ("internal"): "npm-local": publisher (["read" "write"])`) || strings.Contains(out, "corp.example") {
		t.Errorf("exit %d\n%s\n%s", code, out, errOut)
	}
}

func TestCLIMigrateUsage(t *testing.T) {
	t.Setenv("SET", "hunter2")
	bad := testFile(t, filepath.Join(t.TempDir(), "creds"), "hunter2\n")
	const u = "https://nexus.example.com"
	for name, args := range map[string][]string{
		"no product":        {},
		"other product":     {"gitlab"},
		"no url":            {"nexus", "-config", "x"},
		"no config":         {"nexus", "-url", u},
		"argument":          {"nexus", "-config", "x", "-url", u, "extra"},
		"password in url":   {"nexus", "-config", "x", "-url", "https://a:hunter2@nexus.example.com"},
		"user only":         {"nexus", "-config", "x", "-url", u, "-user-env", "SET"},
		"unset variable":    {"nexus", "-config", "x", "-url", u, "-token-env", "UNSET_VARIABLE"},
		"two ways":          {"nexus", "-config", "x", "-url", u, "-token-env", "SET", "-credentials-file", bad},
		"bad file":          {"nexus", "-config", "x", "-url", u, "-credentials-file", bad},
		"plain http":        {"nexus", "-config", "x", "-url", "http://nexus.example.com", "-token-env", "SET"},
		"conflict mode":     {"nexus", "-config", "x", "-url", u, "-on-conflict", "fail"},
		"mapping":           {"nexus", "-config", "x", "-url", u, "-map", "a"},
		"proxy credentials": {"nexus", "-config", "x", "-url", u, "-proxy-credentials", "a=b:"},
		"concurrency":       {"nexus", "-config", "x", "-url", u, "-concurrency", "0"},
		"people and apply":  {"nexus", "-url", u, "-people", "-apply"},
	} {
		code, out, errOut := runCLI(t, "", append([]string{"migrate"}, args...)...)
		if code != 2 || errOut == "" || strings.Contains(out+errOut, "hunter2") {
			t.Errorf("%s: exit %d\n%s%s", name, code, out, errOut)
		}
	}
}

// testFile writes a file and returns its path.
func testFile(t *testing.T, path, content string) string {
	t.Helper()
	writeFile(t, path, content)
	return path
}
