package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// retentionConfig writes a configuration with one hosted npm repository
// under keep_last 2 and points the commands at an in-memory store holding
// four old versions of one package.
func retentionConfig(t *testing.T, runtime bool) (path string, store *testutil.Store) {
	t.Helper()
	dir := t.TempDir()
	cfg := fmt.Sprintf(`version: 1
file_definitions_enabled: true
auth: {anonymous_read: true}
storage:
  blob: {type: fs, fs: {path: %s}}
audit: {output: %s}
runtime_repositories: {enabled: %t}
repositories:
  - name: staging
    format: npm
    type: hosted
    retention: {keep_last: 2}
`, filepath.Join(dir, "blobs"), filepath.Join(dir, "audit.log"), runtime)
	path = filepath.Join(dir, "retention.yaml")
	writeFile(t, path, cfg)
	store = testutil.NewStore()
	old := time.Now().Add(-30 * 24 * time.Hour)
	for i := range 4 {
		v := fmt.Sprintf("1.0.%d", i)
		d := blob.Sum([]byte(v))
		pin := testutil.PinBlob(t, store, d)
		files := []meta.HostedFile{{Path: "app/-/app-" + v + ".tgz", Version: v, Digest: d, Size: 1, SHA1: make([]byte, 20), Pin: pin}}
		if _, err := store.PutHosted(t.Context(), meta.HostedPublish{Repo: "staging", Name: "app", Version: &meta.HostedVersion{Version: v},
			Actor: "t", Time: old.Add(time.Duration(i) * time.Hour), Files: files, Claim: true}); err != nil {
			t.Fatal(err)
		}
	}
	store.SetAccessTrackingSince(old.Add(-time.Hour))
	oldMeta := openMeta
	openMeta = func(context.Context, config.Metadata) (meta.Store, error) { return store, nil }
	t.Cleanup(func() { openMeta = oldMeta })
	return path, store
}

func runRetention(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = run(append([]string{"retention"}, args...), strings.NewReader(""), &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestRetentionCommand(t *testing.T) {
	cfg, store := retentionConfig(t, false)
	report := filepath.Join(t.TempDir(), "report.ndjson")
	code, out, errOut := runRetention(t, "-config", cfg, "-report", report)
	if code != 0 {
		t.Fatalf("dry run: exit %d: %s", code, errOut)
	}
	var rep meta.RetentionRun
	if err := json.Unmarshal([]byte(out), &rep); err != nil || rep.Mode != meta.RetentionModeDryRun || rep.Trigger != "cli" || !strings.HasPrefix(rep.Principal, "cli") {
		t.Fatalf("dry run report %q: %v", out, err)
	}
	if b, err := os.ReadFile(report); err != nil || strings.Count(string(b), "\n") != 2 {
		t.Errorf("report = %q, %v", b, err)
	}
	// The first delete run only reports: the block is not yet armed.
	if code, out, errOut := runRetention(t, "-config", cfg, "-delete"); code != 0 || !strings.Contains(out, `"armed": false`) {
		t.Fatalf("unarmed delete: exit %d\n%s\n%s", code, out, errOut)
	}
	if code, _, errOut := runRetention(t, "-config", cfg, "-delete", "-force", "-repo", "staging"); code != 0 {
		t.Fatalf("forced delete: exit %d: %s", code, errOut)
	}
	vs, _ := store.ListHostedVersions(t.Context(), "staging", "app")
	if len(vs) != 2 {
		t.Errorf("%d versions left, want 2", len(vs))
	}

	code, out, errOut = runRetention(t, "explain", "-config", cfg, "staging", "app")
	if code != 0 || !strings.Contains(out, `"decision": "keep"`) {
		t.Errorf("explain: exit %d\n%s\n%s", code, out, errOut)
	}
	if code, out, _ := runRetention(t, "explain", "-config", cfg, "staging", "app", "1.0.3"); code != 0 || strings.Count(out, `"version":`) != 1 {
		t.Errorf("explain one version: exit %d\n%s", code, out)
	}

	for _, tc := range []struct {
		name   string
		args   []string
		code   int
		stderr string
	}{
		{"unknown", []string{"bogus"}, 2, `unknown retention command "bogus"`},
		{"force without delete", []string{"-config", cfg, "-force"}, 2, "-force needs -delete"},
		{"bad flag", []string{"-nope"}, 2, "flag provided but not defined"},
		{"unknown repo", []string{"-config", cfg, "-repo", "nope"}, 2, "nope"},
		{"bad report path", []string{"-config", cfg, "-report", filepath.Join(t.TempDir(), "no", "dir", "x")}, 1, "no such file"},
		{"explain usage", []string{"explain", "-config", cfg, "staging"}, 2, "usage:"},
		{"explain bad flag", []string{"explain", "-nope"}, 2, "flag provided but not defined"},
		{"explain missing config", []string{"explain", "-config", "/nonexistent.yaml", "a", "b"}, 1, "no such file"},
		{"explain unknown repo", []string{"explain", "-config", cfg, "nope", "b"}, 2, "nope"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errOut := runRetention(t, tc.args...)
			if code != tc.code || !strings.Contains(errOut, tc.stderr) {
				t.Errorf("exit %d (want %d)\nstdout %s\nstderr %s", code, tc.code, out, errOut)
			}
		})
	}

	// Busy: another replica holds the lock.
	openMeta = func(context.Context, config.Metadata) (meta.Store, error) { return lockedStore{store}, nil }
	if code, _, errOut := runRetention(t, "-config", cfg); code != exitBusy || !strings.Contains(errOut, "holds the lock") {
		t.Errorf("busy: exit %d: %s", code, errOut)
	}

	// A failing store.
	openMeta = func(context.Context, config.Metadata) (meta.Store, error) { return nil, errors.New("db down") }
	for _, args := range [][]string{{"-config", cfg}, {"explain", "-config", cfg, "staging", "app"}} {
		if code, _, errOut := runRetention(t, args...); code != 1 || !strings.Contains(errOut, "db down") {
			t.Errorf("%v with the store down: exit %d: %s", args, code, errOut)
		}
	}
}

func TestRetentionRuntimeRepositories(t *testing.T) {
	cfg, store := retentionConfig(t, true)
	for name, spec := range map[string]string{
		"rt-ok":   `{"name":"rt-ok","format":"npm","type":"hosted","retention":{"keep_last":1}}`,
		"rt-bad":  `{"name":"rt-bad","format":"npm","type":"hosted","retention":{"unused_for":"1h"}}`,
		"rt-none": `{"name":"rt-none","format":"npm","type":"hosted"}`,
	} {
		if _, err := store.CreateRuntimeRepository(t.Context(), meta.RuntimeRepositoryWrite{Name: name, Spec: []byte(spec), Actor: "a", Time: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	code, out, errOut := runRetention(t, "-config", cfg)
	if code != 0 || !strings.Contains(out, `"rt-ok"`) || strings.Contains(out, `"rt-none"`) || !strings.Contains(errOut, "runtime repository rt-bad") {
		t.Errorf("exit %d\nstdout %s\nstderr %s", code, out, errOut)
	}
	if code, _, errOut := runRetention(t, "-config", cfg, "-repo", "rt-bad"); code != 2 {
		t.Errorf("an invalid runtime block was run: exit %d: %s", code, errOut)
	}
}

// lockedStore is a store whose locks another replica holds.
type lockedStore struct{ *testutil.Store }

func (lockedStore) TryLock(context.Context, string) (func(), bool, error) { return nil, false, nil }
