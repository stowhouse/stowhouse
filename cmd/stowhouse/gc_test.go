package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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

// gcConfig writes the example configuration with a temporary blob
// directory and an audit file, and points the gc commands at an in-memory
// metadata store.
func gcConfig(t *testing.T) (path string, store *testutil.Store) {
	t.Helper()
	example, err := os.ReadFile(filepath.Join("..", "..", "examples", "stowhouse.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := strings.Replace(string(example), "/var/lib/stowhouse/blobs", filepath.Join(t.TempDir(), "blobs"), 1)
	path = filepath.Join(t.TempDir(), "gc.yaml")
	writeFile(t, path, cfg)
	store = testutil.NewStore()
	oldMeta := openMeta
	openMeta = func(context.Context, config.Metadata) (meta.Store, error) { return store, nil }
	t.Cleanup(func() { openMeta = oldMeta })
	return path, store
}

func runGC(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = run(append([]string{"gc"}, args...), strings.NewReader(""), &out, &errOut)
	return code, out.String(), errOut.String()
}

// TestCLIDeleteRequiresFlag checks B-2 on the command line: a run is a dry
// run unless -delete is given, and -force needs -delete.
func TestCLIDeleteRequiresFlag(t *testing.T) {
	cfg, _ := gcConfig(t)
	report := filepath.Join(t.TempDir(), "report.ndjson")
	code, out, errOut := runGC(t, "-config", cfg, "-report", report)
	if code != 0 {
		t.Fatalf("dry run: exit %d: %s", code, errOut)
	}
	var rep meta.GCRun
	if err := json.Unmarshal([]byte(out), &rep); err != nil || rep.Mode != meta.GCModeDryRun || rep.Trigger != "cli" || !strings.HasPrefix(rep.Principal, "cli") {
		t.Fatalf("dry run report %q: %v", out, err)
	}
	if _, err := os.Stat(report); err != nil {
		t.Errorf("report not written: %v", err)
	}
	code, out, errOut = runGC(t, "--config", cfg, "--delete")
	if code != 0 {
		t.Fatalf("delete run: exit %d: %s", code, errOut)
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil || rep.Mode != meta.GCModeDelete {
		t.Fatalf("delete run report %q: %v", out, err)
	}
	if code, _, errOut := runGC(t, "-config", cfg, "-force", "2"); code != 2 || !strings.Contains(errOut, "-force needs -delete") {
		t.Errorf("-force without -delete: exit %d: %s", code, errOut)
	}
}

// TestGCCommands checks the gc subcommands and their failures.
func TestGCCommands(t *testing.T) {
	cfg, store := gcConfig(t)
	d := blob.Sum([]byte("x"))
	for _, tc := range []struct {
		name   string
		args   []string
		code   int
		stdout string
		stderr string
	}{
		{"usage", []string{"-config"}, 2, "", "flag needs an argument"},
		{"unknown", []string{"bogus"}, 2, "", `unknown gc command "bogus"`},
		{"explain", []string{"explain", "-config", cfg, d.String()}, 0, `"Digest"`, ""},
		{"explain without digest", []string{"explain", "-config", cfg}, 2, "", "usage:"},
		{"explain bad digest", []string{"explain", "-config", cfg, "nope"}, 2, "", "digest"},
		{"explain bad flag", []string{"explain", "-nope"}, 2, "", "flag provided but not defined"},
		{"check", []string{"check", "-config", cfg}, 0, "no dangling references", ""},
		{"check missing config", []string{"check", "-config", "/nonexistent.yaml"}, 1, "", "no such file"},
		{"reset-marker", []string{"reset-marker", "-config", cfg}, 0, "reset-marker done", ""},
		{"reset-enforce", []string{"reset-enforce", "-config", cfg}, 0, "reset-enforce done", ""},
		{"bad report path", []string{"-config", cfg, "-report", filepath.Join(t.TempDir(), "no", "such", "dir")}, 1, "", "no such file"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errOut := runGC(t, tc.args...)
			if code != tc.code || !strings.Contains(out, tc.stdout) || !strings.Contains(errOut, tc.stderr) {
				t.Errorf("exit %d (want %d)\nstdout %s\nstderr %s", code, tc.code, out, errOut)
			}
		})
	}

	// A dangling reference: check exits 1 and lists it.
	pin := testutil.PinBlob(t, store, d)
	if _, err := store.PutHosted(t.Context(), meta.HostedPublish{Repo: "files", Name: "x", Actor: "t", Time: time.Now(),
		Files: []meta.HostedFile{{Path: "x", Digest: d, Size: 1, SHA1: make([]byte, 20), Pin: pin}}}); err != nil {
		t.Fatal(err)
	}
	if code, out, errOut := runGC(t, "check", "-config", cfg); code != 1 || !strings.Contains(out, d.String()) || !strings.Contains(errOut, "missing") {
		t.Errorf("check with a dangling reference: exit %d\nstdout %s\nstderr %s", code, out, errOut)
	}
	// A delete run is now blocked: exit 1 with the run's report.
	if code, out, errOut := runGC(t, "-config", cfg, "-delete"); code != 1 || !strings.Contains(out, `"Error"`) || !strings.Contains(errOut, "dangling") {
		t.Errorf("blocked delete run: exit %d\nstdout %s\nstderr %s", code, out, errOut)
	}

	// Store failures.
	openMeta = func(context.Context, config.Metadata) (meta.Store, error) { return nil, errors.New("db down") }
	for _, args := range [][]string{{"-config", cfg}, {"check", "-config", cfg}} {
		if code, _, errOut := runGC(t, args...); code != 1 || !strings.Contains(errOut, "db down") {
			t.Errorf("%v with the store down: exit %d: %s", args, code, errOut)
		}
	}
	openMeta = func(context.Context, config.Metadata) (meta.Store, error) { return store, nil }
	oldBlobs := openBlobs
	openBlobs = func(context.Context, config.Blob) (blob.Store, error) { return nil, errors.New("bucket gone") }
	t.Cleanup(func() { openBlobs = oldBlobs })
	if code, _, errOut := runGC(t, "-config", cfg); code != 1 || !strings.Contains(errOut, "bucket gone") {
		t.Errorf("run with the blob store down: exit %d: %s", code, errOut)
	}
}

// TestGCCheckVerify checks `gc check -verify` (ADR 0080): a JSON line for
// each damaged blob with what uses it, exit 1 for any problem and 0 for
// none, given digests alone, and the open findings in `gc scrub-status`.
func TestGCCheckVerify(t *testing.T) {
	cfg, store := gcConfig(t)
	dir := filepath.Join(t.TempDir(), "blobs")
	oldBlobs := openBlobs
	openBlobs = func(ctx context.Context, _ config.Blob) (blob.Store, error) { return blob.NewFS(ctx, dir) }
	t.Cleanup(func() { openBlobs = oldBlobs })
	fs, err := blob.NewFS(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	testutil.Pin(fs, store)
	put := func(path, content string) blob.Digest {
		t.Helper()
		info, err := fs.Put(t.Context(), strings.NewReader(content), blob.Digest{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.PutHosted(t.Context(), meta.HostedPublish{Repo: "files", Name: path, Actor: "t", Time: time.Now(),
			Files: []meta.HostedFile{{Path: path, Digest: info.Digest, Size: info.Size, SHA1: make([]byte, 20), Pin: info.Pin}}}); err != nil {
			t.Fatal(err)
		}
		return info.Digest
	}
	good, bad := put("good.txt", "good"), put("bad.txt", "bad")
	want := func(code int, stdout, stderr string, args ...string) string {
		t.Helper()
		got, out, errOut := runGC(t, args...)
		if got != code || !strings.Contains(out, stdout) || !strings.Contains(errOut, stderr) {
			t.Errorf("gc %v = exit %d, want %d with %q and %q\nstdout %s\nstderr %s", args, got, code, stdout, stderr, out, errOut)
		}
		return out
	}
	want(0, "# verified 2 blobs (7 bytes), no problem found", "", "check", "-config", cfg, "-verify")
	want(0, `"findings": []`, "", "scrub-status", "-config", cfg)

	if err := os.WriteFile(filepath.Join(dir, "sha256", bad.Hex()[:2], bad.Hex()), []byte("BAD"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The plain check does not read content.
	want(0, "# no dangling references", "", "check", "-config", cfg)
	out := want(1, "", "1 do not match their digest, 0 are missing, 0 are unreadable", "check", "-config", cfg, "-verify", "-bytes-per-second", "0")
	var p struct {
		Digest, Problem string
		CachedOnly      bool                `json:"cached_only"`
		UsedBy          []meta.BlobReferrer `json:"used_by"`
	}
	if err := json.Unmarshal([]byte(out), &p); err != nil || p.Digest != bad.String() || p.Problem != meta.BlobMismatch || p.CachedOnly ||
		len(p.UsedBy) != 1 || p.UsedBy[0].Repo != "files" || p.UsedBy[0].Name != "bad.txt" {
		t.Errorf("problem line %q (%v)", out, err)
	}
	want(0, `"name": "bad.txt"`, "", "scrub-status", "-config", cfg)
	want(0, "# verified 1 blobs", "", "check", "-config", cfg, "-verify", good.String())
	want(1, bad.String(), "", "check", "-config", cfg, "-verify", bad.String())
	if err := os.Remove(filepath.Join(dir, "sha256", bad.Hex()[:2], bad.Hex())); err != nil {
		t.Fatal(err)
	}
	want(1, `"problem":"missing"`, "delete runs are blocked", "check", "-config", cfg, "-verify")
	if _, err := fs.Put(t.Context(), strings.NewReader("bad"), bad); err != nil {
		t.Fatal(err)
	}
	want(0, "", "", "check", "-config", cfg, "-verify")
	want(0, `"findings": []`, "", "scrub-status", "-config", cfg)

	want(2, "", "usage:", "check", "-config", cfg, good.String())
	want(2, "", "usage:", "check", "-config", cfg, "-bytes-per-second", "5")
	want(2, "", "usage:", "check", "-config", cfg, "-verify", "-bytes-per-second", "-5")
	want(2, "", "digest", "check", "-config", cfg, "-verify", "nope")
	openBlobs = func(context.Context, config.Blob) (blob.Store, error) { return nil, errors.New("bucket gone") }
	want(1, "", "bucket gone", "check", "-config", cfg, "-verify")
}
