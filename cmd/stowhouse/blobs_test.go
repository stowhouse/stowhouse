package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/blobmove"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// moveConfig rewrites the blob block of a gcConfig file.
func moveConfig(t *testing.T, path, storage string) {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // A test path.
	if err != nil {
		t.Fatal(err)
	}
	i := strings.Index(string(b), "\n  blob:")
	j := strings.Index(string(b), "\n  metadata:")
	if i < 0 || j < i {
		t.Fatal("no storage.blob before storage.metadata in the example configuration")
	}
	writeFile(t, path, string(b[:i])+"\n"+storage+string(b[j:]))
}

// lockedOut is a metadata store whose locks another process holds.
type lockedOut struct{ meta.Store }

func (lockedOut) TryLock(context.Context, string) (func(), bool, error) { return nil, false, nil }

// TestBlobsCommands moves a directory to another with the commands.
func TestBlobsCommands(t *testing.T) {
	cfg, store := gcConfig(t)
	oldDir, newDir := filepath.Join(t.TempDir(), "old"), filepath.Join(t.TempDir(), "new")
	fs := func(dir string) string { return "{type: fs, fs: {path: " + dir + "}}" }

	if code, _, errOut := runCLI(t, "", "blobs", "copy", "-config", cfg); code != 1 || !strings.Contains(errOut, "storage.blob_move") {
		t.Errorf("without a move: exit %d: %s", code, errOut)
	}
	for _, args := range [][]string{{"blobs"}, {"blobs", "move"}, {"blobs", "copy"}, {"blobs", "copy", "-config", cfg, "-parallel", "0"},
		{"blobs", "check", "-config", cfg, "-parallel", "2"}, {"blobs", "copy", "-config", cfg, "-bytes-per-second", "-1"}} {
		if code, _, _ := runCLI(t, "", args...); code != 2 {
			t.Errorf("%q: exit %d, want 2", args, code)
		}
	}

	old, err := blob.NewFS(t.Context(), oldDir)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close() //nolint:errcheck // A test directory.
	info, err := old.Put(t.Context(), strings.NewReader("content"), blob.Digest{})
	if err != nil {
		t.Fatal(err)
	}
	run := func(cmd string, wantCode int) blobmove.Report {
		t.Helper()
		code, out, errOut := runCLI(t, "", "blobs", cmd, "-config", cfg)
		if code != wantCode {
			t.Fatalf("blobs %s: exit %d, want %d: %s", cmd, code, wantCode, errOut)
		}
		var rep blobmove.Report
		if err := json.Unmarshal([]byte(out), &rep); err != nil {
			t.Fatalf("report %q: %v", out, err)
		}
		return rep
	}
	moveConfig(t, cfg, "  blob: "+fs(oldDir)+"\n  blob_move: {to: "+fs(newDir)+"}")
	if rep := run("copy", 0); !rep.OK || rep.Copied != 1 || rep.Phase != blobmove.BeforeSwitch {
		t.Errorf("copy before the switch = %+v", rep)
	}
	moveConfig(t, cfg, "  blob: "+fs(newDir))
	if code, _, errOut := runCLI(t, "", "gc", "-config", cfg); code != 1 || !strings.Contains(errOut, "not finished") {
		t.Errorf("a command with the new store alone, too early: exit %d: %s", code, errOut)
	}
	moveConfig(t, cfg, "  blob: "+fs(newDir)+"\n  blob_move: {from: "+fs(oldDir)+"}")
	late, err := old.Put(t.Context(), strings.NewReader("late"), blob.Digest{})
	if err != nil {
		t.Fatal(err)
	}
	if rep := run("check", 1); rep.OK || rep.Remaining != 1 {
		t.Errorf("check after the switch = %+v", rep)
	}
	free := openMeta
	openMeta = func(context.Context, config.Metadata) (meta.Store, error) { return lockedOut{store}, nil }
	if code, _, errOut := runCLI(t, "", "blobs", "copy", "-config", cfg); code != exitBusy || !strings.Contains(errOut, "another copy") {
		t.Errorf("beside another copy: exit %d: %s", code, errOut)
	}
	openMeta = free
	if rep := run("copy", 0); !rep.OK || rep.Copied != 1 {
		t.Errorf("copy after the switch = %+v", rep)
	}
	moveConfig(t, cfg, "  blob: "+fs(newDir))
	if code, _, errOut := runCLI(t, "", "gc", "-config", cfg); code != 0 {
		t.Errorf("a command with the new store alone: exit %d: %s", code, errOut)
	}
	now, err := blob.NewFS(t.Context(), newDir)
	if err != nil {
		t.Fatal(err)
	}
	defer now.Close() //nolint:errcheck // A test directory.
	for _, d := range []blob.Digest{info.Digest, late.Digest} {
		if ok, err := now.Exists(t.Context(), d); !ok || err != nil {
			t.Errorf("the new store has %s: %t, %v", d, ok, err)
		}
	}
}
