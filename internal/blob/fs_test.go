package blob

import (
	"context"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

func newTestFS(t *testing.T) *FS {
	t.Helper()
	s, err := NewFS(context.Background(), t.TempDir())
	if err != nil {
		t.Fatalf("NewFS: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestFSStore(t *testing.T) {
	testStore(t, func(t *testing.T) Store { return newTestFS(t) })
}

func TestFSLayout(t *testing.T) {
	dir := t.TempDir()
	s, err := NewFS(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	info, err := s.Put(context.Background(), strings.NewReader("hello"), Digest{})
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(dir, "sha256", "2c", "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")
	if got, err := os.ReadFile(want); err != nil || string(got) != "hello" {
		t.Fatalf("blob file %s = %q, %v", want, got, err)
	}
	if info.Digest.Hex() != filepath.Base(want) {
		t.Errorf("digest %s does not name the file", info.Digest)
	}
	assertNoTemp(t, dir)
}

func TestFSFailedPutLeavesNoTemp(t *testing.T) {
	dir := t.TempDir()
	s, err := NewFS(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	if _, err := s.Put(ctx, strings.NewReader("a"), Sum([]byte("b"))); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("Put error = %v", err)
	}
	if _, err := s.Put(ctx, io.MultiReader(strings.NewReader("a"), errReader{}), Digest{}); err == nil {
		t.Fatal("Put with failing reader succeeded")
	}
	assertNoTemp(t, dir)
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("read failed") }

func assertNoTemp(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(dir, fsTempDir))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("temporary files left behind: %v", entries)
	}
}

func TestFSSweepsStaleTemp(t *testing.T) {
	dir := t.TempDir()
	tmp := filepath.Join(dir, fsTempDir)
	if err := os.MkdirAll(tmp, 0o750); err != nil {
		t.Fatal(err)
	}
	stale, fresh := filepath.Join(tmp, "stale.tmp"), filepath.Join(tmp, "fresh.tmp")
	for _, p := range []string{stale, fresh} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-2 * fsStaleTemp)
	if err := os.Chtimes(stale, old, old); err != nil {
		t.Fatal(err)
	}
	s, err := NewFS(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := os.Stat(stale); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("stale temp file not removed: %v", err)
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Errorf("fresh temp file removed: %v", err)
	}
}

func TestFSDetectsCorruption(t *testing.T) {
	dir := t.TempDir()
	s, err := NewFS(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	info, err := s.Put(ctx, strings.NewReader("original"), Digest{})
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, filepath.FromSlash(blobPath(info.Digest)))
	if err := os.WriteFile(p, []byte("0riginal"), 0o600); err != nil {
		t.Fatal(err)
	}
	rc, _, err := s.Get(ctx, info.Digest)
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.ReadAll(rc)
	_ = rc.Close()
	if !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("read of corrupted blob error = %v", err)
	}
	// A fresh Put of the true content repairs the stored copy.
	if _, err := s.Put(ctx, strings.NewReader("original"), Digest{}); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(p); err != nil || string(got) != "original" {
		t.Fatalf("after repair = %q, %v", got, err)
	}
}

func TestFSNotRegularFile(t *testing.T) {
	dir := t.TempDir()
	s, err := NewFS(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	d := Sum([]byte("dir"))
	if err := os.MkdirAll(filepath.Join(dir, filepath.FromSlash(blobPath(d))), 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Stat(context.Background(), d); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("Stat of a directory = %v", err)
	}
	if _, _, err := s.Get(context.Background(), d); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("Get of a directory = %v", err)
	}
}

func TestNewFSErrors(t *testing.T) {
	if _, err := NewFS(context.Background(), ""); err == nil {
		t.Error("NewFS(\"\") succeeded")
	}
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewFS(context.Background(), file); err == nil {
		t.Error("NewFS on a regular file succeeded")
	}
}

// syncRecorder replaces the directory sync of s. It records each directory
// and fails the ones fail returns an error for.
func syncRecorder(s *FS, fail func(dir string) error) *[]string {
	var calls []string
	s.syncDir = func(dir string) error {
		calls = append(calls, dir)
		return fail(dir)
	}
	return &calls
}

func TestFSPutReportsDirectorySyncFailure(t *testing.T) {
	dir := t.TempDir()
	s, err := NewFS(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	boom := errors.New("sync failed")
	failing := true
	syncRecorder(s, func(string) error {
		if failing {
			return boom
		}
		return nil
	})

	ctx := context.Background()
	if _, err := s.Put(ctx, strings.NewReader("hello"), Digest{}); !errors.Is(err, boom) {
		t.Fatalf("Put error = %v, want the sync failure", err)
	}
	assertNoTemp(t, dir)

	// The rename already happened, so the bytes are visible but unconfirmed.
	// A retry must not trip over them and must end with intact bytes.
	failing = false
	info, err := s.Put(ctx, strings.NewReader("hello"), Digest{})
	if err != nil {
		t.Fatalf("retry Put: %v", err)
	}
	rc, _, err := s.Get(ctx, info.Digest)
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	if got, err := io.ReadAll(rc); err != nil || string(got) != "hello" {
		t.Fatalf("blob after retry = %q, %v", got, err)
	}
	assertNoTemp(t, dir)
}

func TestFSPutSyncsNewShardParent(t *testing.T) {
	s := newTestFS(t)
	calls := syncRecorder(s, func(string) error { return nil })
	ctx := context.Background()

	info, err := s.Put(ctx, strings.NewReader("hello"), Digest{})
	if err != nil {
		t.Fatal(err)
	}
	shard := blobPathDir(info.Digest)
	if want := []string{shard, fsBlobDir}; !slices.Equal(*calls, want) {
		t.Fatalf("first Put into a shard synced %v, want %v", *calls, want)
	}

	// The shard's entry is already durable, so only the shard is synced now.
	*calls = nil
	if _, err := s.Put(ctx, strings.NewReader("hello"), Digest{}); err != nil {
		t.Fatal(err)
	}
	if want := []string{shard}; !slices.Equal(*calls, want) {
		t.Fatalf("second Put into the shard synced %v, want %v", *calls, want)
	}
}

func TestFSPutRetriesFailedShardParentSync(t *testing.T) {
	s := newTestFS(t)
	boom := errors.New("sync failed")
	failParent := true
	calls := syncRecorder(s, func(dir string) error {
		if dir == fsBlobDir && failParent {
			return boom
		}
		return nil
	})
	ctx := context.Background()

	if _, err := s.Put(ctx, strings.NewReader("hello"), Digest{}); !errors.Is(err, boom) {
		t.Fatalf("Put error = %v, want the sync failure", err)
	}
	// A failed parent sync must not mark the shard durable.
	failParent = false
	*calls = nil
	info, err := s.Put(ctx, strings.NewReader("hello"), Digest{})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{blobPathDir(info.Digest), fsBlobDir}; !slices.Equal(*calls, want) {
		t.Fatalf("retry synced %v, want %v", *calls, want)
	}
}

func TestFSWriteMarkerReportsDirectorySyncFailure(t *testing.T) {
	s := newTestFS(t)
	boom := errors.New("sync failed")
	failing := true
	calls := syncRecorder(s, func(string) error {
		if failing {
			return boom
		}
		return nil
	})
	ctx := context.Background()

	if err := s.WriteMarker(ctx, []byte("new")); !errors.Is(err, boom) {
		t.Fatalf("WriteMarker error = %v, want the sync failure", err)
	}
	if want := []string{"."}; !slices.Equal(*calls, want) {
		t.Fatalf("WriteMarker synced %v, want %v", *calls, want)
	}
	failing = false
	if err := s.WriteMarker(ctx, []byte("new")); err != nil {
		t.Fatalf("retry WriteMarker: %v", err)
	}
	if got, err := s.ReadMarker(ctx); err != nil || string(got) != "new" {
		t.Fatalf("marker after retry = %q, %v", got, err)
	}
}

func TestFSDirectorySyncOnRealFilesystem(t *testing.T) {
	// No seam: the real directory sync must succeed on the test filesystem.
	s := newTestFS(t)
	ctx := context.Background()
	if _, err := s.Put(ctx, strings.NewReader("hello"), Digest{}); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if err := s.WriteMarker(ctx, []byte("m")); err != nil {
		t.Fatalf("WriteMarker: %v", err)
	}
	if err := s.sync("missing"); err == nil {
		t.Fatal("sync of a missing directory succeeded")
	}
}

func TestSyncUnsupported(t *testing.T) {
	for _, err := range []error{syscall.EINVAL, syscall.ENOTSUP, syscall.ENOSYS, errors.ErrUnsupported} {
		if !syncUnsupported(&os.PathError{Op: "sync", Path: "d", Err: err}) {
			t.Errorf("syncUnsupported(%v) = false", err)
		}
	}
	if syncUnsupported(syscall.EIO) {
		t.Error("syncUnsupported(EIO) = true")
	}
}

func blobPathDir(d Digest) string { return path.Dir(blobPath(d)) }
