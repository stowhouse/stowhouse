package oci

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// sweepStore reports each sweep (-1 for a failed one) on sweeps, when
// there is room, and fails sweeps while fail is set.
type sweepStore struct {
	*testutil.Store
	fail   atomic.Bool
	sweeps chan int
}

func (s *sweepStore) DeleteExpiredOCIUploads(ctx context.Context, now time.Time) (int, error) {
	n, err := s.Store.DeleteExpiredOCIUploads(ctx, now)
	if s.fail.Load() {
		n, err = -1, errors.New("db down")
	}
	select {
	case s.sweeps <- n:
	default:
	}
	return max(n, 0), err
}

func TestSweepUploads(t *testing.T) {
	store := &sweepStore{Store: testutil.NewStore(), sweeps: make(chan int, 16)}
	old := time.Now().Add(-time.Hour)
	for _, id := range []string{"a", "b"} {
		if err := store.CreateOCIUpload(t.Context(), meta.OCIUpload{ID: id, Repo: "r", Name: "n", CreatedBy: "ci", CreatedAt: old, ExpiresAt: old}, 0); err != nil {
			t.Fatal(err)
		}
	}
	logs := &testutil.SyncBuffer{}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		SweepUploads(ctx, store, time.Millisecond, slog.New(slog.NewJSONHandler(logs, nil)), nil)
		close(done)
	}()
	if n := <-store.sweeps; n != 2 {
		t.Errorf("first sweep removed %d, want 2", n)
	}
	store.fail.Store(true)
	for n := range store.sweeps {
		if n == -1 {
			break
		}
	}
	// The failure is logged after the store returns: wait for the line
	// before cancelling, which would suppress it.
	logs.WaitLine(t, 10*time.Second, func(l map[string]any) bool {
		err, _ := l["err"].(string)
		return strings.Contains(err, "db down")
	})
	cancel()
	<-done
	if !strings.Contains(logs.String(), "swept expired uploads") || !strings.Contains(logs.String(), "db down") {
		t.Errorf("logs = %s", logs.String())
	}
	// A zero interval sweeps nothing and returns.
	SweepUploads(t.Context(), store, 0, nil, nil)
	// A nil logger discards.
	ctx, cancel = context.WithCancel(t.Context())
	go func() { <-store.sweeps; cancel() }()
	SweepUploads(ctx, store, time.Millisecond, nil, nil)
}

func TestPatchRaces(t *testing.T) {
	e := newEnv(t, false)
	loc := e.path(repoImages, e.push(http.MethodPost, repoImages, "app/blobs/uploads/", tokWriter, ""))
	// Another request appended between the check and the append.
	e.failing(&meta.OCIUploadOffsetError{ID: strings.TrimPrefix(loc, "app/blobs/uploads/"), Size: 7}, "AppendOCIUpload")
	rec := e.push(http.MethodPatch, repoImages, loc, tokWriter, "abc")
	wantError(t, "lost append", rec, http.StatusRequestedRangeNotSatisfiable, CodeBlobUploadInvalid)
	if rec.Header().Get("Range") != "0-6" {
		t.Errorf("Range = %q", rec.Header().Get("Range"))
	}
	// Or finished or cancelled it.
	e.failing(meta.ErrNotFound, "AppendOCIUpload")
	wantError(t, "vanished session", e.push(http.MethodPatch, repoImages, loc, tokWriter, "abc"), http.StatusNotFound, CodeBlobUploadUnknown)
	e.failing(meta.ErrNotFound, "DeleteOCIUpload")
	wantError(t, "cancel of a vanished session", e.do(http.MethodDelete, repoImages, loc, tokWriter), http.StatusNotFound, CodeBlobUploadUnknown)
}
