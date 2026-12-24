package admin

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// failingDocs fails the second ExpireDocuments.
type failingDocs struct {
	*testutil.MemStore
	calls int
}

var errBoom = errors.New("boom")

func (f *failingDocs) ExpireDocuments(ctx context.Context, repo string, keys []string, to time.Time) (int64, int64, error) {
	if f.calls++; f.calls == 2 {
		return 0, 0, errBoom
	}
	return f.MemStore.ExpireDocuments(ctx, repo, keys, to)
}

type activityLog []audit.Activity

func (l *activityLog) Activity(_ context.Context, _ audit.Request, a audit.Activity) error {
	*l = append(*l, a)
	return nil
}

// TestInvalidateCachePages: an invalidation reaches every page of a large
// cache, and one that fails part way is audited with what it did.
func TestInvalidateCachePages(t *testing.T) {
	ctx := t.Context()
	cfg := &config.Config{Repositories: []config.Repository{{Name: "npm", Format: config.FormatNPM, Type: config.TypeProxy}}}
	docs := &failingDocs{MemStore: testutil.NewMemStore(), calls: 2}
	const n = 2*cachePage + 5
	fill := func() {
		for i := range n {
			if err := docs.PutDocument(ctx, meta.Document{Repo: "npm", Key: fmt.Sprintf("packument/p%06d", i), FetchedAt: time.Now(), NotFound: true}); err != nil {
				t.Fatal(err)
			}
		}
	}
	var log activityLog
	s, err := New(Options{Config: cfg, Documents: docs, Audit: &log})
	if err != nil {
		t.Fatal(err)
	}
	fill()
	if got, err := s.InvalidateCache(ctx, "root", "npm", ""); err != nil || got.Negatives != n {
		t.Fatalf("InvalidateCache = %+v, %v; want %d", got, err, n)
	}
	fill()
	docs.calls = 0
	if _, err := s.InvalidateCache(ctx, "root", "npm", ""); !errors.Is(err, errBoom) {
		t.Fatalf("failing store: %v", err)
	}
	if len(log) != 2 || log[0].Coordinates.Name != "**" || !strings.Contains(log[1].Reason, fmt.Sprintf("%d negative entries", cachePage)) || !strings.Contains(log[1].Reason, "then failed") {
		t.Errorf("audited %+v", log)
	}
}
