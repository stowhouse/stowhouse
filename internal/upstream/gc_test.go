package upstream

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// lockingMeta is fakeMeta with a meta.Locker whose lock a test can hold.
type lockingMeta struct {
	*fakeMeta
	held bool
}

func (m *lockingMeta) TryLock(_ context.Context, name string) (func(), bool, error) {
	if name != meta.LockDocumentGC {
		return nil, false, errors.New("unexpected lock " + name)
	}
	if m.held {
		return nil, false, nil
	}
	return func() {}, true, nil
}

func TestNegativeGC(t *testing.T) {
	ctx := context.Background()
	m := &lockingMeta{fakeMeta: newFakeMeta()}
	for _, d := range []meta.Document{
		{Repo: "npm", Key: "old-404", FetchedAt: t0.Add(-2 * time.Hour), NotFound: true},
		{Repo: "npm", Key: "new-404", FetchedAt: t0.Add(-time.Minute), NotFound: true},
		{Repo: "npm", Key: "old-doc", FetchedAt: t0.Add(-48 * time.Hour), Digest: blob.Sum([]byte("x")), Size: 1},
	} {
		if err := m.PutDocument(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	g, err := NewNegativeGC(NegativeGCOptions{Store: m, MaxAge: time.Hour, Now: func() time.Time { return t0 }})
	if err != nil {
		t.Fatal(err)
	}

	m.held = true
	if n, ran, err := g.CollectOnce(ctx); err != nil || ran || n != 0 {
		t.Fatalf("with lock held: %d %v %v", n, ran, err)
	}
	m.held = false
	n, ran, err := g.CollectOnce(ctx)
	if err != nil || !ran || n != 1 {
		t.Fatalf("CollectOnce = %d %v %v, want 1 removed", n, ran, err)
	}
	for key, want := range map[string]bool{"old-404": false, "new-404": true, "old-doc": true} {
		if got := m.hasDoc("npm", key); got != want {
			t.Errorf("%s present = %v, want %v", key, got, want)
		}
	}
	if _, err := NewNegativeGC(NegativeGCOptions{Store: m, MaxAge: -time.Second}); err == nil {
		t.Error("negative MaxAge accepted")
	}
}

// TestNegativeGCCurrentMaxAge checks the age limit is asked before each
// collection, so repositories added at runtime with a longer negative_ttl
// keep their entries.
func TestNegativeGCCurrentMaxAge(t *testing.T) {
	ctx := context.Background()
	m := &lockingMeta{fakeMeta: newFakeMeta()}
	if err := m.PutDocument(ctx, meta.Document{Repo: "rt", Key: "404", FetchedAt: t0.Add(-2 * time.Hour), NotFound: true}); err != nil {
		t.Fatal(err)
	}
	maxAge := 3 * time.Hour
	g, err := NewNegativeGC(NegativeGCOptions{Store: m, MaxAge: time.Minute,
		CurrentMaxAge: func() time.Duration { return maxAge }, Now: func() time.Time { return t0 }})
	if err != nil {
		t.Fatal(err)
	}
	if n, _, err := g.CollectOnce(ctx); err != nil || n != 0 {
		t.Fatalf("within the current max age: removed %d, %v", n, err)
	}
	maxAge = time.Hour
	if n, _, err := g.CollectOnce(ctx); err != nil || n != 1 {
		t.Fatalf("past the lowered max age: removed %d, %v; want 1", n, err)
	}
}
