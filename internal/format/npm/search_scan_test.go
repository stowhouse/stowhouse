package npm

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// countingIndex counts SearchPackages calls and the limits asked.
type countingIndex struct {
	meta.Search
	calls  int
	limits []int
}

func (c *countingIndex) SearchPackages(ctx context.Context, q meta.SearchQuery) ([]meta.SearchEntry, error) {
	c.calls++
	c.limits = append(c.limits, q.Limit)
	return c.Search.SearchPackages(ctx, q)
}

// TestSearchOneQuery checks an npm search reads the index once, bounded
// by searchScanMax, however many results it pages through.
func TestSearchOneQuery(t *testing.T) {
	e := newHostedEnv(t, false)
	idx := &countingIndex{Search: e.store}
	s := &searcher{index: idx, members: []searchMember{{name: repoHosted, hosted: true}}, canRead: func(string) bool { return true }}
	for i := range 30 {
		e2 := meta.SearchEntry{Repo: repoHosted, Ecosystem: "npm", Name: "pkg-" + strings.Repeat("x", i+1), UpdatedAt: time.Now()}
		if err := e.store.PutSearchEntry(t.Context(), e2); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.search(t.Context(), "pkg")
	if err != nil || len(got) != 30 {
		t.Fatalf("search = %d, %v", len(got), err)
	}
	if idx.calls != 1 || idx.limits[0] != searchScanMax {
		t.Errorf("index read %d times with limits %v, want once with %d", idx.calls, idx.limits, searchScanMax)
	}
}
