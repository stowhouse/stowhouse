package apt

import (
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// TestDebMinAgeFirstSeen is ADR 0037's amendment: Packages carry no
// publish time, so min-age counts from the first time the repository saw
// the version, for every architecture of it.
func TestDebMinAgeFirstSeen(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	var clock atomic.Int64
	clock.Store(t0.UnixNano())
	now := func() time.Time { return time.Unix(0, clock.Load()).UTC() }
	day := 24 * time.Hour
	rule := config.Rule{Name: "age", Type: config.RuleMinAge, MinAge: config.Duration(3 * day)}
	e := newEnv(t, envOptions{rules: []config.Rule{rule}, clock: now})
	amd64 := "/" + fakeupstream.DebPath("main", "hello", "2.10-3", "amd64")
	arm64 := "/" + fakeupstream.DebPath("main", "hello", "2.10-3", "arm64")

	resp, body := e.get(t, amd64)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "first seen "+t0.Format(time.RFC3339)) {
		t.Fatalf("first request: status %d %s, want 403 counted from the first-seen time", resp.StatusCode, body)
	}
	if got := e.upstreamRequests(strings.TrimPrefix(amd64, "/")); len(got) != 0 {
		t.Errorf("a held .deb was fetched: %v", got)
	}

	// Another architecture of the same version shares the clock.
	clock.Add(int64(3*day - time.Second))
	if resp, _ := e.get(t, arm64); resp.StatusCode != http.StatusForbidden {
		t.Errorf("arm64 a second before the age: status %d, want 403", resp.StatusCode)
	}
	clock.Add(int64(time.Second))
	for _, p := range []string{amd64, arm64} {
		if resp, body := e.get(t, p); resp.StatusCode != http.StatusOK {
			t.Errorf("%s once the age has passed: status %d %s", p, resp.StatusCode, body)
		}
	}
}
