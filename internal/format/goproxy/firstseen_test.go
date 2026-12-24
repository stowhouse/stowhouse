package goproxy

import (
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
)

// TestMinAgeFirstSeen is ADR 0011's amendment: a version's .info Time is
// its commit time, which the module author sets, so min-age counts from
// the later of it and the first time the repository saw the version.
func TestMinAgeFirstSeen(t *testing.T) {
	const mod, ver = "example.com/backdated", "v1.0.0"
	var clock atomic.Int64
	clock.Store(testNow.UnixNano())
	now := func() time.Time { return time.Unix(0, clock.Load()).UTC() }
	advance := func(d time.Duration) { clock.Add(int64(d)) }

	e := newEnv(t, envOptions{rules: []config.Rule{minAge(7 * 24 * time.Hour)}, clock: now})
	// A commit dated two years back, first published upstream just now.
	e.up.Add(t, mod, ver, map[string]string{
		"go.mod": "module " + mod + "\n\ngo 1.22\n",
		"b.go":   "package backdated\n",
	}, testNow.AddDate(-2, 0, 0))

	resp, body := e.get(t, "/"+mod+"/@v/"+ver+".info")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("a backdated version stowhouse saw just now: status %d %s, want 403", resp.StatusCode, body)
	}
	if !auditHas(t, e, "decision", "go:"+mod+"@"+ver, "deny", "first seen "+testNow.Format(time.RFC3339)) {
		t.Errorf("refusal does not count from the first-seen time: %v", e.audit.Lines(t))
	}
	_, list := e.get(t, "/"+mod+"/@v/list")
	if slices.Contains(lines(list), ver) {
		t.Errorf("list offers the held version: %q", list)
	}

	// Still held a second before the age has passed since first seen,
	// for every kind of request.
	advance(7*24*time.Hour - time.Second)
	for _, p := range []string{".info", ".mod", ".zip"} {
		if resp, body := e.get(t, "/"+mod+"/@v/"+ver+p); resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s a second before the age: status %d %s, want 403", p, resp.StatusCode, body)
		}
	}

	advance(time.Second)
	for _, p := range []string{".info", ".mod", ".zip"} {
		if resp, body := e.get(t, "/"+mod+"/@v/"+ver+p); resp.StatusCode != http.StatusOK {
			t.Errorf("%s once the age has passed: status %d %s, want 200", p, resp.StatusCode, body)
		}
	}
	if _, list := e.get(t, "/"+mod+"/@v/list"); !strings.Contains(string(list), ver) {
		t.Errorf("list after the age lacks the version: %q", list)
	}
}
