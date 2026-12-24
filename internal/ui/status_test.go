package ui_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// statusFooter returns the status footer of a page, or "" without one.
func statusFooter(body string) string {
	return between(body, `<footer class="statusbar"`, `</footer>`)
}

// TestStatusFooter checks that every signed-in page ends with the
// replica's readiness and the build's version, for a viewer too, and that
// pages without a signed-in caller have no footer.
func TestStatusFooter(t *testing.T) {
	e := newEnv(t, true)
	admin, _ := e.signIn(t, "alice", "admins")
	viewer, _ := e.signIn(t, "victor", "viewers")
	for _, path := range []string{"/ui/", "/ui/repositories", "/ui/repositories/npm", "/ui/policies", "/ui/audit", "/ui/tokens", "/ui/storage", "/ui/no-such-page"} {
		for who, c := range map[string]*http.Cookie{"admin": admin, "viewer": viewer} {
			f := statusFooter(e.get(t, path, c).body)
			for _, want := range []string{`class="status-ready good"`, "Ready", "checked <time datetime=", `<a href="/ui/">Details</a>`, "stowhouse test"} {
				if !strings.Contains(f, want) {
					t.Errorf("%s as %s: status footer lacks %q:\n%s", path, who, want, f)
				}
			}
			if strings.Contains(f, "Not ready") {
				t.Errorf("%s as %s: status footer says not ready:\n%s", path, who, f)
			}
		}
	}
	// A viewer's forbidden page is a signed-in page too.
	if f := statusFooter(e.get(t, "/ui/remotes/new", viewer).body); !strings.Contains(f, "stowhouse test") {
		t.Errorf("forbidden page: no status footer:\n%s", f)
	}
	for what, r := range map[string]reply{
		"signed out":     e.get(t, "/ui/auth/signed-out", nil),
		"not authorised": e.callback(t, "nobody", "strangers"),
	} {
		if strings.Contains(r.body, "statusbar") {
			t.Errorf("%s: a page with nobody signed in has a status footer", what)
		}
	}
}

// TestStatusFooterShowsLatestCheck checks that the footer shows the
// node's latest readiness check and never probes the stores for a page:
// a store that starts failing shows only once a check has run.
func TestStatusFooterShowsLatestCheck(t *testing.T) {
	var faults *faultStore
	e := newEnvWith(t, true, func(s *testutil.Store) meta.Store {
		faults = newFaultStore(s)
		return faults
	})
	c, _ := e.signIn(t, "alice", "admins")
	// No check has finished on a node that has not started serving: the
	// first page runs one.
	if f := statusFooter(e.get(t, "/ui/repositories", c).body); !strings.Contains(f, `class="status-ready good"`) {
		t.Fatalf("first page: status footer not ready:\n%s", f)
	}
	faults.set(true, "Ping")
	if f := statusFooter(e.get(t, "/ui/repositories", c).body); !strings.Contains(f, `class="status-ready good"`) {
		t.Errorf("a page probed the store for its footer:\n%s", f)
	}
	if ok, _ := e.srv.Ready(t.Context()); ok {
		t.Fatal("Ready with a failing metadata store")
	}
	f := statusFooter(e.get(t, "/ui/repositories", c).body)
	if !strings.Contains(f, `class="status-ready bad"`) || !strings.Contains(f, "Not ready") {
		t.Errorf("after a failed check: status footer = \n%s", f)
	}
	// The problems are for the overview, not for every page.
	if strings.Contains(f, faultText) {
		t.Errorf("status footer shows the check's problems:\n%s", f)
	}
	// The overview runs its own check, and its footer agrees with it.
	faults.set(false, "Ping")
	r := e.get(t, "/ui/", c)
	if f := statusFooter(r.body); !strings.Contains(r.body, "Replica ready") || !strings.Contains(f, `class="status-ready good"`) {
		t.Errorf("overview after recovery: footer =\n%s", f)
	}
}
