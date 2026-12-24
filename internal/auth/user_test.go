package auth

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// A signed-in person's request (WithUser) passes a repository's guard with
// the rights a token of theirs could have, and no others; refusals speak
// to the person.
func TestWithUser(t *testing.T) {
	a, err := New(Options{Config: &config.Config{}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name, role string
		bound      meta.RepositoryRole
		write, del bool
	}{
		{"admin", meta.UserRoleAdmin, "", true, true},
		{"viewer", meta.UserRoleViewer, "", false, false},
		{"none", meta.UserRoleNone, "", false, false},
		{"unknown role", "owner", meta.RepositoryMaintainer, false, false},
		{"reader", meta.UserRoleNone, meta.RepositoryReader, false, false},
		{"publisher", meta.UserRoleNone, meta.RepositoryPublisher, true, false},
		{"viewer who publishes", meta.UserRoleViewer, meta.RepositoryPublisher, true, false},
		{"maintainer", meta.UserRoleNone, meta.RepositoryMaintainer, true, true},
	} {
		repos := map[string]meta.RepositoryRole{}
		if tt.bound != "" {
			repos["mine"] = tt.bound
		}
		for _, repo := range []string{"mine", "other"} {
			may := func(own bool) bool { return own && (repo == "mine" || tt.role == meta.UserRoleAdmin) }
			reached := false
			h := a.WritableMiddleware(repo, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				reached = true
				if p := Principal(r.Context()); p != "alice" {
					t.Errorf("%s: principal %q", tt.name, p)
				}
				if got := a.AuthorizeRequest(r, repo, ActionWrite, "pkg") == nil; got != may(tt.write) {
					t.Errorf("%s: write to %s = %t", tt.name, repo, got)
				}
				if got := a.AuthorizeRequest(r, repo, ActionDelete, "pkg") == nil; got != may(tt.del) {
					t.Errorf("%s: delete from %s = %t", tt.name, repo, got)
				}
			}))
			r := httptest.NewRequestWithContext(WithUser(t.Context(), "alice", NewOwnerRights(tt.role, repos)), http.MethodPut, "/x", nil)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if reached != may(tt.write) {
				t.Errorf("%s: a write to %s reaches the handler: %t", tt.name, repo, reached)
			}
			if !reached && (w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "you may not write this repository") || strings.Contains(w.Body.String(), "token")) {
				t.Errorf("%s: refusal = %d %s", tt.name, w.Code, w.Body)
			}
		}
	}
}
