package ui_test

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// TestHeldNamesPage lists the held names queue, lets an admin approve and
// refuse through its forms, and shows a viewer the queue without forms and
// refuses a viewer's post.
func TestHeldNamesPage(t *testing.T) {
	e := newEnv(t, true)
	ctx := t.Context()
	for _, n := range []string{"acme-tol", "acme-toll"} {
		if err := e.store.RecordHeldName(ctx, meta.HeldNameRecord{Rule: "confusion", Ecosystem: "npm", Name: n, Repo: "npm",
			SimilarTo: "acme-tool", Reason: "held", Time: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	hs, err := e.store.ListHeldNames(ctx, meta.HeldNameFilter{})
	if err != nil || len(hs) != 2 {
		t.Fatalf("held names = %+v, %v", hs, err)
	}
	approve := "/ui/held-names/" + strconv.FormatInt(hs[1].ID, 10) + "/approve"
	refuse := "/ui/held-names/" + strconv.FormatInt(hs[0].ID, 10) + "/refuse"

	viewer, vcsrf := e.signIn(t, "victor", "viewers")
	r := e.get(t, "/ui/held-names", viewer)
	expect(t, "viewer page", r, http.StatusOK, "acme-tol", "acme-toll", "acme-tool")
	if strings.Contains(r.body, approve) {
		t.Error("a viewer is shown the decision forms")
	}
	expect(t, "viewer approve", e.post(t, approve, url.Values{"csrf": {vcsrf}}, viewer), http.StatusForbidden)

	adminC, csrf := e.signIn(t, "alice", "admins")
	expect(t, "admin page", e.get(t, "/ui/held-names", adminC), http.StatusOK, approve, refuse)
	r = e.post(t, approve, url.Values{"csrf": {csrf}, "note": {"the public CLI"}}, adminC)
	if r.code != http.StatusSeeOther || !strings.HasPrefix(r.header.Get("Location"), "/ui/held-names?done=approved") {
		t.Fatalf("approve = %d %s", r.code, r.header.Get("Location"))
	}
	expect(t, "notice", e.get(t, r.header.Get("Location"), adminC), http.StatusOK, "Decision saved.")
	if r := e.post(t, refuse, url.Values{"csrf": {csrf}}, adminC); r.code != http.StatusSeeOther {
		t.Fatalf("refuse = %d %s", r.code, r.body)
	}
	expect(t, "approved", e.get(t, "/ui/held-names?state=approved", adminC), http.StatusOK, "acme-tol", "the public CLI")
	expect(t, "refused", e.get(t, "/ui/held-names?state=refused", adminC), http.StatusOK, "acme-toll")
	expect(t, "no pending", e.get(t, "/ui/held-names", adminC), http.StatusOK, "No pending held names.")
	expect(t, "missing", e.post(t, "/ui/held-names/999/approve", url.Values{"csrf": {csrf}}, adminC), http.StatusNotFound)
	if h, err := e.store.GetHeldName(ctx, hs[1].ID); err != nil || h.Decision != meta.HeldApproved || h.Note != "the public CLI" {
		t.Errorf("stored = %+v, %v", h, err)
	}
}
