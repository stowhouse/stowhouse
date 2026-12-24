package ui_test

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// TestRefusedPages lists what clients were refused, tells a listing from a
// request, and takes an admin from a refusal to the approval form, filled in
// but for the reason. A viewer sees the same without the action.
func TestRefusedPages(t *testing.T) {
	e := newEnv(t, true)
	add := func(name, rule, reason, asked, decision string) string {
		t.Helper()
		id, err := e.store.AppendAudit(t.Context(), meta.AuditEvent{Time: time.Now(), Repo: "npm", Action: meta.ActionDecision, Decision: decision,
			Rule: rule, Reason: reason, Coordinates: coord.Coordinates{Ecosystem: "npm", Name: name, Version: "1.2.3"}, Asked: asked,
			Principal: "secret-robot", ClientIP: "192.0.2.77"})
		if err != nil {
			t.Fatal(err)
		}
		return "/ui/refused/" + strconv.FormatInt(id, 10)
	}
	young := add("@acme/young", "cooldown", "published <b>now</b>", meta.AskedVersion, "deny")
	broken := add("broken", "cooldown", "rule cooldown could not decide, denied (fail-closed): no time", meta.AskedVersion, "deny")
	add("onlylisted", "cooldown", "young", meta.AskedListing, "deny")

	admin, _ := e.signIn(t, "alice", "admins")
	viewer, _ := e.signIn(t, "victor", "viewers")
	for who, c := range map[string]*http.Cookie{"admin": admin, "viewer": viewer} {
		r := e.get(t, "/ui/refused", c)
		expect(t, who, r, http.StatusOK, "@acme/young", young, "rule error", "published &lt;b&gt;now&lt;/b&gt;", `aria-current="page">Refused versions`)
		wantNotIn(t, who, r.body, "onlylisted", "secret-robot", "192.0.2.77")
		expect(t, who+" listings", e.get(t, "/ui/refused?listings=true&package=onlylisted", c), http.StatusOK, "onlylisted", "Clear")
		expect(t, who+" none", e.get(t, "/ui/refused?rule=none", c), http.StatusOK, "No refused versions match the filter.")
		expect(t, who+" bad filter", e.get(t, "/ui/refused?since=yesterday", c), http.StatusBadRequest)
		r = e.get(t, broken, c)
		expect(t, who+" broken", r, http.StatusOK, "would hide the error")
		wantNotIn(t, who+" broken", r.body, "/ui/approvals/new")
	}
	form := "/ui/approvals/new?" + url.Values{"repository": {"npm"}, "ecosystem": {"npm"}, "package": {"@acme/young"}, "version": {"1.2.3"}, "rule": {"cooldown"}}.Encode()
	r := e.get(t, young, admin)
	// Nothing is cached, so it cannot say whether the version is refused now.
	expect(t, "detail", r, http.StatusOK, "for a request of this version", "not known", "is not certain", strings.ReplaceAll(form, "&", "&amp;"))
	wantNotIn(t, "detail", r.body, "secret-robot", "192.0.2.77")
	r = e.get(t, young, viewer)
	expect(t, "viewer's detail", r, http.StatusOK, "An admin can approve this version")
	wantNotIn(t, "viewer's detail", r.body, "/ui/approvals/new")
	r = e.get(t, form, admin)
	expect(t, "form", r, http.StatusOK, `value="@acme/young"`, `value="1.2.3"`, `value="cooldown"`, `aria-describedby="reason-hint"></textarea>`)
	expect(t, "missing", e.get(t, "/ui/refused/9999", admin), http.StatusNotFound)
}
