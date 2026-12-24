package api_test

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
)

type approvalResp struct {
	ID         string    `json:"id"`
	Repository string    `json:"repository"`
	Ecosystem  string    `json:"ecosystem"`
	Package    string    `json:"package"`
	Versions   []string  `json:"versions"`
	Rules      []string  `json:"rules"`
	Reason     string    `json:"reason"`
	Expires    time.Time `json:"expires"`
	State      string    `json:"state"`
	CreatedBy  string    `json:"created_by"`
	UpdatedBy  string    `json:"updated_by"`
	RevokedBy  string    `json:"revoked_by"`
	RevokeNote string    `json:"revoke_note"`
	Version    int64     `json:"version"`
}

type approvalPage struct {
	Approvals []approvalResp `json:"approvals"`
	NextAfter string         `json:"next_after"`
}

// TestApprovalsAPI adds, lists, changes and revokes runtime policy
// approvals as an admin, and checks that viewers may read them but neither
// they nor repository tokens write, that an id is never reused, and that each
// write is audited once with its principal.
func TestApprovalsAPI(t *testing.T) {
	e := newEnv(t, true)
	const base = "/api/v1/approvals"
	list := func(what string, hdr map[string]string, query string) approvalPage {
		t.Helper()
		r := e.do(t, http.MethodGet, base+query, hdr, nil)
		expect(t, what, r, http.StatusOK, "")
		var p approvalPage
		if err := decode(t, r, &p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if p := list("empty", viewerToken(), ""); len(p.Approvals) != 0 || p.NextAfter != "" {
		t.Fatalf("empty = %+v", p)
	}
	body := func(id string) map[string]any {
		return map[string]any{"id": id, "repository": "npm", "ecosystem": "npm", "package": "@acme/*",
			"versions": []string{"2.0.0", "1.0.0"}, "rules": []string{"min-age"}, "reason": "SEC-1: lockfile pins it", "expires_in": "72h"}
	}

	// A read-only credential cannot write.
	expectCode(t, "viewer create", e.do(t, http.MethodPost, base, viewerToken(), body("sec-1")), http.StatusForbidden, api.CodeForbidden)
	expectCode(t, "reader create", e.do(t, http.MethodPost, base, bearer(tokenRead), body("sec-1")), http.StatusForbidden, api.CodeForbidden)
	viewer, csrf := e.signIn(t, "victor", "viewers")
	expectCode(t, "viewer session create", e.do(t, http.MethodPost, base,
		map[string]string{"Origin": e.url, session.CSRFHeader: csrf}, body("sec-1"), viewer), http.StatusForbidden, api.CodeForbidden)

	r := e.do(t, http.MethodPost, base, admin(), body("sec-1"))
	expect(t, "create", r, http.StatusCreated, "")
	var a approvalResp
	if err := decode(t, r, &a); err != nil || a.ID != "sec-1" || a.Repository != "npm" || a.Ecosystem != "npm" || a.Package != "@acme/*" ||
		!slices.Equal(a.Versions, []string{"1.0.0", "2.0.0"}) || !slices.Equal(a.Rules, []string{"min-age"}) ||
		a.State != api.ApprovalStateActive || a.CreatedBy != "automation" || a.UpdatedBy != "automation" || a.Version == 0 ||
		time.Until(a.Expires) < 71*time.Hour || time.Until(a.Expires) > 73*time.Hour {
		t.Fatalf("created = %+v, %v", a, err)
	}
	if loc := r.Header.Get("Location"); loc != base+"/sec-1" {
		t.Errorf("Location = %q", loc)
	}
	expectCode(t, "create again", e.do(t, http.MethodPost, base, admin(), body("sec-1")), http.StatusConflict, api.CodeExists)

	// A name approval of every repository, with an absolute expiry.
	name := map[string]any{"id": "names", "repository": "*", "package": "left-pad", "rules": []string{"min-age"},
		"reason": "trusted", "expires": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}
	r = e.do(t, http.MethodPost, base, admin(), name)
	var n approvalResp
	if expect(t, "create a name approval", r, http.StatusCreated, ""); decode(t, r, &n) != nil || n.Versions == nil || len(n.Versions) != 0 || n.Ecosystem != "" {
		t.Fatalf("name approval = %+v", n)
	}

	// Validation: every field problem is located.
	for what, tc := range map[string]struct {
		edit  func(map[string]any)
		field string
	}{
		"no id":             {func(b map[string]any) { delete(b, "id") }, "id"},
		"bad id":            {func(b map[string]any) { b["id"] = "Not A Name" }, "id"},
		"no repository":     {func(b map[string]any) { delete(b, "repository") }, "repository"},
		"unknown format":    {func(b map[string]any) { b["ecosystem"] = "ruby" }, "ecosystem"},
		"no package":        {func(b map[string]any) { delete(b, "package") }, "package"},
		"blank version":     {func(b map[string]any) { b["versions"] = []string{"1 0"} }, "versions[0]"},
		"no rules":          {func(b map[string]any) { delete(b, "rules") }, "rules"},
		"no reason":         {func(b map[string]any) { b["reason"] = " " }, "reason"},
		"no expiry":         {func(b map[string]any) { delete(b, "expires_in") }, "expires"},
		"two expiries":      {func(b map[string]any) { b["expires"] = "2099-01-01T00:00:00Z" }, "expires_in"},
		"bad duration":      {func(b map[string]any) { b["expires_in"] = "soon" }, "expires_in"},
		"bad time":          {func(b map[string]any) { delete(b, "expires_in"); b["expires"] = "tomorrow" }, "expires"},
		"past expiry":       {func(b map[string]any) { delete(b, "expires_in"); b["expires"] = "2020-01-01T00:00:00Z" }, "expires"},
		"unknown field":     {func(b map[string]any) { b["force"] = true }, "force"},
		"versions a string": {func(b map[string]any) { b["versions"] = "1.0.0" }, "versions"},
	} {
		b := body("bad")
		tc.edit(b)
		expect(t, what, e.do(t, http.MethodPost, base, admin(), b), http.StatusBadRequest, tc.field)
	}
	expect(t, "not an object", e.do(t, http.MethodPost, base, admin(), "[]"), http.StatusBadRequest, "")

	// Listing: by state, paged in id order.
	if p := list("active", viewerToken(), ""); len(p.Approvals) != 2 || p.Approvals[0].ID != "names" || p.Approvals[1].ID != "sec-1" {
		t.Fatalf("active = %+v", p)
	}
	first := list("page", viewerToken(), "?limit=1&state=all")
	if len(first.Approvals) != 1 || first.NextAfter != "names" {
		t.Fatalf("first page = %+v", first)
	}
	if rest := list("next page", admin(), "?limit=1&state=all&after="+first.NextAfter); len(rest.Approvals) != 1 || rest.Approvals[0].ID != "sec-1" || rest.NextAfter != "" {
		t.Fatalf("second page = %+v", rest)
	}
	expect(t, "bad state", e.do(t, http.MethodGet, base+"?state=pending", admin(), nil), http.StatusBadRequest, "state")
	expect(t, "missing", e.do(t, http.MethodGet, base+"/none", admin(), nil), http.StatusNotFound, "")

	// A change: the id of the path, without one in the body.
	change := body("")
	delete(change, "id")
	change["versions"], change["reason"] = []string{"3.0.0"}, "SEC-2"
	expectCode(t, "viewer change", e.do(t, http.MethodPut, base+"/sec-1", viewerToken(), change), http.StatusForbidden, api.CodeForbidden)
	r = e.do(t, http.MethodPut, base+"/sec-1", admin(), change)
	var changed approvalResp
	if expect(t, "change", r, http.StatusOK, ""); decode(t, r, &changed) != nil || !slices.Equal(changed.Versions, []string{"3.0.0"}) ||
		changed.Reason != "SEC-2" || changed.Version <= a.Version {
		t.Fatalf("changed = %+v", changed)
	}
	// The same content again, with the absolute expiry it now has,
	// writes and audits nothing.
	delete(change, "expires_in")
	change["expires"] = changed.Expires.Format(time.RFC3339Nano)
	r = e.do(t, http.MethodPut, base+"/sec-1", admin(), change)
	var again approvalResp
	if expect(t, "change again", r, http.StatusOK, ""); decode(t, r, &again) != nil || again.Version != changed.Version {
		t.Errorf("retry = %+v, want version %d", again, changed.Version)
	}
	change["id"] = "other"
	expect(t, "rename", e.do(t, http.MethodPut, base+"/sec-1", admin(), change), http.StatusBadRequest, "id")
	delete(change, "id")
	expect(t, "change missing", e.do(t, http.MethodPut, base+"/none", admin(), change), http.StatusNotFound, "")

	// Revoking, with a note; a repeat changes nothing.
	expectCode(t, "viewer revoke", e.do(t, http.MethodPost, base+"/sec-1/revoke", viewerToken(), nil), http.StatusForbidden, api.CodeForbidden)
	r = e.do(t, http.MethodPost, base+"/sec-1/revoke", admin(), map[string]string{"note": "fixed upstream"})
	var revoked approvalResp
	if expect(t, "revoke", r, http.StatusOK, ""); decode(t, r, &revoked) != nil || revoked.State != api.ApprovalStateRevoked ||
		revoked.RevokedBy != "automation" || revoked.RevokeNote != "fixed upstream" || revoked.Version <= changed.Version {
		t.Fatalf("revoked = %+v", revoked)
	}
	r = e.do(t, http.MethodPost, base+"/sec-1/revoke", admin(), nil)
	if expect(t, "revoke again", r, http.StatusOK, ""); decode(t, r, &again) != nil || again.Version != revoked.Version || again.RevokeNote != "fixed upstream" {
		t.Errorf("second revoke = %+v", again)
	}
	expect(t, "revoke missing", e.do(t, http.MethodPost, base+"/none/revoke", admin(), nil), http.StatusNotFound, "")
	expect(t, "unknown revoke field", e.do(t, http.MethodPost, base+"/sec-1/revoke", admin(), map[string]string{"why": "x"}), http.StatusBadRequest, "note")
	expectCode(t, "change a revoked approval", e.do(t, http.MethodPut, base+"/sec-1", admin(), change), http.StatusConflict, api.CodeConflict)
	expectCode(t, "reuse a revoked id", e.do(t, http.MethodPost, base, admin(), body("sec-1")), http.StatusConflict, api.CodeExists)

	if p := list("active after the revoke", viewerToken(), ""); len(p.Approvals) != 1 || p.Approvals[0].ID != "names" {
		t.Errorf("active = %+v", p)
	}
	if p := list("revoked", viewerToken(), "?state=revoked"); len(p.Approvals) != 1 || p.Approvals[0].ID != "sec-1" {
		t.Errorf("revoked = %+v", p)
	}
	if p := list("expired", viewerToken(), "?state=expired"); len(p.Approvals) != 0 {
		t.Errorf("expired = %+v", p)
	}
	r = e.do(t, http.MethodGet, base+"/sec-1", viewerToken(), nil)
	if expect(t, "get", r, http.StatusOK, ""); decode(t, r, &again) != nil || again.State != api.ApprovalStateRevoked {
		t.Errorf("get = %+v", again)
	}

	counts := map[string]int{}
	for _, ev := range e.auditEvents(t) {
		if ev.Coordinates.Ecosystem != meta.AuditEcosystemApproval {
			continue
		}
		counts[ev.Action+" "+ev.Coordinates.Name]++
		if ev.Principal != "automation" || ev.Rule != "min-age" || !strings.Contains(ev.Reason, "through the admin API") {
			t.Errorf("event = %+v", ev)
		}
		if ev.Coordinates.Name == "sec-1" && ev.Repo != "npm" || ev.Coordinates.Name == "names" && ev.Repo != "*" {
			t.Errorf("event repository = %+v", ev)
		}
		if ev.Action == meta.ActionApprovalRevoke && !strings.Contains(ev.Reason, "fixed upstream") {
			t.Errorf("revoke event lacks the note: %+v", ev)
		}
	}
	want := map[string]int{
		meta.ActionApprovalAdd + " sec-1": 1, meta.ActionApprovalAdd + " names": 1,
		meta.ActionApprovalChange + " sec-1": 1, meta.ActionApprovalRevoke + " sec-1": 1,
	}
	if len(counts) != len(want) {
		t.Errorf("audit = %v, want %v (retries are not audited)", counts, want)
	}
	for k, n := range want {
		if counts[k] != n {
			t.Errorf("audit: %s %d times, want %d", k, counts[k], n)
		}
	}
}
