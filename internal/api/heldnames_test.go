package api_test

import (
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
)

type heldResp struct {
	ID        int64  `json:"id"`
	Rule      string `json:"rule"`
	Name      string `json:"name"`
	State     string `json:"state"`
	DecidedBy string `json:"decided_by"`
	Note      string `json:"note"`
	Version   int64  `json:"version"`
}

type heldPage struct {
	HeldNames  []heldResp `json:"held_names"`
	NextBefore int64      `json:"next_before"`
	NextAfter  int64      `json:"next_after"`
}

// TestHeldNamesAPI lists the approval queue, approves and refuses held
// names as an admin, and checks that viewers and repository tokens may
// read the queue but never decide, and that each decision is audited with
// the rule that held the name.
func TestHeldNamesAPI(t *testing.T) {
	e := newEnv(t, true)
	ctx := t.Context()
	for _, n := range []string{"acme-tol", "acme-toll", "acme-tolx"} {
		if err := e.store.RecordHeldName(ctx, meta.HeldNameRecord{Rule: "confusion", Ecosystem: "npm", Name: n, Repo: "npm",
			SimilarTo: "acme-tool", Reason: "held", Time: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	list := func(what string, hdr map[string]string, query string) heldPage {
		t.Helper()
		r := e.do(t, http.MethodGet, "/api/v1/held-names"+query, hdr, nil)
		expect(t, what, r, http.StatusOK, "")
		var p heldPage
		if err := decode(t, r, &p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := list("viewer list", viewerToken(), "")
	if len(p.HeldNames) != 3 || p.HeldNames[0].Name != "acme-tolx" || p.HeldNames[0].State != api.HeldStatePending {
		t.Fatalf("pending = %+v", p)
	}
	oldest := list("oldest first", admin(), "?sort=created&limit=2")
	if len(oldest.HeldNames) != 2 || oldest.HeldNames[0].Name != "acme-tol" || oldest.NextAfter != oldest.HeldNames[1].ID || oldest.NextBefore != 0 {
		t.Fatalf("oldest first = %+v", oldest)
	}
	if rest := list("oldest first, next page", admin(), "?sort=created&limit=2&after="+strconv.FormatInt(oldest.NextAfter, 10)); len(rest.HeldNames) != 1 ||
		rest.HeldNames[0].Name != "acme-tolx" || rest.NextAfter != 0 {
		t.Fatalf("oldest first, next page = %+v", rest)
	}
	first := list("page", admin(), "?limit=2&sort=-created")
	if len(first.HeldNames) != 2 || first.NextBefore == 0 {
		t.Fatalf("first page = %+v", first)
	}
	if rest := list("next page", admin(), "?limit=2&before="+strconv.FormatInt(first.NextBefore, 10)); len(rest.HeldNames) != 1 || rest.NextBefore != 0 {
		t.Fatalf("second page = %+v", rest)
	}
	id := strconv.FormatInt(p.HeldNames[2].ID, 10)

	// A read-only credential cannot decide.
	expectCode(t, "viewer approve", e.do(t, http.MethodPost, "/api/v1/held-names/"+id+"/approve", viewerToken(), nil), http.StatusForbidden, api.CodeForbidden)
	expectCode(t, "reader approve", e.do(t, http.MethodPost, "/api/v1/held-names/"+id+"/approve", bearer(tokenRead), nil), http.StatusForbidden, api.CodeForbidden)
	viewer, csrf := e.signIn(t, "victor", "viewers")
	expectCode(t, "viewer session refuse", e.do(t, http.MethodPost, "/api/v1/held-names/"+id+"/refuse",
		map[string]string{"Origin": e.url, session.CSRFHeader: csrf}, nil, viewer), http.StatusForbidden, api.CodeForbidden)
	if p := list("still pending", admin(), ""); len(p.HeldNames) != 3 {
		t.Fatalf("a refused decision changed the queue: %+v", p)
	}

	r := e.do(t, http.MethodPost, "/api/v1/held-names/"+id+"/approve", admin(), map[string]string{"note": "the public CLI"})
	expect(t, "approve", r, http.StatusOK, "")
	var h heldResp
	if err := decode(t, r, &h); err != nil || h.State != api.HeldStateApproved || h.DecidedBy != "automation" || h.Note != "the public CLI" || h.Version == 0 {
		t.Fatalf("approved = %+v, %v", h, err)
	}
	// A retry answers the same and writes nothing.
	r = e.do(t, http.MethodPost, "/api/v1/held-names/"+id+"/approve", admin(), map[string]string{"note": "the public CLI"})
	var again heldResp
	if expect(t, "approve again", r, http.StatusOK, ""); decode(t, r, &again) != nil || again.Version != h.Version {
		t.Errorf("retry = %+v, want version %d", again, h.Version)
	}
	// Without a body.
	other := strconv.FormatInt(p.HeldNames[0].ID, 10)
	expect(t, "refuse", e.do(t, http.MethodPost, "/api/v1/held-names/"+other+"/refuse", admin(), nil), http.StatusOK, "")

	if p := list("approved", viewerToken(), "?state=approved"); len(p.HeldNames) != 1 || p.HeldNames[0].Name != "acme-tol" {
		t.Errorf("approved = %+v", p)
	}
	if p := list("all", viewerToken(), "?state=all&rule=confusion"); len(p.HeldNames) != 3 {
		t.Errorf("all = %+v", p)
	}
	if p := list("pending", viewerToken(), ""); len(p.HeldNames) != 1 || p.HeldNames[0].Name != "acme-toll" {
		t.Errorf("pending = %+v", p)
	}
	r = e.do(t, http.MethodGet, "/api/v1/held-names/"+id, viewerToken(), nil)
	if expect(t, "get", r, http.StatusOK, ""); decode(t, r, &h) != nil || h.State != api.HeldStateApproved {
		t.Errorf("get = %+v", h)
	}

	expect(t, "bad state", e.do(t, http.MethodGet, "/api/v1/held-names?state=maybe", admin(), nil), http.StatusBadRequest, "state")
	for query, field := range map[string]string{"?sort=name": "sort", "?sort=created&before=3": "before", "?after=3": "after", "?sort=-created&after=3": "after"} {
		expect(t, query, e.do(t, http.MethodGet, "/api/v1/held-names"+query, admin(), nil), http.StatusBadRequest, field)
	}
	expect(t, "bad id", e.do(t, http.MethodGet, "/api/v1/held-names/x", admin(), nil), http.StatusBadRequest, "id")
	expect(t, "missing", e.do(t, http.MethodGet, "/api/v1/held-names/999", admin(), nil), http.StatusNotFound, "")
	expect(t, "decide missing", e.do(t, http.MethodPost, "/api/v1/held-names/999/approve", admin(), nil), http.StatusNotFound, "")
	expect(t, "unknown body field", e.do(t, http.MethodPost, "/api/v1/held-names/"+id+"/approve", admin(), map[string]string{"decision": "x"}), http.StatusBadRequest, "note")

	var approves, refuses int
	for _, ev := range e.auditEvents(t) {
		switch ev.Action {
		case meta.ActionHeldNameApprove:
			approves++
			if ev.Rule != "confusion" || ev.Repo != "npm" || ev.Principal != "automation" || ev.Coordinates.Name != "acme-tol" {
				t.Errorf("approve event = %+v", ev)
			}
		case meta.ActionHeldNameRefuse:
			refuses++
		}
	}
	if approves != 1 || refuses != 1 {
		t.Errorf("audit: %d approvals, %d refusals; want one of each (retries are not audited)", approves, refuses)
	}
}
