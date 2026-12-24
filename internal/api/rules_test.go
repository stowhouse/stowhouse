package api_test

import (
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/meta"
)

func ageRule(minAge string) map[string]any {
	return map[string]any{"name": "age", "type": "min-age", "min_age": minAge}
}

type ruleReply struct {
	Name, Source string
	Config       map[string]any
	UsedBy       []string `json:"used_by"`
	Version      int64
	CreatedBy    string `json:"created_by"`
	Problem      string
}

type historyReply struct {
	Changes []struct {
		ID           int64
		Action       string
		RestoredFrom *int64 `json:"restored_from"`
		Actor        string
		Config       map[string]any
	}
}

func getRule(t *testing.T, e *env, name string) (ruleReply, string) {
	t.Helper()
	r := e.do(t, http.MethodGet, "/api/v1/rules/"+name, admin(), nil)
	expect(t, "get rule "+name, r, http.StatusOK, "")
	var got ruleReply
	if err := decode(t, r, &got); err != nil {
		t.Fatal(err)
	}
	return got, r.Header.Get("ETag")
}

func history(t *testing.T, e *env, path string) historyReply {
	t.Helper()
	r := e.do(t, http.MethodGet, path, admin(), nil)
	expect(t, "GET "+path, r, http.StatusOK, "")
	var h historyReply
	if err := decode(t, r, &h); err != nil {
		t.Fatal(err)
	}
	return h
}

// errorMessage returns an error response's message.
func errorMessage(t *testing.T, r *reply) string {
	t.Helper()
	var e struct{ Error string }
	if err := decode(t, r, &e); err != nil {
		t.Fatal(err)
	}
	return e.Error
}

// TestRuleLifecycle drives a runtime rule through create, read, replace,
// a refused delete while a repository names it, delete, history, change
// detail, restore and export with the admin token.
func TestRuleLifecycle(t *testing.T) {
	e := newEnv(t, true)
	h := admin()

	r := e.do(t, http.MethodGet, "/api/v1/rules", h, nil)
	var list struct{ Rules []ruleReply }
	if expect(t, "list", r, http.StatusOK, ""); decode(t, r, &list) != nil || len(list.Rules) != 1 ||
		list.Rules[0].Name != "week" || list.Rules[0].Source != "file" || !slices.Equal(list.Rules[0].UsedBy, []string{"npm"}) ||
		list.Rules[0].Config["min_age"] != "168h0m0s" {
		t.Fatalf("list = %s", body(r))
	}
	if _, tag := getRule(t, e, "week"); tag != "" {
		t.Errorf("file rule has ETag %q", tag)
	}

	r = e.do(t, http.MethodPost, "/api/v1/rules", h, ageRule("72h"))
	expect(t, "create", r, http.StatusCreated, "")
	tag := r.Header.Get("ETag")
	var created ruleReply
	if err := decode(t, r, &created); err != nil || created.Source != "runtime" || created.CreatedBy != "automation" ||
		created.Config["on_error"] != "fail-closed" || created.Config["min_age"] != "72h0m0s" || created.UsedBy == nil ||
		tag != `"`+strconv.FormatInt(created.Version, 10)+`"` || r.Header.Get("Location") != "/api/v1/rules/age" {
		t.Fatalf("create = %s, ETag %q, Location %q (%v)", body(r), tag, r.Header.Get("Location"), err)
	}

	r = e.do(t, http.MethodPost, "/api/v1/rules", h, ageRule("72h"))
	if expect(t, "create again", r, http.StatusConflict, ""); !strings.Contains(errorMessage(t, r), "rule") {
		t.Errorf("create again: message %q does not say rule", errorMessage(t, r))
	}
	fileName := ageRule("72h")
	fileName["name"] = "week"
	expect(t, "create over a file rule", e.do(t, http.MethodPost, "/api/v1/rules", h, fileName), http.StatusBadRequest, "name")
	expect(t, "min-age without min_age", e.do(t, http.MethodPost, "/api/v1/rules", h, map[string]any{"name": "x", "type": "min-age"}), http.StatusBadRequest, "min_age")
	expect(t, "unknown type", e.do(t, http.MethodPost, "/api/v1/rules", h, map[string]any{"name": "x", "type": "nope"}), http.StatusBadRequest, "type")
	expect(t, "unknown field", e.do(t, http.MethodPost, "/api/v1/rules", h, `{"name":"x","type":"min-age","min_age":"1h","bogus":1}`), http.StatusBadRequest, "")
	expect(t, "invalid JSON", e.do(t, http.MethodPost, "/api/v1/rules", h, `{"name":`), http.StatusBadRequest, "")
	expect(t, "not JSON", e.do(t, http.MethodPost, "/api/v1/rules", with(h, "Content-Type", "text/plain"), "x"), http.StatusUnsupportedMediaType, "")
	expect(t, "body over 64 KiB", e.do(t, http.MethodPost, "/api/v1/rules", h,
		`{"name":"`+strings.Repeat("a", api.MaxBodyBytes)+`"}`), http.StatusRequestEntityTooLarge, "")

	// A runtime repository naming the rule shows in used_by and keeps the
	// rule from being deleted.
	repo := npm2(publicUpstream)
	repo["policy"] = []string{"week", "age"}
	expect(t, "create a repository naming it", e.do(t, http.MethodPost, "/api/v1/repositories", h, repo), http.StatusCreated, "")
	if got, _ := getRule(t, e, "age"); !slices.Equal(got.UsedBy, []string{"npm2"}) {
		t.Errorf("age used_by = %q", got.UsedBy)
	}
	if got, _ := getRule(t, e, "week"); !slices.Equal(got.UsedBy, []string{"npm", "npm2"}) {
		t.Errorf("week used_by = %q", got.UsedBy)
	}

	update := ageRule("96h")
	r = e.do(t, http.MethodPut, "/api/v1/rules/age", h, update)
	if expect(t, "update without If-Match", r, http.StatusPreconditionRequired, "If-Match"); !strings.Contains(errorMessage(t, r), "rule") {
		t.Errorf("428 message %q does not say rule", errorMessage(t, r))
	}
	expect(t, "update with a malformed If-Match", e.do(t, http.MethodPut, "/api/v1/rules/age", with(h, "If-Match", `W/"x"`), update), http.StatusBadRequest, "If-Match")
	r = e.do(t, http.MethodPut, "/api/v1/rules/age", with(h, "If-Match", `"999"`), update)
	if expect(t, "update with a stale If-Match", r, http.StatusPreconditionFailed, "If-Match"); !strings.Contains(errorMessage(t, r), "rule") {
		t.Errorf("412 message %q does not say rule", errorMessage(t, r))
	}
	renamed := ageRule("96h")
	renamed["name"] = "other"
	expect(t, "update renaming", e.do(t, http.MethodPut, "/api/v1/rules/age", with(h, "If-Match", tag), renamed), http.StatusBadRequest, "name")
	expect(t, "update of a file rule", e.do(t, http.MethodPut, "/api/v1/rules/week", with(h, "If-Match", `"1"`), update), http.StatusConflict, "")
	missing := ageRule("1h")
	delete(missing, "name")
	r = e.do(t, http.MethodPut, "/api/v1/rules/missing", with(h, "If-Match", `"1"`), missing)
	if expect(t, "update of a missing rule", r, http.StatusNotFound, ""); errorMessage(t, r) != "rule not found" {
		t.Errorf("404 message %q", errorMessage(t, r))
	}
	r = e.do(t, http.MethodPut, "/api/v1/rules/age", with(h, "If-Match", tag), update)
	expect(t, "update", r, http.StatusOK, "")
	newTag := r.Header.Get("ETag")
	if newTag == "" || newTag == tag {
		t.Fatalf("update ETag %q after %q", newTag, tag)
	}

	r = e.do(t, http.MethodDelete, "/api/v1/rules/age", with(h, "If-Match", newTag), nil)
	if expect(t, "delete a rule in use", r, http.StatusConflict, ""); !strings.Contains(errorMessage(t, r), `"npm2"`) {
		t.Errorf("in-use message %q does not name the repository", errorMessage(t, r))
	}
	expect(t, "delete without If-Match", e.do(t, http.MethodDelete, "/api/v1/rules/age", h, nil), http.StatusPreconditionRequired, "If-Match")
	expect(t, "delete of a file rule", e.do(t, http.MethodDelete, "/api/v1/rules/week", with(h, "If-Match", `"1"`), nil), http.StatusConflict, "")
	rr := e.do(t, http.MethodGet, "/api/v1/repositories/npm2", h, nil)
	expect(t, "delete the repository", e.do(t, http.MethodDelete, "/api/v1/repositories/npm2", with(h, "If-Match", rr.Header.Get("ETag")), nil), http.StatusNoContent, "")
	expect(t, "delete with a stale If-Match", e.do(t, http.MethodDelete, "/api/v1/rules/age", with(h, "If-Match", tag), nil), http.StatusPreconditionFailed, "If-Match")
	expect(t, "delete", e.do(t, http.MethodDelete, "/api/v1/rules/age", with(h, "If-Match", newTag), nil), http.StatusNoContent, "")
	expect(t, "get after delete", e.do(t, http.MethodGet, "/api/v1/rules/age", h, nil), http.StatusNotFound, "")

	hist := history(t, e, "/api/v1/rules/age/history")
	if len(hist.Changes) != 3 || hist.Changes[0].Action != meta.ChangeDelete || hist.Changes[1].Action != meta.ChangeUpdate ||
		hist.Changes[2].Action != meta.ChangeCreate || hist.Changes[1].Config["min_age"] != "96h0m0s" || hist.Changes[0].RestoredFrom != nil {
		t.Fatalf("history = %+v", hist)
	}
	createID, updateID := hist.Changes[2].ID, hist.Changes[1].ID
	if h := history(t, e, "/api/v1/rules/week/history"); len(h.Changes) != 0 {
		t.Errorf("file rule history = %+v", h)
	}
	expect(t, "history of nothing", e.do(t, http.MethodGet, "/api/v1/rules/never/history", h, nil), http.StatusNotFound, "")
	expect(t, "history limit", e.do(t, http.MethodGet, "/api/v1/rules/age/history?limit=x", h, nil), http.StatusBadRequest, "limit")

	// Change detail: the spec, the previous version and the diff.
	r = e.do(t, http.MethodGet, "/api/v1/rules/age/history/"+strconv.FormatInt(updateID, 10), h, nil)
	expect(t, "change detail", r, http.StatusOK, "")
	var d struct {
		Kind, Name, Action string
		ID                 int64
		RestoredFrom       *int64 `json:"restored_from"`
		Spec, Previous     json.RawMessage
		Diff               []struct{ Op, Text string }
	}
	if err := decode(t, r, &d); err != nil {
		t.Fatal(err)
	}
	var spec, prev map[string]any
	if d.Kind != meta.ChangeKindRule || d.Name != "age" || d.Action != meta.ChangeUpdate || d.ID != updateID || d.RestoredFrom != nil ||
		json.Unmarshal(d.Spec, &spec) != nil || spec["min_age"] != "96h0m0s" ||
		json.Unmarshal(d.Previous, &prev) != nil || prev["min_age"] != "72h0m0s" {
		t.Errorf("change detail = %s", body(r))
	}
	var ops []string
	for _, l := range d.Diff {
		if l.Op != " " {
			ops = append(ops, l.Op+strings.TrimSpace(l.Text))
		}
	}
	if !slices.Equal(ops, []string{`-"min_age": "72h0m0s",`, `+"min_age": "96h0m0s",`}) {
		t.Errorf("diff = %+v", d.Diff)
	}
	r = e.do(t, http.MethodGet, "/api/v1/rules/age/history/"+strconv.FormatInt(createID, 10), h, nil)
	if expect(t, "first change", r, http.StatusOK, ""); decode(t, r, &d) != nil || string(d.Previous) != "null" || len(d.Diff) == 0 || d.Diff[0].Op != "+" {
		t.Errorf("first change = %s", body(r))
	}
	expect(t, "change of another rule", e.do(t, http.MethodGet, "/api/v1/rules/other/history/"+strconv.FormatInt(updateID, 10), h, nil), http.StatusNotFound, "")
	expect(t, "unknown change", e.do(t, http.MethodGet, "/api/v1/rules/age/history/99999", h, nil), http.StatusNotFound, "")
	expect(t, "malformed change id", e.do(t, http.MethodGet, "/api/v1/rules/age/history/x", h, nil), http.StatusNotFound, "")

	// Restoring a version of the deleted rule re-creates it, without
	// If-Match.
	createPath := "/api/v1/rules/age/history/" + strconv.FormatInt(createID, 10) + "/restore"
	updatePath := "/api/v1/rules/age/history/" + strconv.FormatInt(updateID, 10) + "/restore"
	expect(t, "restore a deleted rule with If-Match", e.do(t, http.MethodPost, createPath, with(h, "If-Match", newTag), nil), http.StatusPreconditionFailed, "If-Match")
	r = e.do(t, http.MethodPost, createPath, h, nil)
	expect(t, "restore a deleted rule", r, http.StatusCreated, "")
	restoredTag := r.Header.Get("ETag")
	var restored ruleReply
	if err := decode(t, r, &restored); err != nil || restored.Config["min_age"] != "72h0m0s" || restoredTag == "" ||
		r.Header.Get("Location") != "/api/v1/rules/age" {
		t.Fatalf("restore = %s, ETag %q", body(r), restoredTag)
	}
	// Restoring over the rule that now exists needs its version.
	r = e.do(t, http.MethodPost, updatePath, h, nil)
	if expect(t, "restore without If-Match", r, http.StatusPreconditionRequired, "If-Match"); !strings.Contains(errorMessage(t, r), "rule") {
		t.Errorf("428 message %q does not say rule", errorMessage(t, r))
	}
	expect(t, "restore with a stale If-Match", e.do(t, http.MethodPost, updatePath, with(h, "If-Match", newTag), nil), http.StatusPreconditionFailed, "If-Match")
	r = e.do(t, http.MethodPost, updatePath, with(h, "If-Match", restoredTag), nil)
	expect(t, "restore over the rule", r, http.StatusOK, "")
	if err := decode(t, r, &restored); err != nil || restored.Config["min_age"] != "96h0m0s" || r.Header.Get("ETag") == restoredTag {
		t.Errorf("restore over = %s, ETag %q", body(r), r.Header.Get("ETag"))
	}
	expect(t, "restore an unknown change", e.do(t, http.MethodPost, "/api/v1/rules/age/history/99999/restore", with(h, "If-Match", r.Header.Get("ETag")), nil), http.StatusNotFound, "")
	expect(t, "restore over a file rule", e.do(t, http.MethodPost, "/api/v1/rules/week/history/1/restore", with(h, "If-Match", `"1"`), nil), http.StatusConflict, "")
	hist = history(t, e, "/api/v1/rules/age/history")
	if len(hist.Changes) != 5 || hist.Changes[0].Action != meta.ChangeRestore || hist.Changes[0].RestoredFrom == nil || *hist.Changes[0].RestoredFrom != updateID ||
		hist.Changes[1].Action != meta.ChangeRestore || hist.Changes[1].RestoredFrom == nil || *hist.Changes[1].RestoredFrom != createID {
		t.Errorf("history after restores = %+v", hist)
	}

	r = e.do(t, http.MethodGet, "/api/v1/export/rules", h, nil)
	expect(t, "export rules", r, http.StatusOK, "")
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/yaml") {
		t.Errorf("export Content-Type %q", ct)
	}
	if cd := r.Header.Get("Content-Disposition"); cd != `attachment; filename="rules.yaml"` {
		t.Errorf("export Content-Disposition %q", cd)
	}
	if b := body(r); !strings.HasPrefix(b, "policy:\n  rules:\n") || !strings.Contains(b, "name: age") || !strings.Contains(b, "min_age: 96h0m0s") || strings.Contains(b, "name: week") {
		t.Errorf("export = %s", b)
	}
}

// TestRepositoryRestoreAndDetail restores past versions of a runtime
// repository and reads one change with its diff.
func TestRepositoryRestoreAndDetail(t *testing.T) {
	e := newEnv(t, true)
	h := admin()
	r := e.do(t, http.MethodPost, "/api/v1/repositories", h, npm2(publicUpstream))
	expect(t, "create", r, http.StatusCreated, "")
	tag := r.Header.Get("ETag")
	update := npm2(publicUpstream)
	update["upstream"] = map[string]any{"url": publicUpstream, "timeout": "45s"}
	r = e.do(t, http.MethodPut, "/api/v1/repositories/npm2", with(h, "If-Match", tag), update)
	expect(t, "update", r, http.StatusOK, "")
	tag = r.Header.Get("ETag")

	hist := history(t, e, "/api/v1/repositories/npm2/history")
	if len(hist.Changes) != 2 || hist.Changes[0].RestoredFrom != nil {
		t.Fatalf("history = %+v", hist)
	}
	createID, updateID := hist.Changes[1].ID, hist.Changes[0].ID
	r = e.do(t, http.MethodGet, "/api/v1/repositories/npm2/history/"+strconv.FormatInt(updateID, 10), h, nil)
	expect(t, "change detail", r, http.StatusOK, "")
	var d struct {
		Kind, Name, Action string
		Previous           map[string]any
		Diff               []struct{ Op, Text string }
	}
	if err := decode(t, r, &d); err != nil || d.Kind != meta.ChangeKindRepository || d.Name != "npm2" || d.Action != meta.ChangeUpdate || d.Previous == nil {
		t.Errorf("change detail = %s", body(r))
	}
	var added []string
	for _, l := range d.Diff {
		if l.Op == "+" {
			added = append(added, strings.TrimSpace(l.Text))
		}
	}
	if !slices.Contains(added, `"timeout": "45s",`) {
		t.Errorf("diff adds %q, want the new timeout", added)
	}
	expect(t, "change of another repository", e.do(t, http.MethodGet, "/api/v1/repositories/npm/history/"+strconv.FormatInt(updateID, 10), h, nil), http.StatusNotFound, "")

	createPath := "/api/v1/repositories/npm2/history/" + strconv.FormatInt(createID, 10) + "/restore"
	expect(t, "restore without If-Match", e.do(t, http.MethodPost, createPath, h, nil), http.StatusPreconditionRequired, "If-Match")
	expect(t, "restore with a stale If-Match", e.do(t, http.MethodPost, createPath, with(h, "If-Match", `"999"`), nil), http.StatusPreconditionFailed, "If-Match")
	r = e.do(t, http.MethodPost, createPath, with(h, "If-Match", tag), nil)
	expect(t, "restore over the repository", r, http.StatusOK, "")
	var got struct{ Config map[string]any }
	if err := decode(t, r, &got); err != nil || r.Header.Get("ETag") == tag || r.Header.Get("ETag") == "" {
		t.Errorf("restore = %s, ETag %q", body(r), r.Header.Get("ETag"))
	}
	tag = r.Header.Get("ETag")
	expect(t, "restore over a file repository", e.do(t, http.MethodPost, "/api/v1/repositories/npm/history/1/restore", with(h, "If-Match", `"1"`), nil), http.StatusConflict, "")

	expect(t, "delete", e.do(t, http.MethodDelete, "/api/v1/repositories/npm2", with(h, "If-Match", tag), nil), http.StatusNoContent, "")
	r = e.do(t, http.MethodPost, "/api/v1/repositories/npm2/history/"+strconv.FormatInt(updateID, 10)+"/restore", h, nil)
	expect(t, "restore the deleted repository", r, http.StatusCreated, "")
	if r.Header.Get("ETag") == "" || r.Header.Get("Location") != "/api/v1/repositories/npm2" {
		t.Errorf("re-create headers: ETag %q, Location %q", r.Header.Get("ETag"), r.Header.Get("Location"))
	}
	hist = history(t, e, "/api/v1/repositories/npm2/history")
	if len(hist.Changes) != 5 || hist.Changes[0].Action != meta.ChangeRestore || hist.Changes[0].RestoredFrom == nil || *hist.Changes[0].RestoredFrom != updateID {
		t.Errorf("history after restores = %+v", hist)
	}

	// Restore goes through today's validation: a version naming a rule
	// that is gone is refused on its policy entry.
	expect(t, "create rule", e.do(t, http.MethodPost, "/api/v1/rules", h, ageRule("1h")), http.StatusCreated, "")
	withRule := npm2(publicUpstream)
	withRule["name"] = "npm3"
	withRule["policy"] = []string{"age"}
	expect(t, "create npm3", e.do(t, http.MethodPost, "/api/v1/repositories", h, withRule), http.StatusCreated, "")
	r = e.do(t, http.MethodGet, "/api/v1/repositories/npm3", h, nil)
	expect(t, "delete npm3", e.do(t, http.MethodDelete, "/api/v1/repositories/npm3", with(h, "If-Match", r.Header.Get("ETag")), nil), http.StatusNoContent, "")
	_, ruleTag := getRule(t, e, "age")
	expect(t, "delete rule", e.do(t, http.MethodDelete, "/api/v1/rules/age", with(h, "If-Match", ruleTag), nil), http.StatusNoContent, "")
	npm3 := history(t, e, "/api/v1/repositories/npm3/history")
	expect(t, "restore naming a deleted rule", e.do(t, http.MethodPost,
		"/api/v1/repositories/npm3/history/"+strconv.FormatInt(npm3.Changes[1].ID, 10)+"/restore", h, nil), http.StatusBadRequest, "policy[0]")
}

// TestChanges walks the global changes log of both kinds by pages.
func TestChanges(t *testing.T) {
	e := newEnv(t, true)
	h := admin()
	expect(t, "create rule", e.do(t, http.MethodPost, "/api/v1/rules", h, ageRule("1h")), http.StatusCreated, "")
	for _, name := range []string{"a1", "a2", "a3"} {
		s := npm2(publicUpstream)
		s["name"] = name
		expect(t, "create "+name, e.do(t, http.MethodPost, "/api/v1/repositories", h, s), http.StatusCreated, "")
	}
	_, tag := getRule(t, e, "age")
	expect(t, "update rule", e.do(t, http.MethodPut, "/api/v1/rules/age", with(h, "If-Match", tag), ageRule("2h")), http.StatusOK, "")

	type page struct {
		Changes []struct {
			Kind, Name, Action string
			ID                 int64
			Time               time.Time
		}
		NextBefore string `json:"next_before"`
	}
	get := func(q string) page {
		t.Helper()
		r := e.do(t, http.MethodGet, "/api/v1/changes"+q, h, nil)
		expect(t, "changes"+q, r, http.StatusOK, "")
		var p page
		if err := decode(t, r, &p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	all := get("")
	if len(all.Changes) != 5 || all.NextBefore != "" || all.Changes[0].Kind != meta.ChangeKindRule || all.Changes[0].Action != meta.ChangeUpdate ||
		all.Changes[4].Kind != meta.ChangeKindRule || all.Changes[4].Action != meta.ChangeCreate {
		t.Fatalf("changes = %+v", all)
	}
	var walked []string
	q := "?limit=2"
	for range 10 {
		p := get(q)
		for _, c := range p.Changes {
			walked = append(walked, c.Kind+"/"+c.Name+"/"+c.Action)
		}
		if p.NextBefore == "" {
			break
		}
		q = "?limit=2&before=" + p.NextBefore
	}
	var want []string
	for _, c := range all.Changes {
		want = append(want, c.Kind+"/"+c.Name+"/"+c.Action)
	}
	if !slices.Equal(walked, want) {
		t.Errorf("paging by 2 walked %q, want %q", walked, want)
	}
	if p := get("?kind=repository"); len(p.Changes) != 3 || p.Changes[0].Kind != meta.ChangeKindRepository {
		t.Errorf("kind=repository = %+v", p)
	}
	if p := get("?kind=rule&limit=1"); len(p.Changes) != 1 || p.NextBefore == "" {
		t.Errorf("kind=rule&limit=1 = %+v", p)
	} else if p2 := get("?kind=rule&before=" + p.NextBefore); len(p2.Changes) != 1 || p2.Changes[0].Action != meta.ChangeCreate {
		t.Errorf("second rule page = %+v", p2)
	}
	for _, bad := range []string{"kind=bogus", "before=x", "before=", "before=" + api.EncodeChangeCursor(meta.RuntimeChangeCursor{}) + "Zm9v", "limit=0", "limit=501", "limit=x"} {
		field, _, _ := strings.Cut(bad, "=")
		expect(t, "changes "+bad, e.do(t, http.MethodGet, "/api/v1/changes?"+bad, h, nil), http.StatusBadRequest, field)
	}
}

// TestChangeCursor round-trips a cursor and refuses what it did not make.
func TestChangeCursor(t *testing.T) {
	c := meta.RuntimeChangeCursor{Time: time.Date(2026, 11, 24, 13, 8, 41, 123456000, time.UTC), Kind: meta.ChangeKindRule, ID: 42}
	s := api.EncodeChangeCursor(c)
	got, err := api.DecodeChangeCursor(s)
	if err != nil || !got.Time.Equal(c.Time) || got.Kind != c.Kind || got.ID != c.ID {
		t.Errorf("round trip of %+v via %q = %+v, %v", c, s, got, err)
	}
	if s := api.EncodeChangeCursor(meta.RuntimeChangeCursor{}); s != "" {
		t.Errorf("zero cursor = %q", s)
	}
	if got, err := api.DecodeChangeCursor(""); err != nil || got != (meta.RuntimeChangeCursor{}) {
		t.Errorf("empty cursor = %+v, %v", got, err)
	}
	for _, bad := range []string{"!", "MTox", "MTpydWxlOjA", "eDpydWxlOjE", "MTpvdGhlcjox"} { // "1:1", "1:rule:0", "x:rule:1", "1:other:1"
		if _, err := api.DecodeChangeCursor(bad); err == nil {
			t.Errorf("DecodeChangeCursor(%q) succeeded", bad)
		}
	}
}
