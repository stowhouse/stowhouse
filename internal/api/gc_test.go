package api_test

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/gc"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
)

type gcRun struct {
	ID         int64
	Mode       string
	Trigger    string
	Principal  string
	FinishedAt *time.Time `json:"finished_at"`
	Error      string
}

// waitRun polls GET gc/runs/{id} until the run has finished.
func (e *env) waitRun(t *testing.T, id int64) gcRun {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		r := e.do(t, http.MethodGet, fmt.Sprintf("/api/v1/gc/runs/%d", id), admin(), nil)
		expect(t, "get run", r, http.StatusOK, "")
		var run gcRun
		if err := decode(t, r, &run); err != nil {
			t.Fatal(err)
		}
		if run.FinishedAt != nil {
			return run
		}
		if time.Now().After(deadline) {
			t.Fatalf("run %d never finished", id)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (e *env) startRun(t *testing.T, body any) int64 {
	t.Helper()
	r := e.do(t, http.MethodPost, "/api/v1/gc/runs", admin(), body)
	expect(t, "start run", r, http.StatusAccepted, "")
	var out struct {
		ID       int64
		Location string
	}
	if err := decode(t, r, &out); err != nil {
		t.Fatal(err)
	}
	if out.ID < 1 || r.Header.Get("Location") != out.Location || !strings.HasSuffix(out.Location, fmt.Sprint(out.ID)) {
		t.Fatalf("start = %+v, Location %q", out, r.Header.Get("Location"))
	}
	return out.ID
}

// TestAPIDeleteRequiresMode checks B-2 through the API: a run is a dry
// run unless the body asks for "mode": "delete".
func TestAPIDeleteRequiresMode(t *testing.T) {
	e := newEnv(t, true)
	run := e.waitRun(t, e.startRun(t, map[string]any{}))
	if run.Mode != meta.GCModeDryRun || run.Trigger != gc.TriggerAPI || run.Principal == "" || run.Error != "" {
		t.Fatalf("default run = %+v", run)
	}
	run = e.waitRun(t, e.startRun(t, map[string]any{"mode": "delete"}))
	if run.Mode != meta.GCModeDelete || run.Error != "" {
		t.Fatalf("delete run = %+v", run)
	}
	r := e.do(t, http.MethodGet, "/api/v1/gc/runs?limit=1", admin(), nil)
	expect(t, "list", r, http.StatusOK, "")
	var list struct{ Runs []gcRun }
	if err := decode(t, r, &list); err != nil || len(list.Runs) != 1 || list.Runs[0].ID != run.ID {
		t.Fatalf("list = %+v, %v", list, err)
	}
	r = e.do(t, http.MethodGet, "/api/v1/gc/runs", admin(), nil)
	if err := decode(t, r, &list); err != nil || len(list.Runs) != 2 {
		t.Fatalf("list = %+v, %v", list, err)
	}
}

// TestGCRunsRefusals checks the routes' validation and authorization.
func TestGCRunsRefusals(t *testing.T) {
	e := newEnv(t, true)
	h := admin()
	expect(t, "bad mode", e.do(t, http.MethodPost, "/api/v1/gc/runs", h, map[string]any{"mode": "nuke"}), http.StatusBadRequest, "")
	expect(t, "force without delete", e.do(t, http.MethodPost, "/api/v1/gc/runs", h, map[string]any{"force": 3}), http.StatusBadRequest, "")
	expect(t, "unknown field", e.do(t, http.MethodPost, "/api/v1/gc/runs", h, map[string]any{"mod": "delete"}), http.StatusBadRequest, "")
	expect(t, "not json", e.do(t, http.MethodPost, "/api/v1/gc/runs", with(h, "Content-Type", "text/plain"), "x"), http.StatusUnsupportedMediaType, "")
	expect(t, "bad limit", e.do(t, http.MethodGet, "/api/v1/gc/runs?limit=0", h, nil), http.StatusBadRequest, "limit")
	expect(t, "big limit", e.do(t, http.MethodGet, "/api/v1/gc/runs?limit=101", h, nil), http.StatusBadRequest, "limit")
	expect(t, "no run", e.do(t, http.MethodGet, "/api/v1/gc/runs/99", h, nil), http.StatusNotFound, "")
	expect(t, "bad id", e.do(t, http.MethodGet, "/api/v1/gc/runs/x", h, nil), http.StatusNotFound, "")
	expect(t, "anonymous", e.do(t, http.MethodGet, "/api/v1/gc/runs", nil, nil), http.StatusUnauthorized, "")

	viewer, csrf := e.signIn(t, "victor", "viewers")
	same := map[string]string{"Origin": e.url, session.CSRFHeader: csrf}
	expect(t, "viewer list", e.do(t, http.MethodGet, "/api/v1/gc/runs", nil, nil, viewer), http.StatusOK, "")
	expect(t, "viewer start", e.do(t, http.MethodPost, "/api/v1/gc/runs", same, map[string]any{}, viewer), http.StatusForbidden, "")
}

// TestReleaseGCPins checks an admin releases one owner's pins through
// DELETE gc/pins, and only that owner's.
func TestReleaseGCPins(t *testing.T) {
	e := newEnv(t, true)
	ctx := t.Context()
	stuck, other := blob.Sum([]byte("stuck")), blob.Sum([]byte("other"))
	for _, d := range []blob.Digest{stuck, blob.Sum([]byte("stuck too"))} {
		if _, _, err := e.store.PinBlob(meta.WithPinOwner(ctx, "import:b1"), d, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := e.store.PinBlob(meta.WithPinOwner(ctx, "import:b2"), other, time.Hour); err != nil {
		t.Fatal(err)
	}
	r := e.do(t, http.MethodDelete, "/api/v1/gc/pins?owner=import:b1", admin(), nil)
	expect(t, "release", r, http.StatusOK, "")
	var out struct {
		Owner    string
		Released int64
	}
	if err := decode(t, r, &out); err != nil || out.Owner != "import:b1" || out.Released != 2 {
		t.Fatalf("release = %+v, %v", out, err)
	}
	if x, err := e.store.ExplainBlob(ctx, stuck); err != nil || x.LivePins != 0 {
		t.Errorf("released blob: %+v, %v", x, err)
	}
	if x, err := e.store.ExplainBlob(ctx, other); err != nil || x.LivePins != 1 {
		t.Errorf("another owner's blob: %+v, %v", x, err)
	}
	expect(t, "no owner", e.do(t, http.MethodDelete, "/api/v1/gc/pins", admin(), nil), http.StatusBadRequest, "owner")
	expect(t, "anonymous", e.do(t, http.MethodDelete, "/api/v1/gc/pins?owner=import:b2", nil, nil), http.StatusUnauthorized, "")
}
