package api_test

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// TestRetentionRoutes checks the routes are served: a run started through
// the API is a dry run by default and its report and items can be read.
func TestRetentionRoutes(t *testing.T) {
	e := newEnv(t, true)
	r := e.do(t, http.MethodPost, "/api/v1/retention/runs", admin(), map[string]any{})
	expect(t, "start", r, http.StatusAccepted, "")
	var started struct{ ID int64 }
	if err := decode(t, r, &started); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	var run struct {
		Mode       string
		State      string
		FinishedAt *time.Time `json:"finished_at"`
	}
	for {
		r := e.do(t, http.MethodGet, fmt.Sprintf("/api/v1/retention/runs/%d", started.ID), admin(), nil)
		expect(t, "get", r, http.StatusOK, "")
		if err := decode(t, r, &run); err != nil {
			t.Fatal(err)
		}
		if run.FinishedAt != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the run never finished")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if run.Mode != meta.RetentionModeDryRun || run.State != meta.RetentionDone {
		t.Fatalf("run = %+v", run)
	}
	expect(t, "list", e.do(t, http.MethodGet, "/api/v1/retention/runs", admin(), nil), http.StatusOK, "")
	expect(t, "items", e.do(t, http.MethodGet, fmt.Sprintf("/api/v1/retention/runs/%d/items", started.ID), admin(), nil), http.StatusOK, "")
	expect(t, "anonymous", e.do(t, http.MethodGet, "/api/v1/retention/runs", nil, nil), http.StatusUnauthorized, "")
}
