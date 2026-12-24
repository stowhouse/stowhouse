package api_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// TestUsageRoutes reads storage usage and runs the reconcile through the
// admin API (ADR 0044): any signed-in identity reads, only an admin
// reconciles.
func TestUsageRoutes(t *testing.T) {
	e := newEnv(t, true)
	d := blob.Sum([]byte("cached"))
	if err := e.store.PutArtifact(t.Context(), meta.Artifact{ArtifactKey: meta.ArtifactKey{Repo: "npm",
		Coordinates: coord.Coordinates{Ecosystem: "npm", Name: "a", Version: "1.0.0"}, Filename: "a-1.0.0.tgz"},
		Digest: d, Size: 6, CreatedAt: time.Now(), Pin: testutil.PinBlob(t, e.store, d)}); err != nil {
		t.Fatal(err)
	}
	r := e.do(t, http.MethodGet, "/api/v1/usage", admin(), nil)
	expect(t, "list", r, http.StatusOK, "")
	var list struct {
		Repositories []struct {
			Repo       string `json:"repo"`
			Bytes      int64  `json:"bytes"`
			Files      int64  `json:"files"`
			LimitBytes int64  `json:"limit_bytes"`
			LimitKind  string `json:"limit_kind"`
		} `json:"repositories"`
	}
	if err := decode(t, r, &list); err != nil || len(list.Repositories) != 1 || list.Repositories[0].Repo != "npm" ||
		list.Repositories[0].Bytes != 6 || list.Repositories[0].Files != 1 || list.Repositories[0].LimitKind != "" {
		t.Fatalf("list = %+v, %v", list, err)
	}
	expect(t, "one", e.do(t, http.MethodGet, "/api/v1/repositories/npm/usage", admin(), nil), http.StatusOK, "")
	expect(t, "unknown", e.do(t, http.MethodGet, "/api/v1/repositories/nope/usage", admin(), nil), http.StatusNotFound, "")
	r = e.do(t, http.MethodPost, "/api/v1/usage/reconcile", admin(), map[string]any{})
	expect(t, "reconcile", r, http.StatusOK, "")
	var rep struct {
		Repos       int   `json:"repos"`
		Corrections []any `json:"corrections"`
	}
	if err := decode(t, r, &rep); err != nil || rep.Repos != 1 || rep.Corrections == nil {
		t.Fatalf("report = %+v, %v", rep, err)
	}
	viewer, csrf := e.signIn(t, "victor", "viewers")
	expect(t, "viewer list", e.do(t, http.MethodGet, "/api/v1/usage", nil, nil, viewer), http.StatusOK, "")
	expect(t, "viewer reconcile", e.do(t, http.MethodPost, "/api/v1/usage/reconcile",
		map[string]string{"Origin": e.url, session.CSRFHeader: csrf}, map[string]any{}, viewer), http.StatusForbidden, "")
	expect(t, "anonymous", e.do(t, http.MethodGet, "/api/v1/usage", nil, nil), http.StatusUnauthorized, "")
}
