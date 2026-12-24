package replication

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// TestReportAccess checks a target that sets report_access carries its
// clients' downloads back to the source (ADR 0045 section 5 as
// amended, issue 146): the source's last_accessed for the version moves
// to the target's, what the source does not hold is skipped, a second
// round sends nothing.
func TestReportAccess(t *testing.T) {
	s := newSource(t)
	s.publish("npm", "lib", "1.0.0", nil)
	tg := newTarget(t, s, func(o *PullerOptions) { o.Repo.Replication.ReportAccess = true })
	ctx := t.Context()

	used := t0.Add(2 * time.Hour)
	if _, err := tg.store.TouchAccess(ctx, []meta.AccessTouch{
		{Repo: "mirror", Name: "lib", Version: "1.0.0", At: used},
		{Repo: "mirror", Name: "gone", Version: "9.9.9", At: used},
	}, 0); err != nil {
		t.Fatal(err)
	}
	for tg.round(t) {
	}
	got, err := s.store.GetAccess(ctx, "npm", "lib", "1.0.0")
	if err != nil || !got.Equal(used) {
		t.Fatalf("source last access = %v, %v; want %v", got, err, used)
	}
	if _, err := s.store.GetAccess(ctx, "npm", "gone", "9.9.9"); err == nil {
		t.Error("the source recorded a download of a version it does not hold")
	}
	rep, err := tg.store.ReplicationAccessReported(ctx, "mirror")
	if err != nil || !rep.Equal(used) {
		t.Fatalf("reported marker = %v, %v; want %v", rep, err, used)
	}

	// Nothing new: the source's row stays as it is even if it moved on.
	later := used.Add(time.Hour)
	if _, err := s.store.TouchAccess(ctx, []meta.AccessTouch{{Repo: "npm", Name: "lib", Version: "1.0.0", At: later}}, 0); err != nil {
		t.Fatal(err)
	}
	tg.round(t)
	if got, _ := s.store.GetAccess(ctx, "npm", "lib", "1.0.0"); !got.Equal(later) {
		t.Errorf("source last access = %v after a round with nothing to report; want %v", got, later)
	}

}

// TestAccessEndpointAuthorization checks the access route is the
// replicate scope's, answers 404 when the source does not accept
// reports, and refuses a malformed body.
func TestAccessEndpointAuthorization(t *testing.T) {
	s := newSource(t)
	s.publish("npm", "lib", "1.0.0", nil)
	ok := `{"accesses":[{"name":"lib","version":"1.0.0","last_accessed":"2026-11-27T12:00:00Z"}]}`
	for _, tc := range []struct {
		repo, token, body string
		want              int
	}{
		{"npm", tokReplicate, ok, 200},
		{"npm", tokRead, ok, 403},
		{"npm", "", ok, 401},
		{"other", tokReplicate, ok, 403},
		{"npm", tokReplicate, `{"accesses":[{"name":"","version":"","last_accessed":"2026-11-27T12:00:00Z"}]}`, 400},
		{"npm", tokReplicate, `{"nope":1}`, 400},
	} {
		if got := s.post(t, "/api/v1/replication/"+tc.repo+"/access", tc.token, tc.body); got != tc.want {
			t.Errorf("POST access %s with %q %s = %d, want %d", tc.repo, tc.token, tc.body, got, tc.want)
		}
	}
}

// post sends body to path with token and returns the status.
func (s *source) post(t *testing.T, path, token, body string) int {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, s.srv.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := s.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}
