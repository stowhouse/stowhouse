package composer

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/inquiry"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// TestInquiry: the evaluation API learns what a download would be answered,
// and leaves no trace of having asked.
func TestInquiry(t *testing.T) {
	e := newEnv(t)
	e.up.Add(t, "acme/web", "1.0.0", nil)
	e.up.Add(t, "acme/web", "0.1.0", nil)
	e.push("int", "corp/web", "1.0.0", nil)
	ask := func(repo, p string, o inquiry.Options) (int, []inquiry.Event) {
		ctx, q := inquiry.With(t.Context(), o)
		req := httptest.NewRequestWithContext(ctx, http.MethodHead, format.MountPath(repo)+p, http.NoBody)
		req.Header.Set("Authorization", "Bearer "+tokReader)
		rec := httptest.NewRecorder()
		e.h[repo].ServeHTTP(rec, req)
		return rec.Code, q.Events()
	}
	web := distPath("acme/web", "1.0.0", "")
	for _, repo := range []string{"one", "all"} {
		if code, events := ask(repo, web, inquiry.Options{}); code == http.StatusOK || len(events) == 0 || events[len(events)-1].Kind != inquiry.Missed {
			t.Errorf("%s with nothing cached = %d %+v, want a miss", repo, code, events)
		}
	}
	before := len(e.up.Requests())
	if before != 0 {
		t.Errorf("an inquiry that may not fetch did: %q", e.up.Requests())
	}
	for _, c := range []struct {
		repo, p string
		want    int
	}{
		{"one", web, 200}, {"all", web, 200},
		{"one", distPath("acme/web", "0.1.0", ""), 403},
		{"all", distPath("corp/web", "1.0.0", ""), 200},
		{"all", distPath("corp/web", "2.0.0", ""), 404},
	} {
		if code, events := ask(c.repo, c.p, inquiry.Options{Fetch: true}); code != c.want {
			t.Errorf("%s: %s = %d %+v, want %d", c.repo, c.p, code, events, c.want)
		}
	}
	for _, p := range e.up.Requests() {
		if strings.HasPrefix(p, "/zips/") {
			t.Errorf("an inquiry fetched %s", p)
		}
	}
	for _, l := range e.audit.Lines(t) {
		if l["action"] == meta.ActionServe || l["action"] == meta.ActionDecision {
			t.Errorf("an inquiry was audited: %v", l)
		}
	}
	e.install("all", "acme/web", "1.0.0")
}
