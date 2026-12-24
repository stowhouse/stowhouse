package api_test

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/oidc"
	"github.com/stowhouse/stowhouse/internal/session"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

type searchReply struct {
	Results []struct {
		Repository  string   `json:"repository"`
		Format      string   `json:"format"`
		Name        string   `json:"name"`
		Version     string   `json:"version"`
		Description string   `json:"description"`
		Keywords    []string `json:"keywords"`
		Decision    *struct {
			Decision string `json:"decision"`
			Rule     string `json:"rule"`
			Reason   string `json:"reason"`
			Version  string `json:"version"`
		} `json:"decision"`
	} `json:"results"`
	NextOffset int `json:"next_offset"`
}

// inOrder are the results as they came, found the same sorted.
func (r searchReply) inOrder() []string {
	out := []string{}
	for _, x := range r.Results {
		out = append(out, x.Repository+":"+x.Name)
	}
	return out
}

func (r searchReply) found() []string {
	out := r.inOrder()
	slices.Sort(out)
	return out
}

// searchEnv is hostedEnv plus a runtime group over npm and npm-int, and
// search entries in npm, npm-int, py and a repository that no longer
// exists.
func searchEnv(t *testing.T) *env {
	t.Helper()
	e := hostedEnv(t)
	expect(t, "create group", e.do(t, http.MethodPost, "/api/v1/repositories", admin(),
		map[string]any{"name": "npm-all", "format": "npm", "type": "group", "group": map[string]any{"members": []string{"npm-int", "npm"}}}), http.StatusCreated, "")
	now := time.Now()
	for _, x := range []meta.SearchEntry{
		{Repo: "npm", Ecosystem: "npm", Name: "widget-kit", Version: "2.0.0", Description: "Widgets from npmjs", Keywords: []string{"ui"}},
		{Repo: "npm", Ecosystem: "npm", Name: "evil-widget", Version: "1.0.0", Description: "Refused by policy"},
		{Repo: "npm-int", Ecosystem: "npm", Name: "@acme/widget", Version: "1.0.0", Description: "Internal widgets"},
		{Repo: "py", Ecosystem: "pypi", Name: "widgetry", Version: "1.0", Description: "Python widgets"},
		{Repo: "deleted-repo", Ecosystem: "npm", Name: "widget-ghost", Description: "From a repository that is gone"},
	} {
		x.UpdatedAt = now
		if err := e.store.PutSearchEntry(t.Context(), x); err != nil {
			t.Fatal(err)
		}
	}
	for _, ev := range []meta.AuditEvent{
		{Repo: "npm", Action: meta.ActionDecision, Coordinates: coord.Coordinates{Ecosystem: "npm", Name: "evil-widget", Version: "0.9.0"}, Decision: "allow"},
		{Repo: "npm", Action: meta.ActionDecision, Coordinates: coord.Coordinates{Ecosystem: "npm", Name: "evil-widget", Version: "1.0.0"}, Decision: "deny", Rule: "mal", Reason: "MAL-1"},
		{Repo: "npm", Action: meta.ActionServe, Coordinates: coord.Coordinates{Ecosystem: "npm", Name: "evil-widget", Version: "0.9.0"}},
	} {
		ev.Time = now
		if _, err := e.store.AppendAudit(t.Context(), ev); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

func (e *env) search(t *testing.T, query string, hdr map[string]string) searchReply {
	t.Helper()
	resp := e.do(t, http.MethodGet, "/api/v1/search?"+query, hdr, nil)
	expect(t, "search "+query, resp, http.StatusOK, "")
	var r searchReply
	if err := decode(t, resp, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestSearchAPI(t *testing.T) {
	e := searchEnv(t)
	r := e.search(t, "q=widget", admin())
	if got, want := r.found(), []string{"npm-int:@acme/widget", "npm:evil-widget", "npm:widget-kit", "py:widgetry"}; !slices.Equal(got, want) {
		t.Fatalf("found %q, want %q (never the deleted repository's entry)", got, want)
	}
	for _, x := range r.Results {
		switch x.Name {
		case "evil-widget":
			// The refusal is shown, not hidden.
			if x.Decision == nil || x.Decision.Decision != "deny" || x.Decision.Rule != "mal" || x.Decision.Reason != "MAL-1" || x.Decision.Version != "1.0.0" {
				t.Errorf("evil-widget decision: %+v", x.Decision)
			}
		case "widget-kit":
			if x.Decision != nil || x.Format != "npm" || x.Version != "2.0.0" || x.Description != "Widgets from npmjs" || !slices.Equal(x.Keywords, []string{"ui"}) {
				t.Errorf("widget-kit: %+v", x)
			}
		case "@acme/widget":
			if x.Keywords == nil {
				t.Error("keywords are null, want []")
			}
		}
	}

	if got := e.search(t, "q=widget&format=pypi", admin()).found(); !slices.Equal(got, []string{"py:widgetry"}) {
		t.Errorf("format filter: %q", got)
	}
	if got := e.search(t, "q=widget&repo=npm", admin()).found(); !slices.Equal(got, []string{"npm:evil-widget", "npm:widget-kit"}) {
		t.Errorf("repo filter: %q", got)
	}
	if got := e.search(t, "q=widget&repo=npm-all", admin()).found(); !slices.Equal(got, []string{"npm-int:@acme/widget", "npm:evil-widget", "npm:widget-kit"}) {
		t.Errorf("group: %q", got)
	}
	if got := e.search(t, "q=nothing-matches-this", admin()).found(); len(got) != 0 {
		t.Errorf("no match: %q", got)
	}

	// Paging.
	p1 := e.search(t, "q=widget&limit=3", admin())
	p2 := e.search(t, "q=widget&limit=3&offset=3", admin())
	if len(p1.Results) != 3 || p1.NextOffset != 3 || len(p2.Results) != 1 || p2.NextOffset != 0 {
		t.Errorf("pages: %d next %d, %d next %d", len(p1.Results), p1.NextOffset, len(p2.Results), p2.NextOffset)
	}

	// Sorted, whole and in pages.
	sorted := []string{"py:widgetry", "npm:widget-kit", "npm:evil-widget", "npm-int:@acme/widget"}
	if got := e.search(t, "q=widget&sort=-name", admin()).inOrder(); !slices.Equal(got, sorted) {
		t.Errorf("sort=-name: %q, want %q", got, sorted)
	}
	if got := e.search(t, "q=widget&sort=-name&limit=3&offset=3", admin()).inOrder(); !slices.Equal(got, sorted[3:]) {
		t.Errorf("sort=-name, second page: %q, want %q", got, sorted[3:])
	}

	// A signed-in viewer searches too.
	sc, _ := e.signIn(t, "vera", "viewers")
	resp := e.do(t, http.MethodGet, "/api/v1/search?q=widget&repo=py", nil, nil, sc)
	expect(t, "viewer", resp, http.StatusOK, "")

	for _, tt := range []struct {
		query, field string
		status       int
	}{
		{"q=x&limit=0", "limit", http.StatusBadRequest},
		{"q=x&limit=101", "limit", http.StatusBadRequest},
		{"q=x&limit=-1", "limit", http.StatusBadRequest},
		{"q=x&offset=-1", "offset", http.StatusBadRequest},
		{"q=x&offset=y", "offset", http.StatusBadRequest},
		{"q=x&sort=size", "sort", http.StatusBadRequest},
		{"q=x&sort=-", "sort", http.StatusBadRequest},
		{"q=x&sort=Name", "sort", http.StatusBadRequest},
		{"q=x&repo=nope", "", http.StatusNotFound},
		{"q=" + strings.Repeat("a", meta.MaxSearchTextBytes+1), "q", http.StatusBadRequest},
		{"q=" + strings.Repeat("w+", meta.MaxSearchTerms+1), "q", http.StatusBadRequest},
	} {
		expect(t, tt.query, e.do(t, http.MethodGet, "/api/v1/search?"+tt.query, admin(), nil), tt.status, tt.field)
	}
	expect(t, "token without the admin scope", e.do(t, http.MethodGet, "/api/v1/search?q=x", map[string]string{"Authorization": "Bearer " + tokenRead}, nil), http.StatusForbidden, "")
}

// TestSearchAPIAnonymous: the session middleware refuses an anonymous
// search before it reaches the index.
func TestSearchAPIAnonymous(t *testing.T) {
	e := searchEnv(t)
	expect(t, "anonymous", e.do(t, http.MethodGet, "/api/v1/search?q=widget", nil, nil), http.StatusUnauthorized, "")
}

// failingSearchStore fails search or the decision lookup on demand.
type failingSearchStore struct {
	*testutil.Store
	search, audit bool
}

func (s *failingSearchStore) SearchPackages(ctx context.Context, q meta.SearchQuery) ([]meta.SearchEntry, error) {
	if s.search {
		return nil, errors.New("database down")
	}
	return s.Store.SearchPackages(ctx, q)
}

func (s *failingSearchStore) ListAudit(ctx context.Context, f meta.AuditFilter) ([]meta.AuditEvent, error) {
	if s.audit {
		return nil, errors.New("database down")
	}
	return s.Store.ListAudit(ctx, f)
}

func TestSearchService(t *testing.T) {
	e := searchEnv(t)
	adminID := session.Identity{Principal: "ada", Role: oidc.RoleAdmin}
	store := &failingSearchStore{Store: e.store}
	svc, err := api.NewService(&config.Config{}, e.srv.Admin(), store)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Search(t.Context(), session.Identity{Principal: "x", Role: "nobody"}, api.SearchQuery{Text: "widget"}); !errors.Is(err, api.ErrForbidden) {
		t.Errorf("unknown role: %v", err)
	}
	if _, err := svc.Search(t.Context(), session.Identity{}, api.SearchQuery{Text: "widget"}); !errors.Is(err, api.ErrForbidden) {
		t.Errorf("no identity: %v", err)
	}
	if _, err := svc.Search(t.Context(), adminID, api.SearchQuery{Text: "widget", Offset: -1}); !errors.Is(err, config.ErrInvalid) {
		t.Errorf("negative offset: %v", err)
	}
	page, err := svc.Search(t.Context(), adminID, api.SearchQuery{Text: "widget"})
	if err != nil || len(page.Results) != 4 {
		t.Fatalf("default page: %d results, %v", len(page.Results), err)
	}
	store.audit = true
	if _, err := svc.Search(t.Context(), adminID, api.SearchQuery{Text: "widget"}); err == nil || errors.Is(err, api.ErrForbidden) {
		t.Errorf("decision lookup failure: %v", err)
	}
	store.search = true
	if _, err := svc.Search(t.Context(), adminID, api.SearchQuery{Text: "widget"}); err == nil {
		t.Error("search failure is no error")
	}
	if p := api.Status(errors.New("x")); p.Status != http.StatusInternalServerError {
		t.Errorf("store failure maps to %d", p.Status)
	}
}

// TestSearchRecreatedRepository: a repository deleted and created again
// under its name shows none of its predecessor's packages, through the
// API or through npm search of a group naming it.
func TestSearchRecreatedRepository(t *testing.T) {
	e := newEnv(t, true)
	spec := map[string]any{"name": "int", "format": "npm", "type": "hosted"}
	expect(t, "create", e.do(t, http.MethodPost, "/api/v1/repositories", admin(), spec), http.StatusCreated, "")
	if err := e.store.PutSearchEntry(t.Context(), meta.SearchEntry{Repo: "int", Ecosystem: "npm", Name: "stale-pkg", UpdatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if got := e.search(t, "q=stale", admin()).found(); !slices.Equal(got, []string{"int:stale-pkg"}) {
		t.Fatalf("before delete: %q", got)
	}
	expect(t, "delete", e.do(t, http.MethodDelete, "/api/v1/repositories/int", with(admin(), "If-Match", `"1"`), nil), http.StatusNoContent, "")
	expect(t, "re-create", e.do(t, http.MethodPost, "/api/v1/repositories", admin(), spec), http.StatusCreated, "")
	expect(t, "group", e.do(t, http.MethodPost, "/api/v1/repositories", admin(),
		map[string]any{"name": "grp", "format": "npm", "type": "group", "group": map[string]any{"members": []string{"int"}}}), http.StatusCreated, "")
	if got := e.search(t, "q=stale", admin()).found(); len(got) != 0 {
		t.Errorf("API shows the predecessor's packages: %q", got)
	}
	resp := e.do(t, http.MethodGet, "/repository/grp/-/v1/search?text=stale", admin(), nil)
	if resp.StatusCode != http.StatusOK || strings.Contains(body(resp), "stale-pkg") {
		t.Errorf("npm group search = %d %s", resp.StatusCode, body(resp))
	}
}
