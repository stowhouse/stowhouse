package oci

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// catalogNames is a CatalogStore of fixed names, by repository. It counts
// the names it returned.
type catalogNames struct {
	names map[string][]meta.OCICatalogName
	err   error
	read  int
}

func (s *catalogNames) CatalogOCINames(_ context.Context, f meta.OCICatalogFilter) ([]meta.OCICatalogName, error) {
	if s.err != nil {
		return nil, s.err
	}
	var out []meta.OCICatalogName
	for _, n := range s.names[f.Repo] {
		if n.Name > f.After && strings.HasPrefix(n.Name, f.Prefix) && len(out) < f.Limit {
			out = append(out, n)
		}
	}
	s.read += len(out)
	return out, nil
}

func imageRange(format string, n int) []meta.OCICatalogName {
	out := make([]meta.OCICatalogName, n)
	for i := range out {
		out[i] = meta.OCICatalogName{Name: fmt.Sprintf(format, i), Manifests: true}
	}
	return out
}

func getCatalog(t *testing.T, c *Catalog, query string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, CatalogPath+query, nil)
	r.Header.Set("Authorization", "Bearer stw_t")
	w := httptest.NewRecorder()
	c.ServeHTTP(w, r)
	return w
}

func testCatalog(t *testing.T, s CatalogStore, paths []string, repos ...config.Repository) *Catalog {
	t.Helper()
	a, err := auth.New(auth.Options{Config: &config.Config{Auth: config.Auth{Tokens: []config.Token{
		{Name: "t", SHA256: auth.Hash("stw_t"), Repositories: []string{"*"}, Scopes: []string{config.ScopeRead}, Paths: paths},
	}}}})
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]config.Repository{}
	for _, r := range repos {
		r.Format = config.FormatOCI
		byName[r.Name] = r
	}
	return &Catalog{Store: s, Auth: a, Repositories: func() map[string]config.Repository { return byName }}
}

// TestCatalogScanLimit: a token whose patterns start with a wildcard costs
// a bounded number of names, gets a short page that says where to continue
// while there is something to show, and a plain error, never a page that
// silently ends, when there is not.
func TestCatalogScanLimit(t *testing.T) {
	defer func(scan, batch int) { maxCatalogScan, catalogBatch = scan, batch }(maxCatalogScan, catalogBatch)
	maxCatalogScan, catalogBatch = 1000, 100
	names := imageRange("img-%05d", 5000)
	names = append(names, meta.OCICatalogName{Name: "zz-public", Manifests: true})
	names = slices.Insert(names, 150, meta.OCICatalogName{Name: "img-00149-public", Manifests: true})
	s := &catalogNames{names: map[string][]meta.OCICatalogName{"team": names}}
	repo := config.Repository{Name: "team", Type: config.TypeHosted}
	c := testCatalog(t, s, []string{"*-public"}, repo)

	w := getCatalog(t, c, "")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `["team/img-00149-public"]`) || !strings.Contains(w.Header().Get("Link"), "last=team%2Fimg-00149-public&n=1000") {
		t.Errorf("page at the scan limit = %d %v %s", w.Code, w.Header(), w.Body)
	}
	if s.read > maxCatalogScan+catalogBatch {
		t.Errorf("read %d names", s.read)
	}
	w = getCatalog(t, c, "?last=team/img-00149-public")
	if w.Code != http.StatusBadRequest || strings.Contains(w.Body.String(), "img-") {
		t.Errorf("nothing found in the scan limit = %d %s", w.Code, w.Body)
	}
	if w = getCatalog(t, c, "?last=team/img-04500"); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `["team/zz-public"]`) {
		t.Errorf("a later last = %d %s", w.Code, w.Body)
	}

	// A pattern with a fixed start reads only the names below it.
	s.read = 0
	w = getCatalog(t, testCatalog(t, s, []string{"img-0499*", "zz-*"}, repo), "")
	if w.Code != http.StatusOK || s.read != 11 || strings.Count(w.Body.String(), "team/") != 11 {
		t.Errorf("patterns with a fixed start read %d names: %d %s", s.read, w.Code, w.Body)
	}
	// A small page of a large repository reads little.
	s.read = 0
	if w = getCatalog(t, testCatalog(t, s, nil, repo), "?n=2"); w.Code != http.StatusOK || s.read > 100 {
		t.Errorf("n=2 read %d names: %d", s.read, w.Code)
	}
	// And n is clamped.
	if w = getCatalog(t, testCatalog(t, s, nil, repo), "?n=999999"); strings.Count(w.Body.String(), "team/") != maxCatalog || !strings.Contains(w.Header().Get("Link"), "n=1000>") {
		t.Errorf("n=999999 = %d names, Link %q", strings.Count(w.Body.String(), "team/"), w.Header().Get("Link"))
	}
}

// TestCatalogGroupMemberGone: the names of a group member that is not
// served now are not listed, and hide the same names of a proxy, as a pull
// through the group would not get them from it.
func TestCatalogGroupMemberGone(t *testing.T) {
	s := &catalogNames{names: map[string][]meta.OCICatalogName{
		"gone": {{Name: "a", Manifests: true}, {Name: "b", Manifests: true}},
		"hub":  {{Name: "b", Manifests: true}, {Name: "c", Manifests: true}},
	}}
	w := getCatalog(t, testCatalog(t, s, nil,
		config.Repository{Name: "all", Type: config.TypeGroup, Group: &config.Group{Members: []string{"hub", "gone"}}},
		config.Repository{Name: "hub", Type: config.TypeProxy}), "")
	if want := `{"repositories":["all/c","hub/b","hub/c"]}` + "\n"; w.Code != http.StatusOK || w.Body.String() != want {
		t.Errorf("catalog = %d %s, want %s", w.Code, w.Body, want)
	}
}

func TestCatalogStoreError(t *testing.T) {
	s := &catalogNames{err: errors.New("dial tcp 10.0.0.5: refused")}
	w := getCatalog(t, testCatalog(t, s, nil, config.Repository{Name: "team", Type: config.TypeHosted}), "")
	if w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), "10.0.0.5") {
		t.Errorf("catalog with the store down = %d %s", w.Code, w.Body)
	}
}
