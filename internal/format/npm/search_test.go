package npm

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// SearchPackages fails on demand, like the hosted methods.
func (s *hostedStore) SearchPackages(ctx context.Context, q meta.SearchQuery) ([]meta.SearchEntry, error) {
	if err := s.err("SearchPackages"); err != nil {
		return nil, err
	}
	return s.Store.SearchPackages(ctx, q)
}

type searchAnswer struct {
	Objects []struct {
		Package struct {
			Name        string   `json:"name"`
			Scope       string   `json:"scope"`
			Version     string   `json:"version"`
			Description string   `json:"description"`
			Keywords    []string `json:"keywords"`
			Date        string   `json:"date"`
		} `json:"package"`
		SearchScore float64 `json:"searchScore"`
	} `json:"objects"`
	Total int `json:"total"`
}

func decodeSearch(t *testing.T, rec interface{ Result() *http.Response }) searchAnswer {
	t.Helper()
	resp := rec.Result()
	defer resp.Body.Close()
	var a searchAnswer
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("search = %d %s", resp.StatusCode, b)
	}
	if err := json.NewDecoder(resp.Body).Decode(&a); err != nil {
		t.Fatal(err)
	}
	return a
}

func (a searchAnswer) names() []string {
	out := []string{}
	for _, o := range a.Objects {
		out = append(out, o.Package.Name)
	}
	return out
}

func TestHostedSearch(t *testing.T) {
	e := newHostedEnv(t, false)
	wantCode(t, "publish", e.publish(repoHosted, tokWriter, "@acme/widget", "1.0.0", "a"), http.StatusCreated)
	doc := publishDoc("@acme/widget", "1.1.0", "b")
	doc["versions"].(map[string]any)["1.1.0"].(map[string]any)["description"] = "Widgets for Acme"
	doc["versions"].(map[string]any)["1.1.0"].(map[string]any)["keywords"] = []string{"ui", "widgets"}
	wantCode(t, "publish", e.putJSON(repoHosted, "/@acme%2fwidget", tokWriter, doc), http.StatusCreated)
	wantCode(t, "publish beta", e.publish(repoHosted, tokWriter, "@acme/widget", "2.0.0-beta.1", "c", "beta"), http.StatusCreated)
	wantCode(t, "publish", e.publish(repoHosted, tokWriter, "widget-tools", "0.1.0", "d"), http.StatusCreated)
	wantCode(t, "publish elsewhere", e.publish(repoRedeploy, tokWriter, "widget-elsewhere", "1.0.0", "e"), http.StatusCreated)

	a := decodeSearch(t, e.get(repoHosted, "/-/v1/search?text=widget", tokReader))
	if got := a.names(); !slices.Equal(got, []string{"widget-tools", "@acme/widget"}) && !slices.Equal(got, []string{"@acme/widget", "widget-tools"}) {
		t.Fatalf("reader found %q", got)
	}
	if a.Total != 2 {
		t.Errorf("total %d", a.Total)
	}
	for _, o := range a.Objects {
		p := o.Package
		switch p.Name {
		case "@acme/widget":
			// The beta publish did not move "latest".
			if p.Version != "1.1.0" || p.Scope != "acme" || p.Description != "Widgets for Acme" || !slices.Equal(p.Keywords, []string{"ui", "widgets"}) || p.Date == "" {
				t.Errorf("@acme/widget: %+v", p)
			}
		case "widget-tools":
			if p.Version != "0.1.0" || p.Scope != "unscoped" {
				t.Errorf("widget-tools: %+v", p)
			}
		}
		if o.SearchScore <= 0 || p.Keywords == nil {
			t.Errorf("%s: score %v keywords %v", p.Name, o.SearchScore, p.Keywords)
		}
	}

	// A token scoped to @acme/* sees only those packages.
	if got := decodeSearch(t, e.get(repoHosted, "/-/v1/search?text=widget", tokScoped)).names(); !slices.Equal(got, []string{"@acme/widget"}) {
		t.Errorf("scoped token found %q", got)
	}
	// Anonymous callers are refused by the guard when anonymous read is
	// off, before search runs.
	wantCode(t, "anonymous", e.get(repoHosted, "/-/v1/search?text=widget", ""), http.StatusUnauthorized)
	// Paging.
	page := decodeSearch(t, e.get(repoHosted, "/-/v1/search?text=widget&size=1&from=1", tokReader))
	if len(page.Objects) != 1 || page.Total != 2 || page.Objects[0].Package.Name != a.Objects[1].Package.Name {
		t.Errorf("second page: %+v", page)
	}
	if got := decodeSearch(t, e.get(repoHosted, "/-/v1/search?text=widget&from=5", tokReader)); len(got.Objects) != 0 || got.Total != 2 {
		t.Errorf("page past the end: %+v", got)
	}
	for _, q := range []string{"text=widget&size=0", "text=widget&size=251", "text=widget&size=x", "text=widget&from=-1", "text=widget&from=2001",
		"text=" + strings.Repeat("a", meta.MaxSearchTextBytes+1), "text=" + strings.Repeat("w+", meta.MaxSearchTerms+1)} {
		wantCode(t, q, e.get(repoHosted, "/-/v1/search?"+q, tokReader), http.StatusBadRequest)
	}
	wantCode(t, "POST", e.do(http.MethodPost, repoHosted, "/-/v1/search", tokWriter, nil), http.StatusMethodNotAllowed)

	// Unpublishing every version removes the package from search.
	rev := e.packument("widget-tools", tokReader)["_rev"].(string)
	wantCode(t, "delete", e.do(http.MethodDelete, repoHosted, "/widget-tools/-rev/"+rev, tokAll, nil), http.StatusOK)
	if got := decodeSearch(t, e.get(repoHosted, "/-/v1/search?text=widget", tokReader)).names(); !slices.Equal(got, []string{"@acme/widget"}) {
		t.Errorf("after unpublish: %q", got)
	}
	// Unpublishing one version keeps it.
	wantCode(t, "delete version", e.do(http.MethodDelete, repoHosted, "/@acme/widget/-/widget-1.0.0.tgz/-rev/"+e.packument("@acme/widget", tokReader)["_rev"].(string), tokAll, nil), http.StatusOK)
	if got := decodeSearch(t, e.get(repoHosted, "/-/v1/search?text=widget", tokReader)).names(); !slices.Equal(got, []string{"@acme/widget"}) {
		t.Errorf("after deleting a version: %q", got)
	}

	// A store failure is a 503, logged.
	e.store.fail["SearchPackages"] = errors.New("database down")
	wantCode(t, "store failure", e.get(repoHosted, "/-/v1/search?text=widget", tokReader), http.StatusServiceUnavailable)
}

// TestHostedSearchIndexFailure checks a failing index never fails a
// publish or a delete.
func TestHostedSearchIndexFailure(t *testing.T) {
	e := newHostedEnv(t, false)
	h, err := NewHosted(e.cfgRepo("plain"), withSearch(e.deps(), failingIndex{}))
	if err != nil {
		t.Fatal(err)
	}
	e.handlers["plain"] = h
	wantCode(t, "publish", e.publish("plain", "", "pkg", "1.0.0", "a"), http.StatusCreated)
	wantCode(t, "delete", e.do(http.MethodDelete, "plain", "/pkg", "", nil), http.StatusOK)
	wantCode(t, "search", e.get("plain", "/-/v1/search?text=pkg", ""), http.StatusServiceUnavailable)

	// Without an index, search finds nothing.
	h, err = NewHosted(e.cfgRepo("none"), e.deps())
	if err != nil {
		t.Fatal(err)
	}
	e.handlers["none"] = h
	wantCode(t, "publish", e.publish("none", "", "pkg", "1.0.0", "a"), http.StatusCreated)
	if got := decodeSearch(t, e.get("none", "/-/v1/search?text=pkg", "")); len(got.Objects) != 0 {
		t.Errorf("found %+v without an index", got)
	}
}

func withSearch(d format.Deps, s meta.Search) format.Deps { d.Search = s; return d }

type failingIndex struct{}

func (failingIndex) PutSearchEntry(context.Context, meta.SearchEntry) error {
	return errors.New("down")
}
func (failingIndex) DeleteSearchEntry(context.Context, string, string) error {
	return errors.New("down")
}

func (failingIndex) SearchPackages(context.Context, meta.SearchQuery) ([]meta.SearchEntry, error) {
	return nil, errors.New("down")
}

func (failingIndex) DeleteSearchEntries(context.Context, string) error { return errors.New("down") }

func TestGroupSearch(t *testing.T) {
	e := newGroupEnv(t)
	wantCode(t, "publish", e.publish("internal", tokGroupAdmin, "is-number", "1.0.0", "internal"), http.StatusCreated)
	wantCode(t, "publish", e.publish("internal2", tokGroupAdmin, "@acme/thing", "1.0.0", "x"), http.StatusCreated)
	wantCode(t, "publish", e.publish("internal", tokGroupAdmin, "claimed-pkg", "1.0.0", "x"), http.StatusCreated)
	wantCode(t, "unpublish", e.do(http.MethodDelete, "internal", "/claimed-pkg", tokGroupAdmin, nil), http.StatusOK)
	// What the proxy member has seen upstream.
	for _, n := range []string{"is-number", "is-odd", "claimed-pkg", "left-pad"} {
		err := e.store.PutSearchEntry(t.Context(), meta.SearchEntry{Repo: "npm-proxy", Ecosystem: "npm", Name: n, Version: "9.9.9", UpdatedAt: time.Now()})
		if err != nil {
			t.Fatal(err)
		}
	}
	search := func(group, token, text string) []string {
		t.Helper()
		got := decodeSearch(t, e.do(http.MethodGet, group, "/-/v1/search?text="+text, token, nil)).names()
		slices.Sort(got)
		return got
	}
	// The hosted is-number wins over the public one; the claimed name
	// shows nothing; public packages of other names show.
	all := decodeSearch(t, e.do(http.MethodGet, "all", "/-/v1/search?text=is", tokGroupReader, nil))
	for _, o := range all.Objects {
		if o.Package.Name == "is-number" && o.Package.Version != "1.0.0" {
			t.Errorf("is-number from the proxy: %+v", o.Package)
		}
	}
	if got := search("all", tokGroupReader, "is"); !slices.Equal(got, []string{"is-number", "is-odd"}) {
		t.Errorf("all: %q", got)
	}
	if got := search("all", tokGroupReader, "claimed"); len(got) != 0 {
		t.Errorf("claimed name shows the public package: %q", got)
	}
	if got := search("all", tokGroupReader, "pad"); !slices.Equal(got, []string{"left-pad"}) {
		t.Errorf("all, pad: %q", got)
	}
	// Exclusive names never come from a proxy.
	if got := search("excl", tokGroupReader, "is"); !slices.Equal(got, []string{"is-number"}) {
		t.Errorf("excl: %q", got)
	}
	// A token scoped to @acme/* of the group sees only those.
	if got := search("all", tokGroupScoped, "thing"); !slices.Equal(got, []string{"@acme/thing"}) {
		t.Errorf("scoped: %q", got)
	}
	if got := search("all", tokGroupScoped, "is"); len(got) != 0 {
		t.Errorf("scoped token sees %q", got)
	}
	// A proxy-only group shows what its proxy has seen.
	if got := search("ro", tokGroupReader, "is"); !slices.Equal(got, []string{"is-number", "is-odd"}) {
		t.Errorf("ro: %q", got)
	}
	// A token without read on the group is refused before search.
	if rec := e.do(http.MethodGet, "excl", "/-/v1/search?text=is", tokGroupWriter, nil); rec.Code != http.StatusForbidden {
		t.Errorf("no read on the group = %d", rec.Code)
	}

	// A failing claim lookup fails the search.
	e.store.fail["GetHostedClaim"] = errors.New("database down")
	if rec := e.do(http.MethodGet, "all", "/-/v1/search?text=pad", tokGroupReader, nil); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("claim failure = %d", rec.Code)
	}
}

func TestDescribePackument(t *testing.T) {
	open := func(s string) func() (io.ReadCloser, error) {
		return func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(s)), nil }
	}
	tests := []struct {
		name, key, body string
		want            format.Description
		ok, err         bool
	}{
		{"top level", "packument/express", `{"name":"express","description":"Web framework","keywords":["web","http"],"dist-tags":{"latest":"4.21.2"}}`,
			format.Description{Name: "express", Version: "4.21.2", Description: "Web framework", Keywords: []string{"web", "http"}}, true, false},
		{"from the latest version", "packument/@acme/x", `{"name":"@acme/x","dist-tags":{"latest":"1.0.0"},"versions":{"1.0.0":{"description":"From version","keywords":"a, b c"}}}`,
			format.Description{Name: "@acme/x", Version: "1.0.0", Description: "From version", Keywords: []string{"a", "b", "c"}}, true, false},
		{"odd types ignored", "packument/odd", `{"name":"odd","description":7,"keywords":[1,"k",null],"dist-tags":[],"versions":"x"}`,
			format.Description{Name: "odd", Keywords: []string{"k"}}, true, false},
		{"odd version manifest", "packument/odd", `{"name":"odd","dist-tags":{"latest":"1.0.0"},"versions":{"1.0.0":"x"}}`,
			format.Description{Name: "odd", Version: "1.0.0"}, true, false},
		{"keywords object", "packument/odd", `{"name":"odd","keywords":{"a":1}}`, format.Description{Name: "odd"}, true, false},
		{"another package", "packument/express", `{"name":"evil"}`, format.Description{}, false, true},
		{"not JSON", "packument/express", `<html>`, format.Description{}, false, true},
		{"not a packument key", "tarball/express", ``, format.Description{}, false, false},
		{"empty name", "packument/", ``, format.Description{}, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok, err := Format{}.Describe(tt.key, open(tt.body))
			if ok != tt.ok || (err != nil) != tt.err {
				t.Fatalf("ok %v err %v, want ok %v err %v", ok, err, tt.ok, tt.err)
			}
			if got.Name != tt.want.Name || got.Version != tt.want.Version || got.Description != tt.want.Description || !slices.Equal(got.Keywords, tt.want.Keywords) {
				t.Errorf("got %+v, want %+v", got, tt.want)
			}
		})
	}
	if _, _, err := (Format{}).Describe("packument/x", func() (io.ReadCloser, error) { return nil, errors.New("gone") }); err == nil {
		t.Error("an unreadable body is no error")
	}
}

func TestDescribeManifest(t *testing.T) {
	d := describeManifest("p", "2.0.0", []byte(`{"description":"D","keywords":["k"]}`))
	if d.Name != "p" || d.Version != "2.0.0" || d.Description != "D" || !slices.Equal(d.Keywords, []string{"k"}) {
		t.Errorf("latest publish: %+v", d)
	}
	if d := describeManifest("p", "1", []byte(`not json`)); d.Name != "p" || d.Description != "" {
		t.Errorf("bad manifest: %+v", d)
	}
}

func FuzzDescribePackument(f *testing.F) {
	f.Add(`{"name":"x","description":"d","keywords":["a"],"dist-tags":{"latest":"1"},"versions":{"1":{"description":"v"}}}`)
	f.Add(`{"name":"x","keywords":"a,b","versions":{"1":[]}}`)
	f.Add(`[]`)
	f.Fuzz(func(t *testing.T, body string) {
		d, ok, err := Format{}.Describe("packument/x", func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(body)), nil })
		if err != nil && ok {
			t.Fatal("ok with an error")
		}
		if ok && d.Name != "x" {
			t.Fatalf("described %q for key x", d.Name)
		}
		// The entry is always storable.
		if ok {
			e := d.Entry("r", "npm", time.Now())
			if err := e.Validate(); err != nil {
				t.Fatalf("entry of %q: %v", body, err)
			}
		}
	})
}

func (failingIndex) ListUnindexedHosted(context.Context, string, string, int) ([]string, error) {
	return nil, errors.New("down")
}

func (failingIndex) ListUnindexedPackages(context.Context, string, string, string, int) ([]string, error) {
	return nil, errors.New("down")
}
