package server

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/query"
)

type queryBody struct {
	Find string
	Rows []struct {
		Repository, Package, Version, Path string
		Properties                         map[string]string
	}
	Next  string
	Error string
	Code  string
}

func (r *running) query(t *testing.T, token, body string) (int, queryBody) {
	t.Helper()
	code, out := r.build(t, http.MethodPost, query.Path, token, body)
	return code, jsonOf[queryBody](t, out)
}

func queryWorld(t *testing.T) (*running, *fakeStore) {
	t.Helper()
	r, store := buildsWorldWith(t, func(c *config.Config) { c.Query.Enabled = true })
	for _, name := range []string{"app-lib", "web-ui"} {
		putVersion(t, r, store, "dev", name, "1.0.0", tgz(name, "1.0.0"))
		putVersion(t, r, store, "prod", name, "1.0.0", tgz(name, "1.0.0"))
	}
	putVersion(t, r, store, "vault", "app-secret", "1.0.0", tgz("app-secret", "1.0.0"))
	return r, store
}

// TestQueryIsOffByDefault: without query.enabled no route of it is there.
func TestQueryIsOffByDefault(t *testing.T) {
	r, _ := buildsWorld(t)
	for _, p := range []string{query.Path, query.PropertiesPath} {
		if code, _ := r.build(t, http.MethodPost, p, tokenBuildOwner, `{}`); code != http.StatusNotFound {
			t.Errorf("POST %s = %d", p, code)
		}
	}
	if slices.ContainsFunc(r.srv.Endpoints(), func(e string) bool { return strings.Contains(e, query.Path) }) {
		t.Error("the routes are listed")
	}
}

// TestQueryOverHTTP: real tokens find what their repositories and path
// patterns let them read, and no more, whatever the query.
func TestQueryOverHTTP(t *testing.T) {
	r, _ := queryWorld(t)
	found := func(token, where string) []string {
		t.Helper()
		b, err := json.Marshal(map[string]any{"where": where, "limit": 1000})
		if err != nil {
			t.Fatal(err)
		}
		code, res := r.query(t, token, string(b))
		if code != 200 {
			t.Fatalf("%q = %d %+v", where, code, res)
		}
		var out []string
		for _, row := range res.Rows {
			out = append(out, row.Repository+"/"+row.Package)
		}
		slices.Sort(out)
		return out
	}
	mine := `package ~ "*-*"`
	if got, want := found(tokenBuildOwner, mine), []string{"dev/app-lib", "dev/web-ui", "prod/app-lib", "prod/web-ui", "vault/app-secret"}; !slices.Equal(got, want) {
		t.Errorf("the owner finds %v, want %v", got, want)
	}
	for _, where := range []string{mine, `package = web-ui or package ~ "*"`, `not package = app-lib`, `repository in (dev, prod, vault)`,
		`path ~ "web*"`, `not build(name exists)`, `size > 0`, `not (repository = dev and package ~ "app*")`} {
		// Team A reads app-* everywhere; only-a reads app-* in dev.
		if got := found(tokenBuildA, where); slices.ContainsFunc(got, func(l string) bool { return !strings.Contains(l, "/app-") }) {
			t.Errorf("team A, where %q, finds %v", where, got)
		}
		if got := found(tokenBuildOnlyA, where); slices.ContainsFunc(got, func(l string) bool { return l != "dev/app-lib" }) {
			t.Errorf("only-a, where %q, finds %v", where, got)
		}
	}
	if got, want := found(tokenBuildA, mine), []string{"dev/app-lib", "prod/app-lib", "vault/app-secret"}; !slices.Equal(got, want) {
		t.Errorf("team A finds %v, want %v", got, want)
	}
	if got, want := found(tokenBuildOnlyA, ""), []string{"dev/app-lib"}; !slices.Equal(got, want) {
		t.Errorf("only-a finds %v, want %v", got, want)
	}

	// Who asks is named: no credentials, a wrong token and a session's
	// absence are all 401, and say nothing of what is stored.
	for name, token := range map[string]string{"none": "", "wrong": "stw_" + "nobody"} {
		code, res := r.query(t, token, `{}`)
		if code != http.StatusUnauthorized || len(res.Rows) != 0 {
			t.Errorf("credentials %s: %d %+v", name, code, res)
		}
		if code, _ := r.build(t, http.MethodGet, query.FieldsPath, token, ""); code != http.StatusUnauthorized {
			t.Errorf("fields with credentials %s: %d", name, code)
		}
	}
	for name, tc := range map[string]struct {
		body string
		code int
		want string
	}{
		"syntax":          {`{"where":"size >"}`, 400, "where"},
		"an unknown key":  {`{"where":"", "sql":"select 1"}`, 400, "sql"},
		"an injection":    {`{"where":"package = 'x' or 1=1; --"}`, 400, "where"},
		"a sort":          {`{"sort":"size desc, (select 1)"}`, 400, "ordered"},
		"a selection":     {`{"select":["*"]}`, 400, "select"},
		"not an object":   {`[]`, 400, "body"},
		"trailing data":   {`{}{}`, 400, "body"},
		"an unknown find": {`{"find":"tokens"}`, 400, "find"},
	} {
		code, res := r.query(t, tokenBuildOwner, tc.body)
		if code != tc.code || res.Code != "invalid" || !strings.Contains(res.Error, tc.want) || len(res.Rows) != 0 {
			t.Errorf("%s: %d %+v", name, code, res)
		}
	}
	if code, _ := r.send(t, http.MethodPost, query.Path, `{}`, bearer(tokenBuildOwner)...); code != http.StatusUnsupportedMediaType {
		t.Errorf("without a content type: %d", code)
	}
	if code, _ := r.build(t, http.MethodPost, query.Path, tokenBuildOwner, `{"where":"`+strings.Repeat("a", query.MaxBodyBytes)+`"}`); code != http.StatusRequestEntityTooLarge {
		t.Errorf("a body too large: %d", code)
	}
	if code, body := r.build(t, http.MethodGet, query.FieldsPath, tokenBuildOnlyA, ""); code != 200 || !strings.Contains(body, `"name":"artifacts"`) || !strings.Contains(body, `"used_by"`) {
		t.Errorf("fields = %d %s", code, body)
	}
}

// TestQueryPropertiesOverHTTP: a change of properties by a query is each
// version's own change, permitted and audited as one.
func TestQueryPropertiesOverHTTP(t *testing.T) {
	r, _ := queryWorld(t)
	type result struct {
		DryRun  bool `json:"dry_run"`
		Summary map[string]int
		Items   []struct{ Repository, Package, Version, Status string }
		Error   string
	}
	change := func(token, body string) (int, result) {
		t.Helper()
		code, out := r.build(t, http.MethodPost, query.PropertiesPath, token, body)
		return code, jsonOf[result](t, out)
	}
	audited := func() int { return len(r.buildEvents("properties.change")) + len(r.buildEvents("hosted.properties")) }
	lines := func() int { return strings.Count(r.audit.String(), "\n") }
	before := lines()
	code, res := change(tokenBuildA, `{"where":"size > 0","set":{"team":"a"}}`)
	if code != 200 || !res.DryRun || res.Summary["planned"] != 3 || len(res.Items) != 3 || lines() != before {
		t.Fatalf("dry run = %d %+v, %d audit lines", code, res, lines()-before)
	}
	// only-a reads and may not write.
	code, res = change(tokenBuildOnlyA, `{"where":"size > 0","set":{"team":"a"},"dry_run":false}`)
	if code != 200 || res.Summary["forbidden"] != 1 || len(res.Items) != 1 || lines() != before {
		t.Fatalf("a reader's change = %d %+v", code, res)
	}
	code, res = change(tokenBuildA, `{"where":"size > 0","set":{"team":"a"},"dry_run":false}`)
	if code != 200 || res.DryRun || res.Summary["applied"] != 3 {
		t.Fatalf("the change = %d %+v", code, res)
	}
	if n := lines() - before; n != 3 {
		t.Errorf("%d audit lines for 3 versions (%d known actions):\n%s", n, audited(), r.audit.String())
	}
	if !strings.Contains(r.audit.String(), `"team-a"`) {
		t.Errorf("the audit log does not name the caller:\n%s", r.audit.String())
	}
	_, found := r.query(t, tokenBuildOwner, `{"where":"properties.team = a","select":["repository","package","properties"]}`)
	if len(found.Rows) != 3 || slices.ContainsFunc(found.Rows, func(row struct {
		Repository, Package, Version, Path string
		Properties                         map[string]string
	}) bool {
		return !strings.HasPrefix(row.Package, "app-") || row.Properties["team"] != "a"
	}) {
		t.Errorf("what has the property = %+v", found.Rows)
	}
	for name, body := range map[string]string{
		"no condition": `{"set":{"team":"a"},"dry_run":false}`,
		"over a limit": `{"where":"size > 0","set":{"team":"b"},"dry_run":false,"limit":2}`,
		"a bad key":    `{"where":"size > 0","set":{"a b":"c"},"dry_run":false}`,
	} {
		before := lines()
		if code, res := change(tokenBuildA, body); code != 400 || res.Error == "" || lines() != before {
			t.Errorf("%s: %d %+v", name, code, res)
		}
	}
	if code, _ := change("", `{"where":"size > 0","set":{"team":"a"}}`); code != http.StatusUnauthorized {
		t.Errorf("anonymously: %d", code)
	}
}
