package mcp

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/evaluate"
	"github.com/stowhouse/stowhouse/internal/lockfile"
)

const (
	testToken = "stw_mcp_test" //nolint:gosec // Test token.
	baseURL   = "https://stowhouse.example.com/base"
)

// apiFunc is an API of a function.
type apiFunc func(ctx context.Context, r Request) ([]byte, error)

func (f apiFunc) Do(ctx context.Context, r Request) ([]byte, error) { return f(ctx, r) }

// noAPI fails a test whose tool asks anything.
func noAPI(t *testing.T) API {
	return apiFunc(func(_ context.Context, r Request) ([]byte, error) {
		t.Errorf("the API was asked %s %s", r.Method, r.Path)
		return nil, errors.New("not expected")
	})
}

type reply struct {
	JSONRPC string
	ID      any
	Result  map[string]any
	Error   *struct {
		Code    int
		Message string
		Data    map[string]any
	}
}

// handler serves /mcp in front of api, for testToken.
func handler(t *testing.T, api http.Handler, base string) *HTTPHandler {
	t.Helper()
	a, err := auth.New(auth.Options{Config: &config.Config{Auth: config.Auth{Tokens: []config.Token{
		{Name: "agent", SHA256: auth.Hash(testToken), Repositories: []string{"*"}, Scopes: []string{config.ScopeRead}}}}}})
	if err != nil {
		t.Fatal(err)
	}
	return NewHTTPHandler(HTTPOptions{Server: New(Options{Version: "1.2.3"}), API: api, Auth: a, BaseURL: base})
}

// post sends body to h with the headers hdr (name, value, ...), which
// replace the token and the content type; a value "-" sends none.
func post(t *testing.T, h http.Handler, body string, hdr ...string) (*httptest.ResponseRecorder, reply) {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, Path, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+testToken)
	r.Header.Set("Content-Type", "application/json")
	for kv := range slices.Chunk(hdr, 2) {
		if r.Header.Del(kv[0]); kv[1] != "-" {
			r.Header.Set(kv[0], kv[1])
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var out reply
	if w.Body.Len() > 0 {
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("%s: %v", w.Body, err)
		}
	}
	return w, out
}

const modernMeta = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}`

// modern is a request of 2026-07-28 with params, and its headers.
func modern(method, params, name string) (body string, hdr []string) {
	if params != "" {
		params += ","
	}
	hdr = []string{headerVersion, Version20260728, headerMethod, method}
	if name != "" {
		hdr = append(hdr, headerName, name)
	}
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":7,"method":%q,"params":{%s%s}}`, method, params, modernMeta), hdr
}

func TestHTTPVersions(t *testing.T) {
	h := handler(t, http.NotFoundHandler(), baseURL)
	body, hdr := modern("server/discover", "", "")
	w, r := post(t, h, body, hdr...)
	if w.Code != 200 || r.Result["resultType"] != "complete" || r.Result["ttlMs"] == nil || r.Result["cacheScope"] != "private" || r.ID != 7.0 ||
		fmt.Sprint(r.Result["supportedVersions"]) != fmt.Sprint(Versions) || !strings.Contains(fmt.Sprint(r.Result["_meta"]), "1.2.3") {
		t.Errorf("discover = %d %s", w.Code, w.Body)
	}
	if w.Header().Get("Mcp-Session-Id") != "" || w.Header().Get("Content-Type") != "application/json" {
		t.Errorf("headers %v", w.Header())
	}
	for asked, want := range map[string]string{Version20251125: Version20251125, Version20250618: Version20250618, "2025-03-26": Version20251125, "2099-01-01": Version20251125} {
		w, r := post(t, h, `{"jsonrpc":"2.0","id":"a","method":"initialize","params":{"protocolVersion":"`+asked+`","capabilities":{},"clientInfo":{"name":"x","version":"1"}}}`)
		if w.Code != 200 || r.Result["protocolVersion"] != want || r.Result["serverInfo"] == nil || r.Result["resultType"] != nil || r.ID != "a" {
			t.Errorf("initialize %s = %d %s", asked, w.Code, w.Body)
		}
	}
	// The tools are the same in every version, and in the same order.
	var lists []string
	for _, v := range Versions {
		body, hdr := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, []string{headerVersion, v}
		if v == Version20260728 {
			body, hdr = modern("tools/list", "", "")
		}
		w, r := post(t, h, body, hdr...)
		b, _ := json.Marshal(r.Result["tools"])
		lists = append(lists, string(b))
		if w.Code != 200 || (r.Result["resultType"] != nil) != (v == Version20260728) || (r.Result["ttlMs"] != nil) != (v == Version20260728) {
			t.Errorf("tools/list in %s = %d %.300s", v, w.Code, w.Body)
		}
	}
	if lists[0] != lists[1] || lists[1] != lists[2] {
		t.Errorf("the lists differ: %v", lists)
	}
}

func TestHTTPRefusals(t *testing.T) {
	h := handler(t, http.NotFoundHandler(), baseURL)
	list, listHdr := modern("tools/list", "", "")
	call, callHdr := modern("tools/call", `"name":"nope","arguments":{}`, "nope")
	with := func(hdr []string, more ...string) []string { return append(slices.Clone(hdr), more...) }
	for _, tc := range []struct {
		name, body string
		hdr        []string
		status     int
		code       int
	}{
		{"no token", list, with(listHdr, "Authorization", "-"), 401, codeInvalidRequest},
		{"an unknown token", list, with(listHdr, "Authorization", "Bearer stw_nope"), 401, codeInvalidRequest},
		{"a cookie alone", list, with(listHdr, "Authorization", "-", "Cookie", "stowhouse_session="+testToken), 401, codeInvalidRequest},
		{"another site", list, with(listHdr, "Origin", "https://evil.example"), 403, codeInvalidRequest},
		{"another port", list, with(listHdr, "Origin", "https://stowhouse.example.com:8443"), 403, codeInvalidRequest},
		{"another scheme", list, with(listHdr, "Origin", "http://stowhouse.example.com"), 403, codeInvalidRequest},
		{"a sandboxed page", list, with(listHdr, "Origin", "null"), 403, codeInvalidRequest},
		{"its own origin", list, with(listHdr, "Origin", "https://stowhouse.example.com"), 200, 0},
		{"a form", list, with(listHdr, "Content-Type", "text/plain"), 415, codeInvalidRequest},
		{"no JSON", `{`, nil, 400, codeParse},
		{"two messages", list + list, listHdr, 400, codeParse},
		{"a batch", "[" + list + "]", listHdr, 400, codeInvalidRequest},
		{"JSON-RPC 1", `{"id":1,"method":"ping"}`, []string{headerVersion, Version20251125}, 400, codeInvalidRequest},
		{"a null id", `{"jsonrpc":"2.0","id":null,"method":"ping"}`, []string{headerVersion, Version20251125}, 400, codeInvalidRequest},
		{"a broken id", `{"jsonrpc":"2.0","id":1.5,"method":"ping"}`, []string{headerVersion, Version20251125}, 400, codeInvalidRequest},
		{"no version", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, nil, 400, codeInvalidRequest},
		{"an old version", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, []string{headerVersion, "2025-03-26"}, 400, codeVersion},
		{"a new version", strings.ReplaceAll(list, Version20260728, "2099-01-01"), with(listHdr, headerVersion, "2099-01-01"), 400, codeVersion},
		{"a header alone", `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`, listHdr, 400, codeInvalidParams},
		{"no capabilities", strings.Replace(list, `,"io.modelcontextprotocol/clientCapabilities":{}`, "", 1), listHdr, 400, codeInvalidParams},
		{"no version header", list, with(listHdr, headerVersion, "-"), 400, codeHeaderMismatch},
		{"another version in the header", list, with(listHdr, headerVersion, Version20251125), 400, codeHeaderMismatch},
		{"no method header", list, with(listHdr, headerMethod, "-"), 400, codeHeaderMismatch},
		{"another method in the header", list, with(listHdr, headerMethod, "tools/call"), 400, codeHeaderMismatch},
		{"no name header", call, with(callHdr, headerName, "-"), 400, codeHeaderMismatch},
		{"another name in the header", call, with(callHdr, headerName, "evaluate_versions"), 400, codeHeaderMismatch},
		{"an unknown tool", call, callHdr, 400, codeInvalidParams},
		{"an unknown tool, its name encoded", call, with(callHdr, headerName, "=?base64?"+base64.StdEncoding.EncodeToString([]byte("nope"))+"?="), 400, codeInvalidParams},
		{"an unknown tool, before", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"nope"}}`, []string{headerVersion, Version20251125}, 200, codeInvalidParams},
		{"an unknown method", strings.ReplaceAll(list, "tools/list", "tools/drop"), with(listHdr, headerMethod, "tools/drop"), 404, codeMethodNotFound},
		{"an unknown method, before", `{"jsonrpc":"2.0","id":1,"method":"resources/list"}`, []string{headerVersion, Version20251125}, 200, codeMethodNotFound},
		{"ping, removed", strings.ReplaceAll(list, "tools/list", "ping"), with(listHdr, headerMethod, "ping"), 404, codeMethodNotFound},
		{"a large body", `{"a":"` + strings.Repeat("a", maxBodyBytes) + `"}`, nil, 413, codeInvalidRequest},
	} {
		w, r := post(t, h, tc.body, tc.hdr...)
		code := 0
		if r.Error != nil {
			code = r.Error.Code
		}
		if w.Code != tc.status || code != tc.code {
			t.Errorf("%s = %d %.300s, want %d with %d", tc.name, w.Code, w.Body, tc.status, tc.code)
		}
		if code == codeVersion && fmt.Sprint(r.Error.Data["supported"]) != fmt.Sprint(Versions) {
			t.Errorf("%s: supported %v", tc.name, r.Error.Data)
		}
		if (w.Code == 401) != strings.HasPrefix(w.Header().Get("WWW-Authenticate"), "Bearer") {
			t.Errorf("%s: WWW-Authenticate %q", tc.name, w.Header().Get("WWW-Authenticate"))
		}
	}
	if w, _ := post(t, handler(t, http.NotFoundHandler(), ""), list, with(listHdr, "Origin", "http://example.com")...); w.Code != 403 {
		t.Errorf("an origin, without a base URL = %d", w.Code)
	}
	for _, body := range []string{`{"jsonrpc":"2.0","method":"notifications/initialized"}`, `{"jsonrpc":"2.0","id":3,"result":{}}`} {
		if w, _ := post(t, h, body, headerVersion, Version20251125, "Mcp-Session-Id", "x"); w.Code != 202 || w.Body.Len() != 0 {
			t.Errorf("%s = %d %s", body, w.Code, w.Body)
		}
	}
}

// A tool's request has the caller's token and address, and nothing else of
// the caller's.
func TestHTTPAsksAsTheCaller(t *testing.T) {
	var got *http.Request
	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"error":"needs the viewer role","code":"forbidden"}`)
	})
	body, hdr := modern("tools/call", `"name":"search_packages","arguments":{"query":"a b","limit":5}`, "search_packages")
	w, r := post(t, handler(t, api, baseURL), body, append(hdr, "X-Forwarded-For", "192.0.2.7", "Cookie", "stowhouse_session=x", "X-Other", "y")...)
	if w.Code != 200 || r.Result["isError"] != true || !strings.Contains(w.Body.String(), "needs the viewer role") {
		t.Errorf("= %d %s", w.Code, w.Body)
	}
	if got.Header.Get("Authorization") != "Bearer "+testToken || got.Header.Get("X-Forwarded-For") != "192.0.2.7" || got.RemoteAddr != "192.0.2.1:1234" ||
		got.Header.Get("Cookie") != "" || got.Header.Get("X-Other") != "" || got.URL.Path != "/api/v1/search" || got.URL.Query().Get("q") != "a b" || got.URL.Query().Get("limit") != "5" {
		t.Errorf("asked %s %v from %s", got.URL, got.Header, got.RemoteAddr)
	}
}

// result calls a tool of s and returns its result, and its text when it
// failed.
func result(t *testing.T, s *Server, api API, name, args string) (out map[string]any, failed string) {
	t.Helper()
	res, bad := s.answer(t.Context(), &call{message: message{Method: "tools/call", Params: json.RawMessage(fmt.Sprintf(`{"name":%q,"arguments":%s}`, name, args))}, version: Version20260728, api: api})
	if bad != nil {
		t.Fatalf("%s %s: %v", name, args, bad)
	}
	b, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	var r struct {
		Content           []struct{ Type, Text string }
		StructuredContent map[string]any
		IsError           bool
	}
	if err := json.Unmarshal(b, &r); err != nil || len(r.Content) != 1 || r.Content[0].Type != "text" {
		t.Fatalf("%s: %v", b, err)
	}
	if r.IsError {
		return nil, r.Content[0].Text
	}
	var text map[string]any
	if err := json.Unmarshal([]byte(r.Content[0].Text), &text); err != nil || fmt.Sprint(text) != fmt.Sprint(r.StructuredContent) {
		t.Errorf("the text of %s is not its structured content: %v", name, err)
	}
	return r.StructuredContent, ""
}

// evaluations answers policy evaluations: a version is what its name says.
func evaluations(t *testing.T, sizes *[]int) API {
	return apiFunc(func(_ context.Context, r Request) ([]byte, error) {
		if r.Method != http.MethodPost || r.Path != evaluate.Path {
			t.Errorf("asked %s %s", r.Method, r.Path)
		}
		cs := r.Body.(object)["coordinates"].([]string)
		*sizes = append(*sizes, len(cs))
		var out evaluate.Response
		for _, c := range cs {
			x := evaluate.Result{Coordinates: c, Outcome: evaluate.Allowed, Rules: []evaluate.Rule{{Name: "age", Type: "min-age", Outcome: "allow", Enforced: true, Reason: "old"}}}
			for _, o := range []evaluate.Outcome{evaluate.Refused, evaluate.Unknown} {
				if strings.Contains(c, string(o)) {
					x.Outcome, x.Rule, x.Reason = o, "age", "too new"
				}
			}
			out.Results = append(out.Results, x)
		}
		return json.Marshal(out)
	})
}

// lockOf is a package-lock.json of n packages, half of them from the
// registry's own host, with one the policy refuses and one from git.
func lockOf(n int) string {
	var b strings.Builder
	b.WriteString(`{"lockfileVersion":3,"packages":{"":{},"node_modules/g":{"version":"1.0.0","resolved":"git+ssh://git@github.com/g/g.git#1"}`)
	for i := range n {
		name, base := fmt.Sprintf("a%d", i), "https://registry.npmjs.org/"
		if i%2 == 0 {
			base = "https://stowhouse.example.com/repository/npm/"
		}
		if i == n/2 {
			name = "a-refused"
		}
		fmt.Fprintf(&b, `,"node_modules/%s":{"version":"1.0.0","resolved":"%s%s/-/%s-1.0.0.tgz"}`, name, base, name, name)
	}
	return b.String() + "}}"
}

func TestEvaluateVersions(t *testing.T) {
	s := New(Options{Hosts: []string{"stowhouse.example.com"}})
	var sizes []int
	api := evaluations(t, &sizes)
	got, failed := result(t, s, api, "evaluate_versions", `{"repository":"npm","coordinates":["npm:refused@1.0.0"]}`)
	rs, _ := got["results"].([]any)
	if failed != "" || len(rs) != 1 || rs[0].(map[string]any)["outcome"] != "refused" || rs[0].(map[string]any)["rules"] == nil || got["fetch"] != false {
		t.Errorf("= %v %s", got, failed)
	}

	// A lockfile of more than one request, and more than a result lists.
	lock, _ := json.Marshal(object{"repository": "npm", "fetch": true, "lockfile": object{"format": lockfile.NPM, "content": lockOf(340)}})
	sizes = nil
	got, failed = result(t, s, api, "evaluate_versions", string(lock))
	if failed != "" || !slices.Equal(sizes, []int{50, 50, 50, 50}) || got["not_evaluated"] != 140.0 || got["skipped_count"] != 1.0 {
		t.Fatalf("asked %v; %.500s %s", sizes, fmt.Sprint(got), failed)
	}
	rs = got["results"].([]any)
	if rs[0].(map[string]any)["outcome"] != "refused" || len(rs) != 1+maxAllowedShown || got["not_listed"] != float64(200-len(rs)) {
		t.Errorf("%d listed, %v not, first %v", len(rs), got["not_listed"], rs[0])
	}

	for args, want := range map[string]string{
		`{}`: "repository", `{"repository":"npm"}`: "either", `{"repository":"npm","coordinates":["x"]}`: "coordinates[0]",
		`{"repository":"npm","coordinates":["npm:a@1"],"lockfile":{"content":"x"}}`:                                     "either",
		`{"repository":"npm","version":"1"}`:                                                                            "unknown field",
		`{"repository":"npm","lockfile":{"content":"x","format":"nope"}}`:                                               "must be one of",
		`{"repository":"npm","lockfile":{"path":"go.sum"}}`:                                                             "cannot read files",
		`{"repository":"npm","lockfile":{"format":"go.sum","content":"` + strings.Repeat("a", maxLockfile+1) + `"}}`:    "larger than 1 MiB",
		`{"repository":"npm","lockfile":{"format":"` + string(lockfile.NPM) + `","content":"{\"lockfileVersion\":1}"}}`: "not understood",
	} {
		if _, failed := result(t, s, noAPI(t), "evaluate_versions", args); !strings.Contains(failed, want) || !strings.HasPrefix(failed, "invalid arguments") {
			t.Errorf("%.100s: %q, want %q", args, failed, want)
		}
	}
}

// answers is an API that answers a GET of a path with a document, or with
// the status an *APIError says, and records what was asked.
type answers struct {
	docs  map[string]any
	asked []string
}

func (a *answers) Do(_ context.Context, r Request) ([]byte, error) {
	a.asked = append(a.asked, r.Path+"?"+r.Query.Encode())
	switch d := a.docs[r.Path].(type) {
	case *APIError:
		return nil, d
	case string:
		return []byte(d), nil
	}
	return nil, &APIError{Status: http.StatusNotFound, Message: "not found"}
}

func TestVersionDetails(t *testing.T) {
	s := New(Options{})
	const (
		licences = "/api/v1/licences/components"
		scans    = "/api/v1/vulnerabilities"
		proxied  = "/api/v1/vulnerabilities/proxied"
	)
	a := &answers{docs: map[string]any{
		licences: `{"components":[{"repository":"pypi","version":"1.0","licence":"MIT","status":"known","declared":["MIT"]}]}`,
		scans:    `{"scan_enabled":true,"findings":[]}`,
		proxied:  `{"enabled":true,"versions":[{"findings":[{"id":"GHSA-1","severity":"high","fixed_versions":["2.0"],"gate":{"status":"blocked","rule":"vulns"},"secret":"x"}]}]}`,
	}}
	got, failed := result(t, s, a, "get_version_details", `{"repository":"pypi","coordinates":"pypi:My_Pkg@1.0"}`)
	out := fmt.Sprint(got)
	if failed != "" || !strings.Contains(out, "MIT") || !strings.Contains(out, "GHSA-1") || !strings.Contains(out, "2.0") || strings.Contains(out, "secret") {
		t.Errorf("= %s %s", out, failed)
	}
	for _, q := range a.asked {
		if !strings.Contains(q, "package=my-pkg") || !strings.Contains(q, "repo=pypi") || !strings.Contains(q, "version=1") {
			t.Errorf("asked %s", q)
		}
	}

	// Not a proxy, and nothing scans: which is said.
	a.docs[proxied] = &APIError{Status: http.StatusBadRequest, Message: "not a proxy"}
	a.docs[scans] = `{"scan_enabled":false,"findings":[]}`
	got, failed = result(t, s, a, "get_version_details", `{"repository":"npm","coordinates":"npm:a@1.0.0"}`)
	if notes := fmt.Sprint(got["notes"]); failed != "" || !strings.Contains(notes, "does not scan") || !strings.Contains(notes, "which this is not") {
		t.Errorf("= %v %s", got, failed)
	}
	// What the caller may not see is an error, not an empty answer.
	for _, path := range []string{licences, scans, proxied} {
		was := a.docs[path]
		a.docs[path] = &APIError{Status: http.StatusForbidden, Message: "needs the viewer role"}
		if _, failed := result(t, s, a, "get_version_details", `{"repository":"npm","coordinates":"npm:a@1.0.0"}`); !strings.Contains(failed, "needs the viewer role") {
			t.Errorf("%s forbidden: %q", path, failed)
		}
		a.docs[path] = was
	}
}

// What others wrote is cleaned and cut, in every text of a result.
func TestUntrustedText(t *testing.T) {
	hidden := "ok\u202e\u200b\u0007\U000E0041" + strings.Repeat("é", maxText)
	doc, _ := json.Marshal(object{"results": []object{{"name": "a", "description": hidden, "unknown_field": "zzz"}}})
	got, _ := result(t, New(Options{}), &answers{docs: map[string]any{"/api/v1/search": string(doc)}}, "search_packages", `{"query":"a"}`)
	d, _ := got["results"].([]any)[0].(map[string]any)["description"].(string)
	if !strings.HasPrefix(d, "oké") || !strings.HasSuffix(d, "é…") || len(d) > maxText+len("…") || strings.Contains(fmt.Sprint(got), "zzz") {
		t.Errorf("description %q", d)
	}
	_, failed := result(t, New(Options{}), &answers{docs: map[string]any{"/api/v1/search": &APIError{Status: 400, Message: hidden}}}, "search_packages", `{"query":"a"}`)
	if strings.ContainsAny(failed, "\u202e\u200b\u0007") {
		t.Errorf("error %q", failed)
	}
	for _, tl := range tools(false) {
		if tl.name != "get_client_config" && !strings.Contains(tl.description, untrusted) {
			t.Errorf("%s does not say its text is data", tl.name)
		}
	}
}

func TestToolsOnlyRead(t *testing.T) {
	var names []string
	for _, tl := range tools(false) {
		names = append(names, tl.name)
		d := tl.describe()
		if a := d["annotations"].(object); a["readOnlyHint"] != true || a["destructiveHint"] != false {
			t.Errorf("%s: %v", tl.name, a)
		}
	}
	// Clients name them in their settings: they are only added to.
	want := []string{"evaluate_versions", "find_allowed_version", "search_packages", "get_version_details", "get_client_config"}
	if !slices.Equal(names, want) {
		t.Errorf("tools %v, want %v", names, want)
	}
	s := New(Options{})
	for name, args := range map[string]string{"find_allowed_version": `{"repository":"npm"}`, "search_packages": `{"query":"a","limit":51}`,
		"get_version_details": `{"repository":"npm","coordinates":"npm:a"}`, "get_client_config": `{"repo":"npm"}`} {
		if _, failed := result(t, s, noAPI(t), name, args); !strings.HasPrefix(failed, "invalid arguments") {
			t.Errorf("%s %s: %q", name, args, failed)
		}
	}
}

// A tool that panics fails alone.
func TestToolPanics(t *testing.T) {
	_, failed := result(t, New(Options{}), apiFunc(func(context.Context, Request) ([]byte, error) { panic("secret") }), "search_packages", `{"query":"a"}`)
	if failed == "" || strings.Contains(failed, "secret") {
		t.Errorf("= %q", failed)
	}
}

// client speaks to a server over pipes.
type client struct {
	t    *testing.T
	in   *io.PipeWriter
	out  *bufio.Reader
	done chan error
}

func startStdio(t *testing.T, s *Server, api API) *client {
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	c := &client{t: t, in: inW, out: bufio.NewReader(outR), done: make(chan error, 1)}
	go func() {
		err := s.ServeStdio(t.Context(), inR, outW, api)
		_ = outW.Close()
		c.done <- err
	}()
	return c
}

func (c *client) send(line string) {
	c.t.Helper()
	if _, err := io.WriteString(c.in, line+"\n"); err != nil {
		c.t.Fatal(err)
	}
}

func (c *client) recv() (r reply) {
	c.t.Helper()
	line, err := c.out.ReadString('\n')
	if err != nil {
		c.t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(line), &r); err != nil || r.JSONRPC != "2.0" {
		c.t.Fatalf("%q: %v", line, err)
	}
	return r
}

func TestStdio(t *testing.T) {
	c := startStdio(t, New(Options{}), &answers{docs: map[string]any{"/api/v1/search": `{"results":[]}`}})
	c.send(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if r := c.recv(); r.Error == nil || r.Error.Code != codeInvalidParams {
		t.Errorf("a request before initialize = %+v", r)
	}
	discover, _ := modern("server/discover", "", "")
	c.send(discover)
	if r := c.recv(); r.Result["resultType"] != "complete" || r.ID != 7.0 {
		t.Errorf("discover = %+v", r)
	}
	c.send(strings.ReplaceAll(discover, Version20260728, "2099-01-01"))
	if r := c.recv(); r.Error == nil || r.Error.Code != codeVersion {
		t.Errorf("a version to come = %+v", r)
	}
	c.send(`{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	if r := c.recv(); r.Result["protocolVersion"] != Version20250618 {
		t.Errorf("initialize = %+v", r)
	}
	c.send(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	c.send("")
	c.send(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"search_packages","arguments":{"query":"a\nb"}}}`)
	if r := c.recv(); r.ID != 3.0 || r.Result["isError"] != false || r.Result["resultType"] != nil {
		t.Errorf("a call = %+v", r)
	}
	c.send(strings.Repeat("a", maxLineBytes+1))
	if r := c.recv(); r.Error == nil || r.Error.Code != codeInvalidRequest {
		t.Errorf("a long line = %+v", r)
	}
	c.send(`{"jsonrpc":"2.0","id":4,"method":"ping"}`)
	if r := c.recv(); r.ID != 4.0 || r.Error != nil {
		t.Errorf("ping after it = %+v", r)
	}
	_ = c.in.Close()
	if err := <-c.done; err != nil {
		t.Errorf("ServeStdio = %v", err)
	}
}

// A cancelled call ends and is not answered; others go on, and an ID is not
// used twice at once.
func TestStdioCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stopped := make(chan error, 1)
		c := startStdio(t, New(Options{}), apiFunc(func(ctx context.Context, _ Request) ([]byte, error) {
			<-ctx.Done()
			stopped <- ctx.Err()
			return nil, ctx.Err()
		}))
		c.send(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`)
		c.recv()
		const slow = `{"jsonrpc":"2.0","id":"x","method":"tools/call","params":{"name":"search_packages","arguments":{"query":"a"}}}`
		c.send(slow)
		synctest.Wait()
		c.send(slow)
		if r := c.recv(); r.ID != "x" || r.Error == nil {
			t.Errorf("the same id again = %+v", r)
		}
		c.send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"x"}}`)
		if err := <-stopped; !errors.Is(err, context.Canceled) {
			t.Errorf("the call ended with %v", err)
		}
		c.send(`{"jsonrpc":"2.0","id":2,"method":"ping"}`)
		if r := c.recv(); r.ID != 2.0 {
			t.Errorf("after the cancelled call = %+v", r)
		}
		// The cancelled call gives up its ID only after it has ended, which
		// the ping does not wait for.
		synctest.Wait()
		// One that runs when stdin ends is given closeGrace.
		start := time.Now()
		c.send(slow)
		synctest.Wait()
		_ = c.in.Close()
		if err := <-c.done; err != nil || time.Since(start) != closeGrace {
			t.Errorf("ended with %v after %s", err, time.Since(start))
		}
	})
}
