package promote

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	formatpkg "github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

const (
	tokPromoter = "stw_promote_test_promoter_0123456789abcdefghijk" //nolint:gosec // Test token.
	tokReader   = "stw_promote_test_reader_0123456789abcdefghijklm" //nolint:gosec // Test token.
	tokScoped   = "stw_promote_test_scoped_0123456789abcdefghijklm" //nolint:gosec // Test token.
	tokAdmin    = "stw_promote_test_admin_0123456789abcdefghijklmn" //nolint:gosec // Test token.
)

type httpEnv struct {
	*env
	mux *http.ServeMux
}

func newHTTPEnv(t *testing.T) *httpEnv {
	t.Helper()
	src := `version: 1
file_definitions_enabled: true
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
  - {name: staging, format: npm, type: hosted}
  - {name: prod, format: npm, type: hosted}
  - {name: redeploy, format: npm, type: hosted}
auth:
  anonymous_read: false
  tokens:
    - {name: promoter, sha256: ` + auth.Hash(tokPromoter) + `, repositories: [staging, prod, redeploy], scopes: [read, write, delete]}
    - {name: reader, sha256: ` + auth.Hash(tokReader) + `, repositories: ["*"], scopes: [read]}
    - {name: scoped, sha256: ` + auth.Hash(tokScoped) + `, repositories: ["*"], scopes: [read, write], paths: ["@acme/*"]}
    - {name: admin, sha256: ` + auth.Hash(tokAdmin) + `, repositories: ["*"], scopes: [admin]}
`
	cfg, err := config.Parse(strings.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	authn, err := auth.New(auth.Options{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	e := &httpEnv{env: newEnv(t), mux: http.NewServeMux()}
	h := NewHandler(HandlerOptions{Service: e.svc, Auth: authn})
	h.Mount(func(pattern string, h http.Handler) { e.mux.Handle(pattern, h) })
	return e
}

type reply struct {
	status int
	header http.Header
	body   map[string]any
	raw    string
}

func (e *httpEnv) do(t *testing.T, method, target, token, contentType, body string) reply {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req := httptest.NewRequestWithContext(t.Context(), method, target, r)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	out := reply{status: rec.Code, header: rec.Header(), raw: rec.Body.String()}
	if err := json.Unmarshal(rec.Body.Bytes(), &out.body); err != nil {
		t.Fatalf("%s %s: body %q is not a JSON object: %v", method, target, rec.Body.String(), err)
	}
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Content-Type") != "application/json; charset=utf-8" {
		t.Errorf("%s %s: headers %v", method, target, rec.Header())
	}
	return out
}

func (e *httpEnv) post(t *testing.T, token, body string) reply {
	t.Helper()
	return e.do(t, http.MethodPost, Path, token, "application/json", body)
}

func TestNewHandler(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("NewHandler without a Service did not panic")
		}
	}()
	NewHandler(HandlerOptions{})
}

func TestHTTPPromote(t *testing.T) {
	e := newHTTPEnv(t)
	e.publish("staging", "@acme/lib", "1.0.0", npmTarball("@acme/lib", "1.0.0"))
	e.publish("staging", "lib", "1.0.0", npmTarball("lib", "1.0.0"))
	e.publish("staging", "evil", "1.0.0", npmTarball("evil", "1.0.0"))

	// A token that may read staging and write prod promotes; the body
	// is the promotion.
	r := e.post(t, tokPromoter, `{"from":"staging","to":"prod","package":"@acme/lib","version":"1.0.0"}`)
	if r.status != http.StatusCreated || r.body["package"] != "@acme/lib" || r.body["promoted_by"] != "promoter" ||
		r.body["from"] != "staging" || r.body["move"] != false {
		t.Fatalf("promote = %d %v", r.status, r.raw)
	}
	files, _ := r.body["files"].([]any)
	if len(files) != 1 || files[0].(map[string]any)["path"] != npmTarball("@acme/lib", "1.0.0") {
		t.Errorf("files = %v", r.body["files"])
	}
	if l := e.auditLines("promote"); len(l) != 2 || l[0]["principal"] != "promoter" {
		t.Errorf("audit = %v", l)
	}

	// A move reports what it removed; into a repository that redeploys,
	// a second promotion reports what it superseded.
	e.publish("staging", "lib", "2.0.0", npmTarball("lib", "2.0.0"))
	r = e.post(t, tokPromoter, `{"from":"staging","to":"redeploy","package":"lib","version":"2.0.0","move":true}`)
	if r.status != http.StatusCreated || r.body["move"] != true || len(r.body["removed"].([]any)) != 1 {
		t.Errorf("move = %d %v", r.status, r.raw)
	}

	for _, tc := range []struct {
		name, token, contentType, body string
		status                         int
		want                           string
	}{
		{"no credentials", "", "application/json", `{}`, http.StatusUnauthorized, "not signed in"},
		{"unknown token", "stw_nope_0123456789abcdefghijklmnopqrstuvwxyz", "application/json", `{}`, http.StatusUnauthorized, "not signed in"},
		{"reader may not write prod", tokReader, "application/json", `{"from":"staging","to":"prod","package":"lib","version":"1.0.0"}`, http.StatusForbidden, `may not write \"lib\"`},
		{"path-scoped token", tokScoped, "application/json", `{"from":"staging","to":"prod","package":"lib","version":"1.0.0"}`, http.StatusForbidden, "forbidden"},
		{"not JSON", tokPromoter, "text/plain", `{}`, http.StatusUnsupportedMediaType, "application/json"},
		{"no content type", tokPromoter, "", `{}`, http.StatusUnsupportedMediaType, "application/json"},
		{"malformed", tokPromoter, "application/json", `{"from":`, http.StatusBadRequest, "not a promotion request"},
		{"unknown field", tokPromoter, "application/json", `{"from":"a","tags":["x"]}`, http.StatusBadRequest, "unknown field"},
		{"trailing data", tokPromoter, "application/json", `{"from":"a"} {}`, http.StatusBadRequest, "data after the object"},
		{"too large", tokPromoter, "application/json", `{"from":"` + strings.Repeat("a", MaxBodyBytes) + `"}`, http.StatusRequestEntityTooLarge, "64 KiB"},
		{"missing fields", tokPromoter, "application/json", `{"from":"staging"}`, http.StatusBadRequest, "invalid request: to, package, version required"},
		{"unknown version", tokPromoter, "application/json", `{"from":"staging","to":"prod","package":"lib","version":"9.9.9"}`, http.StatusNotFound, "no version 9.9.9"},
		{"exists", tokAdmin, "application/json", `{"from":"staging","to":"prod","package":"@acme/lib","version":"1.0.0"}`, http.StatusConflict, "already holds"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := e.do(t, http.MethodPost, Path, tc.token, tc.contentType, tc.body)
			if r.status != tc.status || !strings.Contains(r.raw, tc.want) {
				t.Errorf("= %d %s, want %d containing %q", r.status, r.raw, tc.status, tc.want)
			}
			if r.body["code"] != formatpkg.ErrorCode(tc.status) {
				t.Errorf("code = %v, want %q", r.body["code"], formatpkg.ErrorCode(tc.status))
			}
			if tc.status == http.StatusUnauthorized && r.header.Get("WWW-Authenticate") != `Basic realm="stowhouse"` {
				t.Errorf("challenge = %q", r.header.Get("WWW-Authenticate"))
			}
		})
	}

	// A policy refusal names the rule, the reason and the stage.
	r = e.post(t, tokAdmin, `{"from":"staging","to":"prod","package":"evil","version":"1.0.0"}`)
	if r.status != http.StatusUnprocessableEntity || r.body["rule"] != "promote-gate" || r.body["stage"] != "promote" || r.body["code"] != CodeRefused ||
		!strings.HasPrefix(r.body["reason"].(string), "evil sha512:") || !strings.Contains(r.body["error"].(string), "refused by policy rule promote-gate of repository prod") {
		t.Errorf("refused = %d %s", r.status, r.raw)
	}
	// A store failure is a 500 without details.
	e.store.fail = "promote"
	if r := e.post(t, tokAdmin, `{"from":"staging","to":"prod","package":"lib","version":"1.0.0"}`); r.status != http.StatusInternalServerError ||
		strings.Contains(r.raw, "store down") {
		t.Errorf("store failure = %d %s", r.status, r.raw)
	}
}

func TestHTTPRateLimited(t *testing.T) {
	e := newHTTPEnv(t)
	var r reply
	for range 100 {
		if r = e.post(t, "stw_wrong_0123456789abcdefghijklmnopqrstuvwxyz", `{}`); r.status == http.StatusTooManyRequests {
			break
		}
	}
	if r.status != http.StatusTooManyRequests || r.header.Get("Retry-After") == "" {
		t.Errorf("after repeated failures = %d %v", r.status, r.header)
	}
}

func TestHTTPList(t *testing.T) {
	e := newHTTPEnv(t)
	e.publish("staging", "lib", "1.0.0", npmTarball("lib", "1.0.0"))
	e.publish("staging", "@acme/x", "1.0.0", npmTarball("@acme/x", "1.0.0"))
	for _, pkg := range []string{"lib", "@acme/x"} {
		if r := e.post(t, tokAdmin, `{"from":"staging","to":"prod","package":"`+pkg+`","version":"1.0.0"}`); r.status != http.StatusCreated {
			t.Fatalf("promote %s = %d %s", pkg, r.status, r.raw)
		}
	}
	list := func(token, query string) reply { return e.do(t, http.MethodGet, Path+query, token, "", "") }
	r := list(tokReader, "")
	ps, _ := r.body["promotions"].([]any)
	if r.status != http.StatusOK || len(ps) != 2 || ps[0].(map[string]any)["package"] != "@acme/x" || r.body["next_before"] != nil {
		t.Fatalf("list = %d %s", r.status, r.raw)
	}
	r = list(tokReader, "?limit=1")
	if ps, _ := r.body["promotions"].([]any); len(ps) != 1 || r.body["next_before"] == nil {
		t.Errorf("first page = %s", r.raw)
	}
	before := int(r.body["next_before"].(float64))
	if r := list(tokReader, "?before="+strconv.Itoa(before)); len(r.body["promotions"].([]any)) != 1 {
		t.Errorf("second page = %s", r.raw)
	}
	if r := list(tokReader, "?package=lib&repo=prod"); len(r.body["promotions"].([]any)) != 1 {
		t.Errorf("filtered = %s", r.raw)
	}
	// A path-scoped token sees only the promotions of its packages.
	if r := list(tokScoped, ""); len(r.body["promotions"].([]any)) != 1 {
		t.Errorf("scoped = %s", r.raw)
	}
	for _, q := range []string{"?limit=0", "?limit=501", "?limit=x", "?before=0", "?before=-1"} {
		if r := list(tokReader, q); r.status != http.StatusBadRequest {
			t.Errorf("%s = %d %s", q, r.status, r.raw)
		}
	}
	if r := list("", ""); r.status != http.StatusUnauthorized {
		t.Errorf("anonymous = %d", r.status)
	}
	e.store.fail = "list"
	if r := list(tokReader, ""); r.status != http.StatusInternalServerError {
		t.Errorf("store failure = %d", r.status)
	}
}

func TestHTTPCanceledRequest(t *testing.T) {
	// A request whose client went away is not logged as a failure, but
	// still answered 500.
	e := newHTTPEnv(t)
	e.publish("staging", "lib", "1.0.0", npmTarball("lib", "1.0.0"))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, Path,
		strings.NewReader(`{"from":"staging","to":"prod","package":"lib","version":"1.0.0"}`))
	req.Header.Set("Authorization", "Bearer "+tokAdmin)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Errorf("canceled = %d %s", rec.Code, rec.Body)
	}
}

func TestDecodeRequest(t *testing.T) {
	got, err := DecodeRequest([]byte(` {"from":"a","to":"b","package":"@s/p","version":"1","move":true} `))
	if err != nil || got != (Request{From: "a", To: "b", Package: "@s/p", Version: "1", Move: true}) {
		t.Errorf("decode = %+v, %v", got, err)
	}
	for _, bad := range []string{``, `null x`, `[]`, `{"move":"yes"}`, `{"from":1}`, `{} []`, `{"From":"a","from":"b","x":1}`} {
		if _, err := DecodeRequest([]byte(bad)); err == nil {
			t.Errorf("decode %q succeeded", bad)
		}
	}
}

func FuzzDecodeRequest(f *testing.F) {
	for _, s := range []string{`{"from":"a","to":"b","package":"p","version":"1"}`, `{"move":true}`, `{`, `{} {}`, `"x"`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		req, err := DecodeRequest(b)
		if err != nil {
			return
		}
		// What decodes re-encodes and decodes to the same request.
		again, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		back, err := DecodeRequest(again)
		if err != nil || back != req {
			t.Fatalf("round trip of %q: %+v, %v", b, back, err)
		}
	})
}

func TestAuditFailureIsLogged(t *testing.T) {
	e := newEnv(t)
	rec, err := audit.New(audit.Options{Output: failingWriter{}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close(context.Background()) })
	log := &testutil.SyncBuffer{}
	svc := New(Options{Repositories: e.repos, Store: e.store, Blobs: e.blobs, Audit: rec, Logger: slog.New(slog.NewTextHandler(log, nil))})
	e.publish("staging", "lib", "1.0.0", npmTarball("lib", "1.0.0"))
	if _, err := svc.Promote(t.Context(), admin, Request{From: "staging", To: "prod", Package: "lib", Version: "1.0.0"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log.String(), "promote: audit") {
		t.Errorf("log = %s", log.String())
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestHTTPBodyReadError(t *testing.T) {
	e := newHTTPEnv(t)
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, Path, io.NopCloser(failingReader{}))
	req.Header.Set("Authorization", "Bearer "+tokAdmin)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "could not be read") {
		t.Errorf("= %d %s", rec.Code, rec.Body)
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("connection reset") }
