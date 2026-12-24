package group

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/metrics"
)

// fakeMembers resolves members from a map; a name missing from it is not
// served.
type fakeMembers map[string]format.Member

func (f fakeMembers) Member(name string) (format.Member, bool) {
	m, ok := f[name]
	return m, ok
}

// member is a fake member answering every request with status and body,
// recording the paths it was asked.
type member struct {
	mu     sync.Mutex
	status int
	body   string
	hdr    map[string]string
	paths  []string
	// serve, when set, replaces the fixed answer.
	serve func(w http.ResponseWriter, r *http.Request)
}

func (m *member) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	m.paths = append(m.paths, r.Method+" "+r.URL.EscapedPath())
	m.mu.Unlock()
	if m.serve != nil {
		m.serve(w, r)
		return
	}
	for k, v := range m.hdr {
		w.Header().Set(k, v)
	}
	w.WriteHeader(m.status)
	_, _ = io.WriteString(w, m.body)
}

func (m *member) asked() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.paths...)
}

// world is a group "g" of format npm over named fake members.
type world struct {
	t       *testing.T
	members fakeMembers
	fakes   map[string]*member
	reg     *metrics.Registry
	g       *Group
}

// newWorld builds group g with members, each "name:type" (type hosted or
// proxy), every one answering 404 until changed; writable names the
// writable member.
func newWorld(t *testing.T, writable string, members ...string) *world {
	t.Helper()
	w := &world{t: t, members: fakeMembers{}, fakes: map[string]*member{}, reg: metrics.NewRegistry()}
	var names []string
	for _, spec := range members {
		name, typ, _ := strings.Cut(spec, ":")
		names = append(names, name)
		f := &member{status: http.StatusNotFound, body: "nope"}
		w.fakes[name] = f
		w.members[name] = format.Member{Name: name, Type: typ, Format: config.FormatNPM, Handler: f}
	}
	repo := config.Repository{Name: "g", Format: config.FormatNPM, Type: config.TypeGroup,
		Group: &config.Group{Members: names, WritableMember: writable}}
	g, err := New(repo, format.Deps{Members: w.members, Metrics: metrics.New(w.reg)}, format.WriteTextError)
	if err != nil {
		t.Fatal(err)
	}
	w.g = g
	return w
}

func (w *world) set(name string, status int, body string) {
	w.fakes[name].status, w.fakes[name].body = status, body
}

func (w *world) req(method, path string) *http.Request {
	return httptest.NewRequestWithContext(w.t.Context(), method, "/repository/g"+path, nil)
}

func (w *world) metric(member, result string) bool {
	var b bytes.Buffer
	w.reg.WriteTo(&b)
	return strings.Contains(b.String(), `stowhouse_group_member_requests_total{group="g",member="`+member+`",result="`+result+`"}`)
}

func bodies(rs []*Response) []string {
	var out []string
	for _, r := range rs {
		out = append(out, r.Member.Name+"="+string(r.Body))
	}
	return out
}

func TestNew(t *testing.T) {
	repo := config.Repository{Name: "g", Format: config.FormatNPM, Type: config.TypeGroup, Group: &config.Group{Members: []string{"a"}}}
	if _, err := New(repo, format.Deps{}, format.WriteTextError); err == nil {
		t.Error("New accepted Deps without Members")
	}
	repo.Type = config.TypeHosted
	if _, err := New(repo, format.Deps{Members: fakeMembers{}}, format.WriteTextError); err == nil {
		t.Error("New accepted a hosted repository")
	}
	w := newWorld(t, "", "a:hosted")
	if w.g.Name() != "g" || w.g.Mount() != "/repository/g/" || w.g.HasWritable() || w.g.Log() == nil {
		t.Errorf("accessors: %q %q %t", w.g.Name(), w.g.Mount(), w.g.HasWritable())
	}
	r := w.req(http.MethodGet, "/")
	if w.g.URL(r) != "http://example.com/repository/g" || w.g.MemberURL(r, "a") != "http://example.com/repository/a" {
		t.Errorf("URLs: %s %s", w.g.URL(r), w.g.MemberURL(r, "a"))
	}
	hdr := http.Header{}
	w.g.SetMetadataCaching(hdr)
	if hdr.Get("Vary") == "" {
		t.Error("no Vary on merged metadata")
	}
	// Without an authenticator everything is read and the principal is
	// anonymous.
	rec := httptest.NewRecorder()
	if !w.g.AuthorizeRead(rec, r, "x") || !w.g.CanRead(r, "x") || !w.g.Authenticated(rec, r) || w.g.Principal(r) != auth.Anonymous {
		t.Error("no authenticator refused something")
	}
}

func TestResult(t *testing.T) {
	for status, want := range map[int]string{
		200: ResultHit, 204: ResultHit, 304: ResultHit, 404: ResultMiss, 410: ResultMiss,
		403: ResultRefused, 401: ResultRefused, 406: ResultRefused, 500: ResultError, 503: ResultError, 100: ResultError,
	} {
		if got := (&Response{Status: status}).Result(); got != want {
			t.Errorf("%d: %s, want %s", status, got, want)
		}
	}
}

func TestMembersResolution(t *testing.T) {
	w := newWorld(t, "", "a:hosted", "b:proxy", "c:proxy", "d:hosted")
	w.members["b"] = format.Member{Name: "b", Type: config.TypeProxy, Format: config.FormatPyPI, Handler: w.fakes["b"]}
	w.members["c"] = format.Member{Name: "c", Type: config.TypeGroup, Format: config.FormatNPM, Handler: w.fakes["c"]}
	delete(w.members, "d")
	ms := w.g.Members()
	if ms[0].Handler == nil || ms[1].Handler != nil || ms[2].Handler != nil || ms[3].Handler != nil {
		t.Errorf("members: %+v", ms)
	}
	// A member that is not served counts as hosted, and answers 503.
	if !hostedLike(ms[1]) || hostedLike(format.Member{Type: config.TypeProxy}) {
		t.Error("an unknown member is not treated as hosted")
	}
	resp := w.g.Fetch(w.req(http.MethodGet, "/x"), w.g.Buffers(), ms[3], http.MethodGet, "/x", nil)
	if resp.Status != http.StatusServiceUnavailable || !strings.Contains(string(resp.Body), "member d of group g is not available") {
		t.Errorf("missing member: %d %s", resp.Status, resp.Body)
	}
	if !w.metric("d", ResultError) {
		t.Error("missing member not counted as an error")
	}
}

func TestFetchRequest(t *testing.T) {
	w := newWorld(t, "", "a:hosted")
	var got *http.Request
	w.fakes["a"].serve = func(rw http.ResponseWriter, r *http.Request) {
		got = r
		_, _ = io.WriteString(rw, "doc")
	}
	r := w.req(http.MethodGet, "/@s%2fp?write=true")
	r.Header.Set("If-None-Match", `"x"`)
	r.Header.Set("Range", "bytes=0-1")
	r.Header.Set("Accept", "text/html")
	resp := w.g.Fetch(r, w.g.Buffers(), w.g.Members()[0], http.MethodGet, "/@s%2fp", http.Header{"Accept": {"application/json"}})
	if resp.Status != http.StatusOK || string(resp.Body) != "doc" || resp.Result() != ResultHit {
		t.Fatalf("fetch: %d %q", resp.Status, resp.Body)
	}
	switch {
	case got.URL.EscapedPath() != "/repository/a/@s%2fp" || got.URL.Path != "/repository/a/@s/p":
		t.Errorf("member path %q (%q)", got.URL.EscapedPath(), got.URL.Path)
	case got.URL.RawQuery != "write=true":
		t.Errorf("query %q", got.URL.RawQuery)
	case got.Header.Get("If-None-Match") != "" || got.Header.Get("Range") != "":
		t.Error("conditional headers reached the member")
	case got.Header.Get("Accept") != "application/json":
		t.Errorf("Accept %q", got.Header.Get("Accept"))
	case got.Body != http.NoBody:
		t.Error("a read kept its body")
	}
	if !w.metric("a", ResultHit) {
		t.Error("hit not counted")
	}
}

// TestFetchMarksRead checks that a member decides a fetched read as a read
// of the group, path included.
func TestFetchMarksRead(t *testing.T) {
	cfg, err := config.Parse(strings.NewReader(`version: 1
file_definitions_enabled: true
storage:
  blob: {type: fs, fs: {path: /data}}
repositories:
  - {name: a, format: npm, type: hosted}
  - {name: g, format: npm, type: group, group: {members: [a]}}
auth:
  tokens:
    - {name: scoped, sha256: ` + auth.Hash("stw_group_scoped") + `, repositories: [g], scopes: [read], paths: ["@acme/*"]}
`))
	if err != nil {
		t.Fatal(err)
	}
	authn, err := auth.New(auth.Options{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	inner := http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/repository/a/")
		if err := authn.AuthorizeRequest(r, "a", auth.ActionRead, name); err != nil {
			authn.Deny(rw, r, "a", err)
			return
		}
		_, _ = io.WriteString(rw, "ok")
	})
	members := fakeMembers{"a": {Name: "a", Type: config.TypeHosted, Format: config.FormatNPM, Handler: authn.WritableMiddleware("a", inner)}}
	g, err := New(cfg.Repositories[1], format.Deps{Members: members, Auth: authn}, format.WriteJSONError)
	if err != nil {
		t.Fatal(err)
	}
	var codes []int
	h := authn.GroupMiddleware("g", http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		for _, p := range []string{"/@acme/x", "/lodash"} {
			codes = append(codes, g.Fetch(r, g.Buffers(), g.Members()[0], http.MethodGet, p, nil).Status)
		}
		rw.WriteHeader(http.StatusOK)
	}))
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/repository/g/", nil)
	r.Header.Set("Authorization", "Bearer stw_group_scoped")
	h.ServeHTTP(httptest.NewRecorder(), r)
	if len(codes) != 2 || codes[0] != http.StatusOK || codes[1] != http.StatusForbidden {
		t.Errorf("member reads through the group = %v, want [200 403]", codes)
	}
	// The group's own checks.
	rec := httptest.NewRecorder()
	anon := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/repository/g/", nil)
	if g.Authenticated(rec, anon) || rec.Code != http.StatusUnauthorized {
		t.Errorf("anonymous Authenticated: %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	if g.AuthorizeRead(rec, anon, "x") || rec.Code != http.StatusUnauthorized {
		t.Errorf("anonymous AuthorizeRead: %d", rec.Code)
	}
}

func TestFetchLimitsAndAborts(t *testing.T) {
	w := newWorld(t, "", "big:hosted", "abort:hosted", "silent:hosted")
	w.g.maxDocument = 4
	w.set("big", http.StatusOK, "too large")
	w.fakes["abort"].serve = func(rw http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(rw, "x")
		panic(http.ErrAbortHandler)
	}
	w.fakes["silent"].serve = func(http.ResponseWriter, *http.Request) {}
	r := w.req(http.MethodGet, "/x")
	ms := w.g.Members()
	if resp := w.g.Fetch(r, w.g.Buffers(), ms[0], http.MethodGet, "/x", nil); resp.Status != http.StatusBadGateway || !strings.Contains(string(resp.Body), "more than the 4 bytes") {
		t.Errorf("too large: %d %s", resp.Status, resp.Body)
	}
	if resp := w.g.Fetch(r, w.g.Buffers(), ms[1], http.MethodGet, "/x", nil); resp.Status != http.StatusBadGateway || !strings.Contains(string(resp.Body), "failed mid-response") {
		t.Errorf("aborted: %d %s", resp.Status, resp.Body)
	}
	if resp := w.g.Fetch(r, w.g.Buffers(), ms[2], http.MethodGet, "/x", nil); resp.Status != http.StatusOK {
		t.Errorf("a member that writes nothing: %d", resp.Status)
	}
	// Any other panic is a bug and is not swallowed.
	w.fakes["silent"].serve = func(http.ResponseWriter, *http.Request) { panic("bug") }
	defer func() {
		if recover() != "bug" {
			t.Error("a member's bug panic was recovered")
		}
	}()
	w.g.Fetch(r, w.g.Buffers(), ms[2], http.MethodGet, "/x", nil)
}

func TestCollect(t *testing.T) {
	r := func(w *world) *http.Request { return w.req(http.MethodGet, "/p") }
	t.Run("hosted members first, then proxies only without a hosted hit", func(t *testing.T) {
		w := newWorld(t, "", "pub:proxy", "int:hosted", "int2:hosted")
		w.set("int", http.StatusOK, "i")
		w.set("pub", http.StatusOK, "p")
		hits, fail := w.g.Collect(r(w), w.g.Buffers(), "p", http.MethodGet, "/p", nil)
		if got := bodies(hits); fail != nil || strings.Join(got, ",") != "int=i" {
			t.Errorf("hits %v fail %v", got, fail)
		}
		if len(w.fakes["pub"].asked()) != 0 {
			t.Error("a proxy was asked about a name a hosted member has")
		}
		w.set("int", http.StatusNotFound, "")
		hits, _ = w.g.Collect(r(w), w.g.Buffers(), "p", http.MethodGet, "/p", nil)
		if got := bodies(hits); strings.Join(got, ",") != "pub=p" {
			t.Errorf("public name: %v", got)
		}
	})
	t.Run("a hosted refusal is final", func(t *testing.T) {
		w := newWorld(t, "", "int:hosted", "int2:hosted", "pub:proxy")
		w.set("int", http.StatusForbidden, "refused")
		w.set("int2", http.StatusOK, "i2")
		w.set("pub", http.StatusOK, "p")
		hits, fail := w.g.Collect(r(w), w.g.Buffers(), "p", http.MethodGet, "/p", nil)
		if len(hits) != 0 || fail == nil || fail.Status != http.StatusForbidden {
			t.Fatalf("hits %v fail %+v", bodies(hits), fail)
		}
		if len(w.fakes["int2"].asked())+len(w.fakes["pub"].asked()) != 0 {
			t.Error("members after a refusal were asked")
		}
		if !w.metric("int", ResultRefused) {
			t.Error("refusal not counted")
		}
		// After a hit, a refusal ends the walk but the hit stands.
		w.set("int", http.StatusOK, "i")
		w.set("int2", http.StatusForbidden, "refused")
		hits, fail = w.g.Collect(r(w), w.g.Buffers(), "p", http.MethodGet, "/p", nil)
		if fail != nil || strings.Join(bodies(hits), ",") != "int=i" {
			t.Errorf("hit then refusal: %v %+v", bodies(hits), fail)
		}
	})
	t.Run("a proxy refusal is final", func(t *testing.T) {
		w := newWorld(t, "", "int:hosted", "pub:proxy", "pub2:proxy")
		w.set("pub", http.StatusForbidden, "refused")
		w.set("pub2", http.StatusOK, "p2")
		_, fail := w.g.Collect(r(w), w.g.Buffers(), "p", http.MethodGet, "/p", nil)
		if fail == nil || fail.Status != http.StatusForbidden || len(w.fakes["pub2"].asked()) != 0 {
			t.Errorf("fail %+v, pub2 asked %v", fail, w.fakes["pub2"].asked())
		}
	})
	t.Run("a failing hosted member stops the proxies", func(t *testing.T) {
		w := newWorld(t, "", "int:hosted", "int2:hosted", "pub:proxy")
		w.set("int", http.StatusInternalServerError, "boom")
		w.set("pub", http.StatusOK, "p")
		hits, fail := w.g.Collect(r(w), w.g.Buffers(), "p", http.MethodGet, "/p", nil)
		if len(hits) != 0 || fail == nil || fail.Status != http.StatusInternalServerError || len(w.fakes["pub"].asked()) != 0 {
			t.Errorf("hits %v fail %+v pub asked %v", bodies(hits), fail, w.fakes["pub"].asked())
		}
		// A failing hosted member fails the merge even when another has
		// the name: without it the merge could take a version from a
		// later member that the failing one would have answered.
		w.set("int2", http.StatusOK, "i2")
		hits, fail = w.g.Collect(r(w), w.g.Buffers(), "p", http.MethodGet, "/p", nil)
		if len(hits) != 0 || fail == nil || fail.Status != http.StatusInternalServerError || len(w.fakes["int2"].asked()) != 0 {
			t.Errorf("hits %v fail %+v, int2 asked %v", bodies(hits), fail, w.fakes["int2"].asked())
		}
		w.set("int", http.StatusNotFound, "")
		w.set("int2", http.StatusInternalServerError, "boom")
		w.fakes["int"].hdr = map[string]string{}
		w.set("int", http.StatusOK, "i")
		hits, fail = w.g.Collect(r(w), w.g.Buffers(), "p", http.MethodGet, "/p", nil)
		if len(hits) != 0 || fail == nil || fail.Status != http.StatusInternalServerError {
			t.Errorf("a hit then a hosted failure: hits %v fail %+v", bodies(hits), fail)
		}
	})
	t.Run("a failing proxy falls through", func(t *testing.T) {
		w := newWorld(t, "", "int:hosted", "pub:proxy", "pub2:proxy")
		w.set("pub", http.StatusServiceUnavailable, "down")
		w.set("pub2", http.StatusOK, "p2")
		hits, fail := w.g.Collect(r(w), w.g.Buffers(), "p", http.MethodGet, "/p", nil)
		if fail != nil || strings.Join(bodies(hits), ",") != "pub2=p2" {
			t.Errorf("hits %v fail %+v", bodies(hits), fail)
		}
		w.set("pub2", http.StatusBadGateway, "bad")
		hits, fail = w.g.Collect(r(w), w.g.Buffers(), "p", http.MethodGet, "/p", nil)
		if len(hits) != 0 || fail == nil || fail.Status != http.StatusServiceUnavailable {
			t.Errorf("every proxy failing: hits %v fail %+v, want the first failure", bodies(hits), fail)
		}
	})
	t.Run("nobody has it", func(t *testing.T) {
		w := newWorld(t, "", "int:hosted", "pub:proxy")
		hits, fail := w.g.Collect(r(w), w.g.Buffers(), "p", http.MethodGet, "/p", nil)
		if len(hits) != 0 || fail != nil {
			t.Errorf("hits %v fail %+v", bodies(hits), fail)
		}
		if !w.metric("pub", ResultMiss) {
			t.Error("miss not counted")
		}
	})
}

// serve runs Serve for path and returns the recorded answer.
func (w *world) serve(method, path string, probe *Probe) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	w.g.Serve(rec, w.req(method, path), path, probe)
	return rec
}

func TestServe(t *testing.T) {
	probe := &Probe{Sub: "/pkg", Header: http.Header{"Accept": {"application/json"}}}
	t.Run("hosted hit streams", func(t *testing.T) {
		w := newWorld(t, "", "pub:proxy", "int:hosted")
		w.set("int", http.StatusOK, "tarball")
		w.fakes["int"].hdr = map[string]string{"ETag": `"e"`}
		rec := w.serve(http.MethodGet, "/pkg/-/pkg-1.tgz", probe)
		if rec.Code != http.StatusOK || rec.Body.String() != "tarball" || rec.Header().Get("ETag") != `"e"` {
			t.Errorf("%d %q %v", rec.Code, rec.Body.String(), rec.Header())
		}
		if len(w.fakes["pub"].asked()) != 0 {
			t.Error("a proxy was asked after a hosted hit")
		}
	})
	t.Run("an internal name never reaches the proxies", func(t *testing.T) {
		w := newWorld(t, "", "int:hosted", "pub:proxy")
		w.set("pub", http.StatusOK, "public tarball")
		w.fakes["int"].serve = func(rw http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodHead && strings.HasSuffix(r.URL.Path, "/pkg") {
				rw.WriteHeader(http.StatusOK) // the package exists, this version does not
				return
			}
			rw.WriteHeader(http.StatusNotFound)
		}
		rec := w.serve(http.MethodGet, "/pkg/-/pkg-9.tgz", probe)
		if rec.Code != http.StatusNotFound || len(w.fakes["pub"].asked()) != 0 {
			t.Errorf("%d %q; proxy asked %v", rec.Code, rec.Body.String(), w.fakes["pub"].asked())
		}
		// A name the hosted member does not have goes to the proxy.
		w.fakes["int"].serve = nil
		rec = w.serve(http.MethodGet, "/pkg/-/pkg-9.tgz", probe)
		if rec.Code != http.StatusOK || rec.Body.String() != "public tarball" {
			t.Errorf("public: %d %q", rec.Code, rec.Body.String())
		}
		// A probe failure is the answer.
		w.fakes["int"].serve = func(rw http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodHead {
				rw.WriteHeader(http.StatusInternalServerError)
				return
			}
			rw.WriteHeader(http.StatusNotFound)
		}
		if rec = w.serve(http.MethodGet, "/pkg/-/pkg-9.tgz", probe); rec.Code != http.StatusInternalServerError {
			t.Errorf("probe failure: %d", rec.Code)
		}
	})
	t.Run("only the probe is marked a probe", func(t *testing.T) {
		w := newWorld(t, "", "int:hosted", "pub:proxy")
		w.set("pub", http.StatusOK, "public tarball")
		marked := map[string]bool{}
		w.fakes["int"].serve = func(rw http.ResponseWriter, r *http.Request) {
			marked[r.Method] = format.GroupProbe(r, "int")
			rw.WriteHeader(http.StatusNotFound)
		}
		w.fakes["pub"].serve = func(rw http.ResponseWriter, r *http.Request) {
			marked["proxy"] = format.GroupProbe(r, "pub")
			_, _ = rw.Write([]byte("public tarball"))
		}
		if rec := w.serve(http.MethodGet, "/pkg/-/pkg-9.tgz", probe); rec.Code != http.StatusOK {
			t.Fatalf("%d %q", rec.Code, rec.Body.String())
		}
		if len(marked) != 3 || marked[http.MethodGet] || !marked[http.MethodHead] || marked["proxy"] {
			t.Errorf("probe marks = %v, want only the HEAD of the hosted member", marked)
		}
	})
	t.Run("a refusal is final", func(t *testing.T) {
		w := newWorld(t, "", "int:hosted", "pub:proxy", "pub2:proxy")
		w.set("int", http.StatusForbidden, "refused by policy")
		rec := w.serve(http.MethodGet, "/f", nil)
		if rec.Code != http.StatusForbidden || rec.Body.String() != "refused by policy" {
			t.Errorf("hosted refusal: %d %q", rec.Code, rec.Body.String())
		}
		w.set("int", http.StatusNotFound, "")
		w.set("pub", http.StatusForbidden, "too young")
		w.set("pub2", http.StatusOK, "other")
		rec = w.serve(http.MethodGet, "/f", nil)
		if rec.Code != http.StatusForbidden || len(w.fakes["pub2"].asked()) != 0 {
			t.Errorf("proxy refusal: %d; pub2 asked %v", rec.Code, w.fakes["pub2"].asked())
		}
	})
	t.Run("failures", func(t *testing.T) {
		w := newWorld(t, "", "int:hosted", "pub:proxy", "pub2:proxy")
		w.set("int", http.StatusInternalServerError, "store down")
		w.set("pub", http.StatusOK, "public")
		if rec := w.serve(http.MethodGet, "/f", nil); rec.Code != http.StatusInternalServerError || len(w.fakes["pub"].asked()) != 0 {
			t.Errorf("hosted failure: %d, proxy asked %v", rec.Code, w.fakes["pub"].asked())
		}
		w.set("int", http.StatusNotFound, "")
		w.set("pub", http.StatusServiceUnavailable, "down")
		w.set("pub2", http.StatusOK, "second")
		if rec := w.serve(http.MethodGet, "/f", nil); rec.Code != http.StatusOK || rec.Body.String() != "second" {
			t.Errorf("fall through a failing proxy: %d %q", rec.Code, rec.Body.String())
		}
		w.set("pub2", http.StatusNotFound, "")
		if rec := w.serve(http.MethodGet, "/f", nil); rec.Code != http.StatusServiceUnavailable || rec.Body.String() != "down" {
			t.Errorf("only failures: %d %q, want the first", rec.Code, rec.Body.String())
		}
		w.set("pub", http.StatusNotFound, "")
		if rec := w.serve(http.MethodGet, "/f", nil); rec.Code != http.StatusNotFound {
			t.Errorf("all missing: %d", rec.Code)
		}
	})
	t.Run("hosted only", func(t *testing.T) {
		w := newWorld(t, "", "a:hosted", "b:hosted")
		w.set("b", http.StatusOK, "from b")
		if rec := w.serve(http.MethodHead, "/f", nil); rec.Code != http.StatusOK {
			t.Errorf("HEAD: %d", rec.Code)
		}
		w.set("b", http.StatusNotFound, "")
		if rec := w.serve(http.MethodGet, "/f", nil); rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "not found: f") {
			t.Errorf("missing: %d %q", rec.Code, rec.Body.String())
		}
	})
	t.Run("relay of HEAD has no body", func(t *testing.T) {
		w := newWorld(t, "", "a:hosted")
		w.set("a", http.StatusForbidden, "no")
		rec := w.serve(http.MethodHead, "/f", nil)
		if rec.Code != http.StatusForbidden || rec.Body.Len() != 0 || rec.Header().Get("Content-Length") != "2" {
			t.Errorf("%d %q %v", rec.Code, rec.Body.String(), rec.Header())
		}
	})
}

func TestStream(t *testing.T) {
	w := newWorld(t, "", "a:hosted", "b:hosted")
	big := strings.Repeat("e", maxErrorBody+10)
	w.fakes["a"].serve = func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("X-Member", "a")
		_, _ = io.WriteString(rw, "implicit 200") // no WriteHeader
		_ = http.NewResponseController(rw).Flush()
	}
	rec := httptest.NewRecorder()
	if _, served := w.g.Stream(rec, w.req(http.MethodGet, "/f"), w.g.Members()[0], "/f"); !served || rec.Body.String() != "implicit 200" || rec.Header().Get("X-Member") != "a" || !rec.Flushed {
		t.Errorf("implicit 200: %t %q %v", served, rec.Body.String(), rec.Header())
	}
	w.set("b", http.StatusInternalServerError, big)
	rec = httptest.NewRecorder()
	resp, served := w.g.Stream(rec, w.req(http.MethodGet, "/f"), w.g.Members()[1], "/f")
	if served || len(resp.Body) != maxErrorBody || rec.Body.Len() != 0 || len(rec.Header()) != 0 {
		t.Errorf("held-back failure: %t body %d; client got %d bytes %v", served, len(resp.Body), rec.Body.Len(), rec.Header())
	}
	// A redirect to the blob store is an answer, any other is not.
	for status, want := range map[int]bool{http.StatusTemporaryRedirect: true, http.StatusFound: false} {
		w.set("b", status, "")
		rec = httptest.NewRecorder()
		if _, served := w.g.Stream(rec, w.req(http.MethodGet, "/f"), w.g.Members()[1], "/f"); served != want || (rec.Code == status) != want {
			t.Errorf("%d: served %t, client got %d", status, served, rec.Code)
		}
	}
	// An abort before anything is sent is a failure; after, it cuts the
	// client's response.
	w.fakes["b"].serve = func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }
	resp, _ = w.g.Stream(httptest.NewRecorder(), w.req(http.MethodGet, "/f"), w.g.Members()[1], "/f")
	if resp.Status != http.StatusBadGateway {
		t.Errorf("abort before the status: %d", resp.Status)
	}
	w.fakes["b"].serve = func(rw http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(rw, "part")
		panic(http.ErrAbortHandler)
	}
	defer func() {
		if p := recover(); p != http.ErrAbortHandler { //nolint:errorlint // Sentinel panic value.
			t.Errorf("abort after streaming: recovered %v", p)
		}
	}()
	w.g.Stream(httptest.NewRecorder(), w.req(http.MethodGet, "/f"), w.g.Members()[1], "/f")
}

// failingWriter fails every write.
type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

// TestSave: a 200 goes to the caller's writer, with the member's internal
// headers kept for the caller, and anything else is a Response with its
// body.
func TestSave(t *testing.T) {
	w := newWorld(t, "", "a:hosted")
	a := w.g.Members()[0]
	w.fakes["a"].serve = func(rw http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == "x" {
			rw.WriteHeader(http.StatusNotModified)
			return
		}
		if r.Header.Get("Range") != "" || r.Method != http.MethodGet {
			t.Errorf("%s with Range %q", r.Method, r.Header.Get("Range"))
		}
		format.SetList(rw.Header(), format.HeaderRefusedPackages, []string{"p"})
		_, _ = io.WriteString(rw, "one ")
		_, _ = io.WriteString(rw, "two")
	}
	req := w.req(http.MethodHead, "/f")
	req.Header.Set("Range", "bytes=0-1")
	var out strings.Builder
	resp := w.g.Save(req, &out, a, "/f", nil)
	if resp.Status != http.StatusOK || out.String() != "one two" || len(resp.Body) != 0 || resp.Header.Get(format.HeaderRefusedPackages) != "p" {
		t.Errorf("%d %q %q %v", resp.Status, out.String(), resp.Body, resp.Header)
	}
	if resp := w.g.Save(req, &out, a, "/f", http.Header{"If-None-Match": {"x"}}); resp.Status != http.StatusNotModified {
		t.Errorf("conditional: %d", resp.Status)
	}
	if resp := w.g.Save(req, failingWriter{}, a, "/f", nil); resp.Status != http.StatusInternalServerError {
		t.Errorf("a failing file: %d", resp.Status)
	}
	w.fakes["a"].serve = nil
	w.set("a", http.StatusForbidden, "no")
	out.Reset()
	if resp := w.g.Save(req, &out, a, "/f", nil); resp.Status != http.StatusForbidden || string(resp.Body) != "no" || out.Len() != 0 {
		t.Errorf("refusal: %d %q, saved %q", resp.Status, resp.Body, out.String())
	}
	w.fakes["a"].serve = func(rw http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(rw, "part")
		panic(http.ErrAbortHandler)
	}
	if resp := w.g.Save(req, &out, a, "/f", nil); resp.Status != http.StatusBadGateway {
		t.Errorf("abort: %d", resp.Status)
	}
	delete(w.members, "a")
	if resp := w.g.Save(req, &out, w.g.Members()[0], "/f", nil); resp.Status != http.StatusServiceUnavailable {
		t.Errorf("a member not served: %d", resp.Status)
	}
}

func TestStreamMissingMember(t *testing.T) {
	w := newWorld(t, "", "a:hosted")
	delete(w.members, "a")
	resp, served := w.g.Stream(httptest.NewRecorder(), w.req(http.MethodGet, "/f"), w.g.Members()[0], "/f")
	if served || resp.Status != http.StatusServiceUnavailable {
		t.Errorf("%t %d", served, resp.Status)
	}
}

func TestForward(t *testing.T) {
	t.Run("no writable member", func(t *testing.T) {
		w := newWorld(t, "", "a:hosted")
		rec := httptest.NewRecorder()
		w.g.Forward(rec, w.req(http.MethodPut, "/f"), "/f")
		if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET, HEAD" || !strings.Contains(rec.Body.String(), "no writable_member") {
			t.Errorf("%d %v %q", rec.Code, rec.Header(), rec.Body.String())
		}
	})
	t.Run("writable member", func(t *testing.T) {
		w := newWorld(t, "a", "a:hosted", "pub:proxy")
		var body string
		w.fakes["a"].serve = func(rw http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			body = string(b)
			rw.Header().Set("Location", "/repository/a/dir/f")
			rw.WriteHeader(http.StatusCreated)
			rw.WriteHeader(http.StatusOK) // superfluous, ignored
			_, _ = io.WriteString(rw, "stored")
		}
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPut, "/repository/g/dir/f", strings.NewReader("content"))
		rec := httptest.NewRecorder()
		w.g.Forward(rec, req, "/dir/f")
		if rec.Code != http.StatusCreated || rec.Body.String() != "stored" || body != "content" {
			t.Errorf("%d %q body %q", rec.Code, rec.Body.String(), body)
		}
		if got := rec.Header().Get("Location"); got != "/repository/g/dir/f" {
			t.Errorf("Location %q", got)
		}
		if got := w.fakes["a"].asked(); len(got) != 1 || got[0] != "PUT /repository/a/dir/f" {
			t.Errorf("asked %v", got)
		}
		if !w.metric("a", ResultHit) {
			t.Error("forwarded write not counted")
		}
		// A member writing a body without a status answers 200.
		w.fakes["a"].serve = func(rw http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(rw, "x") }
		rec = httptest.NewRecorder()
		w.g.Forward(rec, w.req(http.MethodDelete, "/f"), "/f")
		if rec.Code != http.StatusOK {
			t.Errorf("implicit status: %d", rec.Code)
		}
		w.fakes["a"].serve = func(http.ResponseWriter, *http.Request) {}
		rec = httptest.NewRecorder()
		w.g.Forward(rec, w.req(http.MethodDelete, "/f"), "/f")
		if rec.Code != http.StatusOK {
			t.Errorf("silent member: %d", rec.Code)
		}
		var fw http.ResponseWriter = &forwardWriter{ResponseWriter: rec}
		if fw.(interface{ Unwrap() http.ResponseWriter }).Unwrap() != rec {
			t.Error("forwardWriter does not unwrap")
		}
	})
	t.Run("writable member not served", func(t *testing.T) {
		w := newWorld(t, "a", "a:hosted")
		w.members["a"] = format.Member{Name: "a", Type: config.TypeProxy, Format: config.FormatNPM, Handler: w.fakes["a"]}
		rec := httptest.NewRecorder()
		w.g.Forward(rec, w.req(http.MethodPut, "/f"), "/f")
		if rec.Code != http.StatusServiceUnavailable || len(w.fakes["a"].asked()) != 0 {
			t.Errorf("%d; asked %v", rec.Code, w.fakes["a"].asked())
		}
	})
}

// claimedMiss makes fake member name answer 404 for a claimed name.
func (w *world) claimedMiss(name string) {
	w.set(name, http.StatusNotFound, "not found")
	w.fakes[name].hdr = map[string]string{format.HeaderHostedClaim: "1"}
}

func TestCollectClaimedAndExclusive(t *testing.T) {
	t.Run("a claimed name never reaches the proxies", func(t *testing.T) {
		w := newWorld(t, "", "int:hosted", "pub:proxy")
		w.claimedMiss("int")
		w.set("pub", http.StatusOK, "public")
		hits, fail := w.g.Collect(w.req(http.MethodGet, "/p"), w.g.Buffers(), "p", http.MethodGet, "/p", nil)
		if len(hits) != 0 || fail != nil || len(w.fakes["pub"].asked()) != 0 {
			t.Errorf("hits %v fail %+v pub asked %v", bodies(hits), fail, w.fakes["pub"].asked())
		}
	})
	t.Run("a proxy's claim header means nothing", func(t *testing.T) {
		w := newWorld(t, "", "int:hosted", "pub:proxy", "pub2:proxy")
		w.claimedMiss("pub")
		w.set("pub2", http.StatusOK, "public")
		hits, _ := w.g.Collect(w.req(http.MethodGet, "/p"), w.g.Buffers(), "p", http.MethodGet, "/p", nil)
		if strings.Join(bodies(hits), ",") != "pub2=public" {
			t.Errorf("hits %v", bodies(hits))
		}
	})
	t.Run("exclusive names never reach the proxies", func(t *testing.T) {
		w := newWorld(t, "", "int:hosted", "pub:proxy")
		w.g.exclusive = []string{"@acme/*", "acme-*"}
		w.set("pub", http.StatusOK, "public")
		for _, name := range []string{"@acme/tool", "acme-lib"} {
			hits, fail := w.g.Collect(w.req(http.MethodGet, "/p"), w.g.Buffers(), name, http.MethodGet, "/p", nil)
			if len(hits) != 0 || fail != nil {
				t.Errorf("%s: hits %v fail %+v", name, bodies(hits), fail)
			}
		}
		if len(w.fakes["pub"].asked()) != 0 {
			t.Errorf("proxy asked %v", w.fakes["pub"].asked())
		}
		w.set("int", http.StatusOK, "internal")
		hits, _ := w.g.Collect(w.req(http.MethodGet, "/p"), w.g.Buffers(), "@acme/tool", http.MethodGet, "/p", nil)
		if strings.Join(bodies(hits), ",") != "int=internal" {
			t.Errorf("hosted exclusive name: %v", bodies(hits))
		}
		w.set("int", http.StatusNotFound, "")
		for _, name := range []string{"@other/tool", "acmelib", ""} {
			if w.g.Exclusive(name) {
				t.Errorf("%q is exclusive", name)
			}
		}
		hits, _ = w.g.Collect(w.req(http.MethodGet, "/p"), w.g.Buffers(), "@other/tool", http.MethodGet, "/p", nil)
		if strings.Join(bodies(hits), ",") != "pub=public" {
			t.Errorf("a name no pattern matches: %v", bodies(hits))
		}
	})
}

// TestCollectOpen: a hosted hit that open reports does not keep the
// proxies from being asked, and stands whatever they answer; any other
// hosted hit, a claim or an exclusive name still does.
func TestCollectOpen(t *testing.T) {
	open := func(resp *Response) bool { return resp.Header.Get("X-Open") == "1" }
	collect := func(w *world, name string) ([]*Response, *Response) {
		return w.g.CollectOpen(w.req(http.MethodGet, "/p"), w.g.Buffers(), name, http.MethodGet, "/p", nil, open)
	}
	newOpen := func(t *testing.T) *world {
		w := newWorld(t, "", "int:hosted", "int2:hosted", "pub:proxy", "pub2:proxy")
		w.set("int", http.StatusOK, "plugins")
		w.fakes["int"].hdr = map[string]string{"X-Open": "1"}
		w.set("pub", http.StatusOK, "public")
		return w
	}
	t.Run("an open hit is merged with the proxies'", func(t *testing.T) {
		w := newOpen(t)
		hits, fail := collect(w, "p")
		if strings.Join(bodies(hits), ",") != "int=plugins,pub=public" || fail != nil {
			t.Errorf("hits %v fail %+v", bodies(hits), fail)
		}
	})
	t.Run("a proxy's refusal or failure does not take it away", func(t *testing.T) {
		for _, status := range []int{http.StatusForbidden, http.StatusBadGateway, http.StatusNotFound} {
			w := newOpen(t)
			w.set("pub", status, "no")
			hits, fail := collect(w, "p")
			if strings.Join(bodies(hits), ",") != "int=plugins" || fail != nil {
				t.Errorf("proxy answering %d: hits %v fail %+v", status, bodies(hits), fail)
			}
		}
	})
	t.Run("another hosted member's hit closes the proxies", func(t *testing.T) {
		w := newOpen(t)
		w.set("int2", http.StatusOK, "internal")
		hits, _ := collect(w, "p")
		if strings.Join(bodies(hits), ",") != "int=plugins,int2=internal" || len(w.fakes["pub"].asked()) != 0 {
			t.Errorf("hits %v, pub asked %v", bodies(hits), w.fakes["pub"].asked())
		}
	})
	t.Run("a claim or an exclusive name closes the proxies", func(t *testing.T) {
		w := newOpen(t)
		w.claimedMiss("int2")
		hits, _ := collect(w, "p")
		if strings.Join(bodies(hits), ",") != "int=plugins" || len(w.fakes["pub"].asked()) != 0 {
			t.Errorf("claimed: hits %v, pub asked %v", bodies(hits), w.fakes["pub"].asked())
		}
		w = newOpen(t)
		w.g.exclusive = []string{"acme-*"}
		hits, _ = collect(w, "acme-lib")
		if strings.Join(bodies(hits), ",") != "int=plugins" || len(w.fakes["pub"].asked()) != 0 {
			t.Errorf("exclusive: hits %v, pub asked %v", bodies(hits), w.fakes["pub"].asked())
		}
	})
	t.Run("a hosted failure is still the answer", func(t *testing.T) {
		w := newOpen(t)
		w.set("int2", http.StatusInternalServerError, "down")
		hits, fail := collect(w, "p")
		if len(hits) != 0 || fail == nil || fail.Status != http.StatusInternalServerError {
			t.Errorf("hits %v fail %+v", bodies(hits), fail)
		}
	})
	t.Run("without open it is Collect", func(t *testing.T) {
		w := newOpen(t)
		hits, _ := w.g.Collect(w.req(http.MethodGet, "/p"), w.g.Buffers(), "p", http.MethodGet, "/p", nil)
		if strings.Join(bodies(hits), ",") != "int=plugins" || len(w.fakes["pub"].asked()) != 0 {
			t.Errorf("hits %v, pub asked %v", bodies(hits), w.fakes["pub"].asked())
		}
	})
}

func TestServeClaimedExclusiveAndHostedFailure(t *testing.T) {
	probe := &Probe{Name: "pkg", Sub: "/pkg", Header: http.Header{"Accept": {"application/json"}}}
	t.Run("claimed name", func(t *testing.T) {
		w := newWorld(t, "", "int:hosted", "pub:proxy")
		w.claimedMiss("int")
		w.set("pub", http.StatusOK, "public tarball")
		rec := w.serve(http.MethodGet, "/pkg/-/pkg-9.9.9.tgz", probe)
		if rec.Code != http.StatusNotFound || len(w.fakes["pub"].asked()) != 0 || rec.Header().Get(format.HeaderHostedClaim) != "" {
			t.Errorf("%d %q %v; proxy asked %v", rec.Code, rec.Body.String(), rec.Header(), w.fakes["pub"].asked())
		}
	})
	t.Run("exclusive name", func(t *testing.T) {
		w := newWorld(t, "", "int:hosted", "pub:proxy")
		w.g.exclusive = []string{"p*"}
		w.set("pub", http.StatusOK, "public tarball")
		rec := w.serve(http.MethodGet, "/pkg/-/pkg-1.tgz", probe)
		if rec.Code != http.StatusNotFound || len(w.fakes["pub"].asked()) != 0 {
			t.Errorf("%d; proxy asked %v", rec.Code, w.fakes["pub"].asked())
		}
		if got := w.fakes["int"].asked(); len(got) != 1 {
			t.Errorf("hosted member asked %v, want the artifact only (no probe)", got)
		}
	})
	t.Run("a hosted failure stops later hosted members", func(t *testing.T) {
		w := newWorld(t, "", "int:hosted", "int2:hosted", "pub:proxy")
		w.set("int", http.StatusInternalServerError, "store down")
		w.set("int2", http.StatusOK, "int2 tarball")
		rec := w.serve(http.MethodGet, "/pkg/-/pkg-1.tgz", probe)
		if rec.Code != http.StatusInternalServerError || rec.Header().Get("Cache-Control") != "no-store" || len(w.fakes["int2"].asked()) != 0 {
			t.Errorf("%d %v; int2 asked %v", rec.Code, rec.Header(), w.fakes["int2"].asked())
		}
	})
	t.Run("budget exhausted by the probe", func(t *testing.T) {
		w := newWorld(t, "", "int:hosted", "pub:proxy")
		w.g.maxDocument = 1
		w.fakes["int"].serve = func(rw http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodHead {
				_, _ = io.WriteString(rw, "a body larger than the budget")
				return
			}
			rw.WriteHeader(http.StatusNotFound)
		}
		if rec := w.serve(http.MethodGet, "/pkg/-/pkg-1.tgz", probe); rec.Code != http.StatusBadGateway {
			t.Errorf("%d %q", rec.Code, rec.Body.String())
		}
	})
}

func TestBuffers(t *testing.T) {
	t.Run("per request across members", func(t *testing.T) {
		w := newWorld(t, "", "a:hosted", "b:hosted", "pub:proxy")
		w.g.maxDocument = 5
		w.set("a", http.StatusOK, "abc")
		w.set("b", http.StatusOK, "def")
		hits, fail := w.g.Collect(w.req(http.MethodGet, "/p"), w.g.Buffers(), "p", http.MethodGet, "/p", nil)
		if len(hits) != 0 || fail == nil || fail.Status != http.StatusBadGateway || !strings.Contains(string(fail.Body), "more than the 5 bytes") {
			t.Fatalf("hits %v fail %+v", bodies(hits), fail)
		}
		// From the proxies too, and no later proxy is asked.
		w = newWorld(t, "", "a:hosted", "pub:proxy", "pub2:proxy")
		w.g.maxDocument = 2
		w.set("pub", http.StatusOK, "abc")
		w.set("pub2", http.StatusOK, "d")
		_, fail = w.g.Collect(w.req(http.MethodGet, "/p"), w.g.Buffers(), "p", http.MethodGet, "/p", nil)
		if fail == nil || fail.Status != http.StatusBadGateway || len(w.fakes["pub2"].asked()) != 0 {
			t.Errorf("proxy over the budget: %+v; pub2 asked %v", fail, w.fakes["pub2"].asked())
		}
	})
	t.Run("server-wide", func(t *testing.T) {
		w := newWorld(t, "", "a:hosted", "b:hosted")
		w.g.memory = format.NewMemoryBudget(4 << 20)
		w.g.wait = 10 * time.Millisecond
		big := strings.Repeat("x", 3<<20)
		w.set("a", http.StatusOK, big)
		w.set("b", http.StatusOK, "small")
		buf := w.g.Buffers()
		hits, fail := w.g.Collect(w.req(http.MethodGet, "/p"), buf, "p", http.MethodGet, "/p", nil)
		if fail != nil || len(hits) != 2 {
			t.Fatalf("within the budget: %d hits, fail %+v", len(hits), fail)
		}
		if used := w.g.memory.Used(); used < 3<<20 || used > 4<<20 {
			t.Errorf("reserved %d", used)
		}
		// A second request does not fit while the first holds its bytes.
		_, fail = w.g.Collect(w.req(http.MethodGet, "/p"), w.g.Buffers(), "p", http.MethodGet, "/p", nil)
		if fail == nil || fail.Status != http.StatusServiceUnavailable || fail.Header.Get("Retry-After") != retryAfter {
			t.Fatalf("over the server's budget: %+v", fail)
		}
		rec := httptest.NewRecorder()
		w.g.Relay(rec, w.req(http.MethodGet, "/p"), fail)
		if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != retryAfter || rec.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("relayed: %d %v", rec.Code, rec.Header())
		}
		buf.Release()
		buf.Release() // idempotent
		if used := w.g.memory.Used(); used != 0 {
			t.Errorf("after release: %d reserved", used)
		}
		// A request waiting for room gets it when another releases.
		hold := w.g.Buffers()
		if err := hold.grow(t.Context(), 4<<20); err != nil {
			t.Fatal(err)
		}
		w.g.wait = 5 * time.Second
		done := make(chan *Response, 1)
		go func() {
			b := w.g.Buffers()
			defer b.Release()
			_, fail := w.g.Collect(w.req(http.MethodGet, "/p"), b, "p", http.MethodGet, "/p", nil)
			done <- fail
		}()
		time.Sleep(20 * time.Millisecond)
		hold.Release()
		if fail := <-done; fail != nil {
			t.Errorf("waiter: %+v", fail)
		}
	})
}

func TestInternalHeadersStripped(t *testing.T) {
	w := newWorld(t, "a", "a:hosted")
	w.set("a", http.StatusOK, "ok")
	w.fakes["a"].hdr = map[string]string{format.HeaderHostedClaim: "1", format.HeaderRefusedVersions: "1.0.0", format.HeaderRefusedFiles: "f",
		format.HeaderMavenPluginGroup: "1", "X-Keep": "1"}
	check := func(what string, hdr http.Header) {
		t.Helper()
		for _, k := range []string{format.HeaderHostedClaim, format.HeaderRefusedVersions, format.HeaderRefusedFiles, format.HeaderMavenPluginGroup} {
			if hdr.Get(k) != "" {
				t.Errorf("%s: %s reached the client", what, k)
			}
		}
		if hdr.Get("X-Keep") != "1" {
			t.Errorf("%s: other headers lost: %v", what, hdr)
		}
	}
	check("stream", w.serve(http.MethodGet, "/f", nil).Header())
	rec := httptest.NewRecorder()
	w.g.Forward(rec, w.req(http.MethodGet, "/f"), "/f")
	check("forward", rec.Header())
	w.set("a", http.StatusForbidden, "refused")
	check("relay", w.serve(http.MethodGet, "/f", nil).Header())
}

func TestSilentAndInformational(t *testing.T) {
	w := newWorld(t, "", "a:hosted", "b:hosted", "pub:proxy")
	// A member that returns without writing anything answers 200, in
	// Stream and through Serve alike.
	w.fakes["a"].serve = func(http.ResponseWriter, *http.Request) {}
	w.set("b", http.StatusOK, "b")
	rec := httptest.NewRecorder()
	if resp, served := w.g.Stream(rec, w.req(http.MethodGet, "/f"), w.g.Members()[0], "/f"); !served || resp != nil || rec.Code != http.StatusOK {
		t.Errorf("Stream: served %t, %+v, client %d", served, resp, rec.Code)
	}
	if rec := w.serve(http.MethodGet, "/f", nil); rec.Code != http.StatusOK || rec.Body.Len() != 0 || len(w.fakes["b"].asked()) != 0 {
		t.Errorf("Serve: %d %q; b asked %v", rec.Code, rec.Body.String(), w.fakes["b"].asked())
	}
	// 1xx answers are not final: what follows is the answer.
	w.fakes["a"].serve = func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusEarlyHints)
		rw.WriteHeader(http.StatusNotFound)
	}
	if rec := w.serve(http.MethodGet, "/f", nil); rec.Code != http.StatusOK || rec.Body.String() != "b" {
		t.Errorf("103 then 404: %d %q, want b's file", rec.Code, rec.Body.String())
	}
	w.fakes["a"].serve = func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusContinue)
		_, _ = io.WriteString(rw, "doc")
	}
	resp := w.g.Fetch(w.req(http.MethodGet, "/f"), w.g.Buffers(), w.g.Members()[0], http.MethodGet, "/f", nil)
	if resp.Status != http.StatusOK || string(resp.Body) != "doc" {
		t.Errorf("recorder 100 then body: %d %q", resp.Status, resp.Body)
	}
	// A declared length is honoured.
	w.fakes["a"].serve = func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Length", "3")
		_, _ = io.WriteString(rw, "doc")
	}
	if resp := w.g.Fetch(w.req(http.MethodGet, "/f"), w.g.Buffers(), w.g.Members()[0], http.MethodGet, "/f", nil); string(resp.Body) != "doc" {
		t.Errorf("declared length: %q", resp.Body)
	}
}

// TestWithMount checks that a group built WithMount serves under that
// mount, asks its members under theirs, and moves the writable member's
// Location from its mount to the group's (the oci mount, /v2/<name>/).
func TestWithMount(t *testing.T) {
	ociMount := func(name string) string { return "/v2/" + name + "/" }
	hosted := &member{serve: func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "/v2/h/app/blobs/uploads/abc")
		w.WriteHeader(http.StatusAccepted)
	}}
	members := fakeMembers{"h": {Name: "h", Type: config.TypeHosted, Format: config.FormatOCI, Handler: hosted}}
	repo := config.Repository{Name: "g", Format: config.FormatOCI, Type: config.TypeGroup,
		Group: &config.Group{Members: []string{"h"}, WritableMember: "h"}}
	g, err := New(repo, format.Deps{Members: members}, format.WriteTextError, WithMount(ociMount))
	if err != nil {
		t.Fatal(err)
	}
	if g.Mount() != "/v2/g/" {
		t.Errorf("Mount = %q", g.Mount())
	}
	rec := httptest.NewRecorder()
	g.Forward(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v2/g/app/blobs/uploads/", nil), "/app/blobs/uploads/")
	if rec.Code != http.StatusAccepted || rec.Header().Get("Location") != "/v2/g/app/blobs/uploads/abc" {
		t.Errorf("forward = %d, Location %q", rec.Code, rec.Header().Get("Location"))
	}
	buf := g.Buffers()
	defer buf.Release()
	g.Fetch(httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v2/g/app/tags/list", nil), buf, g.Members()[0], http.MethodGet, "/app/tags/list", nil)
	if got := hosted.asked(); len(got) != 2 || got[0] != "POST /v2/h/app/blobs/uploads/" || got[1] != "GET /v2/h/app/tags/list" {
		t.Errorf("member asked %q", got)
	}
}

// TestForwardWriteNotReadAuthorized checks that ForwardWrite hands even a
// GET to the writable member unmarked, so the member authorizes it against
// itself, while Forward marks a GET as a read of the group.
func TestForwardWriteNotReadAuthorized(t *testing.T) {
	w := newWorld(t, "h", "h:hosted")
	var marked []bool
	w.fakes["h"].serve = func(rw http.ResponseWriter, r *http.Request) {
		_, ok := auth.ReadAuthorizedBy(r.Context(), "h")
		marked = append(marked, ok)
		rw.WriteHeader(http.StatusNoContent)
	}
	w.g.ForwardWrite(httptest.NewRecorder(), w.req(http.MethodGet, "/x"), "/x")
	w.g.Forward(httptest.NewRecorder(), w.req(http.MethodGet, "/x"), "/x")
	if len(marked) != 2 || marked[0] || !marked[1] {
		t.Errorf("read-authorized: ForwardWrite, Forward = %v, want [false true]", marked)
	}
}

// TestMemberRequestQuery checks that a sub with a query replaces the
// client's, "?" alone clears it, and a sub without one keeps it.
func TestMemberRequestQuery(t *testing.T) {
	w := newWorld(t, "", "a:hosted")
	var queries []string
	w.fakes["a"].serve = func(rw http.ResponseWriter, r *http.Request) {
		queries = append(queries, r.URL.Path+"?"+r.URL.RawQuery)
		rw.WriteHeader(http.StatusOK)
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/repository/g/x?n=5&last=b", nil)
	buf := w.g.Buffers()
	defer buf.Release()
	m := w.g.Members()[0]
	w.g.Fetch(r, buf, m, http.MethodGet, "/x", nil)
	w.g.Fetch(r, buf, m, http.MethodGet, "/x?n=0", nil)
	w.g.Fetch(r, buf, m, http.MethodGet, "/x?", nil)
	want := []string{"/repository/a/x?n=5&last=b", "/repository/a/x?n=0", "/repository/a/x?"}
	if strings.Join(queries, " ") != strings.Join(want, " ") {
		t.Errorf("member queries = %q, want %q", queries, want)
	}
}

// TestRecorderReservesBeforeAllocating checks that a member's declared
// Content-Length is reserved from the server's merge memory before the body
// buffer is allocated, and that a HEAD answer allocates nothing.
func TestRecorderReservesBeforeAllocating(t *testing.T) {
	newRec := func(t *testing.T, method string) (*recorder, *Group) {
		w := newWorld(t, "", "a:hosted")
		w.g.memory = format.NewMemoryBudget(1 << 20)
		w.g.wait = 10 * time.Millisecond
		w.g.maxDocument = 1 << 30
		return &recorder{hdr: http.Header{}, ctx: t.Context(), buf: w.g.Buffers(), head: method == http.MethodHead}, w.g
	}
	t.Run("over the budget", func(t *testing.T) {
		rec, g := newRec(t, http.MethodGet)
		rec.hdr.Set("Content-Length", strconv.Itoa(64<<20))
		rec.WriteHeader(http.StatusOK)
		if c := rec.body.Cap(); c != 0 {
			t.Errorf("allocated %d bytes beyond the 1 MiB budget", c)
		}
		rec.buf.Release()
		if used := g.memory.Used(); used != 0 {
			t.Errorf("after release: %d reserved", used)
		}
	})
	t.Run("within the budget", func(t *testing.T) {
		rec, g := newRec(t, http.MethodGet)
		rec.hdr.Set("Content-Length", strconv.Itoa(512<<10))
		rec.WriteHeader(http.StatusOK)
		if c := rec.body.Cap(); c < 512<<10 {
			t.Errorf("not allocated in one step: cap %d", c)
		}
		if used := g.memory.Used(); used < 512<<10 {
			t.Errorf("allocated without a reservation: %d reserved", used)
		}
		rec.buf.Release()
	})
	t.Run("HEAD", func(t *testing.T) {
		rec, g := newRec(t, http.MethodHead)
		rec.hdr.Set("Content-Length", strconv.Itoa(512<<10))
		rec.WriteHeader(http.StatusOK)
		if c := rec.body.Cap(); c != 0 || g.memory.Used() != 0 {
			t.Errorf("HEAD allocated %d bytes, reserved %d", c, g.memory.Used())
		}
	})
}
