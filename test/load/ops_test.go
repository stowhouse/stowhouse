package load

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

const testToken = "stw_test"

// fakeNPM is a hosted npm repository at /repository/npm: PUT publishes a
// version once (409 after), GET serves stored tarballs.
type fakeNPM struct {
	mu       sync.Mutex
	tarballs map[string][]byte // by path
	fail     int               // answer the next fail publishes with 500
}

func (f *fakeNPM) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+testToken {
		http.Error(w, "no", http.StatusUnauthorized)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	switch r.Method {
	case http.MethodGet:
		b, ok := f.tarballs[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b)
	case http.MethodPut:
		if f.fail > 0 {
			f.fail--
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		var doc struct {
			Name        string `json:"name"`
			Versions    map[string]json.RawMessage
			Attachments map[string]struct{ Data string } `json:"_attachments"`
		}
		if err := json.NewDecoder(r.Body).Decode(&doc); err != nil || len(doc.Versions) != 1 || r.Header.Get("Content-Type") != "application/json" {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		for ver := range doc.Versions {
			p := NPMTarballPath("/repository/npm", doc.Name, ver)
			if _, dup := f.tarballs[p]; dup {
				code := http.StatusConflict
				if doc.Name == "npm-style" {
					// npm's own answer to a republish.
					code = http.StatusForbidden
				}
				http.Error(w, "You cannot publish over the previously published versions: "+ver, code)
				return
			}
			for _, a := range doc.Attachments {
				b, _ := base64.StdEncoding.DecodeString(a.Data)
				f.tarballs[p] = b
			}
		}
		w.WriteHeader(http.StatusCreated)
	}
}

func newFakeNPM(t *testing.T) (*fakeNPM, Target) {
	f := &fakeNPM{tarballs: map[string][]byte{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, Target{URL: srv.URL, Token: testToken}
}

func TestFetch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/echo":
			b, _ := io.ReadAll(r.Body)
			w.Header().Set("X-Auth", r.Header.Get("Authorization"))
			w.Header().Set("X-Extra", r.Header.Get("X-Extra"))
			_, _ = w.Write(b)
		case "/balancer":
			w.Header().Set(BalancerErrorHeader, "1")
			w.WriteHeader(http.StatusBadGateway)
		case "/short":
			w.Header().Set("Content-Length", "100")
			_, _ = w.Write([]byte("abc"))
		default:
			http.Error(w, strings.Repeat("x", 300), http.StatusTeapot)
		}
	}))
	defer srv.Close()
	tg := Target{URL: srv.URL, Token: "tok"}
	ctx, c := t.Context(), srv.Client()

	r, err := tg.Fetch(ctx, c, http.MethodPost, "/echo", []byte("hi"), nil, "X-Extra", "1")
	if err != nil || string(r.Body) != "hi" || r.Header.Get("X-Auth") != "Bearer tok" || r.Header.Get("X-Extra") != "1" {
		t.Fatalf("echo = %+v, %v", r, err)
	}
	if _, err := (Target{URL: srv.URL}).Fetch(ctx, c, http.MethodGet, "/echo", nil, nil); err != nil {
		t.Fatalf("no token: %v", err)
	}
	r, err = tg.Fetch(ctx, c, http.MethodGet, "/other", nil, nil)
	var se *StatusError
	if !asStatus(err, &se) || se.Code != http.StatusTeapot || se.Balancer || r.Code != http.StatusTeapot || len(se.Body) != 203 {
		t.Fatalf("teapot = %v (%+v)", err, se)
	}
	if _, err := tg.Fetch(ctx, c, http.MethodGet, "/other", nil, []int{http.StatusTeapot}); err != nil {
		t.Fatalf("wanted teapot: %v", err)
	}
	if _, err = tg.Fetch(ctx, c, http.MethodGet, "/balancer", nil, nil); !asStatus(err, &se) || !se.Balancer || Classify(err) != Ambiguous {
		t.Fatalf("balancer 502 = %v", err)
	}
	if _, err = tg.Fetch(ctx, c, http.MethodGet, "/short", nil, nil); err == nil || Classify(err) != Ambiguous {
		t.Fatalf("short body = %v", err)
	}
	if _, err = tg.Fetch(ctx, c, "bad method", "/", nil, nil); err == nil {
		t.Fatal("bad method accepted")
	}
	if _, err = (Target{URL: "http://127.0.0.1:1"}).Fetch(ctx, c, http.MethodGet, "/", nil, nil); err == nil || Classify(err) != Ambiguous {
		t.Fatalf("refused connection = %v", err)
	}
}

func asStatus(err error, se **StatusError) bool {
	e, ok := err.(*StatusError) //nolint:errorlint // Fetch returns it unwrapped.
	*se = e
	return ok
}

func TestGet(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/missing" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte("accept=" + r.Header.Get("Accept"))) //nolint:gosec // G705: a test server echoing to the test.
	}))
	defer srv.Close()
	tg := Target{URL: srv.URL}
	w := &Worker{Client: srv.Client()}
	good := SHA256([]byte("accept=a/b"))
	if err := Get("g", 1, tg, "/x", "a/b", good).Do(t.Context(), w); err != nil {
		t.Errorf("matching GET: %v", err)
	}
	if err := Get("g", 1, tg, "/x", "", "").Do(t.Context(), w); err != nil {
		t.Errorf("unchecked GET: %v", err)
	}
	err := Get("g", 1, tg, "/x", "", good).Do(t.Context(), w)
	if _, ok := err.(*MismatchError); !ok { //nolint:errorlint // Returned unwrapped.
		t.Errorf("mismatching GET = %v", err)
	}
	if err := Get("g", 1, tg, "/missing", "", "").Do(t.Context(), w); Classify(err) != Failed {
		t.Errorf("404 GET = %v", err)
	}
	if op := Get("g", 2, tg, "/", "", ""); !op.Idempotent || op.Weight != 2 || op.Name != "g" {
		t.Errorf("Get op = %+v", op)
	}
}

func TestNPMPublish(t *testing.T) {
	f, tg := newFakeNPM(t)
	var log PublishLog
	op := NPMPublish("pub", 1, tg, "/repository/npm", "ha-pub", &log)
	if op.Idempotent {
		t.Error("publish is idempotent")
	}
	w := &Worker{ID: 3, Client: http.DefaultClient}
	for range 2 {
		if err := op.Do(t.Context(), w); err != nil {
			t.Fatal(err)
		}
	}
	f.fail = 1
	if err := op.Do(t.Context(), w); Classify(err) != Failed {
		t.Fatalf("failed publish = %v", err)
	}
	all := log.All()
	if len(all) != 3 {
		t.Fatalf("log = %+v", all)
	}
	for i, p := range all[:2] {
		want := fmt.Sprintf("1.3.%d", i+1)
		if p.Package != "ha-pub-3" || p.Version != want || p.Outcome != OK || p.Conflict || p.Err != "" {
			t.Errorf("attempt %d = %+v", i, p)
		}
		b := f.tarballs[NPMTarballPath("/repository/npm", p.Package, p.Version)]
		if SHA256(b) != p.SHA256 {
			t.Errorf("attempt %d: stored tarball does not match the logged digest", i)
		}
	}
	if all[2].Outcome != Failed || !strings.Contains(all[2].Err, "500") {
		t.Errorf("failed attempt = %+v", all[2])
	}
	// A later Run's worker with the same ID publishes a new version.
	if err := op.Do(t.Context(), &Worker{ID: 3, Client: http.DefaultClient}); err != nil {
		t.Fatalf("publish from a second run: %v", err)
	}
	if p := log.All()[3]; p.Version != "1.3.4" || p.Outcome != OK {
		t.Errorf("second run's attempt = %+v", p)
	}
	names, byPkg := log.Packages()
	if !slices.Equal(names, []string{"ha-pub-3"}) || len(byPkg["ha-pub-3"]) != 4 {
		t.Errorf("Packages = %v %v", names, byPkg)
	}
}

func TestNPMContended(t *testing.T) {
	f, tg := newFakeNPM(t)
	var log PublishLog
	op := NPMContended("contended", 1, tg, "/repository/npm", "ha-contended", "1.0.0", &log)
	errs := Burst(t.Context(), 16, op, nil)
	for _, err := range errs {
		if err != nil {
			t.Errorf("contended attempt: %v", err)
		}
	}
	won, lost := 0, 0
	for _, p := range log.All() {
		switch {
		case p.Outcome == OK && !p.Conflict:
			won++
		case p.Outcome == OK && p.Conflict:
			lost++
		default:
			t.Errorf("attempt %+v", p)
		}
	}
	if won != 1 || lost != 15 {
		t.Errorf("%d won, %d refused", won, lost)
	}
	// npm's 403 for an existing version is a conflict too.
	npmStyle := NPMContended("contended", 1, tg, "/repository/npm", "npm-style", "1.0.0", &log)
	for range 2 {
		if err := npmStyle.Do(t.Context(), &Worker{Client: http.DefaultClient}); err != nil {
			t.Errorf("npm-style contended attempt: %v", err)
		}
	}
	if all := log.All(); !all[len(all)-1].Conflict {
		t.Errorf("npm-style refusal not a conflict: %+v", all[len(all)-1])
	}
	// Any other failure is still a failure.
	f.fail = 1
	if err := op.Do(t.Context(), &Worker{Client: http.DefaultClient}); Classify(err) != Failed {
		t.Errorf("500 = %v", err)
	}
}

func TestNPMPublishCanceledNotLogged(t *testing.T) {
	_, tg := newFakeNPM(t)
	var log PublishLog
	ctx, cancel := contextCanceled(t)
	defer cancel()
	if err := NPMPublish("pub", 1, tg, "/repository/npm", "p", &log).Do(ctx, &Worker{Client: http.DefaultClient}); err == nil {
		t.Fatal("publish on a canceled context succeeded")
	}
	if n := len(log.All()); n != 0 {
		t.Errorf("logged %d canceled attempts", n)
	}
}

func TestNPMTarball(t *testing.T) {
	b, err := NPMTarball("pkg", "1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(zr)
	h, err := tr.Next()
	if err != nil || h.Name != "package/package.json" {
		t.Fatalf("first entry %v, %v", h, err)
	}
	var pj map[string]string
	if err := json.NewDecoder(tr).Decode(&pj); err != nil || pj["name"] != "pkg" || pj["version"] != "1.2.3" {
		t.Fatalf("package.json = %v, %v", pj, err)
	}
	doc := NPMPublishDoc("pkg", "1.2.3", b)
	att := doc["_attachments"].(map[string]any)["pkg-1.2.3.tgz"].(map[string]any)
	if att["length"] != len(b) {
		t.Errorf("attachment = %v", att)
	}
}

// fakeAdmin is the admin API's repositories resource: versions count
// writes, PUT needs the current version as If-Match.
type fakeAdmin struct {
	mu       sync.Mutex
	versions map[string]int64
	failNext string // "get", "write" or "noversion"
}

func (f *fakeAdmin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fail := f.failNext
	if fail == "get" || r.Method != http.MethodGet {
		f.failNext = ""
	}
	name := strings.TrimPrefix(r.URL.Path, "/api/v1/repositories/")
	answer := func(code int, v int64) {
		w.Header().Set("ETag", `"`+strconv.FormatInt(v, 10)+`"`)
		w.WriteHeader(code)
		if fail == "noversion" && r.Method != http.MethodGet {
			_, _ = w.Write([]byte(`{}`))
			return
		}
		fmt.Fprintf(w, `{"version":%d}`, v)
	}
	switch {
	case r.Method == http.MethodGet && fail == "get":
		http.Error(w, "down", http.StatusServiceUnavailable)
	case r.Method != http.MethodGet && fail == "write":
		http.Error(w, "down", http.StatusServiceUnavailable)
	case r.Method == http.MethodGet:
		v, ok := f.versions[name]
		if !ok {
			http.NotFound(w, r)
			return
		}
		answer(http.StatusOK, v)
	case r.Method == http.MethodPost && r.URL.Path == "/api/v1/repositories":
		var spec struct{ Name string }
		_ = json.NewDecoder(r.Body).Decode(&spec)
		f.versions[spec.Name] = 1
		answer(http.StatusCreated, 1)
	case r.Method == http.MethodPut:
		if r.Header.Get("If-Match") != `"`+strconv.FormatInt(f.versions[name], 10)+`"` {
			http.Error(w, "stale", http.StatusPreconditionFailed)
			return
		}
		f.versions[name]++
		answer(http.StatusOK, f.versions[name])
	}
}

func TestRepositoryEdit(t *testing.T) {
	f := &fakeAdmin{versions: map[string]int64{}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	var log EditLog
	op := RepositoryEdit("edit", 1, Target{URL: srv.URL}, "rt", func(name string, marker int) []byte {
		return fmt.Appendf(nil, `{"name":%q,"marker":%d}`, name, marker)
	}, &log)
	w := &Worker{ID: 1, Client: srv.Client()}
	do := func(fail string) error {
		f.mu.Lock()
		f.failNext = fail
		f.mu.Unlock()
		return op.Do(t.Context(), w)
	}
	if err := do(""); err != nil { // create: version 1
		t.Fatal(err)
	}
	if err := do(""); err != nil { // update: version 2
		t.Fatal(err)
	}
	if err := do("get"); Classify(err) != Failed {
		t.Fatalf("failed GET = %v", err)
	}
	if err := do("write"); Classify(err) != Failed {
		t.Fatalf("failed PUT = %v", err)
	}
	if err := do("noversion"); err == nil {
		t.Fatal("answer without a version accepted")
	}
	names, repos := log.Repos()
	es := repos["rt-1"]
	if !slices.Equal(names, []string{"rt-1"}) || len(es) != 5 {
		t.Fatalf("log = %v %+v", names, repos)
	}
	wantOutcomes := []Outcome{OK, OK, Failed, Failed, Ambiguous}
	for i, e := range es {
		if e.Marker != i+1 || e.Outcome != wantOutcomes[i] || (e.Outcome == OK) != (e.Err == "") {
			t.Errorf("attempt %d = %+v", i, e)
		}
	}
	if es[1].Version != 2 {
		t.Errorf("second edit version %d", es[1].Version)
	}
	// The last OK attempt, or the ambiguous one (which was applied: 3).
	if got := PossibleStates(es); len(got) != 2 || got[0].Marker != 2 || got[1].Marker != 5 {
		t.Errorf("PossibleStates = %+v", got)
	}
	if f.versions["rt-1"] != 3 {
		t.Errorf("stored version %d", f.versions["rt-1"])
	}

	// A second Run starts its workers again from the same IDs: the log
	// keeps the attempts in the order made, and markers stay unique.
	w2 := &Worker{ID: 1, Client: srv.Client()}
	if err := op.Do(t.Context(), w2); err != nil {
		t.Fatal(err)
	}
	_, repos = log.Repos()
	last := repos["rt-1"][len(repos["rt-1"])-1]
	if len(repos["rt-1"]) != 6 || last.Marker != 6 || last.Version != 4 {
		t.Errorf("attempt from a second run = %+v", last)
	}
	if got := PossibleStates(repos["rt-1"]); len(got) != 1 || got[0] != last {
		t.Errorf("PossibleStates after the second run = %+v", got)
	}
}

func TestPossibleStates(t *testing.T) {
	ok4 := Edit{Outcome: OK, Version: 4, Marker: 4}
	amb := func(m int) Edit { return Edit{Outcome: Ambiguous, Marker: m} }
	for _, c := range []struct {
		es   []Edit
		want []Edit
	}{
		{nil, []Edit{{}}},
		{[]Edit{amb(1)}, []Edit{{}, amb(1)}},
		{[]Edit{ok4, {Outcome: Failed, Marker: 5}}, []Edit{ok4}},
		{[]Edit{amb(1), ok4, amb(5), amb(6)}, []Edit{ok4, amb(5), amb(6)}},
	} {
		if got := PossibleStates(c.es); !slices.Equal(got, c.want) {
			t.Errorf("PossibleStates(%+v) = %+v, want %+v", c.es, got, c.want)
		}
	}
}

func TestRepositoryEditUnreachable(t *testing.T) {
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	var log EditLog
	op := RepositoryEdit("edit", 1, Target{URL: "http://" + addr}, "rt", func(string, int) []byte { return []byte("{}") }, &log)
	if err := op.Do(t.Context(), &Worker{Client: http.DefaultClient}); err == nil {
		t.Fatal("edit of an unreachable server succeeded")
	}
	// The GET got no answer: nothing was written.
	if _, repos := log.Repos(); repos["rt-0"][0].Outcome != Failed {
		t.Errorf("log = %+v", repos)
	}
}
