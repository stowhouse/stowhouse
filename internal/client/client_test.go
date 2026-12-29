package client

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const testToken = "stw_client_test" //nolint:gosec // Test token.

func digest(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// fakeServer answers as a stowhouse with a generic repository "files", an
// npm one "npm" and an oci one "images". before, when set, may answer a
// request itself.
type fakeServer struct {
	*httptest.Server
	mu     sync.Mutex
	files  map[string]string
	log    []string
	before func(w http.ResponseWriter, r *http.Request) bool
	// entries, when set, is added to every listing of the root.
	entries []listingEntry
}

func newFake(t *testing.T, files map[string]string) *fakeServer {
	t.Helper()
	s := &fakeServer{files: maps.Clone(files)}
	if s.files == nil {
		s.files = map[string]string{}
	}
	s.Server = httptest.NewServer(s)
	t.Cleanup(s.Close)
	return s
}

func (s *fakeServer) requests(method string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, l := range s.log {
		if m, p, _ := strings.Cut(l, " "); m == method {
			out = append(out, p)
		}
	}
	slices.Sort(out)
	return out
}

func (s *fakeServer) file(name string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.files[name]
}

func (s *fakeServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.log = append(s.log, r.Method+" "+r.URL.Path)
	before := s.before
	s.mu.Unlock()
	if before != nil && before(w, r) {
		return
	}
	text := func(status int, msg string) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, msg+"\n") //nolint:gosec // Plain text, for a test.
	}
	if r.Header.Get("Authorization") != "Bearer "+testToken {
		text(http.StatusUnauthorized, "authentication required")
		return
	}
	if repo, ok := strings.CutPrefix(r.URL.Path, "/api/v1/hosted/"); ok {
		w.Header().Set("Content-Type", "application/json")
		status, msg := http.StatusNotFound, "no package x"
		switch repo, _, _ = strings.Cut(repo, "/"); repo {
		case "files":
			status, msg = http.StatusBadRequest, "repository files is generic: its files have paths and no versions"
		case "images":
			status, msg = http.StatusBadRequest, "repository images holds images: tags have no order"
		case "debs":
			status, msg = http.StatusBadRequest, "repository debs has several distributions, each with a latest version of its own: name one with distribution= (is generic: a, b)"
		}
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": msg, "code": "x"})
		return
	}
	if r.URL.Path == "/api/v1/repositories/npm" {
		fmt.Fprint(w, `{"name":"npm","config":{"format":"npm"}}`)
		return
	}
	name, ok := strings.CutPrefix(r.URL.Path, "/repository/files/")
	if !ok {
		text(http.StatusNotFound, "not found")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.Method == http.MethodGet && (name == "" || strings.HasSuffix(name, "/")) {
		s.list(w, name)
		return
	}
	content, held := s.files[name]
	switch r.Method {
	case http.MethodPut:
		b, _ := io.ReadAll(r.Body)
		switch {
		case held:
			text(http.StatusConflict, name+" exists")
			return
		case r.Header.Get("X-Checksum-Sha256") != digest(string(b)):
			text(http.StatusBadRequest, "the body does not match")
			return
		}
		s.files[name] = string(b)
		w.Header().Set("X-Checksum-Sha256", digest(string(b)))
		w.WriteHeader(http.StatusCreated)
	case http.MethodDelete:
		if !held {
			text(http.StatusNotFound, "not found: "+name)
			return
		}
		delete(s.files, name)
		w.WriteHeader(http.StatusNoContent)
	default:
		if !held {
			text(http.StatusNotFound, "not found: "+name)
			return
		}
		w.Header().Set("X-Checksum-Sha256", digest(content))
		if r.Header.Get("If-None-Match") == `"`+digest(content)+`"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Content-Length", fmt.Sprint(len(content)))
		if r.Method == http.MethodGet {
			_, _ = io.WriteString(w, content)
		}
	}
}

func (s *fakeServer) list(w http.ResponseWriter, dir string) {
	out := struct {
		Path    string         `json:"path"`
		Entries []listingEntry `json:"entries"`
	}{dir, []listingEntry{}}
	seen := map[string]bool{}
	for _, p := range slices.Sorted(maps.Keys(s.files)) {
		rel, ok := strings.CutPrefix(p, dir)
		if !ok {
			continue
		}
		if sub, _, ok := strings.Cut(rel, "/"); ok {
			if !seen[sub] {
				seen[sub] = true
				out.Entries = append(out.Entries, listingEntry{Name: sub + "/", Path: dir + sub + "/", Dir: true})
			}
			continue
		}
		out.Entries = append(out.Entries, listingEntry{Name: rel, Path: p, Size: int64(len(s.files[p])), SHA256: digest(s.files[p])})
	}
	if dir == "" {
		out.Entries = append(out.Entries, s.entries...)
	}
	_ = json.NewEncoder(w).Encode(out)
}

// newClient returns a client of url that waits for nothing, and its waits.
func newClient(t *testing.T, url string) (*Client, *[]time.Duration) {
	t.Helper()
	var mu sync.Mutex
	waits := &[]time.Duration{}
	c, err := New(Options{URL: url, Token: testToken, Sleep: func(ctx context.Context, d time.Duration) error {
		mu.Lock()
		defer mu.Unlock()
		*waits = append(*waits, d)
		return ctx.Err()
	}})
	if err != nil {
		t.Fatal(err)
	}
	return c, waits
}

func specs(t *testing.T, args ...string) []Spec {
	t.Helper()
	out := make([]Spec, len(args))
	for i, a := range args {
		s, err := ParseSpec(a)
		if err != nil {
			t.Fatal(err)
		}
		out[i] = s
	}
	return out
}

// tree returns the files below dir with their content, links and
// directories left out.
func tree(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		b, err := os.ReadFile(p) //nolint:gosec // A file of the test's own.
		rel, _ := filepath.Rel(dir, p)
		out[filepath.ToSlash(rel)] = string(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func write(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func same(t *testing.T, what string, got, want map[string]string) {
	t.Helper()
	if !maps.Equal(got, want) {
		t.Errorf("%s: %q, want %q", what, got, want)
	}
}

// statuses maps each result's path to its status.
func statuses(rs []Result) map[string]Status {
	out := map[string]Status{}
	for _, r := range rs {
		out[r.Path] = r.Status
	}
	return out
}

func TestTokenStaysWithTheServer(t *testing.T) {
	var elsewhere atomic.Int64
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere.Add(1) }))
	defer other.Close()
	s := newFake(t, map[string]string{"moved": "x", "a": "content"})
	s.before = func(w http.ResponseWriter, r *http.Request) bool {
		switch {
		case strings.HasSuffix(r.URL.Path, "/moved"):
			http.Redirect(w, r, other.URL+"/?signature=secret", http.StatusTemporaryRedirect)
		case strings.HasSuffix(r.URL.Path, "/here"):
			http.Redirect(w, r, "a", http.StatusFound)
		default:
			return false
		}
		return true
	}
	c, waits := newClient(t, s.URL)
	dir := t.TempDir()
	write(t, dir, map[string]string{"src": "x"})
	got, err := c.Get(t.Context(), GetOptions{Specs: specs(t, "files/moved", "files/here"), Dir: filepath.Join(dir, "out")})
	if err != nil {
		t.Fatal(err)
	}
	put, err := c.Put(t.Context(), PutOptions{Sources: []string{filepath.Join(dir, "src")}, Target: "files/moved"})
	if err != nil {
		t.Fatal(err)
	}
	rm, err := c.Remove(t.Context(), RemoveOptions{Specs: specs(t, "files/moved")})
	if err != nil {
		t.Fatal(err)
	}
	for what, r := range map[string]Result{"get": got[0], "put": put[0], "rm": rm[0]} {
		if r.Status != Failed || !strings.Contains(r.Error, other.URL) || strings.Contains(r.Error, "secret") {
			t.Errorf("%s: %+v, want a refusal that names %s", what, r, other.URL)
		}
	}
	if elsewhere.Load() != 0 || len(*waits) != 0 {
		t.Errorf("%d requests to another host, %d retries", elsewhere.Load(), len(*waits))
	}
	if got[1].Status != Downloaded {
		t.Errorf("a redirect on the server itself: %+v", got[1])
	}
}

func TestNew(t *testing.T) {
	for _, tc := range []struct {
		url, token string
		allow      bool
		want       string
	}{
		{"https://x.example/base", "t", false, ""},
		{"http://127.0.0.1:8080", "t", false, ""},
		{"http://[::1]:8080", "t", false, ""},
		{"http://localhost", "t", false, ""},
		{"http://x.example", "", false, ""},
		{"http://x.example", "t", true, ""},
		{"http://x.example", "t", false, "plain http"},
		{"http://127.0.0.1.x.example", "t", false, "plain http"},
		{"https://u:p@x.example", "", false, "takes no user"},
		{"https://x.example/?q", "", false, "takes no user"},
		{"x.example", "", false, "not an http"},
	} {
		_, err := New(Options{URL: tc.url, Token: tc.token, AllowHTTP: tc.allow})
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: %v, want %q", tc.url, err, tc.want)
		}
	}
}

func TestRetries(t *testing.T) {
	s := newFake(t, map[string]string{"a": "content", "gone": "x"})
	var mu sync.Mutex
	seen := map[string]int{}
	s.before = func(w http.ResponseWriter, r *http.Request) bool {
		mu.Lock()
		seen[r.Method+r.URL.Path]++
		n := seen[r.Method+r.URL.Path]
		mu.Unlock()
		switch {
		case strings.HasSuffix(r.URL.Path, "/a") && n < 3:
			w.Header().Set("Retry-After", map[int]string{1: "7", 2: "100000"}[n])
			w.WriteHeader(http.StatusServiceUnavailable)
			return true
		case r.Method == http.MethodDelete && strings.HasSuffix(r.URL.Path, "/busy") && n == 1:
			w.WriteHeader(http.StatusServiceUnavailable)
			return true
		case strings.HasSuffix(r.URL.Path, "/broken"):
			w.WriteHeader(http.StatusInternalServerError)
			return true
		case strings.HasSuffix(r.URL.Path, "/promotions/files"):
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, `{"error":"stopped","code":"x","promoted":1,"files":[{"path":"a","status":"promoted"}],"pad":"`+strings.Repeat("x", 2*maxErrorBytes)+`"}`)
			return true
		case strings.HasSuffix(r.URL.Path, "/promotions"):
			w.WriteHeader(http.StatusServiceUnavailable)
			return true
		// The server does what it is asked, and its answer is lost.
		case r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/lost") && n == 1:
			b, _ := io.ReadAll(r.Body)
			s.mu.Lock()
			s.files["lost"] = string(b)
			s.mu.Unlock()
			panic(http.ErrAbortHandler)
		case r.Method == http.MethodDelete && strings.HasSuffix(r.URL.Path, "/gone") && n == 1:
			s.mu.Lock()
			delete(s.files, "gone")
			s.mu.Unlock()
			panic(http.ErrAbortHandler)
		}
		return false
	}
	c, waits := newClient(t, s.URL)
	dir := t.TempDir()
	got, err := c.Get(t.Context(), GetOptions{Specs: specs(t, "files/a"), Dir: dir})
	if err != nil || got[0].Status != Downloaded {
		t.Fatalf("a busy server: %+v, %v", got, err)
	}
	if len(*waits) != 2 || (*waits)[0] != 7*time.Second || (*waits)[1] != maxWait {
		t.Errorf("waits %v, want 7s and the limit of %s", *waits, maxWait)
	}
	*waits = nil
	if got, _ := c.Get(t.Context(), GetOptions{Specs: specs(t, "files/broken"), Dir: dir}); got[0].Status != Failed || len(*waits) != 0 {
		t.Errorf("a 500: %+v after %d waits, want no retry", got, len(*waits))
	}
	if _, err := c.Promote(t.Context(), Promotion{From: "a", To: "b", Package: "p", Version: "1"}); !hasStatus(err, 503) || len(*waits) != 0 {
		t.Errorf("a promotion: %v after %d waits, want it sent once", err, len(*waits))
	}
	if done, err := c.PromoteFiles(t.Context(), FilesPromotion{From: "a", To: "b", Path: "x/"}); !hasStatus(err, 503) || !strings.Contains(err.Error(), "stopped") ||
		len(*waits) != 0 || done.Promoted != 1 || len(done.Files) != 1 || done.Files[0].Status != "promoted" {
		t.Errorf("a folder's promotion in part: %+v, %v after %d waits, want it sent once and what was done", done, err, len(*waits))
	}
	write(t, dir, map[string]string{"lost": "sent"})
	put, err := c.Put(t.Context(), PutOptions{Sources: []string{filepath.Join(dir, "lost")}, Target: "files"})
	if err != nil || put[0].Status != Unchanged {
		t.Errorf("an upload whose answer was lost: %+v, %v", put, err)
	}
	rm, err := c.Remove(t.Context(), RemoveOptions{Specs: specs(t, "files/gone")})
	if err != nil || rm[0].Status != Deleted {
		t.Errorf("a deletion whose answer was lost: %+v, %v", rm, err)
	}
	rm, err = c.Remove(t.Context(), RemoveOptions{Specs: specs(t, "files/never", "files/busy")})
	if err != nil || rm[0].Status != Failed || rm[1].Status != Failed {
		t.Errorf("files that were never there, one asked for of a busy server: %+v, %v", rm, err)
	}
}

func TestGetVerifies(t *testing.T) {
	s := newFake(t, map[string]string{"d/good": "good", "d/bad": "bad!", "d/cut": "cut short", "d/unstated": "x"})
	var cuts atomic.Int64
	s.before = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method != http.MethodGet {
			return false
		}
		switch strings.TrimPrefix(r.URL.Path, "/repository/files/d/") {
		case "bad":
			w.Header().Set("Content-Length", "4")
			fmt.Fprint(w, "evil")
		case "cut":
			if cuts.Add(1) > 1 {
				return false
			}
			w.Header().Set("X-Checksum-Sha256", digest("cut short"))
			w.Header().Set("Content-Length", "9")
			fmt.Fprint(w, "cut")
			panic(http.ErrAbortHandler)
		case "unstated":
			fmt.Fprint(w, "x")
		default:
			return false
		}
		return true
	}
	c, _ := newClient(t, s.URL)
	dir := t.TempDir()
	got, err := c.Get(t.Context(), GetOptions{Specs: specs(t, "files/d/"), Dir: dir, TransferOptions: TransferOptions{Parallel: 3}})
	if err != nil {
		t.Fatal(err)
	}
	if st := statuses(got); st["d/good"] != Downloaded || st["d/bad"] != Failed || st["d/cut"] != Downloaded || cuts.Load() != 2 {
		t.Errorf("%+v", got)
	}
	// Nothing of the bad file is left, under its name or another.
	same(t, "the target", tree(t, dir), map[string]string{"good": "good", "cut": "cut short", "unstated": "x"})
	one, err := c.Get(t.Context(), GetOptions{Specs: specs(t, "files/d/unstated"), Dir: t.TempDir()})
	if err != nil || one[0].Status != Failed || !strings.Contains(one[0].Error, "states no SHA-256") {
		t.Errorf("a file of no stated digest: %+v, %v", one, err)
	}

	// What is there and right is not asked for again; what differs is kept
	// unless told otherwise.
	write(t, dir, map[string]string{"cut": "mine"})
	got, _ = c.Get(t.Context(), GetOptions{Specs: specs(t, "files/d/good", "files/d/cut"), Dir: dir})
	if got[0].Status != Unchanged || got[1].Status != Failed || !strings.Contains(got[1].Error, "-overwrite") {
		t.Errorf("again: %+v", got)
	}
	before := len(s.requests(http.MethodGet))
	got, _ = c.Get(t.Context(), GetOptions{Specs: specs(t, "files/d/g*", "files/d/c*"), Dir: dir})
	if st := statuses(got); st["d/good"] != Unchanged || st["d/cut"] != Failed || len(s.requests(http.MethodGet)) != before+4 {
		t.Errorf("again by pattern: %+v, want two listings and no download", got)
	}
	if tree(t, dir)["cut"] != "mine" {
		t.Error("a file was replaced without -overwrite")
	}
	got, _ = c.Get(t.Context(), GetOptions{Specs: specs(t, "files/d/cut"), Dir: dir, Overwrite: true})
	if got[0].Status != Downloaded || tree(t, dir)["cut"] != "cut short" {
		t.Errorf("with -overwrite: %+v", got)
	}

	// A file that appears while another is downloaded is not replaced.
	target, err := openTarget(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer target.root.Close()
	if err := target.write("cut", digest("new"), strings.NewReader("new"), 3); err == nil || tree(t, dir)["cut"] != "cut short" || len(tree(t, dir)) != 3 {
		t.Errorf("a file that appeared: %v, %q", err, tree(t, dir))
	}
}

// TestGetUnchangedReportsSize: a file that is there and right already is
// reported with its size, also when it is the server's 304 that says so.
func TestGetUnchangedReportsSize(t *testing.T) {
	s := newFake(t, map[string]string{"d/good": "good"})
	c, _ := newClient(t, s.URL)
	dir := t.TempDir()
	for _, want := range []Status{Downloaded, Unchanged} {
		got, err := c.Get(t.Context(), GetOptions{Specs: specs(t, "files/d/good"), Dir: dir})
		if err != nil || got[0].Status != want || got[0].Size != 4 || got[0].SHA256 != digest("good") {
			t.Errorf("want it %s with 4 bytes: %+v, %v", want, got, err)
		}
	}
}

func TestGetStaysInTheTarget(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("makes symbolic links")
	}
	s := newFake(t, map[string]string{"sub/x": "via a", "twin/x": "via b", "out/x": "out", "link": "replaced"})
	evil := func(name string) listingEntry {
		return listingEntry{Name: name, Path: name, Size: 1, SHA256: digest("x")}
	}
	s.entries = []listingEntry{evil("../up"), evil("/abs"), evil(`..\back`), evil("a//b"), evil("bell\a")}
	c, _ := newClient(t, s.URL)
	base := t.TempDir()
	outside, dir := filepath.Join(base, "outside"), filepath.Join(base, "in", "target")
	write(t, base, map[string]string{"outside/victim": "safe"})
	for _, err := range []error{
		os.MkdirAll(filepath.Join(dir, "sub"), 0o750),
		os.Symlink(outside, filepath.Join(dir, "out")),
		os.Symlink(filepath.Join(outside, "victim"), filepath.Join(dir, "link")),
		// Stands for a file system that takes two names for one.
		os.Symlink("sub", filepath.Join(dir, "twin")),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, overwrite := range []bool{false, true} {
		got, err := c.Get(t.Context(), GetOptions{Specs: specs(t, "files/**"), Dir: dir, Overwrite: overwrite})
		if err != nil {
			t.Fatal(err)
		}
		st := statuses(got)
		for _, bad := range []string{"../up", "/abs", `..\back`, "a//b", "bell\a", "out/x"} {
			if st[bad] != Failed {
				t.Errorf("overwrite %t: %q is %s", overwrite, bad, st[bad])
			}
		}
		if (st["link"] == Failed) == overwrite {
			t.Errorf("overwrite %t: a link in the way: %s", overwrite, st["link"])
		}
		// One of the two is written, and the other said to be the same.
		if st["sub/x"] != Failed && st["twin/x"] != Failed {
			t.Errorf("overwrite %t: two names of one file: %s and %s", overwrite, st["sub/x"], st["twin/x"])
		}
		if overwrite {
			for _, r := range got {
				if r.Path == "twin/x" && !strings.Contains(r.Error, "just downloaded") {
					t.Errorf("the collision is not explained: %+v", r)
				}
			}
		}
	}
	same(t, "outside the target", tree(t, outside), map[string]string{"victim": "safe"})
	same(t, "everything", tree(t, base), map[string]string{"outside/victim": "safe", "in/target/sub/x": "via a", "in/target/link": "replaced"})

	// Two files of one name are refused before either is written.
	s.files = map[string]string{"1/same": "1", "2/same": "2"}
	got, err := c.Get(t.Context(), GetOptions{Specs: specs(t, "files/1/same", "files/2/same"), Dir: t.TempDir(), Overwrite: true})
	if err != nil || got[0].Status != Downloaded || got[1].Status != Failed {
		t.Errorf("two files of one name: %+v, %v", got, err)
	}
}

func TestLocalNames(t *testing.T) {
	for name, want := range map[string][2]bool{ // Taken on Unix, on Windows.
		"a/b.txt": {true, true}, "COMMON/x": {true, true}, "com10": {true, true}, ".hidden": {true, true},
		"C:/x": {true, false}, "a:stream": {true, false}, "dir./x": {true, false}, "a /x": {true, false},
		"nul": {true, false}, "a/Con.txt": {true, false}, "lpt1": {true, false}, "COM¹": {true, false}, `a"b`: {true, false},
		"..": {false, false}, "a/../b": {false, false}, "/a": {false, false}, `a\b`: {false, false}, "a\x1b[2J": {false, false}, "a\x00": {false, false}, "": {false, false},
	} {
		for i, windows := range []bool{false, true} {
			if err := checkLocalName(name, windows); (err == nil) != want[i] {
				t.Errorf("%q, windows %t: %v", name, windows, err)
			}
		}
	}
}

func TestSpecs(t *testing.T) {
	for _, bad := range []string{"", "files", "files/", "/a", "files//**", "files//", "files/a//b", "files/../npm/a", "files/./a", `files\a`,
		"*/a", "fi?es/a", "files/a**", "files/a*/", `files/a\b`} {
		if s, err := ParseSpec(bad); err == nil {
			t.Errorf("%q was taken for %+v", bad, s)
		}
	}
	for _, tc := range []struct {
		spec, prefix string
		match, not   []string
	}{
		{"r/a/*.txt", "a/", []string{"a/x.txt", "a/.txt"}, []string{"a/b/x.txt", "x.txt", "a/x.txt2", "A/x.txt"}},
		{"r/a/", "a/", []string{"a/x", "a/b/c/x", "a/.git/x"}, []string{"ab/x", "a"}},
		{"r/a/**/x-?.tgz", "a/", []string{"a/x-1.tgz", "a/b/c/x-2.tgz"}, []string{"a/x-10.tgz", "a/x-/.tgz"}},
		{"r/rel-1*/**", "rel-1", []string{"rel-1/x", "rel-10/a/b"}, []string{"rel-2/x"}},
		{"r/a/[b]*", "a/[b]", []string{"a/[b]c"}, []string{"a/bc"}},
	} {
		s, err := ParseSpec(tc.spec)
		if err != nil {
			t.Fatal(err)
		}
		if got := s.Glob.prefix(); got != tc.prefix {
			t.Errorf("%s asks for %q, want %q", tc.spec, got, tc.prefix)
		}
		matches := func(p string) bool {
			rel, ok := strings.CutPrefix(p, s.Glob.Base)
			return ok && s.Glob.Match(rel)
		}
		for _, p := range tc.match {
			if !matches(p) {
				t.Errorf("%s does not match %q", tc.spec, p)
			}
			// A folder on the way to a match is entered.
			rel := strings.TrimPrefix(p, s.Glob.Base)
			for i, r := range rel {
				if r == '/' && !s.Glob.enters(rel[:i]) {
					t.Errorf("%s does not enter %q on the way to %q", tc.spec, rel[:i], p)
				}
			}
		}
		for _, p := range tc.not {
			if matches(p) {
				t.Errorf("%s matches %q", tc.spec, p)
			}
		}
	}
	if s, err := ParseSpec("r/a[1].txt"); err != nil || s.Path != "a[1].txt" {
		t.Errorf("a name with brackets: %+v, %v", s, err)
	}
}

func TestRemove(t *testing.T) {
	files := map[string]string{"a/1": "1", "a/2": "2", "a/b/3": "3", "keep": "k", "a.txt": "t"}
	s := newFake(t, files)
	c, _ := newClient(t, s.URL)
	for _, spec := range []string{"files/a/", "files/**", "files/a/*"} {
		if _, err := c.Remove(t.Context(), RemoveOptions{Specs: specs(t, "files/keep", spec)}); err == nil || !strings.Contains(err.Error(), "-recursive") {
			t.Errorf("%s without -recursive: %v", spec, err)
		}
	}
	got, err := c.Remove(t.Context(), RemoveOptions{Specs: specs(t, "files/a/**", "files/keep"), Recursive: true, TransferOptions: TransferOptions{DryRun: true}})
	if err != nil || !maps.Equal(statuses(got), map[string]Status{"a/1": Planned, "a/2": Planned, "a/b/3": Planned, "keep": Planned}) {
		t.Errorf("a dry run: %+v, %v", got, err)
	}
	if got[3].SHA256 != digest("k") || got[3].Size != 1 {
		t.Errorf("a dry run of one file says %+v", got[3])
	}
	if _, err := c.Remove(t.Context(), RemoveOptions{Specs: specs(t, "files/keep", "files/none/**"), Recursive: true}); err == nil || !strings.Contains(err.Error(), "matches no file") {
		t.Errorf("a pattern that matches nothing: %v", err)
	}
	if n := s.requests(http.MethodDelete); len(n) != 0 {
		t.Fatalf("deleted %v", n)
	}
	s.before = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodDelete && strings.HasSuffix(r.URL.Path, "/a/2") {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, "token may not delete a/2")
			return true
		}
		return false
	}
	var told []string
	got, err = c.Remove(t.Context(), RemoveOptions{Specs: specs(t, "files/a/*", "files/a/1"), Recursive: true,
		TransferOptions: TransferOptions{Parallel: 4, Done: func(r Result) { told = append(told, r.Path) }}})
	if err != nil || !maps.Equal(statuses(got), map[string]Status{"a/1": Deleted, "a/2": Failed}) || len(got) != 2 || len(told) != 2 ||
		!strings.Contains(got[1].Error, "may not delete") {
		t.Errorf("%+v, %v, told of %v", got, err, told)
	}
	if want := []string{"/repository/files/a/1", "/repository/files/a/2"}; !slices.Equal(s.requests(http.MethodDelete), want) {
		t.Errorf("asked to delete %v", s.requests(http.MethodDelete))
	}
}

// TestKindOfApt: a 400 of the latest route is no sign of a generic
// repository by itself. put and rm must not write to another one.
func TestKindOfApt(t *testing.T) {
	s := newFake(t, nil)
	c, _ := newClient(t, s.URL)
	dir := t.TempDir()
	write(t, dir, map[string]string{"a.deb": "x"})
	if _, err := c.Remove(t.Context(), RemoveOptions{Specs: specs(t, "debs/pool/a.deb")}); err == nil {
		t.Error("rm wrote to an apt repository")
	}
	if k, err := c.kind(t.Context(), "debs", "x"); err != nil || k.generic {
		t.Errorf("kind = %+v, %v", k, err)
	}
	if k, err := c.kind(t.Context(), "files", "x"); err != nil || !k.generic {
		t.Errorf("kind of a generic one = %+v, %v", k, err)
	}
	if n := s.requests(http.MethodDelete); len(n) != 0 {
		t.Errorf("deleted %v", n)
	}
}

func TestPut(t *testing.T) {
	s := newFake(t, map[string]string{"x/same": "same", "x/differs": "theirs"})
	c, _ := newClient(t, s.URL)
	dir := t.TempDir()
	write(t, dir, map[string]string{"dist/a.tgz": "a", "dist/sub/b.tgz": "b", "dist/sub/c.txt": "c", "one": "", "e/same": "same", "e/differs": "ours", "big/f": strings.Repeat("x", 2*expectBytes)})
	in := func(p string) string { return filepath.Join(dir, filepath.FromSlash(p)) }
	for _, tc := range []struct {
		target  string
		sources []string
		want    map[string]Status
	}{
		{"files/1/", []string{in("dist")}, map[string]Status{"1/dist/a.tgz": Uploaded, "1/dist/sub/b.tgz": Uploaded, "1/dist/sub/c.txt": Uploaded}},
		{"files/2/", []string{in("dist") + "/"}, map[string]Status{"2/a.tgz": Uploaded, "2/sub/b.tgz": Uploaded, "2/sub/c.txt": Uploaded}},
		{"files/3/", []string{in("dist/**/*.tgz"), in("one")}, map[string]Status{"3/a.tgz": Uploaded, "3/sub/b.tgz": Uploaded, "3/one": Uploaded}},
		{"files/4/name", []string{in("one")}, map[string]Status{"4/name": Uploaded}},
		{"files", []string{in("one")}, map[string]Status{"one": Uploaded}},
		{"files/x/", []string{in("e/*")}, map[string]Status{"x/same": Unchanged, "x/differs": Failed}},
		{"files/big", []string{in("big/f")}, map[string]Status{"big": Uploaded}},
	} {
		got, err := c.Put(t.Context(), PutOptions{Sources: tc.sources, Target: tc.target, TransferOptions: TransferOptions{Parallel: 3}})
		if err != nil || !maps.Equal(statuses(got), tc.want) {
			t.Errorf("%v to %s: %+v, %v", tc.sources, tc.target, got, err)
		}
	}
	if f := s.file("2/sub/b.tgz"); f != "b" {
		t.Errorf("stored %q", f)
	}
	if f := s.file("x/differs"); f != "theirs" {
		t.Errorf("a file was replaced with %q", f)
	}

	sent := len(s.requests(http.MethodPut))
	write(t, dir, map[string]string{"space/a b": "x"})
	links := in("links")
	write(t, dir, map[string]string{"links/real": "r", "secret": "s"})
	if err := os.Symlink("../secret", filepath.Join(links, "leak")); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		target, want string
		sources      []string
	}{
		{"npm/x/", "npm publish", []string{in("one")}},
		{"images/x/", "docker", []string{in("one")}},
		{"nope/x/", "no repository nope that is a generic", []string{in("one")}},
		{"files/x", `end it in "/"`, []string{in("one"), in("dist")}},
		{"files/x/", "both be", []string{in("dist/a.tgz"), in("dist") + "/"}},
		{"files/../x/", "segment", []string{in("one")}},
		{"files/*/", "no wildcard", []string{in("one")}},
		{"files/x/", "no such file", []string{in("none*")}},
		{"files/x/", "no such file", []string{in("none")}},
		{"files/x/", "whitespace", []string{in("space")}},
		{"files/x/", "out of the directory", []string{links}},
	} {
		if got, err := c.Put(t.Context(), PutOptions{Sources: tc.sources, Target: tc.target}); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v to %s: %+v, %v, want %q", tc.sources, tc.target, got, err, tc.want)
		}
	}
	if n := len(s.requests(http.MethodPut)); n != sent {
		t.Errorf("%d uploads by commands that were refused", n-sent)
	}
}

// TestStops: a refused token ends the command after one file, an interrupt
// leaves neither part files nor silence, and a stalled answer is given up.
func TestStops(t *testing.T) {
	files := map[string]string{}
	for i := range 20 {
		files[fmt.Sprintf("d/%02d", i)] = "content"
	}
	s := newFake(t, files)
	c, _ := newClient(t, s.URL)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var running atomic.Int64
	var mu sync.Mutex
	most := int64(0)
	s.before = func(w http.ResponseWriter, r *http.Request) bool {
		if !strings.HasPrefix(r.URL.Path, "/repository/files/d/") || strings.HasSuffix(r.URL.Path, "/") {
			return false
		}
		n := running.Add(1)
		mu.Lock()
		most = max(most, n)
		mu.Unlock()
		if n == 3 {
			cancel()
		}
		w.Header().Set("Content-Length", "7")
		fmt.Fprint(w, "con")
		_ = http.NewResponseController(w).Flush()
		<-r.Context().Done()
		return true
	}
	dir := t.TempDir()
	got, err := c.Get(ctx, GetOptions{Specs: specs(t, "files/d/*"), Dir: dir, TransferOptions: TransferOptions{Parallel: 3}})
	if err != nil || len(got) != 20 {
		t.Fatalf("%d results, %v", len(got), err)
	}
	count := map[Status]int{}
	for _, r := range got {
		count[r.Status]++
	}
	if count[Failed] != 3 || count[NotAttempted] != 17 || most != 3 {
		t.Errorf("%v with %d at a time", count, most)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		t.Errorf("left %v", entries)
	}

	old := idleTimeout
	idleTimeout = 50 * time.Millisecond
	defer func() { idleTimeout = old }()
	got, _ = c.Get(t.Context(), GetOptions{Specs: specs(t, "files/d/00"), Dir: dir})
	if got[0].Status != Failed || !strings.Contains(got[0].Error, "SHA-256") {
		t.Errorf("the fake states no digest: %+v", got)
	}
	got, _ = c.Get(t.Context(), GetOptions{Specs: specs(t, "files/d/0?"), Dir: dir, TransferOptions: TransferOptions{Parallel: 10}})
	if got[0].Status != Failed || !strings.Contains(got[0].Error, "no progress") {
		t.Errorf("a stalled download: %+v", got[0])
	}

	s.before = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusUnauthorized)
			return true
		}
		return false
	}
	rm, err := c.Remove(t.Context(), RemoveOptions{Specs: specs(t, "files/d/"), Recursive: true})
	if n := len(s.requests(http.MethodDelete)); err != nil || n != 1 || rm[19].Status != NotAttempted {
		t.Errorf("%d requests with a refused token, %v", n, err)
	}
}

// TestHostedListing: a repository that is not generic is listed through the
// admin API, page by page and by prefix, and a file is downloaded from where
// its format's clients get it.
func TestHostedListing(t *testing.T) {
	const wheel = "widget/1.0/widget-1.0.whl"
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		file := func(p string) string {
			return fmt.Sprintf(`{"path":%q,"package":"widget","version":"1.0","size":5,"sha256":%q}`, p, digest("wheel"))
		}
		switch r.URL.Path {
		case "/api/v1/repositories/pypi":
			fmt.Fprint(w, `{"format":"pypi"}`)
		case "/api/v1/hosted/pypi/files":
			q := r.URL.Query()
			asked = append(asked, q.Get("prefix")+"|"+q.Get("after"))
			if q.Get("after") == "" {
				fmt.Fprintf(w, `{"files":[%s],"next_after":%q}`, file(wheel), wheel)
				return
			}
			fmt.Fprintf(w, `{"files":[%s]}`, file("widget/1.0/widget-1.0.zip"))
		case "/repository/pypi/files/" + wheel:
			w.Header().Set("ETag", `"`+digest("wheel")+`"`)
			fmt.Fprint(w, "wheel")
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	c, _ := newClient(t, srv.URL)
	files, err := c.List(t.Context(), "pypi", specs(t, "pypi/widget/**/widget-*")[0].Glob, 1)
	if err != nil || len(files) != 2 || !slices.Equal(asked, []string{"widget/|", "widget/|" + wheel}) {
		t.Errorf("%+v, %v, asked %q", files, err, asked)
	}
	for _, spec := range []string{"pypi/" + wheel, "pypi/files/" + wheel, "pypi/widget/**/*.whl"} {
		dir := t.TempDir()
		got, err := c.Get(t.Context(), GetOptions{Specs: specs(t, spec), Dir: dir})
		if err != nil || got[0].Status != Downloaded || len(tree(t, dir)) != 1 {
			t.Errorf("%s: %+v, %v", spec, got, err)
		}
	}
}

func TestErrorTexts(t *testing.T) {
	var body, contentType string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", contentType)
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, body)
	}))
	defer srv.Close()
	c, _ := newClient(t, srv.URL)
	for _, tc := range [][3]string{
		{"text/plain; charset=utf-8", "refused by rule age\n", "answered 403: refused by rule age"},
		{"application/json", `{"error":"refused by rule age","code":"refused"}`, "answered 403: refused by rule age"},
		{"application/json", `{"errors":[{"code":"DENIED","message":"denied","detail":"rule age"}]}`, "answered 403: denied: rule age"},
		{"application/json", `{"errors":[{"detail":"rule age"}]}`, "answered 403: rule age"},
		{"text/html", "<h1>Welcome to nginx</h1>", "answered 403: forbidden, with no reason"},
		{"text/plain", strings.Repeat("x", 1<<20), "xx..."},
	} {
		contentType, body = tc[0], tc[1]
		err := c.Do(t.Context(), Call{Method: http.MethodGet, Path: "/", Query: url.Values{}, MaxBytes: 10}, &struct{}{})
		if err == nil || !strings.Contains(err.Error(), tc[2]) || len(err.Error()) > maxErrorText+100 {
			t.Errorf("%s: %.100v, want %q", tc[0], err, tc[2])
		}
	}
}
