package generic

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

const (
	tokGroupReader = "stw_generic_group_reader" // read on the groups only
	tokGroupWriter = "stw_generic_group_writer" //nolint:gosec // Test token: read, write on "all" only.
	tokPublisher   = "stw_generic_publisher"    // read, write, delete on "all" and "a"
	tokGroupScoped = "stw_generic_group_scoped" // read on "all", paths releases/**
)

type groupMembers map[string]format.Member

func (m groupMembers) Member(name string) (format.Member, bool) {
	r, ok := m[name]
	return r, ok
}

// groupEnv is generic group "all" over hosted "a" (writable) and "b", and
// group "ro" over "b" alone.
type groupEnv struct {
	t       *testing.T
	store   *failingStore
	members groupMembers
	h       map[string]http.Handler
}

func newGroupEnv(t *testing.T) *groupEnv {
	t.Helper()
	cfg, err := config.Parse(strings.NewReader(`version: 1
file_definitions_enabled: true
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
  - {name: a, format: generic, type: hosted}
  - {name: b, format: generic, type: hosted}
  - {name: all, format: generic, type: group, group: {members: [a, b], writable_member: a}}
  - {name: ro, format: generic, type: group, group: {members: [b]}}
auth:
  tokens:
    - {name: reader, sha256: ` + auth.Hash(tokGroupReader) + `, repositories: [all, ro], scopes: [read]}
    - {name: groupwriter, sha256: ` + auth.Hash(tokGroupWriter) + `, repositories: [all], scopes: [read, write]}
    - {name: publisher, sha256: ` + auth.Hash(tokPublisher) + `, repositories: [all, a], scopes: [read, write, delete]}
    - {name: scoped, sha256: ` + auth.Hash(tokGroupScoped) + `, repositories: [all], scopes: [read], paths: ["releases/**"]}
    - {name: admin, sha256: ` + auth.Hash(tokAdmin) + `, repositories: ["*"], scopes: [admin]}
`))
	if err != nil {
		t.Fatal(err)
	}
	authn, err := auth.New(auth.Options{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	e := &groupEnv{t: t, store: &failingStore{Store: testutil.NewStore()}, members: groupMembers{}, h: map[string]http.Handler{}}
	blobs, err := blob.NewFS(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	testutil.Pin(blobs, e.store)
	rec, err := audit.New(audit.Options{Output: io.Discard, Store: e.store})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close(context.Background()) })
	for _, repo := range cfg.Repositories {
		var h http.Handler
		switch repo.Type {
		case config.TypeHosted:
			eng, err := policy.New(policy.Options{Repo: repo.Name, Store: e.store})
			if err != nil {
				t.Fatal(err)
			}
			if h, err = (Format{}).NewHostedHandler(repo, format.Deps{Hosted: e.store, Blobs: blobs, Policy: eng, Audit: rec, Auth: authn}); err != nil {
				t.Fatal(err)
			}
			h = authn.WritableMiddleware(repo.Name, h)
			e.members[repo.Name] = format.Member{Name: repo.Name, Type: repo.Type, Format: repo.Format, Handler: h}
		case config.TypeGroup:
			if h, err = (Format{}).NewGroupHandler(repo, format.Deps{Members: e.members, Auth: authn}); err != nil {
				t.Fatal(err)
			}
			h = authn.GroupMiddleware(repo.Name, h)
		}
		e.h[repo.Name] = h
	}
	return e
}

func (e *groupEnv) do(method, repo, path, token, body string) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequestWithContext(e.t.Context(), method, "/repository/"+repo+path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	e.h[repo].ServeHTTP(rec, req)
	return rec
}

func (e *groupEnv) put(repo, path, body string) {
	e.t.Helper()
	if rec := e.do(http.MethodPut, repo, path, tokAdmin, body); rec.Code != http.StatusCreated {
		e.t.Fatalf("PUT %s%s = %d %s", repo, path, rec.Code, rec.Body.String())
	}
}

func groupListed(t *testing.T, rec *httptest.ResponseRecorder) []string {
	t.Helper()
	var l listing
	if err := json.Unmarshal(rec.Body.Bytes(), &l); err != nil {
		t.Fatalf("listing %d %s: %v", rec.Code, rec.Body.String(), err)
	}
	var out []string
	for _, e := range l.Entries {
		out = append(out, e.Path)
	}
	return out
}

func TestGroupFiles(t *testing.T) {
	e := newGroupEnv(t)
	e.put("a", "/releases/app.tgz", "from a")
	e.put("b", "/releases/app.tgz", "from b")
	e.put("b", "/releases/other.tgz", "other")
	e.put("b", "/docs/readme.txt", "docs")

	for path, want := range map[string]string{"/releases/app.tgz": "from a", "/releases/other.tgz": "other"} {
		if rec := e.do(http.MethodGet, "all", path, tokGroupReader, ""); rec.Code != http.StatusOK || rec.Body.String() != want {
			t.Errorf("GET %s = %d %q, want %q", path, rec.Code, rec.Body.String(), want)
		}
	}
	if rec := e.do(http.MethodHead, "all", "/releases/other.tgz", tokGroupReader, ""); rec.Code != http.StatusOK || rec.Header().Get("X-Checksum-Sha256") == "" {
		t.Errorf("HEAD = %d %v", rec.Code, rec.Header())
	}
	if rec := e.do(http.MethodGet, "all", "/missing.txt", tokGroupReader, ""); rec.Code != http.StatusNotFound {
		t.Errorf("missing = %d", rec.Code)
	}
	if rec := e.do(http.MethodGet, "all", "/bad//path", tokGroupReader, ""); rec.Code != http.StatusBadRequest {
		t.Errorf("bad path = %d", rec.Code)
	}

	// Listings are merged and sorted.
	if got := groupListed(t, e.do(http.MethodGet, "all", "/", tokGroupReader, "")); !slices.Equal(got, []string{"docs/", "releases/"}) {
		t.Errorf("root listing %v", got)
	}
	if got := groupListed(t, e.do(http.MethodGet, "all", "/releases/", tokGroupReader, "")); !slices.Equal(got, []string{"releases/app.tgz", "releases/other.tgz"}) {
		t.Errorf("releases listing %v", got)
	}
	if rec := e.do(http.MethodGet, "all", "/nothing/", tokGroupReader, ""); rec.Code != http.StatusNotFound {
		t.Errorf("missing directory = %d", rec.Code)
	}
	// A path-scoped token lists and reads only its paths, through every
	// member.
	if got := groupListed(t, e.do(http.MethodGet, "all", "/", tokGroupScoped, "")); !slices.Equal(got, []string{"releases/"}) {
		t.Errorf("scoped root listing %v", got)
	}
	if rec := e.do(http.MethodGet, "all", "/docs/readme.txt", tokGroupScoped, ""); rec.Code != http.StatusForbidden {
		t.Errorf("scoped read outside its paths = %d", rec.Code)
	}
	if rec := e.do(http.MethodGet, "all", "/releases/other.tgz", tokGroupScoped, ""); rec.Code != http.StatusOK {
		t.Errorf("scoped read = %d", rec.Code)
	}
	if rec := e.do(http.MethodGet, "all", "/", "", ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("anonymous listing = %d", rec.Code)
	}
	// A failing store is the answer.
	e.store.err = io.ErrUnexpectedEOF
	if rec := e.do(http.MethodGet, "all", "/", tokGroupReader, ""); rec.Code != http.StatusInternalServerError {
		t.Errorf("listing with the store down = %d", rec.Code)
	}
}

func TestGroupWrites(t *testing.T) {
	e := newGroupEnv(t)
	if rec := e.do(http.MethodPut, "all", "/x.txt", tokGroupWriter, "x"); rec.Code != http.StatusForbidden {
		t.Errorf("PUT with write on the group only = %d, want 403", rec.Code)
	}
	rec := e.do(http.MethodPut, "all", "/dir/x.txt", tokPublisher, "x")
	if rec.Code != http.StatusCreated || rec.Header().Get("Location") != "/repository/all/dir/x.txt" {
		t.Errorf("PUT through the group = %d %s", rec.Code, rec.Header().Get("Location"))
	}
	if rec := e.do(http.MethodGet, "a", "/dir/x.txt", tokAdmin, ""); rec.Body.String() != "x" {
		t.Errorf("the writable member lacks the file: %d", rec.Code)
	}
	if rec := e.do(http.MethodDelete, "all", "/dir/x.txt", tokPublisher, ""); rec.Code != http.StatusNoContent {
		t.Errorf("DELETE through the group = %d", rec.Code)
	}
	if rec := e.do(http.MethodPut, "ro", "/x.txt", tokAdmin, "x"); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("PUT to a group without a writable member = %d", rec.Code)
	}
}

func TestGroupListingDecodeFailure(t *testing.T) {
	e := newGroupEnv(t)
	e.put("b", "/f.txt", "f")
	e.members["a"] = format.Member{Name: "a", Type: config.TypeHosted, Format: config.FormatGeneric,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "not json") })}
	if got := groupListed(t, e.do(http.MethodGet, "all", "/", tokGroupReader, "")); !slices.Equal(got, []string{"f.txt"}) {
		t.Errorf("listing %v", got)
	}
	e.members["a"] = format.Member{Name: "a", Type: config.TypeHosted, Format: config.FormatGeneric,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, `{"path":"","entries":[{"name":"f.txt","path":"f.txt"}],"truncated":true}`)
		})}
	var l listing
	if err := json.Unmarshal(e.do(http.MethodGet, "all", "/", tokGroupReader, "").Body.Bytes(), &l); err != nil || !l.Truncated || len(l.Entries) != 1 {
		t.Errorf("truncated merge: %+v %v", l, err)
	}
}

func TestNewGroup(t *testing.T) {
	g := config.Repository{Name: "g", Format: config.FormatNPM, Type: config.TypeGroup, Group: &config.Group{Members: []string{"a"}}}
	if _, err := NewGroup(g, format.Deps{Members: groupMembers{}}); err == nil || !strings.Contains(err.Error(), "not generic") {
		t.Errorf("npm group: %v", err)
	}
	g.Format = config.FormatGeneric
	if _, err := NewGroup(g, format.Deps{}); err == nil {
		t.Error("NewGroup accepted Deps without Members")
	}
	h, err := NewGroup(g, format.Deps{Members: groupMembers{}})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/repository/other/x", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("outside the mount = %d", rec.Code)
	}
}

// TestGroupHostedMemberFailure: a failing member fails the listing and
// the file, even when a later member has them.
func TestGroupHostedMemberFailure(t *testing.T) {
	e := newGroupEnv(t)
	e.put("b", "/f.txt", "from b")
	e.members["a"] = format.Member{Name: "a", Type: config.TypeHosted, Format: config.FormatGeneric,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "store down", http.StatusInternalServerError)
		})}
	for _, p := range []string{"/", "/f.txt"} {
		rec := e.do(http.MethodGet, "all", p, tokGroupReader, "")
		if rec.Code != http.StatusInternalServerError || rec.Header().Get("Cache-Control") != "no-store" || strings.Contains(rec.Body.String(), "from b") {
			t.Errorf("%s with member a failing = %d %v %q", p, rec.Code, rec.Header(), rec.Body.String())
		}
	}
}
