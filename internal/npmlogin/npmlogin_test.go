package npmlogin

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/oidc"
	"github.com/stowhouse/stowhouse/internal/session"
)

// The whole of a login against a real store is in internal/ui; these hold
// the service to what it answers when the store, the limiter or the token
// service refuse, which a real store does not do on demand.

var testNow = time.Date(2026, 5, 4, 12, 0, 0, 0, time.UTC)

// Made-up tokens: the one of the configuration, and the one fakeTokens mints.
//
//nolint:gosec // G101: neither is a credential of anything.
const (
	staticToken = "stw_static-secret"
	mintedToken = "stw_minted"
)

// fakeStore is a Store of logins by the hash of their id, with errors on
// demand.
type fakeStore struct {
	logins map[string]meta.NPMLogin
	users  map[int64]meta.User
	// putErr, takeErr and approveErr are returned by the call when set.
	putErr, takeErr, approveErr error
	denied                      []string
}

func (f *fakeStore) PutNPMLogin(_ context.Context, l meta.NPMLogin) error {
	if f.putErr != nil {
		return f.putErr
	}
	if f.logins == nil {
		f.logins = map[string]meta.NPMLogin{}
	}
	f.logins[l.IDHash] = l
	return nil
}

func (f *fakeStore) GetNPMLogin(_ context.Context, idHash string, now time.Time) (meta.NPMLogin, error) {
	l, ok := f.logins[idHash]
	if !ok || l.Approval.UserID != 0 || !l.ExpiresAt.After(now) {
		return meta.NPMLogin{}, meta.ErrNotFound
	}
	return l, nil
}

func (f *fakeStore) ApproveNPMLogin(ctx context.Context, idHash string, a meta.NPMLoginApproval, now time.Time) error {
	if f.approveErr != nil {
		return f.approveErr
	}
	l, err := f.GetNPMLogin(ctx, idHash, now)
	if err != nil {
		return err
	}
	l.Approval = a
	f.logins[idHash] = l
	return nil
}

func (f *fakeStore) DenyNPMLogin(_ context.Context, idHash string) error {
	f.denied = append(f.denied, idHash)
	delete(f.logins, idHash)
	return nil
}

func (f *fakeStore) TakeNPMLogin(_ context.Context, pollHash, repository string, now time.Time) (meta.NPMLogin, bool, error) {
	if f.takeErr != nil {
		return meta.NPMLogin{}, false, f.takeErr
	}
	for id, l := range f.logins {
		if l.PollHash != pollHash || l.Repository != repository || !l.ExpiresAt.After(now) {
			continue
		}
		if l.Approval.UserID == 0 {
			return l, false, nil
		}
		delete(f.logins, id)
		return l, true, nil
	}
	return meta.NPMLogin{}, false, meta.ErrNotFound
}

func (f *fakeStore) GetUser(_ context.Context, id int64) (meta.User, error) {
	u, ok := f.users[id]
	if !ok {
		return meta.User{}, meta.ErrNotFound
	}
	return u, nil
}

// fakeTokens records the tokens asked for.
type fakeTokens struct {
	checkErr, createErr error
	checked, created    []admin.TokenSpec
	actors, revoked     []string
}

func (f *fakeTokens) CheckToken(_ context.Context, spec admin.TokenSpec) error {
	f.checked = append(f.checked, spec)
	return f.checkErr
}

func (f *fakeTokens) CreateToken(_ context.Context, actor string, spec admin.TokenSpec) (admin.CreatedToken, error) {
	if f.createErr != nil {
		return admin.CreatedToken{}, f.createErr
	}
	f.created, f.actors = append(f.created, spec), append(f.actors, actor)
	return admin.CreatedToken{Token: meta.RobotToken{Name: spec.Name}, Secret: mintedToken}, nil
}

func (f *fakeTokens) RevokeToken(_ context.Context, _, name string) (meta.RobotToken, error) {
	f.revoked = append(f.revoked, name)
	return meta.RobotToken{Name: name}, nil
}

type fixture struct {
	svc    *Service
	cfg    *config.Config
	store  *fakeStore
	tokens *fakeTokens
	now    time.Time
}

// newFixture returns a Service over fakes, with the web UI on, the hosted
// repository "lib", the proxy "npm", the group "team" that publishes to lib
// and the group "mirror" that publishes nowhere. set may change the
// configuration before the service reads it.
func newFixture(t *testing.T, set func(*config.Config)) *fixture {
	t.Helper()
	f := &fixture{store: &fakeStore{users: map[int64]meta.User{7: {ID: 7, Role: meta.UserRoleAdmin}}}, tokens: &fakeTokens{}, now: testNow}
	f.cfg = &config.Config{
		Server: config.Server{BaseURL: "https://stow.example/"},
		UI:     config.UI{Enabled: true},
		Auth: config.Auth{Tokens: []config.Token{{Name: "static", SHA256: auth.Hash(staticToken),
			Repositories: []string{config.WildcardRepositories}, Scopes: []string{config.ScopeRead}}}},
		Repositories: []config.Repository{
			{Name: "lib", Format: config.FormatNPM, Type: config.TypeHosted},
			{Name: "npm", Format: config.FormatNPM, Type: config.TypeProxy},
			{Name: "team", Format: config.FormatNPM, Type: config.TypeGroup, Group: &config.Group{Members: []string{"lib", "npm"}, WritableMember: "lib"}},
			{Name: "mirror", Format: config.FormatNPM, Type: config.TypeGroup, Group: &config.Group{Members: []string{"npm"}}},
		},
	}
	if set != nil {
		set(f.cfg)
	}
	clock := func() time.Time { return f.now }
	a, err := auth.New(auth.Options{Config: f.cfg, Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	f.svc, err = New(Options{Config: f.cfg, Store: f.store, Tokens: f.tokens, Auth: a, Now: clock,
		Repository: func(name string) (config.Repository, bool) {
			for _, r := range f.cfg.Repositories {
				if r.Name == name {
					return r, true
				}
			}
			return config.Repository{}, false
		}})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// waiting stores a login on repo that waits for approval and returns the
// values of its loginUrl and doneUrl.
func (f *fixture) waiting(repo string) (id, poll string) {
	id, poll = "id-"+repo, "poll-"+repo
	_ = f.store.PutNPMLogin(context.Background(), meta.NPMLogin{IDHash: hash(id), PollHash: hash(poll), Repository: repo,
		ClientIP: "192.0.2.1", UserAgent: "npm/10", CreatedAt: f.now, ExpiresAt: f.now.Add(LoginTTL)})
	return id, poll
}

// approved is waiting, approved by user 7 with role.
func (f *fixture) approved(repo, role string, publish bool) (poll string) {
	id, poll := f.waiting(repo)
	l := f.store.logins[hash(id)]
	l.Approval = meta.NPMLoginApproval{UserID: 7, Principal: "alice", Role: role, Publish: publish}
	f.store.logins[hash(id)] = l
	return poll
}

type answer struct {
	code   int
	header http.Header
	body   map[string]any
	// passed is whether the request reached the handler behind.
	passed bool
}

func (f *fixture) do(t *testing.T, repo, method, path string, header map[string]string, body io.Reader) answer {
	t.Helper()
	var a answer
	h := f.svc.Handler(repo, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		a.passed = true
		w.WriteHeader(http.StatusTeapot)
	}))
	r := httptest.NewRequestWithContext(t.Context(), method, path, body)
	r.RemoteAddr = "192.0.2.1:4711"
	for k, v := range header {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	a.code, a.header = w.Code, w.Header()
	if !a.passed {
		if err := json.Unmarshal(w.Body.Bytes(), &a.body); err != nil {
			t.Fatalf("%s %s = %d %q, which is not JSON: %v", method, path, w.Code, w.Body, err)
		}
		if got := w.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("%s %s: Cache-Control %q, want no-store", method, path, got)
		}
	}
	return a
}

// asksForPassword reports whether npm answers a login request's status by
// asking for a password (see the package comment).
func asksForPassword(code int) bool {
	return code >= 400 && code < 500 || code == http.StatusInternalServerError
}

func TestNewRequiresItsParts(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	full := Options{Config: f.cfg, Store: f.store, Tokens: f.tokens, Auth: f.svc.auth, Repository: f.svc.repository}
	if _, err := New(full); err != nil {
		t.Fatalf("New with all that is required: %v", err)
	}
	for name, unset := range map[string]func(*Options){
		"Config":     func(o *Options) { o.Config = nil },
		"Store":      func(o *Options) { o.Store = nil },
		"Tokens":     func(o *Options) { o.Tokens = nil },
		"Auth":       func(o *Options) { o.Auth = nil },
		"Repository": func(o *Options) { o.Repository = nil },
	} {
		o := full
		unset(&o)
		if s, err := New(o); err == nil || s != nil {
			t.Errorf("New without %s = %v, %v; want an error", name, s, err)
		}
	}
}

func TestStart(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	// npm sends the token of its configuration along; it is not read, so
	// one that is nothing at all is no reason to refuse.
	a := f.do(t, "team", http.MethodPost, "/repository/team/-/v1/login",
		map[string]string{"Authorization": "Bearer \x01 not a token", "User-Agent": "npm/10.9.9 <b>\u202e\x00"}, strings.NewReader(`{"hostname":"x"}`))
	if a.code != http.StatusOK || a.passed {
		t.Fatalf("start = %d %v", a.code, a.body)
	}
	loginURL, _ := a.body["loginUrl"].(string)
	doneURL, _ := a.body["doneUrl"].(string)
	lu, err := url.Parse(loginURL)
	if err != nil || lu.Scheme+"://"+lu.Host+lu.Path != "https://stow.example/ui/npm-login" {
		t.Fatalf("loginUrl %q, want the approval page below server.base_url", loginURL)
	}
	du, err := url.Parse(doneURL)
	if err != nil || du.Scheme+"://"+du.Host+du.Path != "https://stow.example/repository/team/-/v1/done" {
		t.Fatalf("doneUrl %q, want the repository's done path below server.base_url", doneURL)
	}
	id, poll := lu.Query().Get("id"), du.Query().Get("id")
	if len(id) < 32 || len(poll) < 32 || id == poll {
		t.Fatalf("id %q and poll %q, want two independent random values", id, poll)
	}
	if len(f.store.logins) != 1 {
		t.Fatalf("stored %d logins, want 1", len(f.store.logins))
	}
	l, ok := f.store.logins[hash(id)]
	if !ok {
		t.Fatalf("the login is not stored under the hash of its id: %+v", f.store.logins)
	}
	want := meta.NPMLogin{IDHash: hash(id), PollHash: hash(poll), Repository: "team", ClientIP: "192.0.2.1",
		UserAgent: "npm/10.9.9 <b>", CreatedAt: testNow, ExpiresAt: testNow.Add(LoginTTL)}
	if l != want {
		t.Errorf("stored %+v\n  want %+v", l, want)
	}
	// Who sees one URL must not be able to work out the other, and the
	// store must hold neither value.
	for _, v := range []string{l.IDHash, l.PollHash} {
		if v == id || v == poll {
			t.Errorf("the store holds a value of a URL, not its hash")
		}
	}

	// A second start is another login.
	b := f.do(t, "team", http.MethodPost, "/repository/team/-/v1/login", nil, nil)
	if b.body["loginUrl"] == a.body["loginUrl"] || b.body["doneUrl"] == a.body["doneUrl"] || len(f.store.logins) != 2 {
		t.Errorf("a second start gave the URLs of the first: %v", b.body)
	}
}

// TestStartThatCannotGoOn: whatever is in the way of a login, npm is not
// answered with a status that makes it ask for a password.
func TestStartThatCannotGoOn(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		set  func(*config.Config)
		brk  func(*fixture)
		want int
	}{
		{"the web UI is off", func(c *config.Config) { c.UI.Enabled = false }, nil, http.StatusNotImplemented},
		{"no base URL to send the person to", func(c *config.Config) { c.Server.BaseURL = "" }, nil, http.StatusNotImplemented},
		{"the store fails", nil, func(f *fixture) { f.store.putErr = errors.New("connection refused") }, http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, tc.set)
			if tc.brk != nil {
				tc.brk(f)
			}
			a := f.do(t, "lib", http.MethodPost, "/repository/lib/-/v1/login", nil, nil)
			if a.code != tc.want || asksForPassword(a.code) {
				t.Errorf("start = %d %v, want %d", a.code, a.body, tc.want)
			}
			if msg, _ := a.body["error"].(string); msg == "" || strings.Contains(msg, "connection refused") {
				t.Errorf("error %q, want one that says what to do and not what the store said", msg)
			}
			if a.body["loginUrl"] != nil || len(f.store.logins) != 0 {
				t.Errorf("a login was started all the same: %v, %d stored", a.body, len(f.store.logins))
			}
		})
	}
}

func TestStartIsLimitedPerClient(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	for i := range startBurst {
		if a := f.do(t, "lib", http.MethodPost, "/repository/lib/-/v1/login", nil, nil); a.code != http.StatusOK {
			t.Fatalf("start %d of %d in a row = %d %v", i+1, startBurst, a.code, a.body)
		}
	}
	a := f.do(t, "lib", http.MethodPost, "/repository/lib/-/v1/login", nil, nil)
	if a.code != http.StatusServiceUnavailable || a.header.Get("Retry-After") == "" || asksForPassword(a.code) {
		t.Fatalf("start past the burst = %d %v %v, want 503 with Retry-After", a.code, a.header, a.body)
	}
	if len(f.store.logins) != startBurst {
		t.Errorf("%d logins stored, want the refused start to write nothing past %d", len(f.store.logins), startBurst)
	}
	// The limit is the client's, not the repository's or everyone's.
	if a := f.do(t, "team", http.MethodPost, "/repository/team/-/v1/login", nil, nil); a.code != http.StatusServiceUnavailable {
		t.Errorf("the same client on another repository = %d, want 503", a.code)
	}
	h := f.svc.Handler("lib", http.NotFoundHandler())
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/repository/lib/-/v1/login", nil)
	r.RemoteAddr = "198.51.100.9:1"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Errorf("another client = %d %s, want 200", w.Code, w.Body)
	}
	// Time gives the first client an attempt back.
	f.now = f.now.Add(startRefill)
	if a := f.do(t, "lib", http.MethodPost, "/repository/lib/-/v1/login", nil, nil); a.code != http.StatusOK {
		t.Errorf("start after the refill = %d %v, want 200", a.code, a.body)
	}
}

func TestDone(t *testing.T) {
	t.Parallel()
	const over, waits = "over", "waits"
	for _, tc := range []struct {
		name string
		set  func(*config.Config)
		// prepare returns the value of the doneUrl to poll with.
		prepare func(f *fixture) string
		// want is over (200, npm-notice, no token), waits (202), "token"
		// or "503".
		want string
	}{
		{"waiting for approval", nil, func(f *fixture) string { _, p := f.waiting("lib"); return p }, waits},
		{"approved", nil, func(f *fixture) string { return f.approved("lib", meta.UserRoleAdmin, false) }, "token"},
		{"never started", nil, func(*fixture) string { return "nothing" }, over},
		{"no id", nil, func(*fixture) string { return "" }, over},
		{"the value of the loginUrl", nil, func(f *fixture) string { id, _ := f.waiting("lib"); return id }, over},
		{"of another repository", nil, func(f *fixture) string { return f.approved("team", meta.UserRoleAdmin, false) }, over},
		{"expired", nil, func(f *fixture) string {
			p := f.approved("lib", meta.UserRoleAdmin, false)
			f.now = f.now.Add(LoginTTL)
			return p
		}, over},
		{"the web UI went off", func(c *config.Config) { c.UI.Enabled = false },
			func(f *fixture) string { return f.approved("lib", meta.UserRoleAdmin, false) }, over},
		{"the store fails", nil, func(f *fixture) string {
			f.store.takeErr = errors.New("connection refused")
			return f.approved("lib", meta.UserRoleAdmin, false)
		}, "503"},
		{"the approver is gone", nil, func(f *fixture) string {
			delete(f.store.users, 7)
			return f.approved("lib", meta.UserRoleAdmin, false)
		}, over},
		{"the approver is no admin any more", nil, func(f *fixture) string {
			f.store.users[7] = meta.User{ID: 7, Role: meta.UserRoleViewer}
			return f.approved("lib", meta.UserRoleAdmin, false)
		}, over},
		{"the approval was by a viewer", nil, func(f *fixture) string { return f.approved("lib", meta.UserRoleViewer, false) }, over},
		{"the token is refused", nil, func(f *fixture) string {
			f.tokens.createErr = errors.New("too many tokens")
			return f.approved("lib", meta.UserRoleAdmin, false)
		}, over},
		{"the repository is gone", nil, func(f *fixture) string {
			p := f.approved("lib", meta.UserRoleAdmin, false)
			f.cfg.Repositories[0].Name = "renamed"
			return p
		}, over},
		{"nothing to publish to any more", nil, func(f *fixture) string {
			p := f.approved("lib", meta.UserRoleAdmin, true)
			f.cfg.Repositories[0].Type = config.TypeProxy
			return p
		}, over},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, tc.set)
			poll := tc.prepare(f)
			const repo = "lib"
			a := f.do(t, repo, http.MethodGet, "/repository/"+repo+"/-/v1/done?id="+url.QueryEscape(poll),
				map[string]string{"Authorization": "Bearer stw_expired"}, nil)
			if asksForPassword(a.code) || a.passed {
				t.Fatalf("poll = %d %v, which npm answers by asking for a password", a.code, a.body)
			}
			token, _ := a.body["token"].(string)
			switch tc.want {
			case waits:
				if a.code != http.StatusAccepted || a.header.Get("Retry-After") != pollSeconds || token != "" {
					t.Errorf("poll = %d %v %v, want 202 with Retry-After", a.code, a.header, a.body)
				}
			case over:
				if a.code != http.StatusOK || a.header.Get("npm-notice") == "" || token != "" {
					t.Errorf("poll = %d %v %v, want 200 with a notice and no token", a.code, a.header, a.body)
				}
				if len(f.tokens.created) != 0 {
					t.Errorf("a token was minted and not handed out: %+v", f.tokens.created)
				}
			case "503":
				if a.code != http.StatusServiceUnavailable || token != "" || strings.Contains(a.body["error"].(string), "connection refused") {
					t.Errorf("poll = %d %v, want 503 that does not say what the store said", a.code, a.body)
				}
			case "token":
				if a.code != http.StatusOK || token != mintedToken {
					t.Fatalf("poll = %d %v, want the token", a.code, a.body)
				}
				if !reflect.DeepEqual(f.tokens.actors, []string{"alice"}) {
					t.Errorf("minted as %q, want the approver", f.tokens.actors)
				}
				// Collected at most once.
				b := f.do(t, repo, http.MethodGet, "/repository/"+repo+"/-/v1/done?id="+url.QueryEscape(poll), nil, nil)
				if tok, _ := b.body["token"].(string); tok != "" || b.code != http.StatusOK || b.header.Get("npm-notice") == "" || len(f.tokens.created) != 1 {
					t.Errorf("second poll = %d %v, %d tokens minted; want one token for one login", b.code, b.body, len(f.tokens.created))
				}
			}
		})
	}
}

// TestDoneWaitsUntilApproved: a poll before the approval takes nothing
// away from the one after it.
func TestDoneWaitsUntilApproved(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	id, poll := f.waiting("lib")
	path := "/repository/lib/-/v1/done?id=" + poll
	for range 3 {
		if a := f.do(t, "lib", http.MethodGet, path, nil, nil); a.code != http.StatusAccepted {
			t.Fatalf("poll before the approval = %d %v", a.code, a.body)
		}
	}
	caller := session.Identity{Principal: "alice", Role: oidc.RoleAdmin, Via: session.ViaSession, UserID: 7}
	if err := f.svc.Approve(t.Context(), caller, id, false, "203.0.113.5"); err != nil {
		t.Fatal(err)
	}
	if a := f.do(t, "lib", http.MethodGet, path, nil, nil); a.code != http.StatusOK || a.body["token"] != mintedToken {
		t.Fatalf("poll after the approval = %d %v", a.code, a.body)
	}
}

func TestDoneIsLimitedPerClient(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	poll := f.approved("lib", meta.UserRoleAdmin, false)
	for range pollBurst {
		f.do(t, "lib", http.MethodGet, "/repository/lib/-/v1/done?id=guess", nil, nil)
	}
	// Past the burst a poll is told to wait, the right value or not, and
	// takes nothing.
	a := f.do(t, "lib", http.MethodGet, "/repository/lib/-/v1/done?id="+poll, nil, nil)
	if a.code != http.StatusAccepted || a.header.Get("Retry-After") != pollSeconds || a.body["token"] != nil {
		t.Fatalf("poll past the burst = %d %v", a.code, a.body)
	}
	f.now = f.now.Add(pollRefill)
	if a := f.do(t, "lib", http.MethodGet, "/repository/lib/-/v1/done?id="+poll, nil, nil); a.body["token"] != mintedToken {
		t.Errorf("poll after the refill = %d %v, want the token", a.code, a.body)
	}
}

// failingBody fails the test when the handler reads it.
type failingBody struct{ t *testing.T }

func (b failingBody) Read([]byte) (int, error) {
	b.t.Error("the body of a password login was read")
	return 0, io.EOF
}

func TestPasswordLoginIsRefusedUnread(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	a := f.do(t, "lib", http.MethodPut, "/repository/lib/-/user/org.couchdb.user:alice", nil, failingBody{t})
	if a.code != http.StatusForbidden || a.passed {
		t.Fatalf("password login = %d %v", a.code, a.body)
	}
	if msg, _ := a.body["error"].(string); !strings.Contains(msg, "--auth-type=web") {
		t.Errorf("error %q, want it to name the login that works", msg)
	}
}

func TestOtherRequestsPass(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/repository/lib/left-pad"},
		{http.MethodGet, "/repository/lib/-/whoami"},
		{http.MethodGet, "/repository/lib/-/v1/login"},
		{http.MethodPost, "/repository/lib/-/v1/done"},
		{http.MethodPost, "/repository/lib/-/v1/login/"},
		{http.MethodGet, "/repository/lib/-/user/org.couchdb.user:alice"},
		{http.MethodDelete, "/repository/lib/-/user/org.couchdb.user:alice"},
		{http.MethodPut, "/repository/lib/-/user"},
		// The endpoints of another repository are not this handler's.
		{http.MethodPost, "/repository/team/-/v1/login"},
		// A package may be called what an endpoint is.
		{http.MethodPut, "/repository/lib/@scope%2f-%2fuser%2fx"},
	} {
		if a := f.do(t, "lib", tc.method, tc.path, nil, nil); !a.passed {
			t.Errorf("%s %s = %d %v, want it passed to the repository", tc.method, tc.path, a.code, a.body)
		}
	}
	if len(f.store.logins) != 0 {
		t.Errorf("a login was started: %+v", f.store.logins)
	}
}

func TestLogoutRefusals(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		path      string
		header    string
		want      int
		challenge bool
		// msg is a part of the error that tells the refusals apart.
		msg string
	}{
		{"no token", "/repository/lib/-/user/token/" + staticToken, "", http.StatusUnauthorized, true, "not valid"},
		{"a token nobody has", "/repository/lib/-/user/token/stw_unknown", "Bearer stw_unknown", http.StatusUnauthorized, true, "not valid"},
		{"the token of another in the path", "/repository/lib/-/user/token/stw_other", "Bearer " + staticToken, http.StatusForbidden, false, "only the token it authenticates with"},
		{"no token in the path", "/repository/lib/-/user/token/", "Bearer " + staticToken, http.StatusForbidden, false, "only the token it authenticates with"},
		{"the token as a part of the path", "/repository/lib/-/user/token/" + staticToken + "/x", "Bearer " + staticToken, http.StatusForbidden, false, "only the token it authenticates with"},
		// A token of the configuration is nobody's own.
		{"a token not issued to a person", "/repository/lib/-/user/token/" + staticToken, "Bearer " + staticToken, http.StatusForbidden, false, "not issued to a person"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, nil)
			h := map[string]string{}
			if tc.header != "" {
				h["Authorization"] = tc.header
			}
			a := f.do(t, "lib", http.MethodDelete, tc.path, h, nil)
			if a.code != tc.want || a.passed {
				t.Errorf("logout = %d %v, want %d", a.code, a.body, tc.want)
			}
			if msg, _ := a.body["error"].(string); !strings.Contains(msg, tc.msg) {
				t.Errorf("error %q, want one with %q", msg, tc.msg)
			}
			if got := a.header.Get("WWW-Authenticate") != ""; got != tc.challenge {
				t.Errorf("WWW-Authenticate %q, want a challenge: %t", a.header.Get("WWW-Authenticate"), tc.challenge)
			}
			if len(f.tokens.revoked) != 0 {
				t.Errorf("revoked %q", f.tokens.revoked)
			}
		})
	}
}

func TestSpec(t *testing.T) {
	t.Parallel()
	read, readWrite := []string{config.ScopeRead}, []string{config.ScopeRead, config.ScopeWrite}
	for _, tc := range []struct {
		name    string
		repo    string
		publish bool
		roles   bool
		// Without repository roles the token has repos and scopes, with
		// them grants.
		repos, scopes []string
		grants        []meta.RobotGrant
		err           string
	}{
		{"read a hosted repository", "lib", false, false, []string{"lib"}, read, nil, ""},
		{"publish to a hosted repository", "lib", true, false, []string{"lib"}, readWrite, nil, ""},
		{"read a proxy", "npm", false, false, []string{"npm"}, read, nil, ""},
		{"publish to a proxy", "npm", true, false, nil, nil, nil, "publish"},
		{"read a group", "team", false, false, []string{"team"}, read, nil, ""},
		{"publish through a group", "team", true, false, []string{"team", "lib"}, readWrite, nil, ""},
		{"publish through a group that takes nothing", "mirror", true, false, nil, nil, nil, "publish"},
		{"a repository that is gone", "gone", false, false, nil, nil, nil, ErrGone.Error()},

		{"roles: read a hosted repository", "lib", false, true, nil, nil, []meta.RobotGrant{{Repositories: []string{"lib"}, Scopes: read}}, ""},
		{"roles: publish to a hosted repository", "lib", true, true, nil, nil, []meta.RobotGrant{{Repositories: []string{"lib"}, Scopes: readWrite}}, ""},
		{"roles: read a group", "team", false, true, nil, nil, []meta.RobotGrant{{Repositories: []string{"team"}, Scopes: read}}, ""},
		// The group is only read; write is where the publish goes.
		{"roles: publish through a group", "team", true, true, nil, nil,
			[]meta.RobotGrant{{Repositories: []string{"team"}, Scopes: read}, {Repositories: []string{"lib"}, Scopes: readWrite}}, ""},
		{"roles: publish to a proxy", "npm", true, true, nil, nil, nil, "publish"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, func(c *config.Config) { c.Auth.RepositoryRoles.Enabled = tc.roles })
			l := meta.NPMLogin{Repository: tc.repo, Approval: meta.NPMLoginApproval{UserID: 7, Principal: "alice", Role: meta.UserRoleAdmin, Publish: tc.publish}}
			spec, err := f.svc.spec(l, meta.UserRoleViewer)
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("spec = %+v, %v; want an error about %q", spec, err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(spec.Repositories, tc.repos) || !reflect.DeepEqual(spec.Scopes, tc.scopes) || !reflect.DeepEqual(spec.Grants, tc.grants) {
				t.Errorf("spec repositories %q scopes %q grants %+v\n want %q %q %+v", spec.Repositories, spec.Scopes, spec.Grants, tc.repos, tc.scopes, tc.grants)
			}
			// The owner is the approver and the role the one given, which
			// mint has capped; the token ends.
			if spec.OwnerUserID != 7 || spec.OwnerRole != meta.UserRoleViewer {
				t.Errorf("owner %d with role %q, want 7 as viewer", spec.OwnerUserID, spec.OwnerRole)
			}
			if !spec.ExpiresAt.Equal(testNow.Add(TokenTTL)) || spec.NeverExpires {
				t.Errorf("expires %v (never: %t), want %v", spec.ExpiresAt, spec.NeverExpires, testNow.Add(TokenTTL))
			}
			if len(spec.Paths) != 0 || len(spec.AllowedCIDRs) != 0 {
				t.Errorf("spec is limited by more than nobody chose: %+v", spec)
			}
			other, err := f.svc.spec(l, meta.UserRoleViewer)
			if err != nil || !strings.HasPrefix(spec.Name, "npm-login-") || other.Name == spec.Name {
				t.Errorf("names %q and %q, want two of npm-login-<random>", spec.Name, other.Name)
			}
		})
	}
}

// TestSpecNeverDeletesOrAdministers holds every token a login can give to
// read and write, whoever approves.
func TestSpecNeverDeletesOrAdministers(t *testing.T) {
	t.Parallel()
	for _, roles := range []bool{false, true} {
		f := newFixture(t, func(c *config.Config) { c.Auth.RepositoryRoles.Enabled = roles })
		for _, repo := range []string{"lib", "npm", "team", "mirror"} {
			for _, publish := range []bool{false, true} {
				spec, err := f.svc.spec(meta.NPMLogin{Repository: repo, Approval: meta.NPMLoginApproval{UserID: 7, Role: meta.UserRoleAdmin, Publish: publish}}, meta.UserRoleAdmin)
				if err != nil {
					continue
				}
				scopes, repos := spec.Scopes, spec.Repositories
				for _, g := range spec.Grants {
					scopes, repos = append(scopes, g.Scopes...), append(repos, g.Repositories...)
				}
				for _, s := range scopes {
					if s != config.ScopeRead && (s != config.ScopeWrite || !publish) {
						t.Errorf("roles %t, %s, publish %t: scope %q", roles, repo, publish, s)
					}
				}
				for _, r := range repos {
					if r != repo && r != "lib" {
						t.Errorf("roles %t, %s, publish %t: a token for %q", roles, repo, publish, r)
					}
				}
			}
		}
	}
}

func TestTokenLifetime(t *testing.T) {
	t.Parallel()
	day := 24 * time.Hour
	for _, tc := range []struct {
		name string
		auth config.Auth
		want time.Duration
	}{
		{"nothing configured", config.Auth{}, TokenTTL},
		{"a default", config.Auth{DefaultTokenLifetime: config.Duration(7 * day)}, 7 * day},
		{"a maximum below TokenTTL", config.Auth{MaxTokenLifetime: config.Duration(30 * day)}, 30 * day},
		{"a maximum above TokenTTL", config.Auth{MaxTokenLifetime: config.Duration(365 * day)}, TokenTTL},
		{"a default above the maximum", config.Auth{DefaultTokenLifetime: config.Duration(60 * day), MaxTokenLifetime: config.Duration(30 * day)}, 30 * day},
	} {
		if got := TokenLifetime(tc.auth); got != tc.want {
			t.Errorf("%s: TokenLifetime = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestMintCapsTheRole(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name            string
		approvedAs, now string
		want            string
	}{
		{"unchanged", meta.UserRoleAdmin, meta.UserRoleAdmin, meta.UserRoleAdmin},
		{"demoted since the approval", meta.UserRoleAdmin, meta.UserRoleNone, meta.UserRoleNone},
		// A promotion after the approval gives the token nothing the
		// approving session did not have.
		{"promoted since the approval", meta.UserRoleViewer, meta.UserRoleAdmin, meta.UserRoleViewer},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, func(c *config.Config) { c.Auth.RepositoryRoles.Enabled = true })
			f.store.users[7] = meta.User{ID: 7, Role: tc.now}
			poll := f.approved("lib", tc.approvedAs, true)
			a := f.do(t, "lib", http.MethodGet, "/repository/lib/-/v1/done?id="+poll, nil, nil)
			if a.body["token"] != mintedToken || len(f.tokens.created) != 1 {
				t.Fatalf("poll = %d %v", a.code, a.body)
			}
			if got := f.tokens.created[0]; got.OwnerRole != tc.want || got.OwnerUserID != 7 {
				t.Errorf("minted for user %d as %q, want 7 as %q", got.OwnerUserID, got.OwnerRole, tc.want)
			}
		})
	}
}

func TestApprove(t *testing.T) {
	t.Parallel()
	alice := session.Identity{Principal: "alice", Role: oidc.RoleAdmin, Via: session.ViaSession, UserID: 7}
	t.Run("records who approved and for what", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, nil)
		id, _ := f.waiting("team")
		if err := f.svc.Approve(t.Context(), alice, id, true, "203.0.113.5"); err != nil {
			t.Fatal(err)
		}
		want := meta.NPMLoginApproval{UserID: 7, Principal: "alice", Role: meta.UserRoleAdmin, Publish: true}
		if got := f.store.logins[hash(id)].Approval; got != want {
			t.Errorf("approval %+v, want %+v", got, want)
		}
		// The token was checked as it will be minted, and not minted yet.
		if len(f.tokens.checked) != 1 || len(f.tokens.created) != 0 {
			t.Fatalf("checked %d and created %d tokens, want 1 and 0", len(f.tokens.checked), len(f.tokens.created))
		}
		if c := f.tokens.checked[0]; !reflect.DeepEqual(c.Repositories, []string{"team", "lib"}) || c.OwnerUserID != 7 {
			t.Errorf("checked %+v", c)
		}
		// Approved at most once.
		if err := f.svc.Approve(t.Context(), alice, id, true, ""); !errors.Is(err, ErrGone) {
			t.Errorf("second approval: %v, want ErrGone", err)
		}
	})
	t.Run("only a session approves", func(t *testing.T) {
		t.Parallel()
		for _, caller := range []session.Identity{
			{Principal: "robot", Role: oidc.RoleAdmin, Via: session.ViaToken, OwnerUserID: 7},
			{Principal: "alice", Role: oidc.RoleAdmin, Via: session.ViaToken, UserID: 7},
			{Principal: "ghost", Role: oidc.RoleAdmin, Via: session.ViaSession},
		} {
			f := newFixture(t, nil)
			id, _ := f.waiting("lib")
			if err := f.svc.Approve(t.Context(), caller, id, false, ""); err == nil || errors.Is(err, ErrGone) {
				t.Errorf("Approve as %+v: %v, want a refusal", caller, err)
			}
			if f.store.logins[hash(id)].Approval != (meta.NPMLoginApproval{}) || len(f.tokens.checked) != 0 {
				t.Errorf("Approve as %+v changed the login", caller)
			}
		}
	})
	for _, tc := range []struct {
		name    string
		prepare func(f *fixture, id string) string
		publish bool
		repo    string
		gone    bool
	}{
		{"an unknown id", func(*fixture, string) string { return "nothing" }, false, "lib", true},
		{"the value of the doneUrl", func(*fixture, string) string { return "poll-lib" }, false, "lib", true},
		{"an expired login", func(f *fixture, id string) string { f.now = f.now.Add(LoginTTL); return id }, false, "lib", true},
		{"lost to another approval", func(f *fixture, id string) string { f.store.approveErr = meta.ErrNotFound; return id }, false, "lib", true},
		{"a repository that is gone", func(f *fixture, id string) string { f.cfg.Repositories[0].Name = "renamed"; return id }, false, "lib", true},
		{"a token the service refuses", func(f *fixture, id string) string { f.tokens.checkErr = errors.New("too many tokens"); return id }, false, "lib", false},
		{"publish where nothing is published", func(_ *fixture, id string) string { return id }, true, "npm", false},
		{"a store that fails", func(f *fixture, id string) string { f.store.approveErr = errors.New("connection refused"); return id }, false, "lib", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, nil)
			id, _ := f.waiting(tc.repo)
			err := f.svc.Approve(t.Context(), alice, tc.prepare(f, id), tc.publish, "")
			if err == nil || errors.Is(err, ErrGone) != tc.gone {
				t.Fatalf("Approve: %v; want an error, ErrGone: %t", err, tc.gone)
			}
			if l, ok := f.store.logins[hash(id)]; ok && l.Approval != (meta.NPMLoginApproval{}) {
				t.Errorf("the login is approved all the same: %+v", l.Approval)
			}
		})
	}
}

func TestPending(t *testing.T) {
	t.Parallel()
	admin := session.Identity{Principal: "alice", Role: oidc.RoleAdmin, Via: session.ViaSession, UserID: 7}
	viewer := session.Identity{Principal: "bob", Role: oidc.RoleViewer, Via: session.ViaSession, UserID: 8}
	for _, tc := range []struct {
		name      string
		repo      string
		caller    session.Identity
		publishTo string
	}{
		{"an admin on a hosted repository", "lib", admin, "lib"},
		{"an admin on a group", "team", admin, "lib"},
		{"an admin on a proxy", "npm", admin, ""},
		{"an admin on a group that takes nothing", "mirror", admin, ""},
		{"a viewer may not publish", "lib", viewer, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, nil)
			id, poll := f.waiting(tc.repo)
			p, err := f.svc.Pending(t.Context(), tc.caller, id)
			if err != nil {
				t.Fatal(err)
			}
			want := Pending{Repository: tc.repo, ClientIP: "192.0.2.1", UserAgent: "npm/10", CreatedAt: testNow, ExpiresAt: testNow.Add(LoginTTL), PublishTo: tc.publishTo}
			if p != want {
				t.Errorf("Pending = %+v\n   want %+v", p, want)
			}
			// The doneUrl cannot show, and so cannot approve, a login.
			if _, err := f.svc.Pending(t.Context(), tc.caller, poll); !errors.Is(err, ErrGone) {
				t.Errorf("Pending by the value of the doneUrl: %v, want ErrGone", err)
			}
		})
	}
	t.Run("gone", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, nil)
		id, _ := f.waiting("lib")
		if _, err := f.svc.Pending(t.Context(), admin, "nothing"); !errors.Is(err, ErrGone) {
			t.Errorf("an unknown id: %v, want ErrGone", err)
		}
		f.cfg.Repositories[0].Name = "renamed"
		if _, err := f.svc.Pending(t.Context(), admin, id); !errors.Is(err, ErrGone) {
			t.Errorf("a login of a repository that is gone: %v, want ErrGone", err)
		}
	})
}

func TestDeny(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	id, poll := f.waiting("lib")
	caller := session.Identity{Principal: "alice", Via: session.ViaSession, UserID: 7}
	if err := f.svc.Deny(t.Context(), caller, id); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(f.store.denied, []string{hash(id)}) {
		t.Errorf("denied %q, want the hash of the id", f.store.denied)
	}
	a := f.do(t, "lib", http.MethodGet, "/repository/lib/-/v1/done?id="+poll, nil, nil)
	if a.code != http.StatusOK || a.header.Get("npm-notice") == "" || a.body["token"] != nil {
		t.Errorf("poll after the denial = %d %v", a.code, a.body)
	}
	if err := f.svc.Approve(t.Context(), session.Identity{Principal: "alice", Role: oidc.RoleAdmin, Via: session.ViaSession, UserID: 7}, id, false, ""); !errors.Is(err, ErrGone) {
		t.Errorf("Approve after the denial: %v, want ErrGone", err)
	}
}

func TestPrintable(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, in, want string }{
		{"what npm sends", "npm/10.9.9 node/v22.1.0 linux x64 workspaces/false", "npm/10.9.9 node/v22.1.0 linux x64 workspaces/false"},
		{"empty", "", ""},
		{"markup is the page's to escape", "<script>alert(1)</script>", "<script>alert(1)</script>"},
		{"control characters", "a\x00b\x1b[31mc\r\nd\x7f", "ab[31mcd"},
		{"a right-to-left override", "npm\u202e/10", "npm/10"},
		{"a zero-width space and a byte order mark", "n\u200bp\ufeffm", "npm"},
		{"other scripts stay", "npm/ünïcödé 日本", "npm/ünïcödé 日本"},
		{"bytes that are not UTF-8", "a\xffb\xc3", "ab"},
		{"cut at the limit", strings.Repeat("a", maxUserAgent+10), strings.Repeat("a", maxUserAgent)},
		{"exactly the limit", strings.Repeat("a", maxUserAgent), strings.Repeat("a", maxUserAgent)},
		// The cut is in bytes and must not leave half a character.
		{"cut inside a character", strings.Repeat("a", maxUserAgent-1) + "é", strings.Repeat("a", maxUserAgent-1)},
		{"removal first, then the cut", strings.Repeat("\x00", 300) + "npm", "npm"},
	} {
		got := printable(tc.in)
		if got != tc.want {
			t.Errorf("%s: printable(%q) = %q, want %q", tc.name, tc.in, got, tc.want)
		}
		if len(got) > maxUserAgent {
			t.Errorf("%s: %d bytes, more than %d", tc.name, len(got), maxUserAgent)
		}
	}
}

func TestRedactPath(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ in, want string }{
		{"/repository/lib/-/user/token/stw_secret", "/repository/lib/-/user/[redacted]"},
		{"/repository/lib/-/user/org.couchdb.user:alice", "/repository/lib/-/user/[redacted]"},
		{"/repository/lib/-/user/token/stw%2Fsecret/more", "/repository/lib/-/user/[redacted]"},
		// Nothing follows, so nothing is hidden.
		{"/repository/lib/-/user/", "/repository/lib/-/user/"},
		{"/repository/lib/-/user", "/repository/lib/-/user"},
		{"/repository/lib/-/v1/login", "/repository/lib/-/v1/login"},
		{"/repository/lib/left-pad", "/repository/lib/left-pad"},
		{"/repository/lib/-/whoami", "/repository/lib/-/whoami"},
		{"", ""},
	} {
		if got := RedactPath(tc.in); got != tc.want {
			t.Errorf("RedactPath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
