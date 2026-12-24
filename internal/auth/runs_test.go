package auth

import (
	"context"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// runStore counts the reads for agent runs and fails them on demand.
type runStore struct {
	*testutil.Store
	gets, polls atomic.Int64
	fail        atomic.Bool
}

func (s *runStore) GetAgentRunByDigest(ctx context.Context, d string) (meta.AgentRun, error) {
	s.gets.Add(1)
	if s.fail.Load() {
		return meta.AgentRun{}, errStore
	}
	return s.Store.GetAgentRunByDigest(ctx, d)
}

func (s *runStore) ActiveAgentRuns(ctx context.Context, ids []int64, now time.Time) ([]int64, error) {
	s.polls.Add(1)
	if s.fail.Load() {
		return nil, errStore
	}
	return s.Store.ActiveAgentRuns(ctx, ids, now)
}

type runEnv struct {
	store *runStore
	clk   *clock
	log   *syncLog
	a     *Authenticator
}

func newRunEnv(t *testing.T, edit func(*Options), seed ...meta.RobotToken) *runEnv {
	t.Helper()
	e := &runEnv{store: &runStore{Store: testutil.NewStore()}, clk: &clock{t: t0}, log: &syncLog{}}
	for _, tok := range seed {
		if _, err := e.store.CreateRobotToken(t.Context(), tok); err != nil {
			t.Fatal(err)
		}
	}
	e.a = e.replica(t, edit)
	return e
}

func (e *runEnv) replica(t *testing.T, edit func(*Options)) *Authenticator {
	t.Helper()
	o := Options{Config: testConfig(t, false, ""), RobotTokens: e.store, AgentRuns: e.store, Now: e.clk.now,
		Logger: slog.New(slog.NewJSONHandler(e.log, nil)), RobotPollInterval: time.Hour}
	o.Config.Auth.AgentRuns.Enabled = true
	if edit != nil {
		edit(&o)
	}
	a, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// whoIs authenticates tok from remote.
func whoIs(t *testing.T, a *Authenticator, tok, remote string) (Identity, error) {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	if remote != "" {
		req.RemoteAddr = remote
	}
	return a.Authenticate(req)
}

// mint makes a run with the token parent, as the API does.
func mint(t *testing.T, a *Authenticator, store meta.AgentRuns, now time.Time, parent string, r meta.AgentRun) (string, meta.AgentRun) {
	t.Helper()
	id, err := whoIs(t, a, parent, "")
	if err != nil {
		t.Fatal(err)
	}
	p, err := a.RunParent(id)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := NewRunToken()
	if err != nil {
		t.Fatal(err)
	}
	r.SHA256, r.Principal, r.OwnerUserID, r.ParentKey, r.ParentRule = Hash(tok), p.Principal, p.OwnerUserID, p.Key, p.Rule
	r.AgentName, r.RunID, r.CreatedAt = "bot", "run-1", now
	if r.ExpiresAt.IsZero() {
		r.ExpiresAt = now.Add(time.Hour)
	}
	if r.Repositories == nil {
		r.Repositories = []string{"*"}
	}
	if r.Scopes == nil {
		r.Scopes = []string{"read"}
	}
	r, err = store.CreateAgentRun(t.Context(), r, meta.AgentRunLimits{Active: 100, Created: 100, Window: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	return tok, r
}

func (e *runEnv) mint(t *testing.T, parent string, r meta.AgentRun) (string, meta.AgentRun) {
	t.Helper()
	return mint(t, e.a, e.store, e.clk.now(), parent, r)
}

func works(t *testing.T, a *Authenticator, tok string) bool {
	t.Helper()
	_, err := whoIs(t, a, tok, "")
	if err != nil && !errors.Is(err, ErrInvalidToken) {
		t.Fatal(err)
	}
	return err == nil
}

// may lists what id may do, of a few things.
func may(a *Authenticator, id Identity) string {
	var out []string
	for _, repo := range []string{"npm", "pypi"} {
		for _, action := range []Action{ActionRead, ActionWrite, ActionDelete, ActionReplicate, ActionAdmin} {
			if a.Authorize(id, repo, action, map[bool]string{true: "", false: "@acme/tool"}[action == ActionReplicate || action == ActionAdmin]) == nil {
				out = append(out, repo+":"+action.String())
			}
		}
	}
	return strings.Join(out, " ")
}

func TestRunTokenShape(t *testing.T) {
	tok, err := NewRunToken()
	if err != nil || !ValidToken(tok) || !regexp.MustCompile("^"+RunTokenPattern+"$").MatchString(tok) {
		t.Errorf("%q, %v", tok, err)
	}
	if regexp.MustCompile(TokenPattern).MatchString(tok) {
		t.Errorf("%q looks like another token too", tok)
	}
}

// TestRunRights: a run may do what it asked for and its parent may, and it
// is its parent to everyone but for the run beside it.
func TestRunRights(t *testing.T) {
	const both = "npm:read npm:write npm:delete pypi:read pypi:write pypi:delete"
	all := []string{"read", "write", "delete"}
	for name, tt := range map[string]struct {
		repos, scopes, paths []string
		run                  meta.AgentRun
		want                 string
	}{
		"defaults":              {[]string{"*"}, all, nil, meta.AgentRun{}, "npm:read pypi:read"},
		"everything":            {[]string{"*"}, all, nil, meta.AgentRun{Scopes: all}, both},
		"one repository":        {[]string{"*"}, all, nil, meta.AgentRun{Scopes: all, Repositories: []string{"npm"}}, "npm:read npm:write npm:delete"},
		"* of a narrow parent":  {[]string{"npm"}, []string{"read"}, nil, meta.AgentRun{Scopes: all}, "npm:read"},
		"another repository":    {[]string{"npm"}, []string{"read"}, nil, meta.AgentRun{Repositories: []string{"pypi"}}, ""},
		"no admin":              {[]string{"*"}, []string{"admin"}, nil, meta.AgentRun{Scopes: []string{"read", "admin", "viewer", "replicate"}}, "npm:read pypi:read"},
		"of an admin":           {[]string{"*"}, []string{"admin"}, nil, meta.AgentRun{Scopes: all}, both},
		"no viewer":             {[]string{"*"}, []string{"viewer"}, nil, meta.AgentRun{Scopes: append(slices.Clone(all), "viewer")}, ""},
		"no replicate":          {[]string{"*"}, []string{"read", "replicate"}, nil, meta.AgentRun{Scopes: []string{"replicate"}}, ""},
		"parent's paths":        {[]string{"*"}, all, []string{"@acme/**"}, meta.AgentRun{Scopes: all}, both},
		"outside parent's path": {[]string{"*"}, all, []string{"@other/**"}, meta.AgentRun{Scopes: all, Paths: []string{"**"}}, ""},
		"outside own paths":     {[]string{"*"}, all, nil, meta.AgentRun{Scopes: all, Paths: []string{"@other/**"}}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			parent := robot("ci", tokRobot, tt.repos, tt.scopes)
			parent.Paths = tt.paths
			e := newRunEnv(t, nil, parent)
			tok, run := e.mint(t, tokRobot, tt.run)
			id, err := whoIs(t, e.a, tok, "")
			if err != nil {
				t.Fatal(err)
			}
			if got := may(e.a, id); got != tt.want {
				t.Errorf("may %q, want %q", got, tt.want)
			}
			if ti := id.Token(); id.Name() != "ci" || ti.Admin || ti.Viewer {
				t.Errorf("%q, %+v", id.Name(), ti)
			}
			if id.AgentRun() != (audit.Run{ID: run.ID, AgentName: "bot", Name: "run-1"}) {
				t.Errorf("run %+v", id.AgentRun())
			}
			if _, err := e.a.RunParent(id); !errors.Is(err, ErrNotRunParent) {
				t.Errorf("a run makes runs: %v", err)
			}
		})
	}
}

// TestRunReadPrefixes: what lists files by prefix follows the parent's paths.
func TestRunReadPrefixes(t *testing.T) {
	parent := robot("ci", tokRobot, []string{"*"}, []string{"read"})
	parent.Paths = []string{"team/a/**"}
	e := newRunEnv(t, nil, parent)
	for want, paths := range map[string][]string{"team/a": nil, "team/a/b": {"team/a/b/**"}} {
		tok, _ := e.mint(t, tokRobot, meta.AgentRun{Paths: paths})
		id, err := whoIs(t, e.a, tok, "")
		if err != nil {
			t.Fatal(err)
		}
		if got := e.a.ReadPrefixes(id, "npm"); !slices.Equal(got, []string{want}) {
			t.Errorf("paths %v: %v, want %s", paths, got, want)
		}
	}
}

// TestRunFollowsParent: whatever ends or narrows the parent does so to a run
// that is in use, without the run's row changing.
func TestRunFollowsParent(t *testing.T) {
	ctx := t.Context()
	poll := func(t *testing.T, e *runEnv) {
		t.Helper()
		if err := e.a.robots.load(ctx); err != nil {
			t.Fatal(err)
		}
	}
	for name, end := range map[string]func(*testing.T, *runEnv){
		"revoked": func(t *testing.T, e *runEnv) {
			if _, err := e.store.RevokeRobotToken(ctx, "ci", e.clk.now()); err != nil {
				t.Fatal(err)
			}
			poll(t, e)
		},
		"forgotten on this replica": func(_ *testing.T, e *runEnv) { e.a.ForgetRobotToken(Hash(tokRobot)) },
		"expired":                   func(_ *testing.T, e *runEnv) { e.clk.add(31 * time.Minute) },
	} {
		t.Run(name, func(t *testing.T) {
			parent := robot("ci", tokRobot, []string{"*"}, []string{"read"})
			parent.ExpiresAt = t0.Add(30 * time.Minute)
			e := newRunEnv(t, nil, parent)
			tok, _ := e.mint(t, tokRobot, meta.AgentRun{})
			if !works(t, e.a, tok) {
				t.Fatal("does not work")
			}
			end(t, e)
			if works(t, e.a, tok) {
				t.Error("still works")
			}
		})
	}
	t.Run("rotated", func(t *testing.T) {
		e := newRunEnv(t, nil, robot("ci", tokRobot, []string{"*"}, []string{"read"}))
		tok, _ := e.mint(t, tokRobot, meta.AgentRun{})
		now := e.clk.now()
		if _, err := e.store.RotateRobotToken(ctx, meta.RobotTokenRotation{Name: "ci", FromSHA256: Hash(tokRobot), SHA256: Hash(tokRotated),
			At: now, PreviousExpiresAt: now.Add(10 * time.Minute)}); err != nil {
			t.Fatal(err)
		}
		poll(t, e)
		if !works(t, e.a, tok) {
			t.Error("does not work in the overlap")
		}
		e.clk.add(11 * time.Minute)
		if works(t, e.a, tok) || !works(t, e.a, tokRotated) {
			t.Error("works after the overlap, or the new secret does not")
		}
	})
	t.Run("configuration", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "tokens.yaml")
		writeTokens(t, path, map[string]string{"file": tokFile})
		e := newRunEnv(t, func(o *Options) {
			o.Config = fileConfig(t, path)
			o.Config.Auth.AgentRuns.Enabled = true
		})
		tok, _ := e.mint(t, tokFile, meta.AgentRun{})
		id, err := whoIs(t, e.a, tok, "")
		if err != nil || may(e.a, id) != "pypi:read" {
			t.Fatalf("may %q, %v", may(e.a, id), err)
		}
		// The same secret under another name is another principal.
		writeTokens(t, path, map[string]string{"renamed": tokFile})
		if _, err := e.a.Reload(ctx); err != nil {
			t.Fatal(err)
		}
		if works(t, e.a, tok) {
			t.Error("works for a principal that is gone")
		}
	})
}

// TestRunFollowsAddress: a run works from where its parent does.
func TestRunFollowsAddress(t *testing.T) {
	parent := robot("ci", tokRobot, []string{"*"}, []string{"read"})
	parent.AllowedCIDRs = []string{"192.0.2.0/24"}
	e := newRunEnv(t, nil, parent)
	id, err := whoIs(t, e.a, tokRobot, "192.0.2.1:1")
	if err != nil {
		t.Fatal(err)
	}
	p, err := e.a.RunParent(id)
	if err != nil {
		t.Fatal(err)
	}
	tok, _ := NewRunToken()
	if _, err := e.store.CreateAgentRun(t.Context(), meta.AgentRun{SHA256: Hash(tok), Principal: p.Principal, ParentKey: p.Key, AgentName: "a", RunID: "1",
		Repositories: []string{"*"}, Scopes: []string{"read"}, CreatedAt: t0, ExpiresAt: t0.Add(time.Hour)}, meta.AgentRunLimits{Active: 1, Created: 1, Window: time.Hour}); err != nil {
		t.Fatal(err)
	}
	if _, err := whoIs(t, e.a, tok, "192.0.2.9:1"); err != nil {
		t.Errorf("inside: %v", err)
	}
	if _, err := whoIs(t, e.a, tok, "198.51.100.1:1"); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("outside: %v", err)
	}
}

// TestRunRevoke: the replica that revokes refuses at once, another at its next
// poll, and one that never saw the run refuses it too.
func TestRunRevoke(t *testing.T) {
	e := newRunEnv(t, nil, robot("ci", tokRobot, []string{"*"}, []string{"read"}))
	other, third := e.replica(t, nil), e.replica(t, nil)
	tok, run := e.mint(t, tokRobot, meta.AgentRun{})
	kept, _ := e.mint(t, tokRobot, meta.AgentRun{})
	for _, a := range []*Authenticator{e.a, other} {
		if !works(t, a, tok) || !works(t, a, kept) {
			t.Fatal("does not work")
		}
	}
	if _, err := e.store.RevokeAgentRun(t.Context(), run.ID, "ci", e.clk.now()); err != nil {
		t.Fatal(err)
	}
	e.a.ForgetAgentRun(run)
	if works(t, e.a, tok) || works(t, third, tok) {
		t.Error("works after the revoke")
	}
	if err := other.runs.load(t.Context()); err != nil {
		t.Fatal(err)
	}
	if works(t, other, tok) {
		t.Error("works on another replica after its poll")
	}
	for _, a := range []*Authenticator{e.a, other, third} {
		if !works(t, a, kept) || !works(t, a, tokRobot) {
			t.Error("the revoke ended more than the run")
		}
	}
	e.clk.add(time.Hour)
	if works(t, e.a, kept) {
		t.Error("works after its expiry")
	}
}

// TestRunQueries: a token costs one read on a replica, whatever its use, and
// so does one that is no run's; a poll without runs costs none.
func TestRunQueries(t *testing.T) {
	e := newRunEnv(t, nil, robot("ci", tokRobot, []string{"*"}, []string{"read"}))
	if err := e.a.runs.load(t.Context()); err != nil || e.store.polls.Load() != 0 {
		t.Errorf("a poll without runs: %d reads, %v", e.store.polls.Load(), err)
	}
	tok, _ := e.mint(t, tokRobot, meta.AgentRun{})
	done := make(chan error)
	for range 20 {
		go func() {
			req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
			req.Header.Set("Authorization", "Bearer "+tok)
			_, err := e.a.Authenticate(req)
			done <- err
		}()
	}
	for range 20 {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	if n := e.store.gets.Load(); n != 1 {
		t.Errorf("%d reads for 20 uses, want 1", n)
	}
	unknown, _ := NewRunToken()
	for range 3 {
		if works(t, e.a, unknown) {
			t.Error("an unknown token works")
		}
	}
	if n := e.store.gets.Load(); n != 2 {
		t.Errorf("%d reads, want one more for the unknown token", n)
	}
}

// TestRunStoreDown: known runs keep working while the store is down, until
// their expiry; others are refused, and not for longer than it is down.
func TestRunStoreDown(t *testing.T) {
	e := newRunEnv(t, nil, robot("ci", tokRobot, []string{"*"}, []string{"read"}))
	known, _ := e.mint(t, tokRobot, meta.AgentRun{})
	fresh, _ := e.mint(t, tokRobot, meta.AgentRun{})
	if !works(t, e.a, known) {
		t.Fatal("does not work")
	}
	e.store.fail.Store(true)
	if err := e.a.runs.load(t.Context()); !errors.Is(err, errStore) {
		t.Errorf("poll: %v", err)
	}
	if !works(t, e.a, known) || works(t, e.a, fresh) {
		t.Error("the store being down changed who gets in")
	}
	e.store.fail.Store(false)
	if !works(t, e.a, fresh) {
		t.Error("refused after the store came back")
	}
	if s := e.log.String(); strings.Contains(s, fresh) || strings.Contains(s, Hash(fresh)) {
		t.Error("the log has the token or its digest")
	}
}

func TestRunsOff(t *testing.T) {
	e := newRunEnv(t, nil, robot("ci", tokRobot, []string{"*"}, []string{"read"}))
	tok, _ := e.mint(t, tokRobot, meta.AgentRun{})
	off := e.replica(t, func(o *Options) { o.Config.Auth.AgentRuns.Enabled = false })
	if off.AgentRunsEnabled() || works(t, off, tok) {
		t.Error("works with auth.agent_runs off")
	}
}

// TestRunOfWorkload: an exchanged token makes runs, which end with it; the
// platform token does not, and a run is not exchanged.
func TestRunOfWorkload(t *testing.T) {
	store := testutil.NewStore()
	on := func(o *Options) { o.AgentRuns, o.Config.Auth.AgentRuns.Enabled = store, true }
	e := newFedEnv(t, false, withExchange(t), on)
	platform := e.ghToken("acme/app", "refs/heads/main", nil)
	id, err := whoIs(t, e.a, platform, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.a.RunParent(id); !errors.Is(err, ErrNotRunParent) || !strings.Contains(err.Error(), ExchangePath) {
		t.Errorf("a platform token: %v", err)
	}
	parent := mustExchange(t, e.a, platform)
	if id, err = whoIs(t, e.a, parent, ""); err != nil {
		t.Fatal(err)
	}
	p, err := e.a.RunParent(id)
	if err != nil || p.Rule != "release" || p.ExpiresAt.Sub(e.clock.Now()) > 15*time.Minute {
		t.Fatalf("%+v, %v", p, err)
	}
	tok, run := mint(t, e.a, store, e.clock.Now(), parent, meta.AgentRun{Scopes: RunScopes, ExpiresAt: p.ExpiresAt})
	if id, err = whoIs(t, e.a, tok, ""); err != nil {
		t.Fatal(err)
	}
	if id.Name() != "oidc:release:"+ghSub || may(e.a, id) != "npm:read npm:write" {
		t.Errorf("%q may %q", id.Name(), may(e.a, id))
	}
	if rec, out := exchange(t, e.a, http.MethodPost, "Bearer "+tok); rec.Code == http.StatusOK || out.Token != "" {
		t.Errorf("exchanged a run: %d", rec.Code)
	}

	// Another subject, rule or key is another parent.
	for name, change := range map[string]func(*meta.AgentRun){
		"subject": func(r *meta.AgentRun) { r.Principal += "x" },
		"rule":    func(r *meta.AgentRun) { r.ParentRule = "builder" },
		"key":     func(r *meta.AgentRun) { r.ParentKey = strings.Repeat("a", 64) },
	} {
		r := run
		change(&r)
		c, err := compileRun(r)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.a.runEntry(t.Context(), c, ""); !errors.Is(err, errRun) {
			t.Errorf("another %s: %v", name, err)
		}
	}
	// A replica whose rule changed refuses it, as it does the parent.
	changed := newFedEnv(t, false, withExchange(t), on, func(o *Options) {
		for i := range o.Config.Auth.Federation {
			o.Config.Auth.Federation[i].Repositories = []string{"pypi"}
		}
	})
	if works(t, changed.a, tok) {
		t.Error("works after its rule changed")
	}
}

// TestRunRateLimit: a run past its own limit leaves its parent's alone, and
// the parent's holds for the run too.
func TestRunRateLimit(t *testing.T) {
	e := newRunEnv(t, func(o *Options) {
		o.Config.Server.RateLimits = &config.RateLimits{PerPrincipal: limit(0.001, 5), PerAgentRun: limit(0.001, 2)}
	}, robot("ci", tokRobot, []string{"*"}, []string{"read"}))
	one, _ := e.mint(t, tokRobot, meta.AgentRun{})
	two, _ := e.mint(t, tokRobot, meta.AgentRun{})
	h := e.a.CountRequests(e.a.Middleware("npm", principalEcho))
	wantCodes(t, "the first run", codes(t, h, 4, "", "Bearer "+one), 200, 2, 429, 2)
	if rec := do(t, h, "", "Bearer "+one); !strings.Contains(rec.Body.String(), "the limit of this agent run") {
		t.Errorf("body %q", rec.Body)
	}
	wantCodes(t, "the second run", codes(t, h, 1, "", "Bearer "+two), 200, 1)
	wantCodes(t, "the parent", codes(t, h, 3, "", "Bearer "+tokRobot), 200, 2, 429, 1)
	if rec := do(t, h, "", "Bearer "+two); rec.Code != 429 || !strings.Contains(rec.Body.String(), `the limit of "ci"`) {
		t.Errorf("a run past its parent's limit: %d %q", rec.Code, rec.Body)
	}
}

// TestRunLinks: the download link a run was given ends with the run, though
// not one its parent was given.
func TestRunLinks(t *testing.T) {
	e := newRunEnv(t, func(o *Options) { o.Config.Auth.DownloadLinks.KeyFile = exchangeKey(t, testExchangeKey) },
		robot("ci", tokRobot, []string{"*"}, []string{"read"}))
	tok, run := e.mint(t, tokRobot, meta.AgentRun{})
	link := func(tok string) (q string) {
		do(t, e.a.Middleware("npm", http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { q = e.a.LinkQuery(r, "npm", "f.zip") })), "", "Bearer "+tok)
		return q
	}
	follow := func(a *Authenticator, q string) (int, audit.Run) {
		req := httptest.NewRequestWithContext(audit.TrackRun(t.Context()), http.MethodGet, "/repository/npm/f.zip"+q, nil)
		rec := httptest.NewRecorder()
		a.Middleware("npm", principalEcho).ServeHTTP(rec, req)
		_, noted := audit.NotedRun(req.Context())
		return rec.Code, noted
	}
	mine, parents := link(tok), link(tokRobot)
	if mine == "" || parents == "" {
		t.Fatal("no link")
	}
	if code, noted := follow(e.a, mine); code != 200 || noted.ID != run.ID {
		t.Errorf("link: %d, run %+v", code, noted)
	}
	if code, _ := follow(e.replica(t, func(o *Options) { o.Config.Auth.DownloadLinks.KeyFile = exchangeKey(t, testExchangeKey) }), mine); code != 200 {
		t.Errorf("link on another replica: %d", code)
	}
	if _, err := e.store.RevokeAgentRun(t.Context(), run.ID, "ci", e.clk.now()); err != nil {
		t.Fatal(err)
	}
	e.a.ForgetAgentRun(run)
	if code, _ := follow(e.a, mine); code != http.StatusUnauthorized {
		t.Errorf("link after the revoke: %d", code)
	}
	if code, noted := follow(e.a, parents); code != 200 || noted.ID != 0 {
		t.Errorf("the parent's link: %d, run %+v", code, noted)
	}
}

func TestRunParentBeyond(t *testing.T) {
	parent := robot("ci", tokRobot, nil, nil)
	parent.Repositories, parent.Scopes = []string{"npm"}, []string{"read", "write"}
	e := newRunEnv(t, nil, parent)
	id, err := whoIs(t, e.a, tokRobot, "")
	if err != nil {
		t.Fatal(err)
	}
	p, err := e.a.RunParent(id)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := hex.DecodeString(p.Key); err != nil || len(b) != 32 {
		t.Errorf("key %q", p.Key)
	}
	for _, tt := range []struct {
		repos, scopes, want []string
	}{
		{[]string{"npm"}, []string{"read", "write"}, nil},
		{[]string{"*"}, []string{"read"}, nil},
		{[]string{"*"}, []string{"read", "delete"}, []string{"delete on *"}},
		{[]string{"npm", "pypi"}, []string{"read"}, []string{"read on pypi"}},
		{[]string{"none"}, []string{"read"}, []string{"read on none"}},
	} {
		if got := p.Beyond(tt.repos, tt.scopes); !slices.Equal(got, tt.want) {
			t.Errorf("%v on %v: %v, want %v", tt.scopes, tt.repos, got, tt.want)
		}
	}
	if _, err := e.a.RunParent(Identity{}); !errors.Is(err, ErrNotRunParent) {
		t.Errorf("anonymous: %v", err)
	}
}

// TestRunFollowsOwner: a run of a personal token has what its owner has now.
func TestRunFollowsOwner(t *testing.T) {
	e := newRunEnv(t, nil)
	u := signIn(t, e.store, meta.UserRoleAdmin, t0)
	createOwned(t, e.store, "ada-laptop", tokOwned, u.ID, "read", "write")
	poll := func() {
		t.Helper()
		if err := e.a.ApplyRobotTokens(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	poll()
	tok, run := e.mint(t, tokOwned, meta.AgentRun{Scopes: RunScopes})
	want := func(what, rights string) {
		t.Helper()
		id, err := whoIs(t, e.a, tok, "")
		if err != nil || may(e.a, id) != rights || id.OwnerUserID() != u.ID {
			t.Errorf("%s: may %q, owner %d, %v; want %q", what, may(e.a, id), id.OwnerUserID(), err, rights)
		}
	}
	if run.OwnerUserID != u.ID {
		t.Errorf("owner %d", run.OwnerUserID)
	}
	want("admin", "npm:read npm:write pypi:read pypi:write")
	signIn(t, e.store, meta.UserRoleViewer, t0.Add(time.Second))
	poll()
	want("viewer", "npm:read pypi:read")
	if _, err := e.store.DisableUser(t.Context(), u.ID, t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	// As the admin API does with it.
	if _, err := e.store.RevokeRobotTokensByOwner(t.Context(), u.ID, t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	poll()
	if works(t, e.a, tok) {
		t.Error("works though its owner is disabled")
	}
}
