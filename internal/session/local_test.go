package session

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/oidc"
	"github.com/stowhouse/stowhouse/internal/users"
)

const (
	localBase = "https://stowhouse.example.com"
	goodPass  = "correct horse battery staple"
)

// countingHasher counts the password work sign-in asks for, so a test can
// check that a path hashed without timing it.
type countingHasher struct {
	h                     passwordHasher
	hash, verify, unknown atomic.Int32
}

func (c *countingHasher) Hash(ctx context.Context, p string) (string, error) {
	c.hash.Add(1)
	return c.h.Hash(ctx, p)
}

func (c *countingHasher) Verify(ctx context.Context, p, enc string) (bool, bool, error) {
	c.verify.Add(1)
	return c.h.Verify(ctx, p, enc)
}

func (c *countingHasher) VerifyUnknown(ctx context.Context, p string) error {
	c.unknown.Add(1)
	return c.h.VerifyUnknown(ctx, p)
}

func (c *countingHasher) works() int32 { return c.verify.Load() + c.unknown.Load() }

// cheapParams keep the tests fast; the stored hashes use them too, so no
// sign-in rehashes unless a test stores a weaker one.
var cheapParams = users.Params{MemoryKiB: 8 * 1024, Iterations: 2, Parallelism: 1}

type localHarness struct {
	*harness
	hasher *countingHasher
}

func newLocalHarness(t *testing.T) *localHarness { return newLocalHarnessWith(t, "enabled: true") }

// newLocalHarnessWith is newLocalHarness with these settings of
// ui.local_users.
func newLocalHarnessWith(t *testing.T, settings string) *localHarness {
	t.Helper()
	h := newHarnessWith(t, localBase, "  local_users: {"+settings+"}\n")
	inner, err := users.NewHasher(cheapParams, 2, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c := &countingHasher{h: inner}
	for _, m := range h.replicas {
		m.local.hasher = c
		m.local.pause = func(context.Context, time.Time) {}
	}
	return &localHarness{harness: h, hasher: c}
}

// addUser stores a local user with the password goodPass hashed at params.
func (h *localHarness) addUser(t *testing.T, name, role string, params users.Params, mustChange bool) meta.User {
	t.Helper()
	hs, err := users.NewHasher(params, 1, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := hs.Hash(t.Context(), goodPass)
	if err != nil {
		t.Fatal(err)
	}
	u, err := h.store.CreateLocalUser(t.Context(), meta.User{Kind: meta.UserLocal, Username: name, PasswordHash: enc,
		Role: role, MustChangePassword: mustChange, CreatedAt: h.clock.now()})
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// form fetches the sign-in form and returns its pre-session cookie.
func (h *localHarness) form(t *testing.T) *http.Cookie {
	t.Helper()
	rec := h.get(t, 0, LocalLoginPath)
	c := cookie(t, rec, preLoginCookie)
	if rec.Code != http.StatusOK || c == nil || !strings.Contains(rec.Body.String(), c.Value) {
		t.Fatalf("form = %d, cookie %v: %s", rec.Code, c, rec.Body)
	}
	return c
}

// post sends a same-origin form POST to replica i.
func (h *localHarness) post(t *testing.T, i int, path string, form url.Values, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", localBase)
	for _, c := range cookies {
		if c != nil {
			req.AddCookie(c)
		}
	}
	return h.serve(i, req)
}

func (h *localHarness) login(t *testing.T, pre *http.Cookie, user, pass string) *httptest.ResponseRecorder {
	t.Helper()
	return h.post(t, 1, LocalLoginPath, url.Values{CSRFField: {pre.Value}, fieldUsername: {user}, fieldPassword: {pass}}, pre)
}

// signInLocal signs alice in and returns the session cookie.
func (h *localHarness) signInLocal(t *testing.T, pass string) *http.Cookie {
	t.Helper()
	rec := h.login(t, h.form(t), "alice", pass)
	sc := cookie(t, rec, CookieName)
	if rec.Code != http.StatusSeeOther || sc == nil {
		t.Fatalf("local sign-in = %d, cookie %v: %s", rec.Code, sc, rec.Body)
	}
	return sc
}

func TestLocalSignIn(t *testing.T) {
	h := newLocalHarness(t)
	u := h.addUser(t, "alice", meta.UserRoleAdmin, cheapParams, false)
	pre := h.form(t)
	rec := h.post(t, 1, LocalLoginPath, url.Values{CSRFField: {pre.Value}, fieldUsername: {"Alice"}, fieldPassword: {goodPass},
		fieldReturn: {"/ui/tokens"}}, pre)
	sc := cookie(t, rec, CookieName)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/ui/tokens" || sc == nil {
		t.Fatalf("sign-in = %d to %q: %s", rec.Code, rec.Header().Get("Location"), rec.Body)
	}
	if c := cookie(t, rec, preLoginCookie); c == nil || c.MaxAge >= 0 {
		t.Errorf("the pre-session cookie was not cleared: %+v", c)
	}
	id, err := h.identify(t, 0, sc)
	if err != nil || id.Principal != "local:alice" || id.Role != oidc.RoleAdmin || id.Via != ViaSession {
		t.Fatalf("Identify = %+v, %v", id, err)
	}
	if n, err := h.store.DeleteSessionsByUser(t.Context(), u.ID); err != nil || n != 1 {
		t.Errorf("sessions of the user = %d, %v; want the new session to carry UserID", n, err)
	}
	if got, _ := h.store.GetUser(t.Context(), u.ID); got.LastSignInAt.IsZero() {
		t.Error("sign-in did not record the success")
	}
}

// TestLocalSignInUniformRefusal: an unknown user, a wrong password and an
// over-long one get the same status and body, and the first two cost one
// hash each (the last none, on both paths).
func TestLocalSignInUniformRefusal(t *testing.T) {
	h := newLocalHarness(t)
	h.addUser(t, "alice", meta.UserRoleViewer, cheapParams, false)
	pre := h.form(t)
	long := strings.Repeat("x", users.MaxPasswordBytes+1)
	type res struct {
		code int
		body string
		work int32
	}
	var got []res
	for _, c := range [][2]string{{"alice", "wrong password!!"}, {"nobody", "wrong password!!"}, {"alice", long}, {"nobody", long}} {
		before := h.hasher.works()
		rec := h.login(t, pre, c[0], c[1])
		got = append(got, res{rec.Code, rec.Body.String(), h.hasher.works() - before})
		if cookie(t, rec, CookieName) != nil {
			t.Fatalf("%s: a refused sign-in set a session cookie", c[0])
		}
	}
	for i, r := range got {
		if r.code != http.StatusUnauthorized || r.body != got[0].body {
			t.Errorf("attempt %d = %d, body differs: %t", i, r.code, r.body != got[0].body)
		}
	}
	if got[0].work != 1 || got[1].work != 1 || got[2].work != 1 || got[3].work != 1 {
		// Verify and VerifyUnknown are each called once; for an over-long
		// password they return without hashing (internal/users tests it).
		t.Errorf("password calls per attempt = %d %d %d %d, want 1 each", got[0].work, got[1].work, got[2].work, got[3].work)
	}
	if strings.Contains(got[0].body, "alice") || strings.Contains(h.log(), "nobody") {
		t.Errorf("the username as typed leaked into the page or the log:\n%s", h.log())
	}
	if !strings.Contains(h.log(), "username_sha256="+usernameHash("nobody")) {
		t.Errorf("the log does not name the attempt by the username's hash:\n%s", h.log())
	}
}

// failureStore is a Store whose RecordSignInFailure takes delay and then
// fails with err, if set. It refuses to write for a request that is gone,
// as Postgres does.
type failureStore struct {
	Store
	delay time.Duration
	err   error
}

func (s *failureStore) RecordSignInFailure(ctx context.Context, id int64, at time.Time, lockFor func(int) time.Duration) (meta.User, error) {
	time.Sleep(s.delay)
	if err := errors.Join(ctx.Err(), s.err); err != nil {
		return meta.User{}, err
	}
	return s.Store.RecordSignInFailure(ctx, id, at, lockFor)
}

// TestLocalSignInRefusalTime: every refusal is answered at the same time
// after its hash, with the write that counts a failure, which only an
// enabled and unlocked user causes, inside that time and not on top of it.
func TestLocalSignInRefusalTime(t *testing.T) {
	h := newLocalHarness(t)
	const delay = 100 * time.Millisecond
	m := h.replicas[1]
	m.store = &failureStore{Store: h.store, delay: delay}
	var left []time.Duration // what remained to wait, per refusal
	m.local.pause = func(_ context.Context, until time.Time) { left = append(left, time.Until(until)) }

	h.addUser(t, "alice", meta.UserRoleAdmin, cheapParams, false)
	locked := h.addUser(t, "locked", meta.UserRoleAdmin, cheapParams, false)
	if _, err := h.store.RecordSignInFailure(t.Context(), locked.ID, h.clock.now(), func(int) time.Duration { return time.Hour }); err != nil {
		t.Fatal(err)
	}
	gone := h.addUser(t, "gone", meta.UserRoleAdmin, cheapParams, false)
	if _, err := h.store.DisableUser(t.Context(), gone.ID, h.clock.now()); err != nil {
		t.Fatal(err)
	}
	pre := h.form(t)
	var first string
	for i, c := range []struct {
		name, user, pass string
		writes           bool
	}{
		{"wrong password", "alice", "wrong password!!", true},
		{"unknown", "nobody", "wrong password!!", false},
		{"not a username", "no:body", "wrong password!!", false},
		{"locked", "locked", "wrong password!!", false},
		{"locked, right password", "locked", goodPass, false},
		{"disabled, right password", "gone", goodPass, false},
	} {
		rec := h.login(t, pre, c.user, c.pass)
		if first == "" {
			first = rec.Body.String()
		}
		if rec.Code != http.StatusUnauthorized || rec.Body.String() != first || len(left) != i+1 {
			t.Fatalf("%s = %d, %d pauses, same body %t", c.name, rec.Code, len(left), rec.Body.String() == first)
		}
		// A slow machine only makes what is left smaller, so only the
		// upper bounds are certain.
		if limit := refusalPause; left[i] > limit || c.writes && left[i] > limit-delay {
			t.Errorf("%s: %v left to wait of %v", c.name, left[i], limit)
		}
	}
	if rec := h.login(t, pre, "alice", goodPass); rec.Code != http.StatusSeeOther {
		t.Fatalf("sign-in = %d: %s", rec.Code, rec.Body)
	}
	if len(left) != 6 {
		t.Error("a successful sign-in paused")
	}

	// The real pause holds the answer back.
	m.local.pause = sleepUntil
	start := time.Now()
	h.login(t, pre, "nobody", "wrong password!!")
	if d := time.Since(start); d < refusalPause {
		t.Errorf("a refusal took %v, want at least %v", d, refusalPause)
	}
}

// TestLocalSignInFailureCounted: a guess whose client hangs up before the
// answer still counts, and a count that cannot be written answers as any
// refusal does, not with an error only a known user can cause.
func TestLocalSignInFailureCounted(t *testing.T) {
	h := newLocalHarness(t)
	u := h.addUser(t, "alice", meta.UserRoleAdmin, cheapParams, false)
	m := h.replicas[1]
	ctx, cancel := context.WithCancel(t.Context())
	m.store = &failureStore{Store: h.store}
	m.local.hasher = hangUp{m.local.hasher, cancel}
	if _, _, err := m.checkLocal(ctx, "192.0.2.1", "alice", "wrong password!!"); !errors.Is(err, errLocalRefused) {
		t.Fatalf("checkLocal = %v", err)
	}
	if got, _ := h.store.GetUser(t.Context(), u.ID); got.FailedAttempts != 1 {
		t.Errorf("a guess whose client hung up counted %d times, want 1", got.FailedAttempts)
	}

	m.local.hasher = h.hasher
	m.store = &failureStore{Store: h.store, err: errors.New("read-only database")}
	pre := h.form(t)
	known, unknown := h.login(t, pre, "alice", "wrong password!!"), h.login(t, pre, "nobody", "wrong password!!")
	if known.Code != http.StatusUnauthorized || known.Code != unknown.Code || known.Body.String() != unknown.Body.String() {
		t.Errorf("failed write = %d, unknown user = %d", known.Code, unknown.Code)
	}
	if !strings.Contains(h.log(), "was not counted") {
		t.Errorf("the lost count is not logged:\n%s", h.log())
	}
}

// hangUp is a hasher whose client disconnects once the hash is done.
type hangUp struct {
	passwordHasher
	cancel context.CancelFunc
}

func (h hangUp) Verify(ctx context.Context, p, enc string) (bool, bool, error) {
	match, rehash, err := h.passwordHasher.Verify(ctx, p, enc)
	h.cancel()
	return match, rehash, err
}

func TestLocalSignInLockout(t *testing.T) {
	h := newLocalHarness(t)
	u := h.addUser(t, "alice", meta.UserRoleAdmin, cheapParams, false)
	pre := h.form(t)
	var windows []time.Duration
	for range lockFreeAttempts + 3 {
		// Each failure past the free ones locks; wait the window out so the
		// next guess counts.
		if rec := h.login(t, pre, "alice", "wrong password!!"); rec.Code != http.StatusUnauthorized {
			t.Fatalf("wrong password = %d", rec.Code)
		}
		got, _ := h.store.GetUser(t.Context(), u.ID)
		if got.Locked(h.clock.now()) {
			windows = append(windows, got.LockedUntil.Sub(h.clock.now()).Round(time.Second))
			h.clock.add(got.LockedUntil.Sub(h.clock.now()))
		}
	}
	if len(windows) != 4 || windows[0] != 2*time.Second || windows[1] != 4*time.Second || windows[3] != 16*time.Second {
		t.Fatalf("lockout windows = %v, want 2s 4s 8s 16s", windows)
	}
	if lockFor(100) != lockCap {
		t.Errorf("lockFor(100) = %v, want the %v cap", lockFor(100), lockCap)
	}

	// Locked: the right password is refused, still costs a hash, and the
	// attempt does not grow the window.
	if rec := h.login(t, pre, "alice", "wrong password!!"); rec.Code != http.StatusUnauthorized {
		t.Fatal(rec.Code)
	}
	locked, _ := h.store.GetUser(t.Context(), u.ID)
	before := h.hasher.verify.Load()
	rec := h.login(t, pre, "alice", goodPass)
	if rec.Code != http.StatusUnauthorized || h.hasher.verify.Load() != before+1 {
		t.Fatalf("locked sign-in = %d, verify calls %d -> %d", rec.Code, before, h.hasher.verify.Load())
	}
	if again, _ := h.store.GetUser(t.Context(), u.ID); !again.LockedUntil.Equal(locked.LockedUntil) || again.FailedAttempts != locked.FailedAttempts {
		t.Errorf("an attempt while locked changed the lockout: %+v -> %+v", locked, again)
	}
	h.clock.add(lockCap)
	if rec := h.login(t, pre, "alice", goodPass); rec.Code != http.StatusSeeOther {
		t.Fatalf("after the window = %d: %s", rec.Code, rec.Body)
	}
	if got, _ := h.store.GetUser(t.Context(), u.ID); got.FailedAttempts != 0 || !got.LockedUntil.IsZero() {
		t.Errorf("success left the counters: %+v", got)
	}
}

// TestLocalSignInClientBudget: the per-client budget is spent before a
// hash slot is taken, so a refused client costs no hash.
func TestLocalSignInClientBudget(t *testing.T) {
	h := newLocalHarness(t)
	pre := h.form(t)
	for range 20 {
		h.login(t, pre, "nobody", "wrong password!!")
	}
	before := h.hasher.works()
	rec := h.login(t, pre, "nobody", "wrong password!!")
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" || h.hasher.works() != before {
		t.Errorf("over budget = %d, Retry-After %q, hashes %d -> %d", rec.Code, rec.Header().Get("Retry-After"), before, h.hasher.works())
	}
	// Another replica has its own budget, and so does the OIDC sign-in start.
	if rec := h.get(t, 1, LoginPath); rec.Code != http.StatusFound {
		t.Errorf("OIDC start after the local budget ran out = %d", rec.Code)
	}
}

func TestLocalSignInCSRF(t *testing.T) {
	h := newLocalHarness(t)
	h.addUser(t, "alice", meta.UserRoleAdmin, cheapParams, false)
	pre := h.form(t)
	ok := url.Values{CSRFField: {pre.Value}, fieldUsername: {"alice"}, fieldPassword: {goodPass}}
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"no cookie":   h.post(t, 0, LocalLoginPath, ok),
		"wrong token": h.post(t, 0, LocalLoginPath, url.Values{CSRFField: {"x"}, fieldUsername: {"alice"}, fieldPassword: {goodPass}}, pre),
		"cross site": func() *httptest.ResponseRecorder {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, LocalLoginPath, strings.NewReader(ok.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Origin", "https://evil.example")
			req.AddCookie(pre)
			return h.serve(0, req)
		}(),
	} {
		if rec.Code != http.StatusForbidden || cookie(t, rec, CookieName) != nil {
			t.Errorf("%s = %d", name, rec.Code)
		}
	}
	if h.hasher.works() != 0 {
		t.Errorf("a refused CSRF check hashed %d times", h.hasher.works())
	}
}

func TestLocalDisabledUser(t *testing.T) {
	h := newLocalHarness(t)
	u := h.addUser(t, "alice", meta.UserRoleAdmin, cheapParams, false)
	sc := h.signInLocal(t, goodPass)
	if _, err := h.store.DisableUser(t.Context(), u.ID, h.clock.now()); err != nil {
		t.Fatal(err)
	}
	if _, err := h.identify(t, 0, sc); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("Identify of a disabled user's session = %v", err)
	}
	// A session that a sign-in racing the disable created after it, which
	// DisableUser could not delete: refused, and deleted on first use.
	rec := httptest.NewRecorder()
	if err := h.replicas[0].startSession(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil),
		meta.Session{Subject: "local:alice", Role: "admin", UserID: u.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.identify(t, 1, cookie(t, rec, CookieName)); !errors.Is(err, ErrUnauthenticated) || h.store.Sessions() != 0 {
		t.Errorf("raced session: Identify = %v, %d sessions left", err, h.store.Sessions())
	}
	before := h.hasher.verify.Load()
	if rec := h.login(t, h.form(t), "alice", goodPass); rec.Code != http.StatusUnauthorized || h.hasher.verify.Load() != before+1 {
		t.Errorf("disabled sign-in = %d, verify calls %d -> %d", rec.Code, before, h.hasher.verify.Load())
	}
}

// TestLocalMustChangePassword: a must-change session reaches only the
// password change and sign-out; the change clears the flag, rotates the
// session ID and ends the user's other sessions.
func TestLocalMustChangePassword(t *testing.T) {
	h := newLocalHarness(t)
	u := h.addUser(t, "alice", meta.UserRoleAdmin, cheapParams, true)
	other := h.signInLocal(t, goodPass)
	pre := h.form(t)
	rec := h.login(t, pre, "alice", goodPass)
	sc := cookie(t, rec, CookieName)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != PasswordPath {
		t.Fatalf("must-change sign-in = %d to %q", rec.Code, rec.Header().Get("Location"))
	}
	if _, err := h.identify(t, 0, sc); !errors.Is(err, ErrMustChangePassword) {
		t.Fatalf("Identify = %v, want ErrMustChangePassword", err)
	}
	if st, _ := Status(ErrMustChangePassword); st != http.StatusForbidden {
		t.Errorf("status = %d", st)
	}
	form := h.get(t, 0, PasswordPath, sc)
	if form.Code != http.StatusOK || !strings.Contains(form.Body.String(), "must choose a new password") {
		t.Fatalf("password form = %d: %s", form.Code, form.Body)
	}
	s, _ := h.sessionOf(t, sc)
	change := func(cur, next, confirm string) *httptest.ResponseRecorder {
		return h.post(t, 1, PasswordPath, url.Values{CSRFField: {s.CSRFToken}, fieldCurrent: {cur}, fieldNew: {next}, fieldConfirm: {confirm}}, sc)
	}
	const next = "a new and longer passphrase"
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"wrong current": change("wrong password!!", next, next),
		"mismatch":      change(goodPass, next, next+"x"),
		"too short":     change(goodPass, "short", "short"),
		"same":          change(goodPass, goodPass, goodPass),
	} {
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s = %d", name, rec.Code)
		}
	}
	if rec := h.post(t, 1, PasswordPath, url.Values{CSRFField: {"x"}, fieldCurrent: {goodPass}, fieldNew: {next}, fieldConfirm: {next}}, sc); rec.Code != http.StatusForbidden {
		t.Errorf("change without the CSRF token = %d", rec.Code)
	}
	rec = change(goodPass, next, next)
	fresh := cookie(t, rec, CookieName)
	if rec.Code != http.StatusSeeOther || fresh == nil || fresh.Value == sc.Value {
		t.Fatalf("change = %d, cookie %+v", rec.Code, fresh)
	}
	for name, c := range map[string]*http.Cookie{"old": sc, "other": other} {
		if _, err := h.identify(t, 0, c); !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("%s session after the change: %v", name, err)
		}
	}
	if id, err := h.identify(t, 0, fresh); err != nil || id.Principal != "local:alice" {
		t.Errorf("new session: %+v, %v", id, err)
	}
	if got, _ := h.store.GetUser(t.Context(), u.ID); got.MustChangePassword {
		t.Error("the must-change flag is still set")
	}
	if rec := h.login(t, pre, "alice", goodPass); rec.Code != http.StatusUnauthorized {
		t.Errorf("old password after the change = %d", rec.Code)
	}
	h.signInLocal(t, next)

	// Sign-out works for a must-change session.
	h.addUser(t, "bob", meta.UserRoleViewer, cheapParams, true)
	bob := cookie(t, h.login(t, pre, "bob", goodPass), CookieName)
	bs, _ := h.sessionOf(t, bob)
	if rec := h.post(t, 0, LogoutPath, url.Values{CSRFField: {bs.CSRFToken}}, bob); rec.Code != http.StatusSeeOther {
		t.Errorf("must-change sign-out = %d", rec.Code)
	}
	if _, err := h.identify(t, 0, bob); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("after sign-out: %v", err)
	}
}

// TestLocalRehash: a hash weaker than the Hasher's is replaced at sign-in.
func TestLocalRehash(t *testing.T) {
	h := newLocalHarness(t)
	weak := cheapParams
	weak.Iterations = 1
	u := h.addUser(t, "alice", meta.UserRoleAdmin, weak, false)
	h.signInLocal(t, goodPass)
	got, _ := h.store.GetUser(t.Context(), u.ID)
	if got.PasswordHash == u.PasswordHash || !strings.Contains(got.PasswordHash, ",t=2,") || h.hasher.hash.Load() != 1 {
		t.Errorf("hash after sign-in = %q (hash calls %d)", got.PasswordHash, h.hasher.hash.Load())
	}
	h.signInLocal(t, goodPass)
}

func TestBootstrap(t *testing.T) {
	h := newLocalHarness(t)
	m := h.replicas[0]
	hs, err := users.NewHasher(users.DefaultParams(), 1, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := hs.Hash(t.Context(), goodPass)
	if err != nil {
		t.Fatal(err)
	}
	value := "root:" + enc
	env := func(v string) func(string) string {
		return func(name string) string {
			if name == "STOWHOUSE_BOOTSTRAP_ADMIN" {
				return v
			}
			return ""
		}
	}
	if err := m.Bootstrap(t.Context(), env(""), nil); err != nil {
		t.Fatalf("unset: %v", err)
	}
	if err := m.Bootstrap(t.Context(), env(value), nil); err != nil {
		t.Fatal(err)
	}
	u, err := h.store.GetLocalUser(t.Context(), "root")
	if err != nil || u.Role != meta.UserRoleAdmin || u.PasswordHash != enc {
		t.Fatalf("bootstrapped = %+v, %v", u, err)
	}
	// A second start, on either replica, changes nothing.
	if err := h.replicas[1].Bootstrap(t.Context(), env(value), nil); err != nil {
		t.Fatal(err)
	}
	if list, _ := h.store.ListUsers(t.Context(), 0, 10); len(list) != 1 {
		t.Fatalf("users after a second start = %+v", list)
	}
	// Disabled, then restarted with the same value: not brought back.
	if _, err := h.store.DisableUser(t.Context(), u.ID, h.clock.now()); err != nil {
		t.Fatal(err)
	}
	if err := m.Bootstrap(t.Context(), env(value), nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := h.store.GetUser(t.Context(), u.ID); !got.Disabled() {
		t.Error("restart re-enabled the disabled admin")
	}
	if list, _ := h.store.ListUsers(t.Context(), 0, 10); len(list) != 1 {
		t.Errorf("restart created a user: %+v", list)
	}
	if !strings.Contains(h.log(), "created=true") || strings.Contains(h.log(), enc) {
		t.Errorf("log:\n%s", h.log())
	}

	// A malformed or cheap value is an error that does not echo it.
	cheap, _ := users.NewHasher(cheapParams, 1, time.Second)
	cheapEnc, _ := cheap.Hash(t.Context(), goodPass)
	for _, bad := range []string{"no-colon", "root:" + enc[:len(enc)-4], "bad name:" + enc, "x:" + cheapEnc} {
		err := m.Bootstrap(t.Context(), env(bad), nil)
		if err == nil || strings.Contains(err.Error(), bad) || !strings.Contains(err.Error(), "STOWHOUSE_BOOTSTRAP_ADMIN") {
			t.Errorf("Bootstrap(%.12q...) = %v", bad, err)
		}
		if strings.Contains(err.Error(), "$argon2id") {
			t.Errorf("error echoes the hash: %v", err)
		}
	}
	// Local users off: nothing is read.
	off := newHarness(t, localBase)
	if err := off.replicas[0].Bootstrap(t.Context(), func(string) string { t.Error("read the environment"); return "" }, nil); err != nil {
		t.Error(err)
	}
}

func TestLocalRoutesOnlyWhenEnabled(t *testing.T) {
	h := newHarness(t, localBase)
	if rec := h.get(t, 0, LocalLoginPath); rec.Code != http.StatusNotFound {
		t.Errorf("local form with local users off = %d", rec.Code)
	}
}

// sessionOf returns the stored session of a cookie.
func (h *harness) sessionOf(t *testing.T, c *http.Cookie) (meta.Session, error) {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	req.AddCookie(c)
	l, err := h.replicas[0].loadSession(req)
	if err != nil {
		t.Fatalf("session: %v", err)
	}
	return l.Session, err
}

// TestSSONoRoleOrUnknownRole: a sign-in that shows the person has no role
// disables their user, also when the claim is missing, which is how an
// identity provider says "none"; one that cannot show their role (Entra
// group overage of the claim in use) is refused and changes nothing.
func TestSSONoRoleOrUnknownRole(t *testing.T) {
	overage := map[string]any{"groups": "src1"}
	for _, tc := range []struct {
		name     string
		claim    string
		claims   map[string]any
		disabled bool
	}{
		{"overage", "groups", map[string]any{"_claim_names": overage}, false},
		{"other groups", "groups", map[string]any{"groups": []string{"staff"}}, true},
		{"empty groups", "groups", map[string]any{"groups": []string{}}, true},
		{"claim missing", "groups", map[string]any{}, true},
		{"no app role, overage of groups", "roles", map[string]any{"_claim_names": overage}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, localBase)
			for _, m := range h.replicas {
				m.sso[0].claim = tc.claim
			}
			sc := h.signIn(t, map[string]any{tc.claim: "admins"})
			h.p.SetPerson("sub-1", tc.claims)
			cb, lc := h.begin(t, "")
			rec := h.get(t, 1, cb, lc)
			if rec.Code != http.StatusForbidden || cookie(t, rec, CookieName) != nil {
				t.Fatalf("sign-in = %d", rec.Code)
			}
			u, err := h.store.GetSSOUser(t.Context(), h.p.URL, "sub-1")
			if err != nil || u.Disabled() != tc.disabled || u.Role != meta.UserRoleAdmin {
				t.Errorf("user = %+v, %v; want disabled %t", u, err, tc.disabled)
			}
			if _, err := h.identify(t, 0, sc); (err != nil) != tc.disabled {
				t.Errorf("the session from before: %v", err)
			}
			if got := strings.Contains(h.log(), "groups_claim: roles"); got == tc.disabled {
				t.Errorf("the log names the overage: %t", got)
			}
			// Once the token shows a role again, an enabled user is let in.
			if !tc.disabled {
				h.signIn(t, map[string]any{tc.claim: "admins"})
			}
		})
	}
}

// TestSSOUserRows: an OIDC sign-in writes the (issuer, subject) user row
// with the role of this sign-in and links the session to it; a sign-in
// with no role disables the row and ends its sessions; a disabled row
// refuses sign-in whatever the claims say.
func TestSSOUserRows(t *testing.T) {
	h := newHarness(t, localBase)
	ctx := t.Context()
	sc := h.signIn(t, map[string]any{"name": "Dee", "email": "d@example.com", "groups": []string{"admins"}})
	u, err := h.store.GetSSOUser(ctx, h.p.URL, "sub-1")
	if err != nil || u.Role != meta.UserRoleAdmin || u.DisplayName != "Dee" || u.Email != "d@example.com" || u.Disabled() {
		t.Fatalf("user row = %+v, %v", u, err)
	}
	if _, err := h.store.GetSSOUser(ctx, h.p.URL+"/", "sub-1"); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("the issuer is not compared exactly: %v", err)
	}
	if id, err := h.identify(t, 0, sc); err != nil || id.Principal != "sub-1" {
		t.Errorf("Identify = %+v, %v; the principal stays the bare subject", id, err)
	}
	// The role is recomputed at each sign-in.
	h.signIn(t, map[string]any{"groups": "viewers"})
	if again, _ := h.store.GetSSOUser(ctx, h.p.URL, "sub-1"); again.ID != u.ID || again.Role != meta.UserRoleViewer {
		t.Errorf("after a viewer sign-in = %+v", again)
	}
	if h.store.Sessions() != 2 {
		t.Fatalf("%d sessions, want 2", h.store.Sessions())
	}

	// No role: refused, the row disabled and both sessions ended.
	h.p.SetPerson("sub-1", map[string]any{"groups": "staff"})
	cb, lc := h.begin(t, "")
	if rec := h.get(t, 1, cb, lc); rec.Code != http.StatusForbidden || cookie(t, rec, CookieName) != nil {
		t.Fatalf("no-role sign-in = %d", rec.Code)
	}
	if got, _ := h.store.GetSSOUser(ctx, h.p.URL, "sub-1"); !got.Disabled() {
		t.Error("a sign-in with no role left the row enabled")
	}
	if _, err := h.identify(t, 0, sc); !errors.Is(err, ErrUnauthenticated) || h.store.Sessions() != 0 {
		t.Errorf("old session after the disable: %v, %d sessions", err, h.store.Sessions())
	}

	// Disabled: an admin claim does not get back in.
	h.p.SetPerson("sub-1", map[string]any{"groups": "admins"})
	cb, lc = h.begin(t, "")
	if rec := h.get(t, 1, cb, lc); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "disabled") ||
		h.store.Sessions() != 0 {
		t.Errorf("disabled sign-in = %d, %d sessions: %s", rec.Code, h.store.Sessions(), rec.Body)
	}

	// Someone with no role and no row gets none.
	h.p.SetPerson("sub-2", map[string]any{"groups": "staff"})
	cb, lc = h.begin(t, "")
	if rec := h.get(t, 1, cb, lc); rec.Code != http.StatusForbidden {
		t.Fatal(rec.Code)
	}
	if _, err := h.store.GetSSOUser(ctx, h.p.URL, "sub-2"); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("a person with no role got a row: %v", err)
	}
}

// TestDemotionReachesSessions: a sign-in that lowers the role lowers the
// sessions the person already has at once; one that raises it raises none.
func TestDemotionReachesSessions(t *testing.T) {
	h := newHarness(t, localBase)
	check := func(when string, c *http.Cookie, want oidc.Role) {
		t.Helper()
		if id, err := h.identify(t, 0, c); err != nil || id.Role != want {
			t.Errorf("%s: %+v, %v; want %s", when, id, err, want)
		}
	}
	first := h.signIn(t, map[string]any{"groups": "admins"})
	check("admin", first, oidc.RoleAdmin)
	second := h.signIn(t, map[string]any{"groups": "viewers"})
	check("demoted, older session", first, oidc.RoleViewer)
	third := h.signIn(t, map[string]any{"groups": "admins"})
	check("promoted, viewer session", second, oidc.RoleViewer)
	check("promoted, new session", third, oidc.RoleAdmin)
}

// TestLocalAdminReset: an admin's reset ends the session, the old password
// stops working, and the new one leads to the password change only. A change
// begun before the reset, with the old password, does not undo it.
func TestLocalAdminReset(t *testing.T) {
	h := newLocalHarness(t)
	u := h.addUser(t, "alice", meta.UserRoleAdmin, cheapParams, false)
	sc := h.signInLocal(t, goodPass)
	hs, err := users.NewHasher(cheapParams, 1, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	const oneTime = "one time passphrase"
	enc, err := hs.Hash(t.Context(), oneTime)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.store.ResetPassword(t.Context(), u.ID, enc, h.clock.now()); err != nil {
		t.Fatal(err)
	}
	if _, err := h.identify(t, 0, sc); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("the session after the reset: %v", err)
	}
	pre := h.form(t)
	if rec := h.login(t, pre, "alice", goodPass); rec.Code != http.StatusUnauthorized {
		t.Errorf("the old password = %d", rec.Code)
	}
	if rec := h.login(t, pre, "alice", oneTime); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != PasswordPath {
		t.Errorf("the one-time password = %d to %q", rec.Code, rec.Header().Get("Location"))
	}
	if _, err := h.store.SetPassword(t.Context(), u.ID, u.PasswordHash, "mine", false, h.clock.now()); !errors.Is(err, meta.ErrConflict) {
		t.Errorf("a change from the old hash: %v, want ErrConflict", err)
	}
}

// age makes the password of u as old as d.
func (h *localHarness) age(t *testing.T, id int64, d time.Duration) {
	t.Helper()
	u, err := h.store.GetUser(t.Context(), id)
	if err == nil {
		_, err = h.store.SetPassword(t.Context(), id, u.PasswordHash, u.PasswordHash, u.MustChangePassword, h.clock.now().Add(-d))
	}
	if err != nil {
		t.Fatal(err)
	}
}

// TestLocalPasswordExpiry: an expired password still signs in, even the only
// admin, but only to choose a new one, and it reaches open sessions too.
func TestLocalPasswordExpiry(t *testing.T) {
	const day = 24 * time.Hour
	h := newLocalHarnessWith(t, "enabled: true, password_max_age: 90d")
	// Hashed with other parameters, so the first sign-in rehashes.
	weak := cheapParams
	weak.Iterations = 1
	u := h.addUser(t, "alice", meta.UserRoleAdmin, weak, false)
	h.age(t, u.ID, 90*day-time.Second)
	sc := h.signInLocal(t, goodPass)
	if _, err := h.identify(t, 0, sc); err != nil {
		t.Fatalf("a second before it expires: %v", err)
	}
	got, err := h.store.GetUser(t.Context(), u.ID)
	if err != nil || got.PasswordHash == u.PasswordHash || !got.PasswordChangedAt.Equal(h.clock.now().Add(time.Second-90*day).Truncate(time.Microsecond)) {
		t.Fatalf("after the rehash: %+v, %v; want a new hash of an old password", got, err)
	}
	h.clock.add(time.Second)
	for i := range h.replicas {
		if _, err := h.identify(t, i, sc); !errors.Is(err, ErrMustChangePassword) {
			t.Errorf("the open session on replica %d: %v, want ErrMustChangePassword", i, err)
		}
	}
	rec := h.login(t, h.form(t), "alice", goodPass)
	sc = cookie(t, rec, CookieName)
	if rec.Code != http.StatusSeeOther || sc == nil || rec.Header().Get("Location") != PasswordPath {
		t.Fatalf("sign-in with an expired password = %d to %q", rec.Code, rec.Header().Get("Location"))
	}
	if rec := h.get(t, 0, PasswordPath, sc); !strings.Contains(rec.Body.String(), "Your password has expired") {
		t.Errorf("the form does not say why: %s", rec.Body)
	}
	if rec := h.get(t, 0, MFAPath, sc); rec.Header().Get("Location") != PasswordPath {
		t.Errorf("two-step sign-in = %d to %q, want the password first", rec.Code, rec.Header().Get("Location"))
	}
	s, _ := h.sessionOf(t, sc)
	const next = "a new and longer passphrase"
	rec = h.post(t, 1, PasswordPath, url.Values{CSRFField: {s.CSRFToken}, fieldCurrent: {goodPass}, fieldNew: {next}, fieldConfirm: {next}}, sc)
	if sc = cookie(t, rec, CookieName); rec.Code != http.StatusSeeOther || sc == nil {
		t.Fatalf("change = %d: %s", rec.Code, rec.Body)
	}
	if _, err := h.identify(t, 0, sc); err != nil {
		t.Errorf("after the change: %v", err)
	}
	if got, _ := h.store.GetUser(t.Context(), u.ID); !got.PasswordChangedAt.Equal(h.clock.now().Truncate(time.Microsecond)) {
		t.Errorf("the new password is from %v, want %v", got.PasswordChangedAt, h.clock.now())
	}
}

func TestLocalPasswordExpiryOff(t *testing.T) {
	h := newLocalHarness(t)
	u := h.addUser(t, "alice", meta.UserRoleAdmin, cheapParams, false)
	h.age(t, u.ID, 100*365*24*time.Hour)
	if _, err := h.identify(t, 0, h.signInLocal(t, goodPass)); err != nil {
		t.Errorf("a very old password: %v", err)
	}
}
