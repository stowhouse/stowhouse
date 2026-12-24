package session

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// auditStore is what the audit tests need of a store: *testutil.Store and
// *meta.Postgres.
type auditStore interface {
	Store
	meta.AuditLog
}

// auditHarness is a localHarness whose replicas audit to one store and one
// output.
type auditHarness struct {
	*localHarness
	db  auditStore
	out *testutil.SyncBuffer
	rec *audit.Recorder
}

// newAuditHarness is a localHarness that audits, on db or, if it is nil, the
// harness's store.
func newAuditHarness(t *testing.T, db auditStore) *auditHarness {
	return newAuditHarnessWith(t, db, "enabled: true")
}

// newAuditHarnessWith is newAuditHarness with these settings of
// ui.local_users.
func newAuditHarnessWith(t *testing.T, db auditStore, settings string) *auditHarness {
	t.Helper()
	h := &auditHarness{localHarness: newLocalHarnessWith(t, settings), db: db, out: &testutil.SyncBuffer{}}
	if db == nil {
		h.db = h.store
	}
	var err error
	if h.rec, err = audit.New(audit.Options{Output: h.out, Store: h.db, Now: h.clock.now}); err != nil {
		t.Fatal(err)
	}
	for _, m := range h.replicas {
		m.store, m.audit = h.db, h.rec
	}
	t.Cleanup(func() { _ = h.rec.Close(context.Background()) })
	return h
}

// addAlice stores alice, an admin with the password goodPass, in h.db.
func (h *auditHarness) addAlice(t *testing.T) {
	t.Helper()
	enc, err := h.hasher.h.Hash(t.Context(), goodPass)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.db.CreateLocalUser(t.Context(), meta.User{Kind: meta.UserLocal, Username: "alice", PasswordHash: enc,
		Role: meta.UserRoleAdmin, CreatedAt: h.clock.now()}); err != nil {
		t.Fatal(err)
	}
}

// from is a local sign-in on replica 1 from the address ip.
func (h *auditHarness) from(t *testing.T, ip string, pre *http.Cookie, user, pass string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, LocalLoginPath,
		strings.NewReader(url.Values{CSRFField: {pre.Value}, fieldUsername: {user}, fieldPassword: {pass}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", localBase)
	req.RemoteAddr = ip + ":4711"
	req.AddCookie(pre)
	return h.serve(1, req)
}

// rows returns the audit rows as "action name principal client: reason".
func (h *auditHarness) rows(t *testing.T) []string {
	t.Helper()
	if err := h.rec.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	es, err := h.db.ListAudit(t.Context(), meta.AuditFilter{Limit: 1000})
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range es {
		if e.Coordinates.Ecosystem != meta.AuditEcosystemUser || e.Repo != "" {
			t.Errorf("event %+v is not a user event", e)
		}
		out = append(out, fmt.Sprintf("%s %s %s %s: %s", e.Action, e.Coordinates.Name, e.Principal, e.ClientIP, e.Reason))
	}
	return out
}

// attempts sums the attempts the refusal lines of action stand for, and
// returns how many lines there are.
func (h *auditHarness) attempts(t *testing.T, action string) (sum, lines int) {
	t.Helper()
	sc := bufio.NewScanner(strings.NewReader(h.out.String()))
	for sc.Scan() {
		var l struct {
			Action   string `json:"action"`
			Attempts int    `json:"attempts"`
		}
		if err := json.Unmarshal(sc.Bytes(), &l); err != nil {
			t.Fatal(err)
		}
		if l.Action == action {
			sum, lines = sum+l.Attempts, lines+1
		}
	}
	return sum, lines
}

func TestSignInAudit(t *testing.T) { testSignInAudit(t, nil) }

// TestSignInAuditPostgres is TestSignInAudit on Postgres, which refuses
// events that the in-memory store might not.
func TestSignInAuditPostgres(t *testing.T) { testSignInAudit(t, postgresStore(t)) }

// postgresStore is a store in a schema of its own, dropped with the test.
func postgresStore(t *testing.T) *meta.Postgres {
	t.Helper()
	dsn := os.Getenv("STOWHOUSE_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("STOWHOUSE_TEST_POSTGRES_DSN is unset")
	}
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	schema := "session_" + hex.EncodeToString(b)
	t.Cleanup(func() {
		ctx := context.Background()
		conn, err := pgx.Connect(ctx, dsn)
		if err != nil {
			t.Errorf("drop schema: %v", err)
			return
		}
		defer conn.Close(ctx)
		if _, err := conn.Exec(ctx, "DROP SCHEMA IF EXISTS "+pgx.Identifier{schema}.Sanitize()+" CASCADE"); err != nil {
			t.Errorf("drop schema: %v", err)
		}
	})
	db, err := meta.OpenPostgres(t.Context(), dsn, config.PostgresMetadata{Schema: schema, MaxConns: 4})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// testSignInAudit goes through every way a sign-in ends and checks each
// row, that a refused password is answered alike for everyone, and that
// nothing typed or secret is in a row or a line.
func testSignInAudit(t *testing.T, db auditStore) {
	h := newAuditHarness(t, db)
	h.addAlice(t)
	pre := h.form(t)
	var secrets []string // what must be in no event
	secret := func(s string) string { secrets = append(secrets, s); return s }
	const ip = "192.0.2.1" // httptest's address
	var want []string
	expect := func(what string, rows ...string) {
		t.Helper()
		want = append(want, rows...)
		if got := h.rows(t); !slices.Equal(got, want) {
			t.Fatalf("%s: rows\n%s\nwant\n%s", what, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	}

	wrong, typed := secret("wrong password!!"), secret("Hunter2-in-the-wrong-box")
	secret(goodPass)
	secret(usernameHash(typed))
	secret(pre.Value)
	unknown := h.login(t, pre, typed, wrong)
	expect("unknown user", "user_sign_in_refuse unknown anonymous "+ip+": local sign-in: unknown user")
	known := h.login(t, pre, "ALICE", wrong)
	expect("wrong password", "user_sign_in_refuse local:alice anonymous "+ip+": local sign-in: wrong password")
	for range lockFreeAttempts - 1 {
		h.login(t, pre, "alice", wrong)
	}
	expect("lockout", "user_lockout local:alice anonymous "+ip+": local sign-in: locked for 2s after 5 wrong passwords in a row")
	locked := h.login(t, pre, "alice", goodPass)
	expect("while locked", "user_sign_in_refuse local:alice anonymous "+ip+": local sign-in: locked")
	for name, rec := range map[string]*httptest.ResponseRecorder{"known": known, "locked": locked} {
		if rec.Code != http.StatusUnauthorized || rec.Code != unknown.Code || rec.Body.String() != unknown.Body.String() {
			t.Errorf("%s user = %d, or another body than an unknown one's", name, rec.Code)
		}
	}

	h.clock.add(time.Minute)
	sc := cookie(t, h.login(t, pre, "alice", goodPass), CookieName)
	if sc == nil {
		t.Fatal("no session")
	}
	expect("sign-in", "user_sign_in local:alice local:alice "+ip+": local sign-in, role admin")
	s, _ := h.sessionOf(t, sc)
	secret(sc.Value)
	secret(s.CSRFToken)
	h.post(t, 1, PasswordPath, url.Values{CSRFField: {s.CSRFToken}, fieldCurrent: {wrong}, fieldNew: {"another passphrase"}, fieldConfirm: {"another passphrase"}}, sc)
	expect("password change", "user_password_change_refuse local:alice local:alice "+ip+": the current password is wrong")
	h.post(t, 0, LogoutPath, url.Values{CSRFField: {"x"}}, sc)
	expect("sign-out without the CSRF token")
	h.post(t, 0, LogoutPath, url.Values{CSRFField: {s.CSRFToken}}, sc)
	expect("sign-out", "user_sign_out local:alice local:alice "+ip+": signed out")
	h.post(t, 0, LogoutPath, url.Values{CSRFField: {s.CSRFToken}}, sc)
	expect("sign-out without a session")

	// Single sign-on. The subject is no valid coordinate name.
	const sub = "ada lovelace@example.com"
	sso := func(groups string) *httptest.ResponseRecorder {
		t.Helper()
		h.p.SetPerson(sub, map[string]any{"groups": groups, "name": secret("Ada L"), "email": secret("ada@mail.example")})
		cb, lc := h.begin(t, "")
		u, _ := url.Parse(cb)
		secret(u.Query().Get("state"))
		if c := u.Query().Get("code"); c != "" {
			secret(c)
		}
		return h.get(t, 1, cb, lc)
	}
	sso("strangers")
	expect("nobody here", "user_sign_in_refuse unknown "+sub+" "+ip+": single sign-on: no role")
	sc = cookie(t, sso("viewers"), CookieName)
	if sc == nil {
		t.Fatal("no session")
	}
	u, err := h.db.GetSSOUser(t.Context(), h.p.URL, sub)
	if err != nil {
		t.Fatal(err)
	}
	id := strconv.FormatInt(u.ID, 10)
	expect("single sign-on", "user_sign_in "+id+" "+sub+" "+ip+": single sign-on, role viewer")
	s, _ = h.sessionOf(t, sc)
	h.post(t, 0, LogoutPath, url.Values{CSRFField: {s.CSRFToken}}, sc)
	expect("single sign-on's sign-out", "user_sign_out "+id+" "+sub+" "+ip+": signed out")
	sso("strangers") // Disables the user: that event is internal/admin's.
	expect("leaver", "user_sign_in_refuse "+id+" "+sub+" "+ip+": single sign-on: no role")
	sso("viewers")
	expect("disabled", "user_sign_in_refuse "+id+" "+sub+" "+ip+": single sign-on: disabled")
	h.p.SetPerson(sub, map[string]any{"_claim_names": map[string]any{"groups": "src1"}})
	cb, lc := h.begin(t, "")
	h.get(t, 1, cb, lc)
	expect("overage", "user_sign_in_refuse unknown "+sub+" "+ip+": single sign-on: groups not listed, so the role is unknown")
	h.p.SetMutate(testutil.OIDCWrongNonce)
	sso("viewers")
	h.p.SetMutate(nil)
	expect("bad ID token", "user_sign_in_refuse unknown anonymous "+ip+": single sign-on: ID token rejected")
	h.p.SetDeny("access_denied")
	sso("viewers")
	expect("denied", "user_sign_in_refuse unknown anonymous "+ip+": single sign-on: the identity provider refused (access_denied)")
	h.p.SetDeny(secret("a-code-of-the-callers-own"))
	sso("viewers")
	expect("made-up error", "user_sign_in_refuse unknown anonymous "+ip+": single sign-on: the identity provider refused (another error)")
	h.p.SetDeny("")
	cb, lc = h.begin(t, "")
	u2, _ := url.Parse(cb)
	h.get(t, 1, CallbackPath+"?"+url.Values{"state": {u2.Query().Get("state")}, "code": {secret("made-up-code")}}.Encode(), lc)
	expect("bad code", "user_sign_in_refuse unknown anonymous "+ip+": single sign-on: code exchange failed")
	h.get(t, 1, cb, lc)
	h.get(t, 1, cb)
	expect("callbacks nobody started")

	// The end of the window adds what was only counted, once.
	since := h.replicas[1].refused.start.UTC().Format(time.RFC3339)
	for range 2 {
		for _, m := range h.replicas {
			m.Close()
		}
	}
	expect("end of the window", "user_sign_in_refuse local:alice anonymous "+ip+": local sign-in: wrong password: 4 more since "+since+", from 1 address")

	for _, s := range secrets {
		if all := strings.Join(want, "\n") + h.out.String(); strings.Contains(all, s) {
			t.Errorf("%q is in an audit event:\n%s", s, all)
		}
	}
}

// refuser is a passwordHasher that refuses everything at once.
type refuser struct{ passwordHasher }

func (refuser) Verify(context.Context, string, string) (bool, bool, error) { return false, false, nil }
func (refuser) VerifyUnknown(context.Context, string) error                { return nil }

// TestSignInAuditFlood: a flood of refused sign-ins from many addresses, on
// made-up and on real accounts, leaves a bounded number of rows; they add up
// to every attempt, and the made-up ones do not hide the real ones.
func TestSignInAuditFlood(t *testing.T) {
	h := newAuditHarness(t, nil)
	h.addAlice(t)
	m := h.replicas[1]
	m.local.hasher = refuser{}
	pre := h.form(t)
	const workers, each = 8, 500
	var wg sync.WaitGroup
	for w := range workers {
		wg.Go(func() {
			for i := range each {
				if rec := h.from(t, fmt.Sprintf("10.%d.%d.%d", w, i/250, i%250), pre, fmt.Sprintf("user-%d-%d", w, i), "x"); rec.Code != http.StatusUnauthorized {
					t.Errorf("attempt = %d", rec.Code)
				}
			}
		})
	}
	wg.Wait()
	if n := len(h.rows(t)); n != refusalRows {
		t.Errorf("%d rows during the flood, want %d", n, refusalRows)
	}
	for i := range 150 {
		h.from(t, fmt.Sprintf("172.16.0.%d", i), pre, "alice", "x")
	}
	m.Close()
	rows := h.rows(t)
	sum, lines := h.attempts(t, meta.ActionUserSignInRefuse)
	if want := workers*each + 150; sum != want || lines != refusalRows+1+4 {
		t.Errorf("%d lines stand for %d attempts, want %d for %d", lines, sum, refusalRows+1+4, want)
	}
	if len(rows) != lines+1 {
		t.Errorf("%d rows, want one per line and the lockout", len(rows))
	}
	all := strings.Join(rows, "\n")
	for _, s := range []string{
		"user_sign_in_refuse local:alice anonymous 172.16.0.0: local sign-in: wrong password",
		"user_lockout local:alice anonymous 172.16.0.4: ",
		"local sign-in: locked: 144 more since ", "from 100 or more addresses",
		fmt.Sprintf("user_sign_in_refuse unknown anonymous : others, not listed one by one: %d more since ", workers*each-refusalRows),
	} {
		if !strings.Contains(all, s) {
			t.Errorf("no row has %q:\n%s", s, all)
		}
	}
	if n := len(m.refused.counts); n != 0 {
		t.Errorf("%d counts are left after the window", n)
	}

	// The next window starts anew.
	h.from(t, "10.0.0.0", pre, "nobody", "x")
	if n := len(h.rows(t)); n != len(rows)+1 {
		t.Errorf("%d rows in the next window, want 1", n-len(rows))
	}
}

// TestSignInAuditThrottled: a client over its budget is one event.
func TestSignInAuditThrottled(t *testing.T) {
	h := newAuditHarness(t, nil)
	h.replicas[1].local.hasher = refuser{}
	pre := h.form(t)
	for range 30 {
		h.login(t, pre, "nobody", "x")
	}
	for range 30 {
		h.get(t, 0, LoginPath)
	}
	rows := h.rows(t)
	want := []string{
		"user_sign_in_refuse unknown anonymous 192.0.2.1: local sign-in: unknown user",
		"user_sign_in_refuse unknown anonymous 192.0.2.1: local sign-in: too many attempts from this client",
		"user_sign_in_refuse unknown anonymous 192.0.2.1: single sign-on: too many sign-ins started",
	}
	if !slices.Equal(rows, want) {
		t.Errorf("rows\n%s\nwant\n%s", strings.Join(rows, "\n"), strings.Join(want, "\n"))
	}
}

// TestRefusalsWindow: the window ends by itself, without another refusal.
func TestRefusalsWindow(t *testing.T) {
	got := make(chan string, 4)
	l := newRefusals(func(_ context.Context, e userEvent, _ ...slog.Attr) { got <- e.reason }, time.Now)
	l.window = 20 * time.Millisecond
	for range 3 {
		l.note(t.Context(), refusedUser, userEvent{action: "a", name: "n", reason: "why"}, "why exactly")
	}
	if s := <-got; s != "why exactly" {
		t.Errorf("first = %q", s)
	}
	select {
	case s := <-got:
		if !strings.HasPrefix(s, "why: ") {
			t.Errorf("at the end = %q", s)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the window never ended")
	}
}

// TestSignInAuditBeforePause: a refusal is audited before the wait that
// hides what a known user costs, not after it.
func TestSignInAuditBeforePause(t *testing.T) {
	h := newAuditHarness(t, nil)
	h.addAlice(t)
	pre := h.form(t)
	var atPause string
	h.replicas[1].local.pause = func(context.Context, time.Time) { atPause = h.out.String() }
	for _, user := range []string{"alice", "nobody"} {
		before := h.out.String()
		h.login(t, pre, user, "wrong password!!")
		if after := h.out.String(); after != atPause || after == before {
			t.Errorf("%s: the audit line was not written before the pause", user)
		}
	}
}

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

// TestSignInAuditFailure: an event that cannot be written is logged and
// changes no answer.
func TestSignInAuditFailure(t *testing.T) {
	h := newAuditHarness(t, nil)
	h.addAlice(t)
	rec, err := audit.New(audit.Options{Output: brokenWriter{}})
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range h.replicas {
		m.audit = rec
	}
	pre := h.form(t)
	if rec := h.login(t, pre, "alice", "wrong password!!"); rec.Code != http.StatusUnauthorized {
		t.Errorf("refusal = %d", rec.Code)
	}
	sc := h.signInLocal(t, goodPass)
	s, _ := h.sessionOf(t, sc)
	if rec := h.post(t, 1, LogoutPath, url.Values{CSRFField: {s.CSRFToken}}, sc); rec.Code != http.StatusSeeOther {
		t.Errorf("sign-out = %d", rec.Code)
	}
	if n := strings.Count(h.log(), "session: audit user event"); n != 3 {
		t.Errorf("%d failures logged, want 3:\n%s", n, h.log())
	}
}

// TestSignInAuditNoRole: the password was right, so the principal is known.
func TestSignInAuditNoRole(t *testing.T) {
	h := newAuditHarness(t, nil)
	h.addUser(t, "bo", meta.UserRoleNone, cheapParams, false)
	h.login(t, h.form(t), "bo", goodPass)
	if got := h.rows(t); len(got) != 1 || got[0] != "user_sign_in_refuse local:bo local:bo 192.0.2.1: local sign-in: no role" {
		t.Errorf("rows = %q", got)
	}
}

func TestAuditSubject(t *testing.T) {
	for in, want := range map[string]string{
		"0a1b":                    "0a1b",
		"ada lovelace@x":          "ada lovelace@x",
		"a\x00\n\u202eb\xff":      "a\ufffd\ufffd\ufffdb\ufffd",
		strings.Repeat("é", 200):  strings.Repeat("é", 127),
		strings.Repeat("a", 1000): strings.Repeat("a", 255),
	} {
		if got := auditSubject(in); got != want {
			t.Errorf("auditSubject(%q) = %q, want %q", in, got, want)
		}
	}
}
