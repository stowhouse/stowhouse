package session

import (
	"bytes"
	"context"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/mfa"
)

// testMFAKey is the environment of the tests: a key of its own for every
// variable but NONE and BAD.
func testMFAKey(env string) string {
	switch env {
	case "NONE":
		return ""
	case "BAD":
		return "not-a-key"
	}
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{env[0]}, mfa.KeyBytes))
}

const mfaOn = "enabled: true, mfa: {key_envs: [A]}"

// mfaHarness has alice, an admin with the password goodPass, and an app that
// makes her codes.
type mfaHarness struct {
	*auditHarness
	secret   []byte
	recovery []string
}

func newMFAHarness(t *testing.T, db auditStore, settings string) *mfaHarness {
	t.Helper()
	h := &mfaHarness{auditHarness: newAuditHarnessWith(t, db, settings)}
	// A whole step, so that a test knows where in it it is.
	h.clock.add(time.Duration(30-h.clock.now().Unix()%30) * time.Second)
	h.addAlice(t)
	return h
}

func (h *mfaHarness) alice(t *testing.T) meta.User {
	t.Helper()
	u, err := h.db.GetLocalUser(t.Context(), "alice")
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// next moves the clock to the next time step, refills the client's budget
// and returns the code of that step.
func (h *mfaHarness) next() string {
	h.clock.add(90 * time.Second)
	return mfa.Code(h.secret, mfa.Step(h.clock.now()))
}

var (
	csrfInput     = regexp.MustCompile(`name="csrf" value="([^"]+)"`)
	enrolInput    = regexp.MustCompile(`name="enrolment" value="([^"]+)"`)
	keyText       = regexp.MustCompile(`Key: <code>([A-Z2-7 ]+)</code>`)
	uriLink       = regexp.MustCompile(`href="(otpauth:[^"]+)"`)
	recoveryItems = regexp.MustCompile(`<li><code>([a-z2-7-]+)</code></li>`)
)

func find(t *testing.T, re *regexp.Regexp, body string) string {
	t.Helper()
	m := re.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no %s in:\n%s", re, body)
	}
	return html.UnescapeString(m[1])
}

func recoveryIn(body string) []string {
	var out []string
	for _, m := range recoveryItems.FindAllStringSubmatch(body, -1) {
		out = append(out, m[1])
	}
	return out
}

// submit gets the form at path and posts it with these values, both with the
// session sc.
func (h *mfaHarness) submit(t *testing.T, path string, sc *http.Cookie, v url.Values) *httptest.ResponseRecorder {
	t.Helper()
	rec := h.get(t, 0, path, sc)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d to %q: %s", path, rec.Code, rec.Header().Get("Location"), rec.Body)
	}
	v.Set(CSRFField, find(t, csrfInput, rec.Body.String()))
	return h.post(t, 1, path, v, sc)
}

// enrol sets up an authenticator in the session sc, proving it with code when
// there is one already, and returns the new session.
func (h *mfaHarness) enrol(t *testing.T, sc *http.Cookie, code string) *http.Cookie {
	t.Helper()
	rec := h.submit(t, mfaEnrolPath, sc, url.Values{fieldCurrent: {goodPass}, fieldCode: {code}})
	if rec.Code != http.StatusOK {
		t.Fatalf("enrol = %d: %s", rec.Code, rec.Body)
	}
	body := rec.Body.String()
	secret, err := base32.StdEncoding.DecodeString(strings.ReplaceAll(find(t, keyText, body), " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	if uri := find(t, uriLink, body); uri != mfa.URI("stowhouse stowhouse.example.com", "alice", secret) {
		t.Errorf("address = %s", uri)
	}
	h.secret = secret
	rec = h.post(t, 0, mfaConfirmPath, url.Values{CSRFField: {find(t, csrfInput, body)}, fieldEnrolment: {find(t, enrolInput, body)},
		fieldCode: {mfa.Code(secret, mfa.Step(h.clock.now()))}}, sc)
	fresh := cookie(t, rec, CookieName)
	h.recovery = recoveryIn(rec.Body.String())
	if rec.Code != http.StatusOK || fresh == nil || len(h.recovery) != mfa.RecoveryCodes {
		t.Fatalf("confirm = %d, cookie %v, %d recovery codes: %s", rec.Code, fresh, len(h.recovery), rec.Body)
	}
	return fresh
}

// password passes the first step and returns the cookie of the second.
func (h *mfaHarness) password(t *testing.T, ret string) *http.Cookie {
	t.Helper()
	pre := h.form(t)
	rec := h.post(t, 1, LocalLoginPath, url.Values{CSRFField: {pre.Value}, fieldUsername: {"alice"}, fieldPassword: {goodPass}, fieldReturn: {ret}}, pre)
	c := cookie(t, rec, mfaCookie)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != CodePath || c == nil {
		t.Fatalf("password = %d to %q, cookie %v: %s", rec.Code, rec.Header().Get("Location"), c, rec.Body)
	}
	if cookie(t, rec, CookieName) != nil {
		t.Fatal("the password alone started a session")
	}
	return c
}

// code posts the second step.
func (h *mfaHarness) code(t *testing.T, c *http.Cookie, code string, more url.Values) *httptest.ResponseRecorder {
	t.Helper()
	v := url.Values{CSRFField: {hashID([]byte("csrf\x00" + c.Value))}, fieldCode: {code}}
	for k, x := range more {
		v[k] = x
	}
	return h.post(t, 0, CodePath, v, c)
}

func wantRefused(t *testing.T, what string, rec *httptest.ResponseRecorder) string {
	t.Helper()
	if rec.Code != http.StatusUnauthorized || cookie(t, rec, CookieName) != nil {
		t.Errorf("%s = %d with cookie %v, want 401 and no session", what, rec.Code, cookie(t, rec, CookieName))
	}
	return rec.Body.String()
}

func TestMFASignIn(t *testing.T)         { testMFASignIn(t, nil) }
func TestMFASignInPostgres(t *testing.T) { testMFASignIn(t, postgresStore(t)) }

func testMFASignIn(t *testing.T, db auditStore) {
	h := newMFAHarness(t, db, mfaOn)
	first := h.signInLocal(t, goodPass)
	other := h.signInLocal(t, goodPass)
	sc := h.enrol(t, first, "")
	for name, c := range map[string]*http.Cookie{"the enrolling session": first, "another session": other} {
		if _, err := h.identify(t, 1, c); !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("%s after enrolling: %v, want it ended", name, err)
		}
	}
	if id, err := h.identify(t, 1, sc); err != nil || id.Principal != "local:alice" {
		t.Errorf("the new session = %+v, %v", id, err)
	}
	before := h.alice(t).LastSignInAt

	// The code that enrolled is used up.
	c := h.password(t, "/ui/tokens")
	rec := h.get(t, 1, CodePath, c)
	for _, want := range []string{`autocomplete="one-time-code"`, `inputmode="numeric"`, `action="` + CodePath + `"`} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("the code form has no %s: %s", want, rec.Body)
		}
	}
	replayed := wantRefused(t, "the code that enrolled", h.code(t, c, mfa.Code(h.secret, mfa.Step(h.clock.now())), nil))
	code := h.next()
	wrong := wantRefused(t, "a wrong code", h.code(t, c, "12345", nil))
	if wrong != replayed {
		t.Error("a used code is answered differently from a wrong one")
	}
	// What waits for the code is no session, under any name.
	for _, name := range []string{CookieName, mfaCookie} {
		as := &http.Cookie{Name: name, Value: c.Value} //nolint:gosec // G124: a request's cookie has no attributes.
		if _, err := h.identify(t, 0, as); !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("the waiting sign-in as %s: %v", name, err)
		}
		if rec := h.get(t, 0, MFAPath, as); rec.Code != http.StatusSeeOther {
			t.Errorf("the waiting sign-in as %s reads %s: %d", name, MFAPath, rec.Code)
		}
	}
	if got := h.alice(t); !got.LastSignInAt.Equal(before) {
		t.Error("the password alone was recorded as a sign-in")
	}
	rec = h.code(t, c, code[:3]+" "+code[3:], nil)
	in := cookie(t, rec, CookieName)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/ui/tokens" || in == nil {
		t.Fatalf("code = %d to %q: %s", rec.Code, rec.Header().Get("Location"), rec.Body)
	}
	if s, err := h.sessionIn(t, in); err != nil || s.MFA != meta.SessionMFATOTP {
		t.Errorf("session = %+v, %v; want it to say totp", s, err)
	}
	if got := h.alice(t); !got.LastSignInAt.After(before) {
		t.Error("the sign-in was not recorded")
	}
	// The waiting sign-in ended with it, and the code cannot start another.
	if rec := h.code(t, c, h.next(), nil); rec.Code != http.StatusBadRequest || cookie(t, rec, CookieName) != nil {
		t.Errorf("the finished sign-in again = %d", rec.Code)
	}
	if rec := h.get(t, 0, CodePath); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), LocalLoginPath) {
		t.Errorf("the code form without a password = %d: %s", rec.Code, rec.Body)
	}

	all := strings.Join(h.rows(t), "\n") + h.out.String() + h.log()
	for _, want := range []string{
		"user_mfa_enrol local:alice local:alice 192.0.2.1: turned on two-step sign-in with an authenticator; other sessions ended",
		"user_sign_in_refuse local:alice anonymous 192.0.2.1: local sign-in: wrong code",
		"user_sign_in local:alice local:alice 192.0.2.1: local sign-in, role admin, authenticator code",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("no %q in\n%s", want, all)
		}
	}
	h.noSecrets(t, all, code, c.Value)
}

// sessionIn is the stored session of the cookie c.
func (h *mfaHarness) sessionIn(t *testing.T, c *http.Cookie) (meta.Session, error) {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil {
		t.Fatal(err)
	}
	return h.db.GetSession(t.Context(), hashID(raw))
}

// noSecrets checks that the log and the audit events hold no secret, code or
// recovery code.
func (h *mfaHarness) noSecrets(t *testing.T, all string, more ...string) {
	t.Helper()
	key := mfa.Key(h.secret)
	for _, s := range append(append(more, key, strings.ReplaceAll(key, " ", ""), goodPass), h.recovery...) {
		if strings.Contains(all, s) {
			t.Error("a secret or a code is in the log or the audit events")
		}
	}
}

func TestMFARecoveryCode(t *testing.T) {
	h := newMFAHarness(t, nil, mfaOn)
	h.enrol(t, h.signInLocal(t, goodPass), "")
	with := url.Values{fieldWith: {withRecovery}}
	c := h.password(t, "/ui/tokens")
	if rec := h.get(t, 0, CodePath+"?with=recovery", c); !strings.Contains(rec.Body.String(), "Recovery code") || strings.Contains(rec.Body.String(), "numeric") {
		t.Errorf("the recovery form = %d: %s", rec.Code, rec.Body)
	}
	for _, bad := range []string{"", "nope", "aaaa-aaaa-aaaa-aaaa", h.next()} {
		wantRefused(t, "a wrong recovery code", h.code(t, c, bad, with))
	}
	if x, err := h.db.GetTOTP(t.Context(), h.alice(t).ID); err != nil || x.FailedAttempts != 0 {
		t.Errorf("recovery codes count as wrong codes: %+v, %v", x, err)
	}
	rec := h.code(t, c, strings.ToUpper(h.recovery[3]), with)
	sc := cookie(t, rec, CookieName)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != MFAPath+"?return=%2Fui%2Ftokens" || sc == nil {
		t.Fatalf("recovery code = %d to %q: %s", rec.Code, rec.Header().Get("Location"), rec.Body)
	}
	if s, err := h.sessionIn(t, sc); err != nil || s.MFA != meta.SessionMFARecovery {
		t.Errorf("session = %+v, %v", s, err)
	}
	if rec := h.get(t, 0, rec.Header().Get("Location"), sc); !strings.Contains(rec.Body.String(), "You have 9 of 10 recovery codes left") || !strings.Contains(rec.Body.String(), `href="/ui/tokens"`) {
		t.Errorf("the page after it = %d: %s", rec.Code, rec.Body)
	}
	c = h.password(t, DefaultReturn)
	wantRefused(t, "the same recovery code", h.code(t, c, h.recovery[3], with))
	h.clock.add(time.Minute)

	// New ones, for the password and a code; the old ones are gone.
	old := h.recovery
	for name, v := range map[string]url.Values{
		"a wrong password": {fieldCurrent: {"wrong password!!"}, fieldCode: {old[1]}},
		"no code":          {fieldCurrent: {goodPass}},
	} {
		if rec := h.submit(t, mfaCodesPath, sc, v); rec.Code != http.StatusBadRequest || len(recoveryIn(rec.Body.String())) != 0 {
			t.Errorf("new codes with %s = %d", name, rec.Code)
		}
	}
	rec = h.submit(t, mfaCodesPath, sc, url.Values{fieldCurrent: {goodPass}, fieldCode: {h.next()}})
	h.recovery = recoveryIn(rec.Body.String())
	if rec.Code != http.StatusOK || len(h.recovery) != mfa.RecoveryCodes || slices.Contains(h.recovery, old[1]) || cookie(t, rec, CookieName) == nil {
		t.Fatalf("new codes = %d: %s", rec.Code, rec.Body)
	}
	if _, err := h.identify(t, 0, sc); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("the session from before = %v, want it ended", err)
	}
	c = h.password(t, DefaultReturn)
	wantRefused(t, "a replaced recovery code", h.code(t, c, old[1], with))
	if rec := h.code(t, c, h.recovery[0], with); rec.Code != http.StatusSeeOther {
		t.Errorf("a new recovery code = %d", rec.Code)
	}
	all := strings.Join(h.rows(t), "\n") + h.out.String() + h.log()
	for _, want := range []string{"local sign-in, role admin, recovery code (9 left)", "wrong recovery code",
		"user_mfa_recovery_codes local:alice", "user_mfa_refuse local:alice local:alice 192.0.2.1: the current password is wrong"} {
		if !strings.Contains(all, want) {
			t.Errorf("no %q in\n%s", want, all)
		}
	}
	h.noSecrets(t, all, old...)
}

// TestMFALockout: wrong codes lock the second factor, not the password or the
// recovery codes, and an unlock clears it.
func TestMFALockout(t *testing.T) {
	h := newMFAHarness(t, nil, mfaOn)
	h.enrol(t, h.signInLocal(t, goodPass), "")
	h.next()
	var pauses int
	for _, m := range h.replicas {
		m.local.pause = func(context.Context, time.Time) { pauses++ }
	}
	c := h.password(t, DefaultReturn)
	var bodies []string
	for range lockFreeAttempts {
		bodies = append(bodies, wantRefused(t, "a wrong code", h.code(t, c, "12345", nil)))
	}
	right := mfa.Code(h.secret, mfa.Step(h.clock.now()))
	bodies = append(bodies, wantRefused(t, "a right code while locked", h.code(t, c, right, nil)))
	if pauses != len(bodies) {
		t.Errorf("%d of %d refusals were paused", pauses, len(bodies))
	}
	for _, b := range bodies {
		if b != bodies[0] {
			t.Error("the answers differ, so they tell a lockout")
		}
	}
	if u := h.alice(t); u.FailedAttempts != 0 || u.Locked(h.clock.now()) {
		t.Errorf("wrong codes locked the password: %+v", u)
	}
	if rec := h.code(t, c, h.recovery[0], url.Values{fieldWith: {withRecovery}}); rec.Code != http.StatusSeeOther {
		t.Errorf("a recovery code while locked = %d", rec.Code)
	}
	if _, err := h.db.UnlockUser(t.Context(), h.alice(t).ID); err != nil {
		t.Fatal(err)
	}
	if rec := h.code(t, h.password(t, DefaultReturn), right, nil); rec.Code != http.StatusSeeOther {
		t.Errorf("the right code once unlocked = %d", rec.Code)
	}
	if all := strings.Join(h.rows(t), "\n"); !strings.Contains(all, "user_lockout local:alice anonymous 192.0.2.1: two-step sign-in: locked for 2s after 5 wrong codes in a row") {
		t.Errorf("no lockout in\n%s", all)
	}
	for n, want := range map[int]time.Duration{1: 0, 4: 0, 5: 2 * time.Second, 6: 4 * time.Second, 15: 2048 * time.Second, 16: time.Hour, 1 << 30: time.Hour} {
		if got := codeLockFor(n); got != want {
			t.Errorf("codeLockFor(%d) = %v, want %v", n, got, want)
		}
	}
}

// TestMFAWaitingEnds: a sign-in that waits for the code ends after a while,
// and with whatever ends the user's sessions.
func TestMFAWaitingEnds(t *testing.T) {
	h := newMFAHarness(t, nil, mfaOn)
	h.enrol(t, h.signInLocal(t, goodPass), "")
	id := h.alice(t).ID
	ctx := t.Context()
	for name, end := range map[string]func() error{
		"time":            func() error { h.clock.add(mfaSignInTTL); return nil },
		"signing out all": func() error { _, err := h.db.DeleteSessionsByUser(ctx, id); return err },
	} {
		c := h.password(t, DefaultReturn)
		if err := end(); err != nil {
			t.Fatal(err)
		}
		if rec := h.code(t, c, h.next(), nil); rec.Code != http.StatusBadRequest || cookie(t, rec, CookieName) != nil {
			t.Errorf("%s: code = %d, want an expired sign-in", name, rec.Code)
		}
	}
	c := h.password(t, DefaultReturn)
	if _, err := h.db.DisableUser(ctx, id, h.clock.now()); err != nil {
		t.Fatal(err)
	}
	// As a replica would leave it that does not know the table.
	if err := h.db.PutMFASignIn(ctx, meta.MFASignIn{IDHash: hashID([]byte(c.Value)), UserID: id, ReturnPath: "/", CreatedAt: h.clock.now(), ExpiresAt: h.clock.now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if rec := h.code(t, c, h.next(), nil); rec.Code != http.StatusBadRequest || cookie(t, rec, CookieName) != nil {
		t.Errorf("a disabled user's code = %d", rec.Code)
	}
}

func TestMFACodeCSRF(t *testing.T) {
	h := newMFAHarness(t, nil, mfaOn)
	h.enrol(t, h.signInLocal(t, goodPass), "")
	c := h.password(t, DefaultReturn)
	code := h.next()
	if rec := h.code(t, c, code, url.Values{CSRFField: {"x"}}); rec.Code != http.StatusForbidden {
		t.Errorf("a wrong CSRF token = %d", rec.Code)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, CodePath,
		strings.NewReader(url.Values{CSRFField: {hashID([]byte("csrf\x00" + c.Value))}, fieldCode: {code}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://evil.example.com")
	req.AddCookie(c)
	if rec := h.serve(0, req); rec.Code != http.StatusForbidden {
		t.Errorf("a post from another site = %d", rec.Code)
	}
	// Guesses share the budget of sign-ins.
	for range 25 {
		if rec := h.code(t, c, "aaaa-aaaa-aaaa-aaaa", nil); rec.Code == http.StatusTooManyRequests {
			if rec.Header().Get("Retry-After") == "" {
				t.Error("429 without Retry-After")
			}
			return
		}
	}
	t.Error("25 guesses at once were all looked at")
}

// TestMFARaces: of concurrent sign-ins with one code, on two replicas, one
// gets a session.
func TestMFARaces(t *testing.T)         { testMFARaces(t, nil) }
func TestMFARacesPostgres(t *testing.T) { testMFARaces(t, postgresStore(t)) }

func testMFARaces(t *testing.T, db auditStore) {
	h := newMFAHarness(t, db, mfaOn)
	h.enrol(t, h.signInLocal(t, goodPass), "")
	race := func(what, code string, with url.Values, waiting []*http.Cookie) {
		t.Helper()
		var mu sync.Mutex
		var wg sync.WaitGroup
		wins := 0
		for i, c := range waiting {
			wg.Go(func() {
				v := url.Values{CSRFField: {hashID([]byte("csrf\x00" + c.Value))}, fieldCode: {code}}
				for k, x := range with {
					v[k] = x
				}
				rec := h.post(t, i%2, CodePath, v, c)
				mu.Lock()
				defer mu.Unlock()
				if cookie(t, rec, CookieName) != nil {
					wins++
				}
			})
		}
		wg.Wait()
		if wins != 1 {
			t.Errorf("%s: %d sessions, want 1", what, wins)
		}
	}
	var each []*http.Cookie
	for range 4 { // Fewer than lock the codes.
		each = append(each, h.password(t, DefaultReturn))
	}
	race("one code", h.next(), nil, each)
	each = nil
	for range 4 {
		each = append(each, h.password(t, DefaultReturn))
	}
	race("one recovery code", h.recovery[0], url.Values{fieldWith: {withRecovery}}, each)
}

func TestMFADisableAndReplace(t *testing.T) {
	h := newMFAHarness(t, nil, mfaOn)
	sc := h.enrol(t, h.signInLocal(t, goodPass), "")
	old := h.recovery

	// Another app in place of the first; the old one works until then.
	if rec := h.submit(t, mfaEnrolPath, sc, url.Values{fieldCurrent: {goodPass}, fieldCode: {"123"}}); rec.Code != http.StatusBadRequest || strings.Contains(rec.Body.String(), "otpauth:") {
		t.Errorf("another app without a code = %d: %s", rec.Code, rec.Body)
	}
	was := h.secret
	sc = h.enrol(t, sc, h.next())
	if bytes.Equal(was, h.secret) || slices.Contains(h.recovery, old[0]) {
		t.Error("enrolling again kept the key or the recovery codes")
	}
	c := h.password(t, DefaultReturn)
	h.next()
	wantRefused(t, "the old app's code", h.code(t, c, mfa.Code(was, mfa.Step(h.clock.now())), nil))

	// A changed password keeps the second factor and the session's.
	rec := h.submit(t, PasswordPath, sc, url.Values{fieldCurrent: {goodPass}, fieldNew: {goodPass + "2"}, fieldConfirm: {goodPass + "2"}})
	if sc = cookie(t, rec, CookieName); rec.Code != http.StatusSeeOther || sc == nil {
		t.Fatalf("password change = %d: %s", rec.Code, rec.Body)
	}
	if _, err := h.identify(t, 0, sc); err != nil {
		t.Errorf("after a password change: %v", err)
	}

	rec = h.submit(t, mfaDisablePath, sc, url.Values{fieldCurrent: {goodPass + "2"}})
	if rec.Code != http.StatusBadRequest || !h.alice(t).MFAEnrolled() {
		t.Errorf("turning off without a code = %d", rec.Code)
	}
	rec = h.submit(t, mfaDisablePath, sc, url.Values{fieldCurrent: {goodPass + "2"}, fieldCode: {h.next()}})
	fresh := cookie(t, rec, CookieName)
	if rec.Code != http.StatusSeeOther || fresh == nil || h.alice(t).MFAEnrolled() {
		t.Fatalf("turning off = %d: %s", rec.Code, rec.Body)
	}
	if _, err := h.identify(t, 0, sc); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("the session from before: %v", err)
	}
	h.signInLocal(t, goodPass+"2") // The password alone again.
	if all := strings.Join(h.rows(t), "\n"); !strings.Contains(all, "replaced the authenticator and the recovery codes") || !strings.Contains(all, "user_mfa_disable local:alice local:alice") {
		t.Errorf("events:\n%s", all)
	}
}

// TestMFAEnrolmentForm: the key on the page belongs to one session and a few
// minutes, and does not outlive an admin's reset.
func TestMFAEnrolmentForm(t *testing.T) {
	h := newMFAHarness(t, nil, mfaOn)
	sc := h.signInLocal(t, goodPass)
	if rec := h.submit(t, mfaEnrolPath, sc, url.Values{fieldCurrent: {"wrong password!!"}}); rec.Code != http.StatusBadRequest || strings.Contains(rec.Body.String(), "otpauth:") {
		t.Errorf("a wrong password shows a key: %d", rec.Code)
	}
	body := h.submit(t, mfaEnrolPath, sc, url.Values{fieldCurrent: {goodPass}}).Body.String()
	secret, err := base32.StdEncoding.DecodeString(strings.ReplaceAll(find(t, keyText, body), " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	confirm := func(sc *http.Cookie, code string) *httptest.ResponseRecorder {
		t.Helper()
		s, err := h.sessionIn(t, sc)
		if err != nil {
			t.Fatal(err)
		}
		return h.post(t, 0, mfaConfirmPath, url.Values{CSRFField: {s.CSRFToken}, fieldEnrolment: {find(t, enrolInput, body)}, fieldCode: {code}}, sc)
	}
	now := func() string { return mfa.Code(secret, mfa.Step(h.clock.now())) }
	if rec := confirm(sc, "12"); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "Code not right") {
		t.Errorf("a wrong first code = %d", rec.Code)
	}
	if h.alice(t).MFAEnrolled() {
		t.Error("enrolled without a right code")
	}
	if rec := confirm(h.signInLocal(t, goodPass), now()); rec.Code != http.StatusBadRequest {
		t.Errorf("the key in another session = %d", rec.Code)
	}
	h.clock.add(enrolTTL)
	if rec := confirm(sc, now()); rec.Code != http.StatusBadRequest || h.alice(t).MFAEnrolled() {
		t.Errorf("the key after %v = %d", enrolTTL, rec.Code)
	}
}

func TestMFARequired(t *testing.T) {
	h := newMFAHarness(t, nil, "enabled: true, mfa: {key_envs: [A], required_for: admins}")
	sc := h.signInLocal(t, goodPass)
	if _, err := h.identify(t, 0, sc); !errors.Is(err, ErrMustEnrolMFA) {
		t.Fatalf("Identify = %v, want ErrMustEnrolMFA", err)
	}
	if st, _ := Status(ErrMustEnrolMFA); st != http.StatusForbidden {
		t.Errorf("Status = %d", st)
	}
	if rec := h.get(t, 0, MFAPath, sc); !strings.Contains(rec.Body.String(), "requires two-step sign-in of you") || !strings.Contains(rec.Body.String(), LogoutPath) {
		t.Errorf("the page = %d: %s", rec.Code, rec.Body)
	}
	if rec := h.get(t, 0, PasswordPath, sc); rec.Code != http.StatusOK {
		t.Errorf("the password form = %d", rec.Code)
	}
	sc = h.enrol(t, sc, "")
	if _, err := h.identify(t, 0, sc); err != nil {
		t.Errorf("after enrolling: %v", err)
	}
	if rec := h.get(t, 0, mfaDisablePath, sc); rec.Code != http.StatusForbidden {
		t.Errorf("turning it off = %d", rec.Code)
	}
	s, err := h.sessionIn(t, sc)
	if err != nil {
		t.Fatal(err)
	}
	if rec := h.post(t, 0, mfaDisablePath, url.Values{CSRFField: {s.CSRFToken}, fieldCurrent: {goodPass}, fieldCode: {h.next()}}, sc); rec.Code != http.StatusForbidden || !h.alice(t).MFAEnrolled() {
		t.Errorf("turning it off by a post = %d", rec.Code)
	}
	// A viewer need not.
	h.addUser(t, "vera", meta.UserRoleViewer, cheapParams, false)
	if vc := cookie(t, h.login(t, h.form(t), "vera", goodPass), CookieName); vc == nil {
		t.Error("a viewer was not signed in")
	} else if _, err := h.identify(t, 0, vc); err != nil {
		t.Errorf("a viewer: %v", err)
	}
	// The password comes first, as an admin may know it.
	h.addUser(t, "nina", meta.UserRoleAdmin, cheapParams, true)
	nc := cookie(t, h.login(t, h.form(t), "nina", goodPass), CookieName)
	if _, err := h.identify(t, 0, nc); !errors.Is(err, ErrMustChangePassword) {
		t.Errorf("with a password to change: %v", err)
	}
	if rec := h.get(t, 0, mfaEnrolPath, nc); rec.Header().Get("Location") != PasswordPath {
		t.Errorf("enrolling with a password to change = %d to %q", rec.Code, rec.Header().Get("Location"))
	}
}

// TestMFAAndPasswordExpiry: the order is password, code, new password,
// enrolment (ADR 0120), with an expired password as with a one-time one.
func TestMFAAndPasswordExpiry(t *testing.T) {
	h := newMFAHarness(t, nil, "enabled: true, password_max_age: 90d, mfa: {key_envs: [A], required_for: all}")
	const next = "a new and longer passphrase"
	change := func(sc *http.Cookie) *http.Cookie {
		t.Helper()
		return cookie(t, h.submit(t, PasswordPath, sc, url.Values{fieldCurrent: {goodPass}, fieldNew: {next}, fieldConfirm: {next}}), CookieName)
	}
	// Enrolled: the code comes before the new password.
	h.enrol(t, h.signInLocal(t, goodPass), "")
	h.age(t, h.alice(t).ID, 91*24*time.Hour)
	rec := h.code(t, h.password(t, "/ui/repositories"), h.next(), nil)
	sc := cookie(t, rec, CookieName)
	if sc == nil || rec.Header().Get("Location") != PasswordPath {
		t.Fatalf("the code = %d to %q, want the password change", rec.Code, rec.Header().Get("Location"))
	}
	if _, err := h.identify(t, 0, sc); !errors.Is(err, ErrMustChangePassword) {
		t.Errorf("before the change: %v", err)
	}
	if _, err := h.identify(t, 0, change(sc)); err != nil {
		t.Errorf("after the change: %v", err)
	}
	// Not enrolled: the new password comes before the enrolment.
	bob := h.addUser(t, "bob", meta.UserRoleViewer, cheapParams, false)
	h.age(t, bob.ID, 91*24*time.Hour)
	sc = cookie(t, h.login(t, h.form(t), "bob", goodPass), CookieName)
	if _, err := h.identify(t, 0, sc); !errors.Is(err, ErrMustChangePassword) {
		t.Errorf("bob before the change: %v", err)
	}
	if _, err := h.identify(t, 0, change(sc)); !errors.Is(err, ErrMustEnrolMFA) {
		t.Errorf("bob after the change: %v", err)
	}
}

// TestMFAOldReplicaSession: a session without a second factor, as a replica of
// a release that asks for none makes it, does not work for who has one.
func TestMFAOldReplicaSession(t *testing.T) {
	h := newMFAHarness(t, nil, mfaOn)
	h.enrol(t, h.signInLocal(t, goodPass), "")
	raw := bytes.Repeat([]byte{7}, 32)
	now := h.clock.now()
	if err := h.db.CreateSession(t.Context(), meta.Session{IDHash: hashID(raw), Subject: "local:alice", Role: "admin", CSRFToken: "c",
		CreatedAt: now, LastSeen: now, ExpiresAt: now.Add(time.Hour), UserID: h.alice(t).ID}); err != nil {
		t.Fatal(err)
	}
	c := &http.Cookie{Name: CookieName, Value: base64.RawURLEncoding.EncodeToString(raw)} //nolint:gosec // G124: a request's cookie has no attributes.
	if _, err := h.identify(t, 0, c); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("Identify = %v, want ErrUnauthenticated", err)
	}
	if _, err := h.db.GetSession(t.Context(), hashID(raw)); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("the session is still there: %v", err)
	}
}

// useKeys gives every replica the keys of these variables, as after a restart
// with another configuration.
func (h *mfaHarness) useKeys(t *testing.T, envs ...string) {
	t.Helper()
	k, err := MFAKeyring(config.LocalUsers{Enabled: true, MFA: config.LocalMFA{KeyEnvs: envs}}, testMFAKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range h.replicas {
		m.local.mfa.keys = k
	}
}

func TestMFAKeyRotation(t *testing.T) {
	h := newMFAHarness(t, nil, mfaOn)
	h.enrol(t, h.signInLocal(t, goodPass), "")
	works := func(what string) {
		t.Helper()
		if rec := h.code(t, h.password(t, DefaultReturn), h.next(), nil); rec.Code != http.StatusSeeOther {
			t.Errorf("%s: code = %d", what, rec.Code)
		}
	}
	reseal := func() {
		t.Helper()
		for _, m := range h.replicas {
			if err := m.ResealMFA(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
	}
	h.useKeys(t, "A", "B")
	reseal()
	works("the new key second")
	h.useKeys(t, "B", "A")
	works("the new key first, before the reseal")
	reseal()
	h.useKeys(t, "B")
	works("the old key gone")

	// No key that opens it: the codes stop, nothing lets the password alone
	// in, and a recovery code still works.
	for name, envs := range map[string][]string{"another key": {"C"}, "no key": nil} {
		h.useKeys(t, envs...)
		reseal()
		c := h.password(t, DefaultReturn)
		if rec := h.get(t, 0, CodePath, c); !strings.Contains(rec.Body.String(), "cannot check the codes") {
			t.Errorf("%s: the form = %d: %s", name, rec.Code, rec.Body)
		}
		wantRefused(t, name, h.code(t, c, h.next(), nil))
		if rec := h.code(t, c, h.recovery[0], url.Values{fieldWith: {withRecovery}}); rec.Code != http.StatusSeeOther {
			t.Errorf("%s: recovery code = %d", name, rec.Code)
		}
		h.recovery = h.recovery[1:]
	}
	if !strings.Contains(h.log(), "no key of ui.local_users.mfa.key_envs decrypts") {
		t.Errorf("the log says nothing of the missing key:\n%s", h.log())
	}
	if x, err := h.db.GetTOTP(t.Context(), h.alice(t).ID); err != nil || x.FailedAttempts != 0 {
		t.Errorf("codes nobody could check were counted: %+v, %v", x, err)
	}
}

func TestMFAKeyring(t *testing.T) {
	get := func(on bool, envs ...string) (*mfa.Keyring, error) {
		return MFAKeyring(config.LocalUsers{Enabled: on, MFA: config.LocalMFA{KeyEnvs: envs}}, testMFAKey)
	}
	if k, err := get(true); k != nil || err != nil {
		t.Errorf("no key_envs = %v, %v", k, err)
	}
	if k, err := get(false, "NONE"); k != nil || err != nil {
		t.Errorf("local users off = %v, %v", k, err)
	}
	for _, env := range []string{"NONE", "BAD"} {
		if _, err := get(true, "A", env); err == nil || !strings.Contains(err.Error(), env) || strings.Contains(err.Error(), "not-a-key") {
			t.Errorf("%s: %v; want the variable named and no value", env, err)
		}
	}
	h := newLocalHarness(t)
	cfg := *h.cfg
	cfg.UI.LocalUsers.MFA.KeyEnvs = []string{"A"}
	if _, err := New(Options{Config: &cfg, Store: h.store, OIDC: h.replicas[0].sso[0].client}); err == nil {
		t.Error("New without the keys the configuration names succeeded")
	}
}

// TestMFANotConfigured: without a key nobody can enrol, and the pages say so.
func TestMFANotConfigured(t *testing.T) {
	h := newMFAHarness(t, nil, "enabled: true")
	sc := h.signInLocal(t, goodPass)
	if rec := h.get(t, 0, MFAPath, sc); rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), mfaEnrolPath) {
		t.Errorf("the page = %d: %s", rec.Code, rec.Body)
	}
	if rec := h.get(t, 0, mfaEnrolPath, sc); rec.Code != http.StatusConflict {
		t.Errorf("enrol = %d", rec.Code)
	}
	// Nor can an SSO user anywhere.
	if rec := h.get(t, 0, MFAPath, h.signIn(t, map[string]any{"sub": "ada", "groups": []string{"admins"}})); rec.Code != http.StatusNotFound {
		t.Errorf("an SSO user's page = %d", rec.Code)
	}
}
