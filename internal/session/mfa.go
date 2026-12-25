package session

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/mfa"
	"github.com/stowhouse/stowhouse/internal/oidc"
	"github.com/stowhouse/stowhouse/internal/qr"
	"github.com/stowhouse/stowhouse/internal/users"
)

// Paths of the second factor of local users (ADR 0120).
const (
	// CodePath asks for the code after the password.
	CodePath = "/ui/auth/code"
	// MFAPath is where a user sees their own second factor and changes it.
	MFAPath        = "/ui/auth/mfa"
	mfaEnrolPath   = MFAPath + "/enrol"
	mfaConfirmPath = MFAPath + "/confirm"
	mfaCodesPath   = MFAPath + "/recovery-codes"
	mfaDisablePath = MFAPath + "/disable"
)

// The cookie of a sign-in that waits for the code. It is not the session's,
// so no code that looks for a session can take it for one.
const (
	mfaCookie   = "__Host-stowhouse-mfa"
	insecureMFA = "stowhouse-mfa"
)

const (
	// mfaSignInTTL is how long the code may take after the password.
	mfaSignInTTL = 5 * time.Minute
	// enrolTTL is how long a new authenticator's key may be tried.
	enrolTTL = 10 * time.Minute
)

// Form fields and values.
const (
	fieldCode      = "code"
	fieldEnrolment = "enrolment"
	fieldWith      = "with"
	withRecovery   = "recovery"
)

// Lockout of codes: as of passwords, but up to an hour. A guess at a code
// has 3 in a million, and only somebody with the password can make one, so
// a long lockout matters more here, and strangers cannot cause it. A recovery
// code passes it.
const codeLockCap = time.Hour

// codeLockFor is the lockout window after the n-th wrong code in a row.
func codeLockFor(n int) time.Duration {
	if n < lockFreeAttempts {
		return 0
	}
	return min(lockBase<<min(n-lockFreeAttempts, 20), codeLockCap)
}

// localMFA is the second factor as configured.
type localMFA struct {
	config.LocalMFA
	keys *mfa.Keyring // nil without key_envs
	// security is what security keys are checked against.
	security securityKeys
	issuer   string // what an authenticator app shows
	cookie   string
}

// MFAKeyring reads the keys c names through getenv; nil if it names none. The
// error names the variable, never its value.
func MFAKeyring(c config.LocalUsers, getenv func(string) string) (*mfa.Keyring, error) {
	if !c.Enabled || len(c.MFA.KeyEnvs) == 0 {
		return nil, nil
	}
	var keys []string
	for _, env := range c.MFA.KeyEnvs {
		v := getenv(env)
		if v == "" {
			return nil, fmt.Errorf("session: environment variable %s, which should hold a key of ui.local_users.mfa.key_envs, is unset or empty", env)
		}
		if _, err := mfa.NewKeyring(v); err != nil {
			return nil, fmt.Errorf("session: environment variable %s: %w", env, err)
		}
		keys = append(keys, v)
	}
	k, err := mfa.NewKeyring(keys...)
	if err != nil {
		return nil, fmt.Errorf("session: ui.local_users.mfa.key_envs: %w", err)
	}
	return k, nil
}

// ResealMFA encrypts every authenticator secret again that is not under the
// first key, so that the other can be taken out of the configuration, and
// logs how many no key here opens. Run it at startup; replicas may do so at
// once.
func (m *Manager) ResealMFA(ctx context.Context) error {
	if m.local == nil {
		return nil
	}
	keys := m.local.mfa.keys
	var resealed, unreadable int
	const page = 500
	for after := int64(0); ; {
		list, err := m.store.ListTOTP(ctx, after, page)
		if err != nil {
			return fmt.Errorf("session: authenticator secrets: %w", err)
		}
		for _, t := range list {
			after = t.UserID
			if keys.Current(t.Secret) {
				continue
			}
			secret, err := keys.OpenSecret(t.UserID, t.Secret)
			if err != nil {
				unreadable++
				continue
			}
			sealed, err := keys.SealSecret(t.UserID, secret)
			if err != nil {
				return fmt.Errorf("session: authenticator secrets: %w", err)
			}
			switch err := m.store.ResealTOTP(ctx, t.UserID, t.Secret, sealed); {
			case errors.Is(err, meta.ErrConflict): // Another replica did, or the user enrolled again.
			case err != nil:
				return fmt.Errorf("session: authenticator secrets: %w", err)
			default:
				resealed++
			}
		}
		if len(list) < page {
			break
		}
	}
	if resealed > 0 {
		m.log.LogAttrs(ctx, slog.LevelInfo, "two-step sign-in: secrets encrypted again with the first key of ui.local_users.mfa.key_envs",
			slog.Int("users", resealed))
	}
	if unreadable > 0 {
		m.log.LogAttrs(ctx, slog.LevelWarn, "two-step sign-in: no key of ui.local_users.mfa.key_envs decrypts these users' authenticator secrets; "+
			"they can sign in with a recovery code only, until the key is back or an admin resets their second factor",
			slog.Int("users", unreadable))
	}
	return nil
}

// mustEnrol reports whether u has to set up a second factor before anything
// else.
func (m *Manager) mustEnrol(u meta.User) bool { return m.mfaRequired(u) && !u.MFAEnrolled() }

func (m *Manager) mfaRequired(u meta.User) bool {
	return m.local != nil && u.Kind == meta.UserLocal && m.local.mfa.Requires(u.Role)
}

func (m *Manager) mountMFA(mount func(pattern string, h http.Handler)) {
	mount("GET "+CodePath, http.HandlerFunc(m.serveCodeForm))
	mount("POST "+CodePath, http.HandlerFunc(m.serveCode))
	mount("GET "+MFAPath, http.HandlerFunc(m.serveMFA))
	mount("GET "+mfaEnrolPath, http.HandlerFunc(m.serveEnrolForm))
	mount("POST "+mfaEnrolPath, http.HandlerFunc(m.serveEnrol))
	mount("POST "+mfaConfirmPath, http.HandlerFunc(m.serveConfirm))
	mount("GET "+mfaCodesPath, http.HandlerFunc(m.serveNewCodesForm))
	mount("POST "+mfaCodesPath, http.HandlerFunc(m.serveNewCodes))
	mount("GET "+mfaDisablePath, http.HandlerFunc(m.serveDisableForm))
	mount("POST "+mfaDisablePath, http.HandlerFunc(m.serveDisable))
	m.mountKeys(mount)
}

// askCode remembers that u passed the password in this browser and sends it
// to the form for the code.
func (m *Manager) askCode(w http.ResponseWriter, r *http.Request, u meta.User, ret string) {
	id, err := oidc.RandomString()
	if err != nil {
		m.fail(w, r, http.StatusInternalServerError, "local sign-in: random", err)
		return
	}
	now := m.now()
	if err := m.store.PutMFASignIn(r.Context(), meta.MFASignIn{IDHash: hashID([]byte(id)), UserID: u.ID, ReturnPath: ret,
		CreatedAt: now, ExpiresAt: now.Add(mfaSignInTTL)}); err != nil {
		m.fail(w, r, http.StatusInternalServerError, "local sign-in: wait for the code", err)
		return
	}
	m.setCookie(w, m.local.mfa.cookie, id, mfaSignInTTL)
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, CodePath, http.StatusSeeOther)
}

// waiting returns the sign-in the request's cookie names, with the CSRF token
// of its form, or answers and reports false.
func (m *Manager) waiting(w http.ResponseWriter, r *http.Request) (p meta.MFASignIn, csrf string, ok bool) {
	c, err := r.Cookie(m.local.mfa.cookie)
	if err == nil {
		p, err = m.store.GetMFASignIn(r.Context(), hashID([]byte(c.Value)), m.now())
	}
	switch {
	case errors.Is(err, http.ErrNoCookie), errors.Is(err, meta.ErrNotFound):
		m.signInGone(w)
		return meta.MFASignIn{}, "", false
	case err != nil:
		m.fail(w, r, http.StatusInternalServerError, "local sign-in: code", err)
		return meta.MFASignIn{}, "", false
	}
	// Derived from the cookie, which no other site can read.
	return p, hashID([]byte("csrf\x00" + c.Value)), true
}

func (m *Manager) signInGone(w http.ResponseWriter) {
	m.setCookie(w, m.local.mfa.cookie, "", 0)
	m.page(w, http.StatusBadRequest, Page{Title: "Sign-in expired", Message: "This sign-in took too long or was finished already. Start again.",
		Links: []Link{{Href: LocalLoginPath, Text: "Sign in again"}}})
}

// codePage asks for the code of the authenticator, or for a recovery code.
func codePage(title, message, csrf string, recovery bool) Page {
	f := &Form{Action: CodePath, CSRF: csrf, Submit: "Sign in"}
	if recovery {
		f.Hidden = []Hidden{{Name: fieldWith, Value: withRecovery}}
		f.Fields = []Field{{Name: fieldCode, Label: "Recovery code", Type: "text", Autocomplete: "off", Hint: "Each recovery code works once."}}
		f.Links = []Link{{Href: CodePath, Text: "Use the authenticator app instead"}}
	} else {
		f.Fields = []Field{{Name: fieldCode, Label: "Code", Type: "text", Autocomplete: "one-time-code", InputMode: "numeric",
			Hint: "The 6 digits your authenticator app shows for this server."}}
		f.Links = []Link{{Href: CodePath + "?" + url.Values{fieldWith: {withRecovery}}.Encode(), Text: "Use a recovery code instead"}}
	}
	return Page{Title: title, Message: message, Form: f}
}

func (m *Manager) serveCodeForm(w http.ResponseWriter, r *http.Request) {
	p, csrf, ok := m.waiting(w, r)
	if !ok {
		return
	}
	if r.URL.Query().Get(fieldWith) == withRecovery {
		m.codeForm(w, r, http.StatusOK, codePage("Recovery code", "Your password is right. Enter one of your recovery codes.", csrf, true), p, csrf)
		return
	}
	t, err := m.store.GetTOTP(r.Context(), p.UserID)
	if err == nil {
		_, err = m.local.mfa.keys.OpenSecret(t.UserID, t.Secret)
	}
	switch {
	case errors.Is(err, mfa.ErrSealed):
		m.codeForm(w, r, http.StatusOK, codePage("Recovery code", noCodes, csrf, true), p, csrf)
	case err != nil:
		m.fail(w, r, http.StatusInternalServerError, "local sign-in: authenticator", err)
	default:
		m.codeForm(w, r, http.StatusOK, codePage("Enter the code", "Your password is right. Now enter the code from your authenticator app.", csrf, false), p, csrf)
	}
}

// noCodes is for a user whose secret no key here decrypts.
const noCodes = "This server cannot check the codes of your authenticator app at the moment. Enter one of your recovery codes, or ask an administrator."

func (m *Manager) serveCode(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, csrf, ok := m.waiting(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBody)
	if err := r.ParseForm(); err != nil || !m.sameOrigin(r) || subtle.ConstantTimeCompare([]byte(r.PostForm.Get(CSRFField)), []byte(csrf)) != 1 {
		m.writePage(w, http.StatusForbidden, "Sign-in refused", "The request did not come from this site's sign-in form. Reload the form and try again.", false)
		return
	}
	ip := audit.ClientIP(r, m.trusted)
	if !m.takeAttempt(w, r, ip, "local sign-in") {
		return
	}
	u, bound, err := m.store.GetUserRoles(ctx, p.UserID)
	switch {
	case errors.Is(err, meta.ErrNotFound) || err == nil && (u.Disabled() || !u.MFAEnrolled() || !mayEnter(u.Role, m.repositoryRoles(bound))):
		// Changed since the password.
		m.signInGone(w)
		return
	case err != nil:
		m.fail(w, r, http.StatusInternalServerError, "local sign-in: user", err)
		return
	}
	recovery := r.PostForm.Get(fieldWith) == withRecovery
	c, err := m.checkCode(ctx, u, r.PostForm.Get(fieldCode), recovery)
	if errors.Is(err, errLocalRefused) {
		m.log.LogAttrs(ctx, slog.LevelWarn, "local sign-in: refused", slog.String("client_ip", ip), slog.Int64("user_id", u.ID), slog.String("reason", c.why))
		// Whoever this is has the password, which does not prove they are u.
		e := userEvent{action: meta.ActionUserSignInRefuse, principal: auth.Anonymous, name: userName(u), clientIP: ip, reason: "local sign-in: " + c.why}
		m.refused.note(ctx, refusedUser, e, "")
		m.auditCodeLockout(ctx, e, c)
		m.local.pause(ctx, c.start.Add(refusalPause))
		m.codeForm(w, r, http.StatusUnauthorized, codePage("Sign-in failed", wrongCode, csrf, recovery), p, csrf)
		return
	}
	if err != nil {
		m.fail(w, r, http.StatusInternalServerError, "local sign-in: check the code", err)
		return
	}
	// One sign-in ends in one session.
	switch _, err := m.store.TakeMFASignIn(ctx, p.IDHash, m.now()); {
	case errors.Is(err, meta.ErrNotFound):
		m.signInGone(w)
		return
	case err != nil:
		m.fail(w, r, http.StatusInternalServerError, "local sign-in: code", err)
		return
	}
	if u, err = m.store.RecordSignInSuccess(ctx, u.ID, m.now()); err != nil {
		m.fail(w, r, http.StatusInternalServerError, "local sign-in: record", err)
		return
	}
	m.setCookie(w, m.local.mfa.cookie, "", 0)
	ret, how := p.ReturnPath, ", authenticator code"
	if c.method == meta.SessionMFARecovery {
		// To the page that says how many are left.
		ret, how = withReturn(MFAPath, ret), fmt.Sprintf(", recovery code (%d left)", c.left)
	}
	m.enterLocal(w, r, u, ret, meta.Session{MFA: c.method}, how)
}

// wrongCode is the one answer to every refused code: which of these it was
// would tell a guesser when to go on.
const wrongCode = "The code is wrong, was used before, or cannot be used now. A code works once: wait until the app shows the next one, and try again. After several wrong codes you have to wait longer."

// takeAttempt spends one attempt of the client's budget, or answers and
// reports false.
func (m *Manager) takeAttempt(w http.ResponseWriter, r *http.Request, ip, what string) bool {
	ok, retry := m.local.client.Take(ip)
	if ok {
		return true
	}
	m.log.LogAttrs(r.Context(), slog.LevelWarn, what+": refused, too many attempts", slog.String("client_ip", ip))
	w.Header().Set("Retry-After", retry)
	m.writePage(w, http.StatusTooManyRequests, "Too many attempts", "Too many attempts. Wait a little and try again.", false)
	return false
}

// codeCheck is what checkCode found.
type codeCheck struct {
	// method is what the code was, for Session.MFA.
	method string
	// left is how many recovery codes are left, after using one.
	left int
	// why is the reason of a refusal, for the log and the audit event.
	why string
	// start is when the check began: a refusal is answered refusalPause
	// after it, so that its time does not say whether a lockout was open.
	start time.Time
	// locked is the check that caused a lockout, nil otherwise.
	locked *meta.TOTPCheck
}

// checkCode checks and uses up a code of u: a recovery code when recovery is
// set or it has the form of one, else one of the authenticator. A refusal is
// errLocalRefused. Like recordFailure, it does not end with the request.
func (m *Manager) checkCode(ctx context.Context, u meta.User, code string, recovery bool) (codeCheck, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recordTimeout)
	defer cancel()
	c := codeCheck{method: meta.SessionMFATOTP, start: time.Now()}
	hash, form := mfa.HashRecoveryCode(u.ID, code)
	if recovery || form {
		c.method, c.why = meta.SessionMFARecovery, "wrong recovery code"
		if !form {
			return c, errLocalRefused
		}
		var err error
		if c.left, err = m.store.UseRecoveryCode(ctx, u.ID, hash); errors.Is(err, meta.ErrNotFound) {
			return c, errLocalRefused
		}
		return c, err
	}
	now := m.now()
	got, err := m.store.CheckTOTP(ctx, u.ID, now, func(t meta.TOTP) (int64, bool, error) {
		secret, err := m.local.mfa.keys.OpenSecret(t.UserID, t.Secret)
		if err != nil {
			return 0, false, err
		}
		step, ok := mfa.Match(secret, code, now)
		return step, ok, nil
	}, codeLockFor)
	switch {
	case errors.Is(err, mfa.ErrSealed):
		c.why = "no key for the authenticator's secret"
		return c, errLocalRefused
	case err != nil:
		return c, err
	case got.OK:
		return c, nil
	case got.WasLocked:
		c.why = "codes locked"
		return c, errLocalRefused
	}
	c.why = "wrong code"
	if got.LockedUntil.After(now) {
		c.locked = &got
	}
	return c, errLocalRefused
}

// auditCodeLockout records the lockout c caused, if any; e is the refusal.
func (m *Manager) auditCodeLockout(ctx context.Context, e userEvent, c codeCheck) {
	if c.locked == nil {
		return
	}
	e.action, e.reason = meta.ActionUserLockout, "two-step sign-in: locked after wrong codes"
	m.refused.note(ctx, refusedLockout, e, fmt.Sprintf("two-step sign-in: locked for %s after %d wrong codes in a row",
		c.locked.LockedUntil.Sub(m.now()).Round(time.Second), c.locked.FailedAttempts))
}

// mfaSession returns the session and user of a request to the pages below
// MFAPath, or answers and reports false. A password that must be changed
// comes first: an admin may know it.
func (m *Manager) mfaSession(w http.ResponseWriter, r *http.Request) (meta.Session, meta.User, bool) {
	s, u, ok := m.localSession(w, r)
	switch {
	case !ok:
		return s, u, false
	case !m.mustChange(u):
		return s, u, true
	case r.Method == http.MethodGet:
		http.Redirect(w, r, PasswordPath, http.StatusSeeOther)
	default:
		m.writePage(w, http.StatusForbidden, "Change your password first", "Nothing was changed: your password must be changed before anything else.", false)
	}
	return s, u, false
}

const mfaTitle = "Two-step sign-in"

func (m *Manager) serveMFA(w http.ResponseWriter, r *http.Request) {
	s, u, ok := m.mfaSession(w, r)
	if !ok {
		return
	}
	ret := DefaultReturn
	if q := r.URL.Query().Get(fieldReturn); ValidReturnPath(q) {
		ret = q
	}
	p := Page{Title: mfaTitle}
	const what = "With two-step sign-in, signing in takes your password and a code from an authenticator app on your phone or computer. "
	switch {
	case u.MFAEnrolled():
		left, err := m.store.CountRecoveryCodes(r.Context(), u.ID)
		if err != nil {
			m.fail(w, r, http.StatusInternalServerError, "two-step sign-in: recovery codes", err)
			return
		}
		p.Message = fmt.Sprintf("Two-step sign-in is on since %s. You have %d of %d recovery codes left.",
			u.MFAEnrolledAt.UTC().Format("2 January 2006"), left, mfa.RecoveryCodes)
		if left <= 3 {
			p.Message += " Get new ones before they run out: without your app and without a code, only an administrator can let you in."
		}
		p.Links = []Link{{Href: mfaCodesPath, Text: "Get new recovery codes"}}
		if m.local.mfa.keys != nil {
			p.Links = append(p.Links, Link{Href: mfaEnrolPath, Text: "Set up another authenticator app instead"})
		}
		keys, err := m.store.ListSecurityKeys(r.Context(), u.ID)
		if err != nil {
			m.fail(w, r, http.StatusInternalServerError, "two-step sign-in: security keys", err)
			return
		}
		p.Keys = keyRows(keys, s.CSRFToken)
		if m.local.mfa.security.on && m.local.mfa.keys != nil {
			p.Links = append(p.Links, Link{Href: mfaKeysPath, Text: "Add a security key or passkey"})
		}
		if !m.mfaRequired(u) {
			p.Links = append(p.Links, Link{Href: mfaDisablePath, Text: "Turn off two-step sign-in"})
		}
	case m.mustEnrol(u):
		p.Message = "This server requires two-step sign-in of you: set it up before going on. " + what
		// Nothing else is open to them, so the way out is here.
		p.Form = &Form{Action: LogoutPath, CSRF: s.CSRFToken, Submit: "Sign out", Secondary: true}
		p.Next = &Link{Href: mfaEnrolPath, Text: "Set up an authenticator app"}
		m.page(w, http.StatusOK, p)
		return
	case m.local.mfa.keys == nil:
		p.Message = "Two-step sign-in is off, and this server is not configured for it. Ask an administrator."
	default:
		p.Message = what + "It is off for your account."
		p.Next = &Link{Href: mfaEnrolPath, Text: "Set up an authenticator app"}
	}
	p.Links = append(p.Links, Link{Href: PasswordPath, Text: "Change your password"},
		Link{Href: SessionsPath, Text: "Your sessions"}, Link{Href: ret, Text: "Go on to stowhouse"})
	m.page(w, http.StatusOK, p)
}

// proofForm is a form that asks a signed-in user to prove again who they are:
// a session left open or stolen must not be enough to change how they sign
// in. It asks for the password, and for a code if they have a second factor.
func proofForm(u meta.User, action, submit, csrf string) *Form {
	f := &Form{Action: action, CSRF: csrf, Submit: submit,
		Fields: []Field{{Name: fieldCurrent, Label: "Current password", Type: "password", Autocomplete: "current-password"}},
		Links:  []Link{{Href: MFAPath, Text: "Cancel"}},
	}
	if u.MFAEnrolled() {
		f.Fields = append(f.Fields, Field{Name: fieldCode, Label: "Code", Type: "text", Autocomplete: "one-time-code",
			Hint: "From your authenticator app, or a recovery code."})
	}
	return f
}

// prove checks a posted proofForm. It returns how the user proved the second
// factor, empty for one without, or answers with p, the page that has the
// form, and reports false.
func (m *Manager) prove(w http.ResponseWriter, r *http.Request, s meta.Session, u meta.User, p Page) (method string, ok bool) {
	ctx := r.Context()
	if !m.mfaCSRF(w, r, s) {
		return "", false
	}
	ip := audit.ClientIP(r, m.trusted)
	if !m.takeAttempt(w, r, ip, "two-step sign-in") {
		return "", false
	}
	refuse := func(why, msg string) (string, bool) {
		m.log.LogAttrs(ctx, slog.LevelWarn, "two-step sign-in: change refused", slog.String("subject", s.Subject),
			slog.String("client_ip", ip), slog.String("reason", why))
		m.refused.note(ctx, refusedUser, userEvent{action: meta.ActionUserMFARefuse, principal: s.Subject, name: s.Subject, clientIP: ip, reason: why}, "")
		p.Title, p.Message = "Nothing changed", msg
		m.page(w, http.StatusBadRequest, p)
		return "", false
	}
	match, _, err := m.local.hasher.Verify(ctx, r.PostForm.Get(fieldCurrent), u.PasswordHash)
	switch {
	case errors.Is(err, users.ErrBusy):
		w.Header().Set("Retry-After", "2")
		m.writePage(w, http.StatusServiceUnavailable, "Busy", "Too many password checks are in progress. Try again in a moment.", false)
		return "", false
	case err != nil && !errors.Is(err, users.ErrInvalidHash):
		m.fail(w, r, http.StatusInternalServerError, "two-step sign-in: verify", err)
		return "", false
	case !match:
		return refuse("the current password is wrong", "The current password is wrong.")
	case !u.MFAEnrolled():
		return "", true
	}
	c, err := m.checkCode(ctx, u, r.PostForm.Get(fieldCode), false)
	if errors.Is(err, errLocalRefused) {
		m.auditCodeLockout(ctx, userEvent{principal: s.Subject, name: s.Subject, clientIP: ip}, c)
		m.local.pause(ctx, c.start.Add(refusalPause))
		return refuse(c.why, wrongCode)
	}
	if err != nil {
		m.fail(w, r, http.StatusInternalServerError, "two-step sign-in: check the code", err)
		return "", false
	}
	return c.method, true
}

func (m *Manager) mfaCSRF(w http.ResponseWriter, r *http.Request, s meta.Session) bool {
	if err := m.CheckCSRF(w, r, s.CSRFToken); err != nil {
		m.writePage(w, http.StatusForbidden, "Request refused", "The request did not come from a form of this site. Reload it and try again.", false)
		return false
	}
	return true
}

func enrolPage(u meta.User, csrf string) Page {
	p := Page{Title: "Set up an authenticator app", Message: "Confirm that it is you. The next page has the key for your app.",
		Form: proofForm(u, mfaEnrolPath, "Go on", csrf)}
	if u.MFAEnrolled() {
		p.Message += " The app and the recovery codes you have now work until you finish."
	}
	return p
}

// enrolling is mfaSession for a server that can enrol.
func (m *Manager) enrolling(w http.ResponseWriter, r *http.Request) (meta.Session, meta.User, bool) {
	s, u, ok := m.mfaSession(w, r)
	if ok && m.local.mfa.keys == nil {
		m.writePage(w, http.StatusConflict, mfaTitle, "This server is not configured for two-step sign-in. Ask an administrator.", false)
		return s, u, false
	}
	return s, u, ok
}

func (m *Manager) serveEnrolForm(w http.ResponseWriter, r *http.Request) {
	if s, u, ok := m.enrolling(w, r); ok {
		m.page(w, http.StatusOK, enrolPage(u, s.CSRFToken))
	}
}

func (m *Manager) serveEnrol(w http.ResponseWriter, r *http.Request) {
	s, u, ok := m.enrolling(w, r)
	if !ok {
		return
	}
	if _, ok := m.prove(w, r, s, u, enrolPage(u, s.CSRFToken)); !ok {
		return
	}
	secret, err := mfa.NewSecret()
	if err != nil {
		m.fail(w, r, http.StatusInternalServerError, "two-step sign-in: enrol", err)
		return
	}
	// The new secret waits in the form, encrypted and bound to this session,
	// so nothing is stored for who does not finish.
	sealed, err := m.local.mfa.keys.SealEnrolment(u.ID, s.IDHash, secret, m.now().Add(enrolTTL))
	if err != nil {
		m.fail(w, r, http.StatusInternalServerError, "two-step sign-in: enrol", err)
		return
	}
	m.page(w, http.StatusOK, m.confirmPage("Add the key to your app",
		"Scan the code with your authenticator app, or type the key into it. Then enter the 6 digits the app shows.", u, s.CSRFToken, sealed, secret))
}

func (m *Manager) confirmPage(title, message string, u meta.User, csrf, sealed string, secret []byte) Page {
	uri := mfa.URI(m.local.mfa.issuer, u.Username, secret)
	a := &Authenticator{Key: mfa.Key(secret), URI: template.URL(uri)} //nolint:gosec // Made here; mfa.URI escapes what it puts in.
	if c, err := qr.Encode(uri); err == nil {
		const margin = 4 // The quiet zone of the standard.
		a.QR, a.QRSize = c.Path(margin), c.Size+2*margin
	}
	return Page{Title: title, Message: message, Authenticator: a, Form: &Form{Action: mfaConfirmPath, CSRF: csrf, Submit: "Turn on two-step sign-in",
		Hidden: []Hidden{{Name: fieldEnrolment, Value: sealed}},
		Fields: []Field{{Name: fieldCode, Label: "Code", Type: "text", Autocomplete: "one-time-code", InputMode: "numeric"}},
		Links:  []Link{{Href: MFAPath, Text: "Cancel"}},
	}}
}

func (m *Manager) serveConfirm(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	s, u, ok := m.enrolling(w, r)
	if !ok || !m.mfaCSRF(w, r, s) {
		return
	}
	ip := audit.ClientIP(r, m.trusted)
	if !m.takeAttempt(w, r, ip, "two-step sign-in") {
		return
	}
	now := m.now()
	sealed := r.PostForm.Get(fieldEnrolment)
	secret, err := m.local.mfa.keys.OpenEnrolment(u.ID, s.IDHash, sealed, now)
	if err != nil {
		m.page(w, http.StatusBadRequest, Page{Title: "Nothing changed", Message: "This took too long, so the key is no longer valid. Remove it from your app and start again.",
			Links: []Link{{Href: mfaEnrolPath, Text: "Start again"}}})
		return
	}
	step, ok := mfa.Match(secret, r.PostForm.Get(fieldCode), now)
	if !ok {
		m.page(w, http.StatusBadRequest, m.confirmPage("Code not right",
			"The code is wrong. Enter the one your app shows now for this key. If it is always wrong, check that the clock of the device is right.",
			u, s.CSRFToken, sealed, secret))
		return
	}
	stored, err := m.local.mfa.keys.SealSecret(u.ID, secret)
	if err != nil {
		m.fail(w, r, http.StatusInternalServerError, "two-step sign-in: enrol", err)
		return
	}
	codes, hashes, err := mfa.NewRecoveryCodes(u.ID)
	if err != nil {
		m.fail(w, r, http.StatusInternalServerError, "two-step sign-in: enrol", err)
		return
	}
	// The code just used is used up.
	was := u.MFAEnrolledAt
	u, err = m.store.EnrolTOTP(ctx, meta.TOTP{UserID: u.ID, Secret: stored, EnrolledAt: now, LastStep: step}, hashes, s.IDHash, was)
	if !m.changed(w, r, err) {
		return
	}
	reason := "turned on two-step sign-in with an authenticator; other sessions ended"
	if !was.IsZero() {
		reason = "replaced the authenticator and the recovery codes; other sessions ended"
	}
	if !m.sessionAfterMFA(w, r, u, s, meta.SessionMFATOTP, meta.ActionUserMFAEnrol, reason) {
		return
	}
	m.page(w, http.StatusOK, codesPage("Two-step sign-in is on", codes))
}

// changed answers a change of the second factor that failed with err, and
// reports whether there was no error.
func (m *Manager) changed(w http.ResponseWriter, r *http.Request, err error) bool {
	switch {
	case err == nil:
		return true
	case errors.Is(err, meta.ErrConflict), errors.Is(err, meta.ErrUserDeleted):
		m.page(w, http.StatusConflict, Page{Title: "Nothing changed", Message: "Your account was changed meanwhile, in another session or by an administrator. Sign in again and look at it first.",
			Links: []Link{{Href: LocalLoginPath, Text: "Sign in again"}}})
	default:
		m.fail(w, r, http.StatusInternalServerError, "two-step sign-in: store", err)
	}
	return false
}

// sessionAfterMFA gives this browser a new session after a change of u's
// second factor ended all of them, and records the change. It reports false
// when it answered with an error instead.
func (m *Manager) sessionAfterMFA(w http.ResponseWriter, r *http.Request, u meta.User, s meta.Session, method, action, reason string) bool {
	ctx := r.Context()
	ip := audit.ClientIP(r, m.trusted)
	m.log.LogAttrs(ctx, slog.LevelInfo, "two-step sign-in: "+reason, slog.String("subject", s.Subject), slog.String("client_ip", ip))
	m.auditUser(ctx, userEvent{action: action, principal: s.Subject, name: s.Subject, clientIP: ip, reason: reason})
	if err := m.startSession(w, r, meta.Session{Subject: s.Subject, Name: u.DisplayName, Email: u.Email, Role: u.Role, UserID: u.ID, MFA: method}); err != nil {
		m.fail(w, r, http.StatusInternalServerError, "two-step sign-in: create session", err)
		return false
	}
	return true
}

func codesPage(title string, codes []string) Page {
	return Page{Title: title, RecoveryCodes: codes,
		Message: "These are your recovery codes. Each one lets you in once, with your password, when you do not have your app. " +
			"They are shown only now: print them or keep them in a password manager, not on the device with the app. Codes you had before no longer work.",
		Next: &Link{Href: DefaultReturn, Text: "I have kept them, go on"}}
}

func newCodesPage(u meta.User, csrf string) Page {
	return Page{Title: "Get new recovery codes", Message: "You get " + fmt.Sprint(mfa.RecoveryCodes) + " new codes, and the ones you have stop working.",
		Form: proofForm(u, mfaCodesPath, "Get new codes", csrf)}
}

// enrolledSession is mfaSession for a user who has a second factor.
func (m *Manager) enrolledSession(w http.ResponseWriter, r *http.Request) (meta.Session, meta.User, bool) {
	s, u, ok := m.mfaSession(w, r)
	if ok && !u.MFAEnrolled() {
		http.Redirect(w, r, MFAPath, http.StatusSeeOther)
		return s, u, false
	}
	return s, u, ok
}

func (m *Manager) serveNewCodesForm(w http.ResponseWriter, r *http.Request) {
	if s, u, ok := m.enrolledSession(w, r); ok {
		m.page(w, http.StatusOK, newCodesPage(u, s.CSRFToken))
	}
}

func (m *Manager) serveNewCodes(w http.ResponseWriter, r *http.Request) {
	s, u, ok := m.enrolledSession(w, r)
	if !ok {
		return
	}
	method, ok := m.prove(w, r, s, u, newCodesPage(u, s.CSRFToken))
	if !ok {
		return
	}
	codes, hashes, err := mfa.NewRecoveryCodes(u.ID)
	if err != nil {
		m.fail(w, r, http.StatusInternalServerError, "two-step sign-in: recovery codes", err)
		return
	}
	if !m.changed(w, r, m.store.ReplaceRecoveryCodes(r.Context(), u.ID, hashes, s.IDHash, u.MFAEnrolledAt)) ||
		!m.sessionAfterMFA(w, r, u, s, method, meta.ActionUserMFARecoveryCodes, "replaced the recovery codes; other sessions ended") {
		return
	}
	m.page(w, http.StatusOK, codesPage("New recovery codes", codes))
}

func disablePage(u meta.User, csrf string) Page {
	return Page{Title: "Turn off two-step sign-in", Message: "Your password alone will be enough to sign in. Your app's key and your recovery codes stop working.",
		Form: proofForm(u, mfaDisablePath, "Turn off", csrf)}
}

// disabling is enrolledSession for a user who may do without.
func (m *Manager) disabling(w http.ResponseWriter, r *http.Request) (meta.Session, meta.User, bool) {
	s, u, ok := m.enrolledSession(w, r)
	if ok && m.mfaRequired(u) {
		m.page(w, http.StatusForbidden, Page{Title: mfaTitle, Message: "This server requires two-step sign-in of you, so you cannot turn it off.",
			Links: []Link{{Href: MFAPath, Text: "Back"}}})
		return s, u, false
	}
	return s, u, ok
}

func (m *Manager) serveDisableForm(w http.ResponseWriter, r *http.Request) {
	if s, u, ok := m.disabling(w, r); ok {
		m.page(w, http.StatusOK, disablePage(u, s.CSRFToken))
	}
}

func (m *Manager) serveDisable(w http.ResponseWriter, r *http.Request) {
	s, u, ok := m.disabling(w, r)
	if !ok {
		return
	}
	if _, ok := m.prove(w, r, s, u, disablePage(u, s.CSRFToken)); !ok {
		return
	}
	u, _, err := m.store.RemoveMFA(r.Context(), u.ID)
	if !m.changed(w, r, err) ||
		!m.sessionAfterMFA(w, r, u, s, "", meta.ActionUserMFADisable, "turned off two-step sign-in; other sessions ended") {
		return
	}
	http.Redirect(w, r, MFAPath, http.StatusSeeOther)
}
