package session

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/mfa"
	"github.com/stowhouse/stowhouse/internal/oidc"
	"github.com/stowhouse/stowhouse/internal/users"
)

// Paths of local sign-in (ADR 0062).
const (
	LocalLoginPath = "/ui/auth/local"
	PasswordPath   = "/ui/auth/password" //nolint:gosec // a URL path, not a credential
)

// Pre-session CSRF cookie of the local sign-in form: the form carries the
// same random value, so a cross-site page cannot post a sign-in (login
// CSRF) without reading the cookie.
const (
	preLoginCookie   = "__Host-stowhouse-prelogin"
	insecurePreLogin = "stowhouse-prelogin"
)

// Form fields.
const (
	fieldReturn   = "return"
	fieldUsername = "username"
	fieldPassword = "password"
	fieldCurrent  = "current_password"
	fieldNew      = "new_password"
	fieldConfirm  = "confirm_password"
)

// Per-account lockout (ADR 0062): free attempts, then a window that doubles
// with each further failure, capped so that an attacker can keep the
// break-glass admin locked for minutes at a time, never for good.
const (
	lockFreeAttempts = 5
	lockBase         = 2 * time.Second
	lockCap          = 5 * time.Minute
)

// hashWait is how long a password check queues for a hash slot before the
// answer is 503.
const hashWait = 2 * time.Second

// A refused sign-in is answered refusalPause after its password hash was
// done, whatever the refusal: the database write that counts a failure
// happens only for an enabled user who is not locked, and would otherwise
// show in the answer's time. The pause must be well above the time of that
// write. recordTimeout bounds the write, which outlives the request.
const (
	refusalPause  = 250 * time.Millisecond
	recordTimeout = 5 * time.Second
)

// sleepUntil waits until t or the end of ctx.
func sleepUntil(ctx context.Context, t time.Time) {
	timer := time.NewTimer(time.Until(t))
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
	}
}

// lockFor is the lockout window after the n-th failure in a row.
func lockFor(n int) time.Duration {
	if n < lockFreeAttempts {
		return 0
	}
	shift := min(n-lockFreeAttempts, 10)
	return min(lockBase<<shift, lockCap)
}

// passwordHasher is the part of users.Hasher sign-in uses; tests count the
// calls through it.
type passwordHasher interface {
	Hash(ctx context.Context, password string) (string, error)
	Verify(ctx context.Context, password, encoded string) (match, rehash bool, err error)
	VerifyUnknown(ctx context.Context, password string) error
}

// localSignIn is the state of local sign-in.
type localSignIn struct {
	hasher passwordHasher
	// client is this endpoint's own per-client budget, charged on every
	// attempt before a hash slot is taken. It is not the token and
	// federation failure limiter: guessing from a shared address must not
	// drain theirs (threat model row 13).
	client       *auth.ClientLimiter
	bootstrapEnv string
	preName      string
	// passwordExpiresAt is config.LocalUsers.PasswordExpiresAt.
	passwordExpiresAt func(set time.Time) time.Time
	// pause waits until a refusal may be answered: sleepUntil, but tests
	// observe or skip it.
	pause func(ctx context.Context, until time.Time)
	// mfa is the second factor (mfa.go).
	mfa localMFA
}

// NewHasher returns the hasher of local users' passwords as c configures it.
// A process has one, so that its cap holds over everything that hashes.
func NewHasher(c config.LocalUsers) (*users.Hasher, error) {
	h, err := users.NewHasher(users.DefaultParams(), c.MaxConcurrentHashes, hashWait)
	if err != nil {
		return nil, fmt.Errorf("session: %w", err)
	}
	return h, nil
}

func newLocalSignIn(c config.LocalUsers, h *users.Hasher, keys *mfa.Keyring, host string, secure bool, now func() time.Time) (*localSignIn, error) {
	if (keys == nil) != (len(c.MFA.KeyEnvs) == 0) {
		return nil, errors.New("session: Options.MFAKeys is required exactly when ui.local_users.mfa.key_envs is set")
	}
	if h == nil {
		var err error
		if h, err = NewHasher(c); err != nil {
			return nil, err
		}
	}
	l := &localSignIn{hasher: h, bootstrapEnv: c.BootstrapAdminEnv, preName: preLoginCookie, pause: sleepUntil, passwordExpiresAt: c.PasswordExpiresAt,
		client: auth.NewClientLimiter(auth.DefaultFailureBurst, auth.DefaultFailureRefill, auth.DefaultMaxClients, now),
		mfa:    localMFA{LocalMFA: c.MFA, keys: keys, issuer: "stowhouse " + host, cookie: mfaCookie}}
	if !secure {
		l.preName, l.mfa.cookie = insecurePreLogin, insecureMFA
	}
	return l, nil
}

// LocalPrincipal is a local user's principal in sessions and audit rows.
func LocalPrincipal(username string) string { return meta.LocalPrincipalPrefix + username }

// usernameHash names a username in a log line without writing what was
// typed, which may be a password pasted into the wrong box.
func usernameHash(username string) string {
	sum := sha256.Sum256([]byte(username))
	return hex.EncodeToString(sum[:8])
}

// Bootstrap creates the first local admin from the variable
// ui.local_users.bootstrap_admin_env names, read through getenv, when
// local users are enabled and it is set: only while no local admin exists
// and only once per value (meta.Users.BootstrapLocalAdmin). It records the
// outcome on rec (nil: logged only). The error never holds the value.
func (m *Manager) Bootstrap(ctx context.Context, getenv func(string) string, rec *audit.Recorder) error {
	if m.local == nil {
		return nil
	}
	env := m.local.bootstrapEnv
	v := getenv(env)
	if v == "" {
		return nil
	}
	b, err := users.ParseBootstrap(v)
	if err != nil {
		return fmt.Errorf("session: environment variable %s: %w", env, err)
	}
	now := m.now()
	_, created, err := m.store.BootstrapLocalAdmin(ctx, meta.User{Kind: meta.UserLocal, Username: b.Username,
		PasswordHash: b.Hash, Role: meta.UserRoleAdmin, CreatedAt: now}, sha256.Sum256([]byte(v)), now)
	if errors.Is(err, meta.ErrConflict) {
		return fmt.Errorf("session: environment variable %s: a local user named %q exists; bootstrap a new username", env, b.Username)
	}
	if err != nil {
		return fmt.Errorf("session: bootstrap local admin: %w", err)
	}
	principal := LocalPrincipal(b.Username)
	reason := "created local admin " + principal
	if !created {
		reason = "nothing created: a local admin exists or this value was used before"
	}
	m.log.LogAttrs(ctx, slog.LevelInfo, "bootstrap: "+reason, slog.String("env", env), slog.Bool("created", created))
	if rec != nil {
		if err := rec.Activity(ctx, audit.Request{Principal: meta.AuditPrincipalSystem}, audit.Activity{
			Action: meta.ActionUserBootstrap, Coordinates: coord.Coordinates{Ecosystem: meta.AuditEcosystemUser, Name: principal},
			Reason: reason, Attrs: []slog.Attr{slog.Bool("created", created)},
		}); err != nil {
			m.log.LogAttrs(ctx, slog.LevelError, "bootstrap: audit", slog.String("error", err.Error()))
		}
	}
	return nil
}

// loginPage is the local sign-in page with csrf in its form; ret is the
// path to return to.
func (m *Manager) loginPage(title, message, csrf, ret string) Page {
	f := &Form{Action: LocalLoginPath, CSRF: csrf, Submit: "Sign in",
		Fields: []Field{
			{Name: fieldUsername, Label: "Username", Type: "text", Autocomplete: "username"},
			{Name: fieldPassword, Label: "Password", Type: "password", Autocomplete: "current-password"},
		},
	}
	// None without an identity provider: the login path leads back here.
	f.Links = m.ssoLinks(ret)
	if m.directory != nil {
		f.Links = append(f.Links, Link{Href: withReturn(DirectoryLoginPath, ret), Text: "Sign in with a directory account instead"})
	}
	if ret != DefaultReturn {
		f.Hidden = []Hidden{{Name: fieldReturn, Value: ret}}
	}
	return Page{Title: title, Message: message, Form: f}
}

func (m *Manager) serveLocalForm(w http.ResponseWriter, r *http.Request) {
	if csrf, ret, ok := m.newForm(w, r, m.local.preName); ok {
		m.page(w, http.StatusOK, m.loginPage("Sign in", "Sign in with a local stowhouse account.", csrf, ret))
	}
}

// newForm prepares a sign-in form: it checks the return path in the query and
// sets a new CSRF token in the cookie name. It returns both, or answers and
// reports false.
func (m *Manager) newForm(w http.ResponseWriter, r *http.Request, name string) (csrf, ret string, ok bool) {
	ret = DefaultReturn
	if q := r.URL.Query(); q.Has(fieldReturn) {
		if ret = q.Get(fieldReturn); !ValidReturnPath(ret) {
			m.writePage(w, http.StatusBadRequest, "Sign-in refused", "The return address is not a page of this server.", false)
			return "", "", false
		}
	}
	csrf, err := oidc.RandomString()
	if err != nil {
		m.fail(w, r, http.StatusInternalServerError, "sign-in form: random", err)
		return "", "", false
	}
	m.setCookie(w, name, csrf, LoginStateTTL)
	return csrf, ret, true
}

// postedForm reads a posted sign-in form whose CSRF token is in the cookie
// name. It returns the token and the return path, or answers and reports
// false.
func (m *Manager) postedForm(w http.ResponseWriter, r *http.Request, name string) (csrf, ret string, ok bool) {
	const foreign = "The request did not come from this site's sign-in form. Reload the form and try again."
	pre, err := r.Cookie(name)
	if err != nil || pre.Value == "" || !m.sameOrigin(r) {
		m.writePage(w, http.StatusForbidden, "Sign-in refused", foreign, false)
		return "", "", false
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBody)
	if err := r.ParseForm(); err != nil || subtle.ConstantTimeCompare([]byte(r.PostForm.Get(CSRFField)), []byte(pre.Value)) != 1 {
		m.writePage(w, http.StatusForbidden, "Sign-in refused", foreign, false)
		return "", "", false
	}
	ret = DefaultReturn
	if r.PostForm.Has(fieldReturn) {
		if ret = r.PostForm.Get(fieldReturn); !ValidReturnPath(ret) {
			m.writePage(w, http.StatusBadRequest, "Sign-in refused", "The return address is not a page of this server.", false)
			return "", "", false
		}
	}
	return pre.Value, ret, true
}

// errLocalRefused is a local sign-in refused for any reason the browser
// must not learn: unknown user, wrong password, locked or disabled.
var errLocalRefused = errors.New("refused")

func (m *Manager) serveLocalLogin(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	csrf, ret, ok := m.postedForm(w, r, m.local.preName)
	if !ok {
		return
	}
	ip := audit.ClientIP(r, m.trusted)
	if ok, retry := m.local.client.Take(ip); !ok {
		m.log.LogAttrs(ctx, slog.LevelWarn, "local sign-in: refused, too many attempts", slog.String("client_ip", ip))
		m.refused.note(ctx, refusedUnnamed, userEvent{action: meta.ActionUserSignInRefuse, principal: auth.Anonymous, name: unknownUser,
			clientIP: ip, reason: "local sign-in: too many attempts from this client"}, "")
		w.Header().Set("Retry-After", retry)
		m.writePage(w, http.StatusTooManyRequests, "Too many sign-ins", "Too many sign-in attempts. Wait a little and try again.", false)
		return
	}
	username := r.PostForm.Get(fieldUsername)
	u, why, err := m.checkLocal(ctx, ip, username, r.PostForm.Get(fieldPassword))
	switch {
	case errors.Is(err, errLocalRefused):
		m.log.LogAttrs(ctx, slog.LevelWarn, "local sign-in: refused", slog.String("client_ip", ip),
			slog.String("username_sha256", usernameHash(username)), slog.String("reason", why))
		m.page(w, http.StatusUnauthorized, m.loginPage("Sign-in failed",
			"The username or password is wrong, or the account cannot sign in now.", csrf, ret))
		return
	case errors.Is(err, users.ErrBusy):
		m.log.LogAttrs(ctx, slog.LevelWarn, "local sign-in: every password check slot is busy", slog.String("client_ip", ip))
		w.Header().Set("Retry-After", "2")
		m.writePage(w, http.StatusServiceUnavailable, "Sign-in busy", "Too many sign-ins are in progress. Try again in a moment.", false)
		return
	case err != nil:
		m.fail(w, r, http.StatusInternalServerError, "local sign-in", err)
		return
	}
	m.setCookie(w, m.local.preName, "", 0)
	if u.MFAEnrolled() {
		// Not signed in yet: the password alone starts no session.
		m.askCode(w, r, u, ret)
		return
	}
	m.enterLocal(w, r, u, ret, meta.Session{}, "")
}

// enterLocal starts a session of the local user u, who has passed every check,
// and sends the browser to ret. s has the second factor, if there was one, and
// how says so in the audit event.
func (m *Manager) enterLocal(w http.ResponseWriter, r *http.Request, u meta.User, ret string, s meta.Session, how string) {
	ctx := r.Context()
	ip := audit.ClientIP(r, m.trusted)
	// A session the browser already had is ended: the new one has a new ID.
	if old, err := m.loadSession(r); err == nil {
		m.dropSession(ctx, old.IDHash, "replaced")
	}
	principal := LocalPrincipal(u.Username)
	s.Subject, s.Name, s.Email, s.Role, s.UserID = principal, u.DisplayName, u.Email, u.Role, u.ID
	if err := m.startSession(w, r, s); err != nil {
		m.fail(w, r, http.StatusInternalServerError, "local sign-in: create session", err)
		return
	}
	m.log.LogAttrs(ctx, slog.LevelInfo, "sign-in", slog.String("subject", principal), slog.String("role", u.Role),
		slog.String("client_ip", ip))
	m.auditUser(ctx, userEvent{action: meta.ActionUserSignIn, principal: principal, name: principal, clientIP: ip,
		reason: "local sign-in, role " + u.Role + how})
	if m.mustChange(u) {
		ret = PasswordPath
	}
	http.Redirect(w, r, ret, http.StatusSeeOther) //nolint:gosec // ret is DefaultReturn, PasswordPath or a form value that passed ValidReturnPath.
}

// checkLocal checks a local sign-in from ip and returns the user, or
// errLocalRefused with the reason for the log. It audits a refusal.
//
// The time of a refusal does not tell an unknown user from a known one, nor
// a locked or disabled account from an open one. Every path that reads a
// password costs one hash at the Hasher's parameters (an over-long password
// costs none on every path), and what differs after the hash, above all the
// write that counts a failure and the audit event, is hidden by
// refusalPause. Nothing is kept about unknown usernames: with one answer at
// one time for every refusal, a lockout of a real account is not visible,
// so there is none to imitate.
func (m *Manager) checkLocal(ctx context.Context, ip, username, password string) (meta.User, string, error) {
	u, why, hashed, err := m.tryLocal(ctx, username, password)
	if errors.Is(err, errLocalRefused) {
		m.auditLocalRefusal(ctx, ip, u, why)
		m.local.pause(ctx, hashed.Add(refusalPause))
		return meta.User{}, why, err
	}
	return u, why, err
}

// Reasons for refusing a local sign-in that are looked at again.
const (
	whyPassword = "wrong password" //nolint:gosec // Not a credential.
	whyNoRole   = "no role"
)

// auditLocalRefusal records a refused local sign-in on the account u, the
// zero User for an unknown one, and the lockout it caused, if any. Nobody
// proved to be u, so u is not the principal, unless the password was right
// and only the role is missing.
func (m *Manager) auditLocalRefusal(ctx context.Context, ip string, u meta.User, why string) {
	e := userEvent{action: meta.ActionUserSignInRefuse, principal: auth.Anonymous, name: userName(u), clientIP: ip, reason: "local sign-in: " + why}
	if u.ID == 0 {
		m.refused.note(ctx, refusedUnnamed, e, "")
		return
	}
	if why == whyNoRole {
		e.principal = e.name
	}
	m.refused.note(ctx, refusedUser, e, "")
	if now := m.now(); why == whyPassword && u.Locked(now) {
		e.action, e.reason = meta.ActionUserLockout, "local sign-in: locked after wrong passwords"
		m.refused.note(ctx, refusedLockout, e, fmt.Sprintf("local sign-in: locked for %s after %d wrong passwords in a row",
			u.LockedUntil.Sub(now).Round(time.Second), u.FailedAttempts))
	}
}

// tryLocal is checkLocal without the audit and the pause; of a refused
// sign-in it also returns the user, if there is one, and when the password
// work was done.
func (m *Manager) tryLocal(ctx context.Context, username, password string) (_ meta.User, why string, hashed time.Time, _ error) {
	h := m.local.hasher
	fail := func(err error) (meta.User, string, time.Time, error) { return meta.User{}, "", time.Time{}, err }
	u, err := m.store.GetLocalUser(ctx, username)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		if err := h.VerifyUnknown(ctx, password); err != nil {
			return fail(err)
		}
		return meta.User{}, "unknown user", time.Now(), errLocalRefused
	case err != nil:
		return fail(err)
	}
	match, rehash, err := h.Verify(ctx, password, u.PasswordHash)
	if errors.Is(err, users.ErrInvalidHash) {
		// Verify did no work; do the same work as for anyone else.
		m.log.LogAttrs(ctx, slog.LevelError, "local sign-in: stored password hash is invalid", slog.Int64("user_id", u.ID))
		if err := h.VerifyUnknown(ctx, password); err != nil {
			return fail(err)
		}
		return u, "invalid stored hash", time.Now(), errLocalRefused
	}
	if err != nil {
		return fail(err)
	}
	hashed = time.Now()
	now := m.now()
	switch {
	case u.Disabled():
		return u, "disabled", hashed, errLocalRefused
	case u.Locked(now):
		// Not counted: a guess per window must not keep growing it.
		return u, "locked", hashed, errLocalRefused
	case !match:
		return m.recordFailure(ctx, u, now), whyPassword, hashed, errLocalRefused
	}
	if !mayEnter(u.Role, meta.Access{}) {
		// Role none: only role bindings can let them in (ADR 0063). They
		// are refused, not disabled: an admin made the user this way, and
		// may be about to bind them.
		_, bound, err := m.store.GetUserRoles(ctx, u.ID)
		if err != nil {
			return fail(err)
		}
		if !mayEnter(u.Role, m.access(bound)) {
			return u, whyNoRole, hashed, errLocalRefused
		}
	}
	if !u.MFAEnrolled() { // Otherwise once the code is right too.
		if u, err = m.store.RecordSignInSuccess(ctx, u.ID, now); err != nil {
			return fail(err)
		}
	}
	if rehash {
		// The timing match with VerifyUnknown holds only while stored
		// hashes are at the Hasher's parameters. The password is as old as
		// it was.
		if err := m.setPassword(ctx, &u, password, u.MustChangePassword, time.Time{}); err != nil {
			m.log.LogAttrs(ctx, slog.LevelWarn, "local sign-in: rehash", slog.Int64("user_id", u.ID), slog.String("error", err.Error()))
		}
	}
	return u, "", hashed, nil
}

// recordFailure counts a wrong password against u and returns u as it is
// then. The write does not end with the request: a guesser who hangs up
// before the answer is counted like one who waits. A write that fails is
// logged and the sign-in refused as any other: a 500 only a known user
// could get would name them.
func (m *Manager) recordFailure(ctx context.Context, u meta.User, now time.Time) meta.User {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recordTimeout)
	defer cancel()
	got, err := m.store.RecordSignInFailure(ctx, u.ID, now, lockFor)
	if err != nil {
		m.log.LogAttrs(ctx, slog.LevelError, "local sign-in: a failed attempt was not counted",
			slog.Int64("user_id", u.ID), slog.String("error", err.Error()))
		return u
	}
	return got
}

// setPassword hashes password and stores it for *u, updating *u. It fails
// with meta.ErrConflict when the stored hash is no longer the one in *u. at is
// when the password was chosen, or zero to leave that as it is.
func (m *Manager) setPassword(ctx context.Context, u *meta.User, password string, mustChange bool, at time.Time) error {
	enc, err := m.local.hasher.Hash(ctx, password)
	if err != nil {
		return err
	}
	got, err := m.store.SetPassword(ctx, u.ID, u.PasswordHash, enc, mustChange, at)
	if err != nil {
		return err
	}
	*u = got
	return nil
}

// mustChange reports whether u must choose a new password before anything
// else: because an admin set the one they have, or because it is older than
// ui.local_users.password_max_age (ADR 0122). It is asked on every request, so
// it reaches open sessions too. Neither refuses a sign-in: the last admin can
// always come in and choose a new one.
func (m *Manager) mustChange(u meta.User) bool {
	if u.MustChangePassword {
		return true
	}
	if m.local == nil {
		return false // Nowhere to change it.
	}
	at := m.local.passwordExpiresAt(u.PasswordChangedAt)
	return !at.IsZero() && !m.now().Before(at)
}

// passwordPage is the password change page of a session.
func passwordPage(title, message, csrf string) Page {
	return Page{Title: title, Message: message, Form: &Form{Action: PasswordPath, CSRF: csrf, Submit: "Change password",
		Fields: []Field{
			{Name: fieldCurrent, Label: "Current password", Type: "password", Autocomplete: "current-password"},
			{Name: fieldNew, Label: "New password", Type: "password", Autocomplete: "new-password"},
			{Name: fieldConfirm, Label: "New password again", Type: "password", Autocomplete: "new-password"},
		}}}
}

var passwordHint = fmt.Sprintf("Choose a new password of %d to %d bytes; a long passphrase is best.",
	users.MinPasswordRunes, users.MaxPasswordBytes)

// localSession returns the request's session and its local user, or writes
// the answer for a request that has none and reports false.
func (m *Manager) localSession(w http.ResponseWriter, r *http.Request) (meta.Session, meta.User, bool) {
	l, err := m.loadSession(r)
	switch {
	case errors.Is(err, ErrUnauthenticated):
		if r.Method == http.MethodGet {
			http.Redirect(w, r, LocalLoginPath, http.StatusSeeOther)
		} else {
			m.writePage(w, http.StatusUnauthorized, "Signed out", "Your session has ended. Sign in again.", true)
		}
		return meta.Session{}, meta.User{}, false
	case err != nil:
		m.fail(w, r, http.StatusInternalServerError, "password change: session", err)
		return meta.Session{}, meta.User{}, false
	case l.user.Kind != meta.UserLocal:
		m.writePage(w, http.StatusNotFound, "No password here",
			"Your password is not kept here; change it with your identity provider or in your directory.", false)
		return meta.Session{}, meta.User{}, false
	}
	return l.Session, l.user, true
}

func (m *Manager) servePasswordForm(w http.ResponseWriter, r *http.Request) {
	s, u, ok := m.localSession(w, r)
	if !ok {
		return
	}
	msg := passwordHint
	switch {
	case u.MustChangePassword:
		msg = "You must choose a new password before going on. " + passwordHint
	case m.mustChange(u):
		msg = "Your password has expired: you must choose a new one before going on. " + passwordHint
	}
	m.page(w, http.StatusOK, passwordPage("Change password", msg, s.CSRFToken))
}

func (m *Manager) servePasswordChange(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	s, u, ok := m.localSession(w, r)
	if !ok {
		return
	}
	if err := m.CheckCSRF(w, r, s.CSRFToken); err != nil {
		m.writePage(w, http.StatusForbidden, "Request refused", "The request did not come from this site's password form. Reload it and try again.", false)
		return
	}
	ip := audit.ClientIP(r, m.trusted)
	if ok, retry := m.local.client.Take(ip); !ok {
		w.Header().Set("Retry-After", retry)
		m.writePage(w, http.StatusTooManyRequests, "Too many attempts", "Too many attempts. Wait a little and try again.", false)
		return
	}
	current, next := r.PostForm.Get(fieldCurrent), r.PostForm.Get(fieldNew)
	again := func(msg string) {
		m.page(w, http.StatusBadRequest, passwordPage("Password not changed", msg, s.CSRFToken))
	}
	match, _, err := m.local.hasher.Verify(ctx, current, u.PasswordHash)
	switch {
	case errors.Is(err, users.ErrBusy):
		w.Header().Set("Retry-After", "2")
		m.writePage(w, http.StatusServiceUnavailable, "Busy", "Too many password checks are in progress. Try again in a moment.", false)
		return
	case err != nil && !errors.Is(err, users.ErrInvalidHash):
		m.fail(w, r, http.StatusInternalServerError, "password change: verify", err)
		return
	case !match:
		m.log.LogAttrs(ctx, slog.LevelWarn, "password change: current password wrong", slog.String("subject", s.Subject), slog.String("client_ip", ip))
		m.refused.note(ctx, refusedUser, userEvent{action: meta.ActionUserPasswordChangeRefuse, principal: s.Subject, name: s.Subject,
			clientIP: ip, reason: "the current password is wrong"}, "")
		again("The current password is wrong.")
		return
	case next != r.PostForm.Get(fieldConfirm):
		again("The two new passwords differ.")
		return
	case next == current:
		again("The new password must differ from the current one.")
		return
	}
	if err := users.ValidatePassword(next); err != nil {
		again(passwordHint)
		return
	}
	err = m.setPassword(ctx, &u, next, false, m.now())
	if errors.Is(err, meta.ErrConflict) || errors.Is(err, meta.ErrUserDeleted) {
		// An admin reset it, or another session changed it, since it was
		// checked above: theirs stands.
		again("Your password was changed by someone else meanwhile. Sign in again with the new one.")
		return
	}
	if err != nil {
		m.fail(w, r, http.StatusInternalServerError, "password change: store", err)
		return
	}
	// Every session of the user ends, this one included, and this browser
	// gets a new one: a session someone else holds does not outlive the
	// change, and this one's ID is not the one used before it.
	if _, err := m.store.DeleteSessionsByUser(ctx, u.ID); err != nil {
		m.fail(w, r, http.StatusInternalServerError, "password change: end sessions", err)
		return
	}
	if err := m.startSession(w, r, meta.Session{Subject: s.Subject, Name: u.DisplayName, Email: u.Email,
		Role: u.Role, UserID: u.ID, MFA: s.MFA}); err != nil {
		m.fail(w, r, http.StatusInternalServerError, "password change: create session", err)
		return
	}
	m.log.LogAttrs(ctx, slog.LevelInfo, "password changed", slog.String("subject", s.Subject), slog.String("client_ip", ip))
	m.auditUser(ctx, userEvent{action: meta.ActionUserPasswordChange, principal: s.Subject, name: s.Subject, clientIP: ip,
		reason: "changed own password; other sessions ended"})
	http.Redirect(w, r, DefaultReturn, http.StatusSeeOther)
}
