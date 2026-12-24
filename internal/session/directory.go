package session

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/ldap"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// DirectoryLoginPath is the sign-in form for people of the LDAP directory
// (ADR 0087).
const DirectoryLoginPath = "/ui/auth/ldap"

// Pre-session CSRF cookies of the directory's form, as preLoginCookie is of
// the local one. It has its own, so that both can be open at once.
const (
	preDirectoryCookie   = "__Host-stowhouse-preldap"
	insecurePreDirectory = "stowhouse-preldap"
)

const (
	// directorySlots is how many sign-ins a replica asks the directory about
	// at once, and slotWait how long one queues before the answer is 503.
	directorySlots = 8
	slotWait       = 2 * time.Second
	// answerStep is the grid that answers to refused sign-ins are on: each
	// is given at the next whole step after the form arrived. The directory
	// has a time of its own, which a fixed pause after it would let through.
	answerStep = time.Second
)

// Directory checks a username and a password. *ldap.Directory is one.
type Directory interface {
	SignIn(ctx context.Context, username, password string, a ldap.Attempts) (ldap.Person, error)
}

// directorySignIn is the state of sign-in through ui.ldap.
type directorySignIn struct {
	dir      Directory
	provider provider
	preName  string
	// client is this endpoint's own budget per client, as localSignIn's is:
	// guesses at the directory's people must not use up what the local
	// admin has when the directory is down.
	client   *auth.ClientLimiter
	attempts *attempts
	slots    chan struct{}
	wait     time.Duration
	// pause waits until a refusal may be answered; tests skip it.
	pause func(ctx context.Context, until time.Time)
}

func newDirectorySignIn(c *config.LDAP, dir Directory, secure bool, now func() time.Time) (*directorySignIn, error) {
	d := &directorySignIn{dir: dir, preName: preDirectoryCookie, slots: make(chan struct{}, directorySlots), wait: slotWait, pause: sleepUntil,
		provider: provider{issuer: c.Issuer(), via: viaDirectory, claim: "groups"},
		client:   auth.NewClientLimiter(auth.DefaultFailureBurst, auth.DefaultFailureRefill, auth.DefaultMaxClients, now),
		attempts: &attempts{max: c.MaxFailures, window: c.FailureWindow.Std(), now: now, by: map[string]*attemptWindow{}}}
	if !secure {
		d.preName = insecurePreDirectory
	}
	// Groups are compared as internal/ldap returns them.
	for _, g := range []struct {
		from []string
		to   *[]string
	}{{c.AdminGroups, &d.provider.admin}, {c.ViewerGroups, &d.provider.viewer}} {
		for _, dn := range g.from {
			n, err := ldap.NormalizeDN(dn)
			if err != nil {
				return nil, fmt.Errorf("session: ui.ldap: group %q %w", dn, err)
			}
			*g.to = append(*g.to, n)
		}
	}
	return d, nil
}

// attempts bounds how many wrong passwords for one person this replica
// passes on to the directory: after max of them, none until window has passed
// since the last. It is measured from the last because a directory may count
// that way (Active Directory starts again only after a quiet period), and a
// window from the first would let one guess every few minutes add up there. It
// implements ldap.Attempts. Its keys are people the directory has, so there
// are no more of them than that.
type attempts struct {
	max    int
	window time.Duration
	now    func() time.Time

	mu    sync.Mutex
	by    map[string]*attemptWindow
	swept time.Time
}

type attemptWindow struct {
	// last is when the last attempt was passed on. A refused one does not
	// count: the directory never saw it.
	last time.Time
	n    int
}

// Take implements ldap.Attempts. An attempt counts before it is made, so that
// many at once are no way around the bound, and stays counted when the
// directory did not say how it ended.
func (a *attempts) Take(id string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	if now.Sub(a.swept) >= a.window {
		a.swept = now
		for k, w := range a.by {
			if now.Sub(w.last) >= a.window {
				delete(a.by, k)
			}
		}
	}
	w := a.by[id]
	if w == nil || now.Sub(w.last) >= a.window {
		w = &attemptWindow{}
		a.by[id] = w
	}
	if w.n >= a.max {
		return false
	}
	w.n++
	w.last = now
	return true
}

// Passed implements ldap.Attempts.
func (a *attempts) Passed(id string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.by, id)
}

// held returns for how long no more attempts for id are made, 0 if they are.
func (a *attempts) held(id string) time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()
	if w := a.by[id]; w != nil && w.n >= a.max {
		return max(0, a.window-a.now().Sub(w.last))
	}
	return 0
}

// directoryPage is the directory's sign-in page. It leads to every other way
// in: a local admin has to find theirs when the directory is down.
func (m *Manager) directoryPage(title, message, csrf, ret string) Page {
	f := &Form{Action: DirectoryLoginPath, CSRF: csrf, Submit: "Sign in",
		Fields: []Field{
			{Name: fieldUsername, Label: "Username", Type: "text", Autocomplete: "username"},
			{Name: fieldPassword, Label: "Password", Type: "password", Autocomplete: "current-password"},
		},
	}
	f.Links = m.ssoLinks(ret)
	if m.local != nil {
		f.Links = append(f.Links, Link{Href: withReturn(LocalLoginPath, ret), Text: "Sign in with a local stowhouse account instead"})
	}
	if ret != DefaultReturn {
		f.Hidden = []Hidden{{Name: fieldReturn, Value: ret}}
	}
	return Page{Title: title, Message: message, Form: f}
}

func (m *Manager) serveDirectoryForm(w http.ResponseWriter, r *http.Request) {
	if csrf, ret, ok := m.newForm(w, r, m.directory.preName); ok {
		m.page(w, http.StatusOK, m.directoryPage("Sign in", "Sign in with your directory account.", csrf, ret))
	}
}

// serveDirectoryLogin signs in with a username and a password the directory
// checks. Whatever the reason, a refused password has one page, and its
// answer comes at a time that does not tell the reasons apart (answerStep and
// ldap.Directory.SignIn). Only somebody whose password was right learns more.
func (m *Manager) serveDirectoryLogin(w http.ResponseWriter, r *http.Request) {
	d := m.directory
	csrf, ret, ok := m.postedForm(w, r, d.preName)
	if !ok {
		return
	}
	ctx, ip := r.Context(), audit.ClientIP(r, m.trusted)
	if ok, retry := d.client.Take(ip); !ok {
		m.log.LogAttrs(ctx, slog.LevelWarn, "directory sign-in: refused, too many attempts", slog.String("client_ip", ip))
		m.refuse(r, m.directory.provider, "", meta.User{}, "too many attempts from this client")
		w.Header().Set("Retry-After", retry)
		m.writePage(w, http.StatusTooManyRequests, "Too many sign-ins", "Too many sign-in attempts. Wait a little and try again.", false)
		return
	}
	if !d.enter(ctx) {
		m.log.LogAttrs(ctx, slog.LevelWarn, "directory sign-in: too many sign-ins at once", slog.String("client_ip", ip))
		w.Header().Set("Retry-After", "2")
		m.page(w, http.StatusServiceUnavailable, m.directoryPage("Sign-in busy", "Too many sign-ins are in progress. Try again in a moment.", csrf, ret))
		return
	}
	start := time.Now()
	username := r.PostForm.Get(fieldUsername)
	// Not the request's context: a guess is counted and audited like any
	// other if whoever made it does not wait for the answer.
	who, err := d.dir.SignIn(context.WithoutCancel(ctx), username, r.PostForm.Get(fieldPassword), d.attempts)
	<-d.slots
	var refused *ldap.Refusal
	switch {
	case errors.As(err, &refused):
		m.noteDirectoryRefusal(r, ip, username, refused)
		d.pauseFrom(ctx, start)
		m.page(w, http.StatusUnauthorized, m.directoryPage("Sign-in failed",
			"The username or password is wrong, or the account cannot sign in now.", csrf, ret))
		return
	case err != nil:
		m.log.LogAttrs(ctx, slog.LevelError, "directory sign-in: the directory could not be asked", slog.String("error", err.Error()))
		d.pauseFrom(ctx, start)
		m.page(w, http.StatusServiceUnavailable, m.directoryPage("Sign-in unavailable",
			"The directory could not be reached or refused the request. Try again later; the server log has the details.", csrf, ret))
		return
	case who.GroupsUnknown:
		// As with a token that leaves groups out: the person's role is
		// unknown, not lost, and their user stays enabled.
		m.log.LogAttrs(ctx, slog.LevelWarn, "directory sign-in: the directory did not list all of the person's groups, so none are matched; "+
			"search for groups with ui.ldap.group_base_dn and a narrower group_filter", slog.String("subject", who.ID))
		m.refuse(r, m.directory.provider, who.ID, meta.User{}, "groups not listed, so the role is unknown")
		m.writePage(w, http.StatusForbidden, "Not authorised",
			"The directory did not list all of your groups, so your role is not known. Ask an administrator.", false)
		return
	}
	name := who.Name
	if name == "" {
		name = who.Username
	}
	u, role, ok := m.admit(w, r, d.provider, person{subject: who.ID, name: name, email: who.Email, groups: who.Groups})
	if !ok {
		return
	}
	// A session the browser already had is ended: the new one has a new ID.
	if old, err := m.loadSession(r); err == nil {
		m.dropSession(ctx, old.IDHash, "replaced")
	}
	if !m.begin(w, r, d.provider, u, role) {
		return
	}
	m.setCookie(w, d.preName, "", 0)
	http.Redirect(w, r, ret, http.StatusSeeOther) //nolint:gosec // ret is DefaultReturn or a form value that passed ValidReturnPath.
}

// enter takes a slot, which the caller gives back, or reports false.
func (d *directorySignIn) enter(ctx context.Context) bool {
	select {
	case d.slots <- struct{}{}:
		return true
	default:
	}
	t := time.NewTimer(d.wait)
	defer t.Stop()
	select {
	case d.slots <- struct{}{}:
		return true
	case <-t.C:
	case <-ctx.Done():
	}
	return false
}

// pauseFrom waits for the next step of the grid that began at start.
func (d *directorySignIn) pauseFrom(ctx context.Context, start time.Time) {
	d.pause(ctx, start.Add(time.Since(start).Truncate(answerStep)+answerStep))
}

// noteDirectoryRefusal logs and audits a refused password. Nobody proved to
// be the person it was tried on, so they are not the principal. The log has
// the person's identifier in the directory, and of what was typed a hash.
func (m *Manager) noteDirectoryRefusal(r *http.Request, ip, username string, refused *ldap.Refusal) {
	ctx := context.WithoutCancel(r.Context()) // As for the sign-in itself.
	m.log.LogAttrs(ctx, slog.LevelWarn, "directory sign-in: refused", slog.String("client_ip", ip),
		slog.String("username_sha256", usernameHash(username)), slog.String("subject", refused.ID), slog.String("reason", refused.Why))
	var u meta.User
	if refused.ID != "" {
		var err error
		if u, err = m.store.GetSSOUser(ctx, m.directory.provider.issuer, refused.ID); err != nil && !errors.Is(err, meta.ErrNotFound) {
			m.log.LogAttrs(ctx, slog.LevelError, "directory sign-in: read the user", slog.String("error", err.Error()))
		}
	}
	m.refuse(r, m.directory.provider, "", u, refused.Why)
	if held := m.directory.attempts.held(refused.ID); held > 0 && refused.Why != ldap.WhyHeld {
		group := refusedLockout
		if u.ID == 0 {
			group = refusedUnnamed
		}
		m.refused.note(ctx, group, userEvent{action: meta.ActionUserLockout, principal: auth.Anonymous, name: userName(u), clientIP: ip,
			reason: "directory sign-in: held back after wrong passwords"},
			fmt.Sprintf("directory sign-in: held back for %s after %d wrong passwords", held.Round(time.Second), m.directory.attempts.max))
	}
}
