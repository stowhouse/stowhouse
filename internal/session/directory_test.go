package session

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/ldap"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

const (
	dirService     = "cn=stowhouse,ou=services,dc=example,dc=com"
	dirServicePass = "the-service-accounts-own"
	dirAdaDN       = "uid=ada,ou=people,dc=example,dc=com"
	dirAdaPass     = "adas directory passphrase"
	dirAdaID       = "11111111-2222-3333-4444-555555555555"
	dirAdmins      = "cn=Admins,ou=groups,dc=example,dc=com"
	dirViewers     = "cn=viewers,ou=groups,dc=example,dc=com"
	dirTeam        = "cn=team,ou=groups,dc=example,dc=com"
	dirIssuer      = "ldap:directory"
)

// directoryHarness is an auditHarness with ui.ldap as well: local users,
// single sign-on and a fake directory with Ada in it.
type directoryHarness struct {
	*auditHarness
	dir *testutil.LDAPDirectory
	ada map[string][]string // Ada's attributes
	// people are the binds personBinds has seen.
	people []testutil.LDAPBind
}

func newDirectoryHarness(t *testing.T, db auditStore) *directoryHarness {
	t.Helper()
	h := &directoryHarness{auditHarness: newAuditHarness(t, db), dir: testutil.NewLDAPDirectory(t, true)}
	h.cfg.UI.LDAP = &config.LDAP{Name: "directory", MaxFailures: 3, FailureWindow: config.Duration(15 * time.Minute),
		AdminGroups: []string{"CN=admins, OU=groups,DC=example,DC=com"}, ViewerGroups: []string{dirViewers}}
	filter, err := ldap.ParseFilter("(uid={username})", ldap.PlaceholderUsername)
	if err != nil {
		t.Fatal(err)
	}
	for i, m := range h.replicas {
		client, err := ldap.New(ldap.Options{URLs: []string{h.dir.URL}, CAFile: h.dir.CAFile, Timeout: 5 * time.Second,
			BindDN: dirService, BindPassword: dirServicePass, UserBaseDN: "ou=people,dc=example,dc=com", UserFilter: filter,
			IDAttribute: "entryUUID", UsernameAttribute: "uid", NameAttribute: "cn", EmailAttribute: "mail", GroupAttribute: "memberOf"})
		if err != nil {
			t.Fatal(err)
		}
		if m.directory, err = newDirectorySignIn(h.cfg.UI.LDAP, client, m.secure, h.clock.now); err != nil {
			t.Fatal(err)
		}
		m.directory.pause = func(context.Context, time.Time) {}
		h.muxes[i] = http.NewServeMux()
		m.Mount(func(p string, hd http.Handler) { h.muxes[i].Handle(p, hd) })
	}
	h.ada = map[string][]string{"uid": {"ada"}, "cn": {"Ada L"}, "mail": {"ada@mail.example"}, "entryUUID": {dirAdaID}}
	h.groups()
	return h
}

// groups makes gs all of Ada's groups.
func (h *directoryHarness) groups(gs ...string) {
	h.ada["memberOf"] = gs
	h.entries()
}

func (h *directoryHarness) entries(more ...testutil.LDAPEntry) {
	h.dir.SetEntries(append([]testutil.LDAPEntry{{DN: dirService, Password: dirServicePass}, {DN: dirAdaDN, Password: dirAdaPass, Attrs: h.ada}}, more...)...)
}

// ldapForm fetches the directory's form and returns its pre-session cookie.
func (h *directoryHarness) ldapForm(t *testing.T) *http.Cookie {
	t.Helper()
	rec := h.get(t, 0, DirectoryLoginPath)
	c := cookie(t, rec, preDirectoryCookie)
	if rec.Code != http.StatusOK || c == nil || !strings.Contains(rec.Body.String(), c.Value) {
		t.Fatalf("form = %d, cookie %v: %s", rec.Code, c, rec.Body)
	}
	return c
}

func (h *directoryHarness) enter(t *testing.T, pre *http.Cookie, user, pass string) *httptest.ResponseRecorder {
	t.Helper()
	return h.post(t, 1, DirectoryLoginPath, url.Values{CSRFField: {pre.Value}, fieldUsername: {user}, fieldPassword: {pass}}, pre)
}

// freshBudget is a client limiter nobody has used.
func (h *directoryHarness) freshBudget() *auth.ClientLimiter {
	return auth.NewClientLimiter(auth.DefaultFailureBurst, auth.DefaultFailureRefill, auth.DefaultMaxClients, h.clock.now)
}

// signInAda is a sign-in of Ada's with the right password.
func (h *directoryHarness) signInAda(t *testing.T) *httptest.ResponseRecorder {
	t.Helper()
	h.clock.add(time.Second)
	return h.enter(t, h.ldapForm(t), "ada", dirAdaPass)
}

func (h *directoryHarness) adaUser(t *testing.T) meta.User {
	t.Helper()
	u, err := h.db.GetSSOUser(t.Context(), dirIssuer, dirAdaID)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// personBinds are all binds so far other than the service account's.
func (h *directoryHarness) personBinds() []testutil.LDAPBind {
	for _, b := range h.dir.Binds() {
		if b.DN != dirService {
			h.people = append(h.people, b)
		}
	}
	return h.people
}

func TestDirectorySignIn(t *testing.T) {
	h := newDirectoryHarness(t, nil)
	// A local user of the same name is somebody else.
	local := h.addUser(t, "ada", meta.UserRoleViewer, cheapParams, false)
	h.groups(dirAdmins, dirTeam)
	pre := h.ldapForm(t)
	rec := h.post(t, 1, DirectoryLoginPath, url.Values{CSRFField: {pre.Value}, fieldUsername: {"ADA"}, fieldPassword: {dirAdaPass},
		fieldReturn: {"/ui/tokens"}}, pre)
	sc := cookie(t, rec, CookieName)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/ui/tokens" || sc == nil {
		t.Fatalf("sign-in = %d to %q: %s", rec.Code, rec.Header().Get("Location"), rec.Body)
	}
	if c := cookie(t, rec, preDirectoryCookie); c == nil || c.MaxAge >= 0 {
		t.Errorf("the pre-session cookie was not cleared: %+v", c)
	}
	id, err := h.identify(t, 0, sc)
	if err != nil || id.Principal != dirAdaID || id.Role != "admin" || id.Via != ViaSession {
		t.Fatalf("Identify = %+v, %v", id, err)
	}
	u := h.adaUser(t)
	if u.ID == local.ID || u.Kind != meta.UserSSO || u.Role != meta.UserRoleAdmin || u.DisplayName != "Ada L" || u.Email != "ada@mail.example" {
		t.Errorf("user = %+v", u)
	}
	for _, b := range h.dir.Binds() {
		if !b.TLS {
			t.Errorf("a password in the clear: %s", b.DN)
		}
	}
	// Signing in again ends the browser's former session.
	again := h.post(t, 1, DirectoryLoginPath, url.Values{CSRFField: {pre.Value}, fieldUsername: {"ada"}, fieldPassword: {dirAdaPass}}, pre, sc)
	if again.Code != http.StatusSeeOther {
		t.Fatalf("again = %d", again.Code)
	}
	if _, err := h.identify(t, 0, sc); err == nil {
		t.Error("the former session goes on")
	}
	// A new account under the old name is a new user.
	h.ada["entryUUID"] = []string{"99999999-2222-3333-4444-555555555555"}
	h.groups(dirViewers)
	if rec := h.signInAda(t); rec.Code != http.StatusSeeOther {
		t.Fatalf("the new ada = %d", rec.Code)
	}
	if n, err := h.db.GetSSOUser(t.Context(), dirIssuer, h.ada["entryUUID"][0]); err != nil || n.ID == u.ID || n.Role != meta.UserRoleViewer {
		t.Errorf("the new ada = %+v, %v", n, err)
	}
}

// TestDirectoryRefusals: every refused password has the same answer and costs
// the directory one bind; one that is no password at all costs none.
func TestDirectoryRefusals(t *testing.T) {
	h := newDirectoryHarness(t, nil)
	h.groups(dirAdmins)
	h.entries(
		testutil.LDAPEntry{DN: "uid=twin,ou=a,ou=people,dc=example,dc=com", Password: dirAdaPass, Attrs: map[string][]string{"uid": {"twin"}, "entryUUID": {"t1"}}},
		testutil.LDAPEntry{DN: "uid=twin,ou=b,ou=people,dc=example,dc=com", Password: dirAdaPass, Attrs: map[string][]string{"uid": {"twin"}, "entryUUID": {"t2"}}},
		testutil.LDAPEntry{DN: "uid=noid,ou=people,dc=example,dc=com", Password: dirAdaPass, Attrs: map[string][]string{"uid": {"noid"}}},
		testutil.LDAPEntry{DN: "uid=off,ou=people,dc=example,dc=com", Password: dirAdaPass, Attrs: map[string][]string{"uid": {"off"}, "entryUUID": {"o1"}}})
	h.dir.SetBindAnswer(func(b testutil.LDAPBind) (int, string, bool) {
		return 49, "80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data 533, v2580", strings.HasPrefix(b.DN, "uid=off,")
	})
	pre := h.ldapForm(t)
	first := ""
	for _, c := range []struct {
		user, pass, why string
		binds           int
	}{
		{"nobody", dirAdaPass, ldap.WhyUnknown, 1},
		{"ada", "wrong", ldap.WhyPassword, 1},
		{"twin", dirAdaPass, ldap.WhyAmbiguous, 1},
		{"noid", dirAdaPass, ldap.WhyNoID, 1},
		{"off", dirAdaPass, ldap.WhyDisabled, 1},
		{"*", dirAdaPass, ldap.WhyUnknown, 1},
		{"a*", dirAdaPass, ldap.WhyUnknown, 1},
		{"ada)(uid=*", dirAdaPass, ldap.WhyUnknown, 1},
		{"ada", "", ldap.WhyPassword, 0},
		{"nobody", "", ldap.WhyPassword, 0},
		{"", dirAdaPass, ldap.WhyUnknown, 0},
		{"ada", "x\x00", ldap.WhyPassword, 0},
	} {
		for _, m := range h.replicas {
			m.directory.attempts.by = map[string]*attemptWindow{}
			m.directory.client = h.freshBudget()
		}
		before := len(h.personBinds())
		rec := h.enter(t, pre, c.user, c.pass)
		if first == "" {
			first = rec.Body.String()
		}
		if rec.Code != http.StatusUnauthorized || rec.Body.String() != first || cookie(t, rec, CookieName) != nil {
			t.Errorf("%q: %d, or another page than an unknown user's: %s", c.user, rec.Code, rec.Body)
		}
		if n := len(h.personBinds()) - before; n != c.binds {
			t.Errorf("%q: %d binds, want %d", c.user, n, c.binds)
		}
		if !strings.Contains(h.log(), "reason=\""+c.why) {
			t.Errorf("%q: the log does not say %q", c.user, c.why)
		}
	}
	for _, s := range []string{dirService, dirServicePass, dirAdaPass, dirAdaDN, "DSID", "user=ada", "ada)("} {
		if strings.Contains(h.log(), s) || strings.Contains(first, s) || strings.Contains(h.out.String(), s) {
			t.Errorf("%q was logged, audited or shown", s)
		}
	}
	if us, err := h.store.ListUsers(t.Context(), 0, 10); err != nil || len(us) != 0 {
		t.Errorf("refused sign-ins left users %+v, %v", us, err)
	}
}

// slowDirectory is a Directory that takes its time over an answer.
type slowDirectory struct {
	d   time.Duration
	err error
}

func (s slowDirectory) SignIn(context.Context, string, string, ldap.Attempts) (ldap.Person, error) {
	time.Sleep(s.d)
	return ldap.Person{}, s.err
}

// TestDirectoryRefusalTime: however long the directory takes, answers come
// at whole steps after the form arrived.
func TestDirectoryRefusalTime(t *testing.T) {
	h := newDirectoryHarness(t, nil)
	pre := h.ldapForm(t)
	for _, c := range []struct {
		takes, want time.Duration
		err         error
	}{
		{0, answerStep, &ldap.Refusal{Why: ldap.WhyPassword}},
		{3 * time.Millisecond, answerStep, &ldap.Refusal{Why: ldap.WhyUnknown}},
		{300 * time.Millisecond, answerStep, &ldap.Refusal{Why: ldap.WhyUnknown}},
		{1100 * time.Millisecond, 2 * answerStep, &ldap.Refusal{Why: ldap.WhyUnknown}},
		{40 * time.Millisecond, answerStep, io.ErrUnexpectedEOF},
	} {
		synctest.Test(t, func(t *testing.T) {
			m := h.replicas[1]
			m.directory.dir, m.directory.pause = slowDirectory{c.takes, c.err}, sleepUntil
			m.directory.client = h.freshBudget()
			start := time.Now()
			h.enter(t, pre, "ada", "x")
			if d := time.Since(start); d != c.want {
				t.Errorf("a directory that takes %s: answered after %s, want %s", c.takes, d, c.want)
			}
		})
	}
}

// TestDirectoryAttempts: a person's wrong passwords stop reaching the
// directory before it would lock them, whatever name they were tried under,
// and only for a time.
func TestDirectoryAttempts(t *testing.T) {
	h := newDirectoryHarness(t, nil)
	h.groups(dirAdmins)
	pre := h.ldapForm(t)
	reached := func() (n int) {
		for _, b := range h.personBinds() {
			if b.DN == dirAdaDN {
				n++
			}
		}
		return n
	}
	for i := range 6 {
		h.enter(t, pre, []string{"ada", "ADA"}[i%2], fmt.Sprintf("guess %d", i))
	}
	if n := reached(); n != 3 {
		t.Errorf("%d guesses reached the directory, want 3", n)
	}
	h.replicas[1].directory.client = h.freshBudget()
	if rec := h.enter(t, pre, "ada", dirAdaPass); rec.Code != http.StatusUnauthorized || reached() != 3 {
		t.Errorf("the right password while held = %d", rec.Code)
	}
	h.clock.add(15 * time.Minute)
	if rec := h.signInAda(t); rec.Code != http.StatusSeeOther {
		t.Fatalf("after the window = %d", rec.Code)
	}
	// The right password begins the count anew.
	for i := range 5 {
		h.enter(t, pre, "ada", fmt.Sprintf("guess %d", i))
	}
	if n := reached(); n != 3+1+3 {
		t.Errorf("%d binds as ada, want 7", n)
	}
	// Many at once are no way around it.
	h.clock.add(16 * time.Minute)
	h.replicas[1].directory.client = h.freshBudget()
	before := reached()
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { h.enter(t, pre, "ada", "x") })
	}
	wg.Wait()
	if n := reached() - before; n != 3 {
		t.Errorf("%d of 8 guesses at once reached the directory, want 3", n)
	}
	// Forgotten when the window is over.
	h.clock.add(16 * time.Minute)
	a := h.replicas[1].directory.attempts
	if a.Take("other"); len(a.by) != 1 {
		t.Errorf("%d windows kept, want 1", len(a.by))
	}
}

// TestAttemptsStayBelowLockout plays a stranger who guesses every step
// minutes at whichever replica still passes a guess on, against the two ways
// directories count: Active Directory starts again only after a quiet period
// since the last failure, and OpenLDAP's ppolicy counts those of the last
// period.
func TestAttemptsStayBelowLockout(t *testing.T) {
	const period, most = 15 * time.Minute, 3
	for _, tt := range []struct {
		name     string
		replicas int
		window   time.Duration
	}{
		{"one replica", 1, period},
		// ((replicas-1) x max_failures + 1) x period, as docs/ui.md has it.
		{"two replicas", 2, 4 * period},
		{"three replicas", 3, 7 * period},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for step := 10 * time.Second; step <= 2*period; step += 10 * time.Second {
				now := time.Unix(1<<30, 0)
				var replicas []*attempts
				for range tt.replicas {
					replicas = append(replicas, &attempts{max: most, window: tt.window, now: func() time.Time { return now }, by: map[string]*attemptWindow{}})
				}
				var failed []time.Time
				quiet, highest, sliding := 0, 0, 0
				for range 5000 {
					if slices.ContainsFunc(replicas, func(a *attempts) bool { return a.Take("ada") }) {
						if len(failed) > 0 && now.Sub(failed[len(failed)-1]) >= period {
							quiet = 0
						}
						quiet++
						failed = append(slices.DeleteFunc(failed, func(at time.Time) bool { return now.Sub(at) >= period }), now)
						highest, sliding = max(highest, quiet), max(sliding, len(failed))
					}
					now = now.Add(step)
				}
				if limit := tt.replicas * most; highest > limit || sliding > limit || highest == 0 {
					t.Fatalf("a guess every %v: the directory counts %d since a quiet period and %d in a period, want at most %d", step, highest, sliding, limit)
				}
			}
		})
	}
}

// TestDirectoryClientBudget: the directory's form has a budget per client of
// its own, so that guesses there leave a local admin theirs.
func TestDirectoryClientBudget(t *testing.T) {
	h := newDirectoryHarness(t, nil)
	h.addAlice(t)
	pre := h.ldapForm(t)
	limited := false
	for range 40 {
		if rec := h.enter(t, pre, "nobody", "x"); rec.Code == http.StatusTooManyRequests {
			limited = rec.Header().Get("Retry-After") != ""
			break
		}
	}
	if !limited {
		t.Fatal("one client was never held back")
	}
	h.signInLocal(t, goodPass)
}

// TestDirectoryBusy: more sign-ins at once than there are slots wait, and
// then are told so.
func TestDirectoryBusy(t *testing.T) {
	h := newDirectoryHarness(t, nil)
	d := h.replicas[1].directory
	d.wait = time.Millisecond
	for range directorySlots {
		d.slots <- struct{}{}
	}
	rec := h.enter(t, h.ldapForm(t), "ada", dirAdaPass)
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" || len(h.dir.Binds()) != 0 {
		t.Errorf("busy = %d after %d binds", rec.Code, len(h.dir.Binds()))
	}
}

// TestDirectoryOutage: with the directory down its form says so, for anybody,
// and leads to the local form, where an admin still gets in.
func TestDirectoryOutage(t *testing.T) {
	h := newDirectoryHarness(t, nil)
	h.addAlice(t)
	h.groups(dirAdmins)
	sc := cookie(t, h.signInAda(t), CookieName)
	h.dir.Stop()
	pre := h.ldapForm(t)
	first := h.enter(t, pre, "ada", dirAdaPass)
	if first.Code != http.StatusServiceUnavailable || !strings.Contains(first.Body.String(), LocalLoginPath) ||
		!strings.Contains(first.Body.String(), "method=sso") {
		t.Errorf("directory down = %d: %s", first.Code, first.Body)
	}
	if other := h.enter(t, pre, "nobody", "x"); other.Code != first.Code || other.Body.String() != first.Body.String() {
		t.Errorf("another answer for a stranger: %d", other.Code)
	}
	h.signInLocal(t, goodPass)
	if _, err := h.identify(t, 0, sc); err != nil {
		t.Errorf("a session from before the outage: %v", err)
	}
	if u := h.adaUser(t); u.Disabled() || u.Role != meta.UserRoleAdmin {
		t.Errorf("the outage changed the user: %+v", u)
	}
	h.dir.Start(t)
	if rec := h.signInAda(t); rec.Code != http.StatusSeeOther {
		t.Errorf("after the outage = %d", rec.Code)
	}
}

// TestDirectoryRoles: each sign-in sets the role, and one without a role
// disables the user as with single sign-on.
func TestDirectoryRoles(t *testing.T) {
	h := newDirectoryHarness(t, nil)
	h.setKey(true)
	if rec := h.signInAda(t); rec.Code != http.StatusForbidden || cookie(t, rec, CookieName) != nil {
		t.Fatalf("no group = %d", rec.Code)
	}
	if _, err := h.db.GetSSOUser(t.Context(), dirIssuer, dirAdaID); err == nil {
		t.Fatal("somebody with no role has a user")
	}
	h.groups(dirAdmins)
	sc := cookie(t, h.signInAda(t), CookieName)
	h.groups("CN=Viewers,OU=Groups,DC=example,DC=com")
	h.signInAda(t)
	if u := h.adaUser(t); u.Role != meta.UserRoleViewer {
		t.Errorf("a viewer now = %+v", u)
	}
	if id, err := h.identify(t, 0, sc); err == nil && id.Role == "admin" {
		t.Error("the session from before is still an admin's")
	}

	// A role on a repository, by the group's DN; the identity provider's
	// value of the same text is another.
	h.groups(dirTeam)
	h.bind(t, meta.ClaimSubject(h.p.URL, dirTeam), meta.RepositoryInFile, "npm", meta.RepositoryReader)
	if rec := h.signInAda(t); rec.Code != http.StatusForbidden || !h.adaUser(t).Disabled() {
		t.Fatalf("a binding of the identity provider's group let the directory's in: %d", rec.Code)
	}
	if _, err := h.identify(t, 0, sc); err == nil {
		t.Error("the sessions of the disabled user go on")
	}
	if _, err := h.store.EnableUser(t.Context(), h.adaUser(t).ID); err != nil {
		t.Fatal(err)
	}
	h.bind(t, meta.ClaimSubject(dirIssuer, dirTeam), meta.RepositoryInFile, "npm", meta.RepositoryReader)
	if rec := h.signInAda(t); rec.Code != http.StatusSeeOther || h.adaUser(t).Role != meta.UserRoleNone {
		t.Errorf("with a role on a repository = %d, %+v", rec.Code, h.adaUser(t))
	}
	h.setKey(false)
	if rec := h.signInAda(t); rec.Code != http.StatusForbidden || h.adaUser(t).Disabled() {
		t.Errorf("with the bindings off = %d", rec.Code)
	}

	// Disabled here: groups do not enable.
	h.groups(dirAdmins)
	if _, err := h.store.DisableUser(t.Context(), h.adaUser(t).ID, h.clock.now()); err != nil {
		t.Fatal(err)
	}
	if rec := h.signInAda(t); rec.Code != http.StatusForbidden || !h.adaUser(t).Disabled() {
		t.Errorf("a disabled user = %d", rec.Code)
	}
}

// TestDirectoryGroupsUnknown: a list that is not whole takes nobody's role.
func TestDirectoryGroupsUnknown(t *testing.T) {
	h := newDirectoryHarness(t, nil)
	h.groups(dirAdmins)
	h.signInAda(t)
	delete(h.ada, "memberOf")
	h.ada["memberOf;range=0-1499"] = []string{dirViewers}
	h.entries()
	if rec := h.signInAda(t); rec.Code != http.StatusForbidden || cookie(t, rec, CookieName) != nil {
		t.Errorf("part of the groups = %d", rec.Code)
	}
	if u := h.adaUser(t); u.Disabled() || u.Role != meta.UserRoleAdmin {
		t.Errorf("user = %+v, want it unchanged", u)
	}
}

func TestDirectoryCSRF(t *testing.T) {
	h := newDirectoryHarness(t, nil)
	h.groups(dirAdmins)
	pre := h.ldapForm(t)
	form := func(csrf string) url.Values {
		return url.Values{CSRFField: {csrf}, fieldUsername: {"ada"}, fieldPassword: {dirAdaPass}}
	}
	local := h.form(t)
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"no cookie":               h.post(t, 1, DirectoryLoginPath, form(pre.Value)),
		"another token":           h.post(t, 1, DirectoryLoginPath, form("x"), pre),
		"the local form's cookie": h.post(t, 1, DirectoryLoginPath, form(local.Value), local),
	} {
		if rec.Code != http.StatusForbidden || cookie(t, rec, CookieName) != nil {
			t.Errorf("%s = %d", name, rec.Code)
		}
	}
	bad := form(pre.Value)
	bad.Set(fieldReturn, "https://evil.example/")
	if rec := h.post(t, 1, DirectoryLoginPath, bad, pre); rec.Code != http.StatusBadRequest {
		t.Errorf("a return address elsewhere = %d", rec.Code)
	}
	if rec := h.get(t, 1, DirectoryLoginPath+"?return=//evil.example"); rec.Code != http.StatusBadRequest {
		t.Errorf("the form with such an address = %d", rec.Code)
	}
	if n := len(h.dir.Binds()); n != 0 {
		t.Errorf("%d binds", n)
	}
}

// TestSignInWays: which page LoginPath leads to and which others it names.
func TestSignInWays(t *testing.T) {
	h := newDirectoryHarness(t, nil)
	ret := "?return=%2Fui%2Ftokens"
	if rec := h.get(t, 0, LoginPath+ret); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != DirectoryLoginPath+ret {
		t.Errorf("login = %d to %q", rec.Code, rec.Header().Get("Location"))
	}
	if rec := h.get(t, 0, LoginPath+ret+"&method=sso"); rec.Code != http.StatusFound || !strings.HasPrefix(rec.Header().Get("Location"), h.p.URL) {
		t.Errorf("login with method=sso = %d to %q", rec.Code, rec.Header().Get("Location"))
	}
	sso := `href="/ui/auth/login?method=sso&amp;return=%2Fui%2Ftokens"`
	for path, want := range map[string][]string{
		DirectoryLoginPath: {sso, `href="/ui/auth/local?return=%2Fui%2Ftokens"`},
		LocalLoginPath:     {sso, `href="/ui/auth/ldap?return=%2Fui%2Ftokens"`},
	} {
		body := h.get(t, 0, path+ret).Body.String()
		for _, w := range want {
			if !strings.Contains(body, w) {
				t.Errorf("%s lacks %s:\n%s", path, w, body)
			}
		}
	}
	// The directory alone.
	m := h.replicas[0]
	m.sso, m.local = nil, nil
	if rec := h.get(t, 0, LoginPath+"?method=sso"); rec.Header().Get("Location") != DirectoryLoginPath {
		t.Errorf("login without single sign-on leads to %q", rec.Header().Get("Location"))
	}
	if body := h.get(t, 0, DirectoryLoginPath).Body.String(); strings.Contains(body, "instead") {
		t.Errorf("links to ways that are off:\n%s", body)
	}
	// And New without any other.
	cfg := *h.cfg
	cfg.UI.OIDC, cfg.UI.LocalUsers.Enabled = nil, false
	if _, err := New(Options{Config: &cfg, Store: h.store}); err == nil {
		t.Error("New without the directory's client")
	}
	if _, err := New(Options{Config: &cfg, Store: h.store, Directory: slowDirectory{}, Logger: slog.New(slog.DiscardHandler)}); err != nil {
		t.Error(err)
	}
}

func TestDirectoryAudit(t *testing.T) { testDirectoryAudit(t, nil) }

// TestDirectoryAuditPostgres is TestDirectoryAudit on Postgres.
func TestDirectoryAuditPostgres(t *testing.T) { testDirectoryAudit(t, postgresStore(t)) }

func testDirectoryAudit(t *testing.T, db auditStore) {
	h := newDirectoryHarness(t, db)
	h.groups(dirViewers)
	const ip = "192.0.2.1"
	var want []string
	expect := func(what string, rows ...string) {
		t.Helper()
		want = append(want, rows...)
		if got := h.rows(t); !slices.Equal(got, want) {
			t.Fatalf("%s: rows\n%s\nwant\n%s", what, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	}
	pre := h.ldapForm(t)
	h.enter(t, pre, "typed-in-the-wrong-box", "x")
	expect("unknown", "user_sign_in_refuse unknown anonymous "+ip+": directory sign-in: unknown user")
	h.signInAda(t)
	id := strconv.FormatInt(h.adaUser(t).ID, 10)
	expect("sign-in", "user_sign_in "+id+" "+dirAdaID+" "+ip+": directory sign-in, role viewer")
	// A guess is recorded when whoever made it has hung up.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, DirectoryLoginPath,
		strings.NewReader(url.Values{CSRFField: {pre.Value}, fieldUsername: {"ada"}, fieldPassword: {"guess"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", localBase)
	req.AddCookie(pre)
	h.serve(1, req)
	expect("wrong password", "user_sign_in_refuse "+id+" anonymous "+ip+": directory sign-in: wrong password")
	h.enter(t, pre, "ada", "guess")
	h.enter(t, pre, "ada", "guess")
	expect("held", "user_lockout "+id+" anonymous "+ip+": directory sign-in: held back for 15m0s after 3 wrong passwords")
	h.enter(t, pre, "ada", dirAdaPass)
	expect("while held", "user_sign_in_refuse "+id+" anonymous "+ip+": directory sign-in: "+ldap.WhyHeld)
	h.clock.add(time.Hour)
	want = append(want, "user_sign_in_refuse "+id+" anonymous "+ip+": directory sign-in: wrong password: 2 more")
	h.groups()
	h.signInAda(t)
	got := h.rows(t)
	last := "user_sign_in_refuse " + id + " " + dirAdaID + " " + ip + ": directory sign-in: no role"
	if !slices.Contains(got, last) {
		t.Errorf("rows\n%s\nlack %s", strings.Join(got, "\n"), last)
	}
	h.dir.Stop()
	n := len(got)
	h.enter(t, pre, "ada", dirAdaPass)
	if after := len(h.rows(t)); after != n {
		t.Errorf("an outage is %d events", after-n)
	}
	for _, s := range []string{"typed-in-the-wrong-box", "guess", dirAdaPass, dirService, dirServicePass, "Ada L", "ada@mail", dirAdaDN, pre.Value} {
		if strings.Contains(h.out.String(), s) {
			t.Errorf("%q is in an audit event", s)
		}
	}
}
