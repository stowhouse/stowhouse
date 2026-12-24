package ldap_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/ldap"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

const (
	base        = "dc=example,dc=com"
	people      = "ou=people," + base
	groups      = "ou=groups," + base
	serviceDN   = "cn=stowhouse,ou=services," + base
	servicePass = "service account secret"
	alicePass   = "alice's own password"
	aliceID     = "6f6f0d3e-0000-4000-8000-00000000a11c"
)

// attempts is an Attempts that refuses the people in held.
type attempts struct {
	mu            sync.Mutex
	held          bool
	taken, passed []string
}

func (a *attempts) Take(id string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.held {
		return false
	}
	a.taken = append(a.taken, id)
	return true
}

func (a *attempts) Passed(id string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.passed = append(a.passed, id)
}

func service() testutil.LDAPEntry { return testutil.LDAPEntry{DN: serviceDN, Password: servicePass} }

func alice() testutil.LDAPEntry {
	return testutil.LDAPEntry{DN: "uid=alice," + people, Password: alicePass, Attrs: map[string][]string{
		"objectClass": {"inetOrgPerson"}, "uid": {"alice"}, "cn": {"Alice Example"}, "mail": {"alice@example.com"},
		"entryUUID": {aliceID}, "memberOf": {"CN=Admins, OU=Groups, " + base},
	}}
}

func filter(t testing.TB, s string, allowed ...string) ldap.Filter {
	t.Helper()
	f, err := ldap.ParseFilter(s, allowed...)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// options are those of a directory laid out as alice and service are.
func options(t testing.TB, servers ...*testutil.LDAPDirectory) ldap.Options {
	t.Helper()
	o := ldap.Options{CAFile: servers[0].CAFile, Timeout: 2 * time.Second, BindDN: serviceDN, BindPassword: servicePass, UserBaseDN: people,
		UserFilter:  filter(t, "(&(objectClass=inetOrgPerson)(uid={username}))", ldap.PlaceholderUsername),
		IDAttribute: "entryUUID", UsernameAttribute: "uid", NameAttribute: "cn", EmailAttribute: "mail", GroupAttribute: "memberOf"}
	for _, s := range servers {
		o.URLs = append(o.URLs, s.URL)
	}
	return o
}

func directory(t testing.TB, o ldap.Options) *ldap.Directory {
	t.Helper()
	d, err := ldap.New(o)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func wantRefusal(t *testing.T, err error, why string) (id string) {
	t.Helper()
	var r *ldap.Refusal
	if !errors.As(err, &r) || r.Why != why {
		t.Fatalf("error = %v, want a refusal: %s", err, why)
	}
	return r.ID
}

func TestSignIn(t *testing.T) {
	for _, useTLS := range []bool{true, false} { // ldaps, and ldap with StartTLS
		s := testutil.NewLDAPDirectory(t, useTLS)
		s.SetEntries(service(), alice())
		var a attempts
		p, err := directory(t, options(t, s)).SignIn(t.Context(), "Alice", alicePass, &a)
		if err != nil {
			t.Fatal(err)
		}
		want := ldap.Person{ID: aliceID, Username: "alice", Name: "Alice Example", Email: "alice@example.com", Groups: []string{"cn=admins,ou=groups," + base}}
		if p.ID != want.ID || p.Username != want.Username || p.Name != want.Name || p.Email != want.Email || !slices.Equal(p.Groups, want.Groups) || p.GroupsUnknown {
			t.Errorf("person = %+v, want %+v", p, want)
		}
		if !slices.Equal(a.taken, []string{aliceID}) || !slices.Equal(a.passed, []string{aliceID}) {
			t.Errorf("attempts = %v taken, %v passed", a.taken, a.passed)
		}
		for _, b := range s.Binds() {
			if !b.TLS {
				t.Errorf("the password of %s crossed the network in the clear", b.DN)
			}
		}
	}
}

// TestRefusals: each refusal has its reason, costs one bind beside the
// service account's and puts nothing that was typed in the error.
func TestRefusals(t *testing.T) {
	const typed, wrong = "nobody-we-know", "Hunter2"
	second := alice()
	second.DN = "uid=alice,ou=former," + people
	noID, twoIDs, badID := alice(), alice(), alice()
	noID.Attrs["entryUUID"] = nil
	twoIDs.Attrs["entryUUID"] = []string{"a", "b"}
	badID.Attrs["entryUUID"] = []string{"a\x00b"}
	ad := func(data string) func(testutil.LDAPBind) (int, string, bool) {
		return func(b testutil.LDAPBind) (int, string, bool) {
			return 49, "80090308: LdapErr: DSID-0C090439, comment: AcceptSecurityContext error, data " + data + ", v4563", b.DN != serviceDN
		}
	}
	code := func(c int) func(testutil.LDAPBind) (int, string, bool) {
		return func(b testutil.LDAPBind) (int, string, bool) { return c, "text about uid=alice", b.DN != serviceDN }
	}
	for name, tc := range map[string]struct {
		entries  []testutil.LDAPEntry
		answer   func(testutil.LDAPBind) (int, string, bool)
		username string
		held     bool
		why      string
		noID     bool
	}{
		"wrong password":   {username: "alice", why: ldap.WhyPassword},
		"unknown":          {username: typed, why: ldap.WhyUnknown, noID: true},
		"two entries":      {username: "alice", entries: []testutil.LDAPEntry{alice(), second}, why: ldap.WhyAmbiguous, noID: true},
		"three entries":    {username: "alice", entries: []testutil.LDAPEntry{alice(), second, second}, why: ldap.WhyAmbiguous, noID: true},
		"no ID":            {username: "alice", entries: []testutil.LDAPEntry{noID}, why: ldap.WhyNoID, noID: true},
		"two IDs":          {username: "alice", entries: []testutil.LDAPEntry{twoIDs}, why: ldap.WhyNoID, noID: true},
		"unprintable ID":   {username: "alice", entries: []testutil.LDAPEntry{badID}, why: ldap.WhyNoID, noID: true},
		"held":             {username: "alice", held: true, why: ldap.WhyHeld},
		"disabled":         {username: "alice", answer: ad("533"), why: ldap.WhyDisabled},
		"expired":          {username: "alice", answer: ad("701"), why: ldap.WhyExpired},
		"password expired": {username: "alice", answer: ad("532"), why: ldap.WhyChange},
		"must change":      {username: "alice", answer: ad("773"), why: ldap.WhyChange},
		"locked":           {username: "alice", answer: ad("775"), why: ldap.WhyLocked},
		"hours":            {username: "alice", answer: ad("530"), why: ldap.WhyHours},
		"unwilling":        {username: "alice", answer: code(53), why: ldap.WhyRefused},
	} {
		t.Run(name, func(t *testing.T) {
			s := testutil.NewLDAPDirectory(t, false)
			if tc.entries == nil {
				tc.entries = []testutil.LDAPEntry{alice()}
			}
			s.SetEntries(append(tc.entries, service())...)
			s.SetBindAnswer(tc.answer)
			_, err := directory(t, options(t, s)).SignIn(t.Context(), tc.username, wrong, &attempts{held: tc.held})
			id := wantRefusal(t, err, tc.why)
			if want := map[bool]string{false: aliceID}[tc.noID]; id != want {
				t.Errorf("ID = %q, want %q", id, want)
			}
			if b := s.Binds(); len(b) != 2 || b[0].DN != serviceDN || b[1].Password != wrong {
				t.Errorf("binds = %+v, want the service account and one more", b)
			} else if passed := b[1].DN == "uid=alice,"+people; passed != (tc.why != ldap.WhyHeld && !tc.noID) {
				t.Errorf("the password was tried on %s", b[1].DN)
			}
			for _, secret := range []string{typed, wrong, servicePass, serviceDN, people, "text about"} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("the error has %q: %v", secret, err)
				}
			}
		})
	}
}

// TestNoEmptyPassword: the fake server answers a bind with an empty password
// with success, as many do. None may reach it.
func TestNoEmptyPassword(t *testing.T) {
	s := testutil.NewLDAPDirectory(t, false)
	s.SetEntries(service(), alice())
	d := directory(t, options(t, s))
	for _, p := range []string{"", "\x00", "\x00" + alicePass, alicePass + "\x00", strings.Repeat("x", 1025)} {
		_, err := d.SignIn(t.Context(), "alice", p, &attempts{})
		wantRefusal(t, err, ldap.WhyPassword)
	}
	if b := s.Binds(); len(b) != 0 {
		t.Errorf("binds = %+v", b)
	}
	o := options(t, s)
	for _, p := range []string{"", "\n", "a\x00"} {
		file := filepath.Join(t.TempDir(), "password")
		if err := os.WriteFile(file, []byte(p), 0o600); err != nil {
			t.Fatal(err)
		}
		o.BindPassword, o.BindPasswordFile = "", file
		if _, err := ldap.New(o); err == nil {
			t.Errorf("New took the service account's password %q", p)
		}
	}
}

// TestInjection: what is typed is compared and never read as a filter.
func TestInjection(t *testing.T) {
	odd := alice()
	odd.DN, odd.Password, odd.Attrs["uid"] = "uid=odd,"+people, "odd password", []string{`o*d)(uid=\2a{dn}`}
	s := testutil.NewLDAPDirectory(t, false)
	s.SetEntries(service(), alice(), odd)
	d := directory(t, options(t, s))
	for _, name := range []string{"*", "a*", "alice)(uid=*", "*)(objectClass=*", "alice)", `alice\00`, `\61lice`, "nobody)(|(uid=alice", "{username}"} {
		_, err := d.SignIn(t.Context(), name, alicePass, &attempts{})
		wantRefusal(t, err, ldap.WhyUnknown)
	}
	if _, err := d.SignIn(t.Context(), `o*d)(uid=\2a{dn}`, "odd password", &attempts{}); err != nil {
		t.Errorf("the name as it is: %v", err)
	}
	s.Binds()
	for _, name := range []string{"", "alice\x00", "ali\nce", "\xff", strings.Repeat("a", 257)} {
		_, err := d.SignIn(t.Context(), name, alicePass, &attempts{})
		wantRefusal(t, err, ldap.WhyUnknown)
	}
	if b := s.Binds(); len(b) != 0 {
		t.Errorf("names nobody can have reached the directory: %+v", b)
	}
}

func TestTLSIsRequired(t *testing.T) {
	s, other := testutil.NewLDAPDirectory(t, false), testutil.NewLDAPDirectory(t, true)
	s.SetEntries(service(), alice())
	other.SetEntries(service(), alice())
	unavailable := func(o ldap.Options) {
		t.Helper()
		if _, err := directory(t, o).SignIn(t.Context(), "alice", alicePass, &attempts{}); !errors.Is(err, ldap.ErrUnavailable) {
			t.Errorf("error = %v, want ErrUnavailable", err)
		}
	}
	// A certificate of another CA, with StartTLS and ldaps.
	for _, x := range [][2]*testutil.LDAPDirectory{{s, other}, {other, s}} {
		o := options(t, x[0])
		o.CAFile = x[1].CAFile
		unavailable(o)
		o.CAFile = ""
		unavailable(o)
		// The right CA, but a name the certificate does not have.
		o = options(t, x[0])
		o.URLs = []string{strings.Replace(x[0].URL, "127.0.0.1", "127.0.0.2", 1)}
		unavailable(o)
	}
	if b := append(s.Binds(), other.Binds()...); len(b) != 0 {
		t.Errorf("a password was sent all the same: %+v", b)
	}
	// Only when asked for.
	o := options(t, s)
	o.Plaintext = true
	if _, err := directory(t, o).SignIn(t.Context(), "alice", alicePass, &attempts{}); err != nil {
		t.Fatal(err)
	}
	if b := s.Binds(); len(b) != 2 || b[0].TLS || b[1].TLS {
		t.Errorf("binds = %+v, want two in the clear", b)
	}
}

// startTLSServer answers StartTLS with answer, once.
func startTLSServer(t *testing.T, answer string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0") //nolint:noctx // A test server.
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Read(make([]byte, 512))
			_, _ = c.Write([]byte(answer))
			_, _ = c.Read(make([]byte, 512))
			_ = c.Close()
		}
	}()
	return "ldap://" + ln.Addr().String()
}

// TestStartTLSStripping: a refused StartTLS, and data slipped in before the
// handshake, end the sign-in.
func TestStartTLSStripping(t *testing.T) {
	const ok = "\x30\x0c\x02\x01\x01\x78\x07\x0a\x01\x00\x04\x00\x04\x00"
	s := testutil.NewLDAPDirectory(t, false)
	for name, answer := range map[string]string{
		"refused":                   "\x30\x0c\x02\x01\x01\x78\x07\x0a\x01\x34\x04\x00\x04\x00",
		"data before the handshake": ok + "\x30\x0c\x02\x01\x02\x61\x07\x0a\x01\x00\x04\x00\x04\x00",
		"another request's answer":  "\x30\x0c\x02\x01\x07\x78\x07\x0a\x01\x00\x04\x00\x04\x00",
		"not LDAP":                  "HTTP/1.1 400 Bad Request\r\n\r\n",
		"endless nesting":           strings.Repeat("\x30\x80", 200),
		"huge":                      "\x30\x84\x7f\xff\xff\xff",
	} {
		o := options(t, s)
		o.URLs = []string{startTLSServer(t, answer)}
		_, err := directory(t, o).SignIn(t.Context(), "alice", alicePass, &attempts{})
		var r *ldap.Refusal
		if err == nil || errors.As(err, &r) {
			t.Errorf("%s: error = %v, want one about the server", name, err)
		}
	}
}

func TestFailover(t *testing.T) {
	first, second := testutil.NewLDAPDirectory(t, false), testutil.NewLDAPDirectory(t, false)
	first.SetEntries(service(), alice())
	second.SetEntries(service(), alice())
	pem, err := os.ReadFile(second.CAFile)
	if err != nil {
		t.Fatal(err)
	}
	both, err := os.ReadFile(first.CAFile)
	if err != nil {
		t.Fatal(err)
	}
	o := options(t, first, second)
	o.CAFile = filepath.Join(t.TempDir(), "both.pem")
	if err := os.WriteFile(o.CAFile, append(both, pem...), 0o600); err != nil { //nolint:gosec // A path of the test.
		t.Fatal(err)
	}
	d := directory(t, o)
	signIn := func() error {
		_, err := d.SignIn(t.Context(), "alice", alicePass, &attempts{})
		return err
	}
	if err := signIn(); err != nil || len(first.Binds()) != 2 || len(second.Binds()) != 0 {
		t.Fatalf("the first server was not used: %v", err)
	}
	first.Stop()
	if err := signIn(); err != nil || len(second.Binds()) != 2 {
		t.Fatalf("the second server was not used: %v", err)
	}
	// Back, but tried last for a while.
	first.Start(t)
	if err := signIn(); err != nil || len(first.Binds()) != 0 {
		t.Errorf("a server that failed just now was tried first: %v", err)
	}
	// Busy is as good as down; the password is not sent to both.
	second.SetBindAnswer(func(testutil.LDAPBind) (int, string, bool) { return 51, "", true })
	if err := signIn(); err != nil || len(first.Binds()) != 2 {
		t.Errorf("the first server was not used again: %v", err)
	}
	second.SetBindAnswer(nil)
	second.Binds()
	if _, err := d.SignIn(t.Context(), "alice", "wrong", &attempts{}); err == nil || len(first.Binds())+len(second.Binds()) != 2 {
		t.Error("a wrong password was tried on both servers")
	}
	// No answer to the person's bind: whether it counted is not known.
	hang := func(b testutil.LDAPBind) (int, string, bool) { return 52, "", b.DN != serviceDN }
	first.SetBindAnswer(hang)
	second.SetBindAnswer(hang)
	if err := signIn(); !errors.Is(err, ldap.ErrUnavailable) || len(first.Binds())+len(second.Binds()) != 2 {
		t.Errorf("error = %v; want no second try of the password", err)
	}
	first.Stop()
	second.Stop()
	if err := signIn(); !errors.Is(err, ldap.ErrUnavailable) {
		t.Errorf("with both down: %v", err)
	}
}

// TestServiceAccountRefused: a wrong password of the service account is no
// word on the person, and is tried on one server only.
func TestServiceAccountRefused(t *testing.T) {
	s := testutil.NewLDAPDirectory(t, false)
	s.SetEntries(service(), alice())
	o := options(t, s, s)
	o.BindPassword = "not the secret"
	_, err := directory(t, o).SignIn(t.Context(), "alice", alicePass, &attempts{})
	var r *ldap.Refusal
	if err == nil || errors.As(err, &r) || !strings.Contains(err.Error(), "result code 49") || strings.Contains(err.Error(), "not the secret") ||
		strings.Contains(err.Error(), serviceDN) {
		t.Errorf("error = %v", err)
	}
	if n := len(s.Binds()); n != 1 {
		t.Errorf("%d binds, want 1", n)
	}
}

func TestTimeouts(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0") //nolint:noctx // A server that accepts and says nothing.
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	s := testutil.NewLDAPDirectory(t, false)
	for _, scheme := range []string{"ldap://", "ldaps://"} {
		o := options(t, s)
		o.URLs, o.Timeout = []string{scheme + ln.Addr().String()}, 100*time.Millisecond
		start := time.Now()
		if _, err := directory(t, o).SignIn(t.Context(), "alice", alicePass, &attempts{}); !errors.Is(err, ldap.ErrUnavailable) || time.Since(start) > 5*time.Second {
			t.Errorf("%s: %v after %s", scheme, err, time.Since(start))
		}
		o.Timeout = time.Minute
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		start = time.Now()
		if _, err := directory(t, o).SignIn(ctx, "alice", alicePass, &attempts{}); !errors.Is(err, ldap.ErrUnavailable) || time.Since(start) > 5*time.Second {
			t.Errorf("%s: %v %s after the context began", scheme, err, time.Since(start))
		}
		cancel()
	}
}

// adDirectory is a directory as Active Directory lays it out, with alice in
// Team, which is in Admins.
func adDirectory(t testing.TB) (*testutil.LDAPDirectory, ldap.Options) {
	t.Helper()
	const aliceDN, team, admins = "CN=Example\\, Alice,OU=People,DC=example,DC=com", "CN=Team,OU=Groups,DC=example,DC=com", "CN=Admins,OU=Groups,DC=example,DC=com"
	s := testutil.NewLDAPDirectory(t, true)
	s.SetEntries(service(),
		testutil.LDAPEntry{DN: aliceDN, Password: alicePass, Attrs: map[string][]string{"objectClass": {"user"}, "sAMAccountName": {"alice"},
			"objectGUID": {"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10"}, "memberOf": {team}}},
		testutil.LDAPEntry{DN: team, Attrs: map[string][]string{"objectClass": {"group"}, "member": {aliceDN}}},
		testutil.LDAPEntry{DN: admins, Attrs: map[string][]string{"objectClass": {"group"}, "member": {team}}},
		testutil.LDAPEntry{DN: "CN=Others,OU=Groups,DC=example,DC=com", Attrs: map[string][]string{"objectClass": {"group"}, "member": {"CN=Bob,OU=People,DC=example,DC=com"}}})
	o := options(t, s)
	o.UserBaseDN = base
	o.UserFilter = filter(t, "(&(objectClass=user)(sAMAccountName={username}))", ldap.PlaceholderUsername)
	o.IDAttribute, o.UsernameAttribute = "objectGUID", "sAMAccountName"
	return s, o
}

func TestActiveDirectory(t *testing.T) {
	s, o := adDirectory(t)
	const team, admins = "cn=team,ou=groups," + base, "cn=admins,ou=groups," + base
	p, err := directory(t, o).SignIn(t.Context(), "alice", alicePass, &attempts{})
	if err != nil || p.ID != "04030201-0605-0807-090a-0b0c0d0e0f10" || !slices.Equal(p.Groups, []string{team}) {
		t.Errorf("person = %+v, %v; want the GUID as Windows writes it and the direct group", p, err)
	}
	// Nested, with the matching rule in chain.
	o.GroupBaseDN, o.GroupFilter = groups, filter(t, "(member:1.2.840.113556.1.4.1941:={dn})", ldap.PlaceholderDN)
	d := directory(t, o)
	s.Binds()
	p, err = d.SignIn(t.Context(), "alice", alicePass, &attempts{})
	if err != nil || !slices.Equal(p.Groups, []string{team, admins}) || p.GroupsUnknown {
		t.Errorf("person = %+v, %v; want both groups", p, err)
	}
	if b := s.Binds(); len(b) != 3 || b[2].DN != serviceDN {
		t.Errorf("binds = %+v, want the groups looked up as the service account", b)
	}

	// A list that is cut short is an unknown role, not a lost one.
	s.SetSizeLimit(1)
	if p, err = d.SignIn(t.Context(), "alice", alicePass, &attempts{}); err != nil || !p.GroupsUnknown {
		t.Errorf("person = %+v, %v; want the groups unknown", p, err)
	}
	s.SetSizeLimit(0)
	for code, unknown := range map[int]bool{3: true, 11: true, 32: false, 50: false, 52: false} {
		s.SetSearchAnswer(func(b string) (int, bool) { return code, b == groups })
		p, err := d.SignIn(t.Context(), "alice", alicePass, &attempts{})
		if unknown != (err == nil && p.GroupsUnknown) || !unknown && err == nil {
			t.Errorf("group search ended with %d: %+v, %v", code, p, err)
		}
	}
}

func TestIncompleteMemberOf(t *testing.T) {
	s := testutil.NewLDAPDirectory(t, false)
	for name, change := range map[string]func(a map[string][]string){
		"range":    func(a map[string][]string) { a["memberOf;range=0-1499"] = a["memberOf"]; delete(a, "memberOf") },
		"not a DN": func(a map[string][]string) { a["memberOf"] = append(a["memberOf"], "admins") },
	} {
		e := alice()
		change(e.Attrs)
		s.SetEntries(service(), e)
		p, err := directory(t, options(t, s)).SignIn(t.Context(), "alice", alicePass, &attempts{})
		if err != nil || !p.GroupsUnknown || len(p.Groups) != 1 {
			t.Errorf("%s: %+v, %v; want the groups unknown", name, p, err)
		}
	}
}

// TestPosixGroups: groups that list usernames are asked for the name in the
// entry, not the one that was typed.
func TestPosixGroups(t *testing.T) {
	e := alice()
	e.Attrs["uid"] = []string{"alice"}
	e.Attrs["mail"] = []string{"root"}
	s := testutil.NewLDAPDirectory(t, false)
	s.SetEntries(service(), e,
		testutil.LDAPEntry{DN: "cn=ops," + groups, Attrs: map[string][]string{"memberUid": {"alice"}}},
		testutil.LDAPEntry{DN: "cn=root," + groups, Attrs: map[string][]string{"memberUid": {"root"}}})
	o := options(t, s)
	o.UserFilter = filter(t, "(|(uid={username})(mail={username}))", ldap.PlaceholderUsername)
	o.GroupBaseDN, o.GroupFilter = groups, filter(t, "(memberUid={username})", ldap.PlaceholderUsername)
	p, err := directory(t, o).SignIn(t.Context(), "root", alicePass, &attempts{})
	if err != nil || !slices.Equal(p.Groups, []string{"cn=ops," + groups}) {
		t.Errorf("person = %+v, %v", p, err)
	}
	delete(e.Attrs, "uid")
	if p, err = directory(t, o).SignIn(t.Context(), "root", alicePass, &attempts{}); err != nil || !p.GroupsUnknown {
		t.Errorf("without a username: %+v, %v; want the groups unknown", p, err)
	}
}

func TestParseURL(t *testing.T) {
	for in, want := range map[string]string{
		"ldaps://dc1.example.com": "dc1.example.com:636", "ldap://dc1.example.com/": "dc1.example.com:389",
		"ldaps://dc1:1636": "dc1:1636", "ldaps://[2001:db8::1]": "[2001:db8::1]:636",
		"https://dc1": "", "dc1": "", "ldaps://": "", "ldaps://u:p@dc1": "", "ldaps://dc1/dc=example": "", "ldaps://dc1?x": "", "ldaps://dc1:x": "",
	} {
		_, _, addr, err := ldap.ParseURL(in)
		if addr != want || (err == nil) != (want != "") {
			t.Errorf("ParseURL(%q) = %q, %v; want %q", in, addr, err, want)
		}
	}
}

func TestConcurrentSignIns(t *testing.T) {
	s := testutil.NewLDAPDirectory(t, false)
	s.SetEntries(service(), alice())
	d := directory(t, options(t, s))
	errs := make(chan error)
	for i := range 20 {
		go func() {
			password, want := alicePass, ""
			if i%2 == 1 {
				password, want = "wrong", ldap.WhyPassword
			}
			_, err := d.SignIn(t.Context(), "alice", password, &attempts{})
			var r *ldap.Refusal
			if want == "" && err != nil || want != "" && (!errors.As(err, &r) || r.Why != want) {
				errs <- fmt.Errorf("%d: %w", i, err)
				return
			}
			errs <- nil
		}()
	}
	for range 20 {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
}
