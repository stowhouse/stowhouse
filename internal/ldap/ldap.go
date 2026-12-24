// Package ldap checks a username and a password against an LDAP directory,
// such as OpenLDAP or Active Directory, for sign-in to the web UI (ADR 0087).
//
// It is a small client written for that one job: simple bind, search and
// StartTLS over LDAPv3 (RFC 4511), with a decoder that never recurses and
// bounds everything it reads. It has no referrals, controls, SASL or writes.
//
// A sign-in is: bind as the service account, search for the one entry the
// username names, bind as that entry with the password, then find its groups
// as the service account again. A server that is down is passed over for the
// next, up to the moment the password is sent: a password is tried once, so
// that a mistyped one is one mistake for the directory's lockout too.
package ldap

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"
)

// Limits.
const (
	// maxUsername and maxPassword bound what a person types, in bytes.
	maxUsername = 256
	maxPassword = 1024
	// maxGroups bounds the groups a search returns. Active Directory gives
	// no more than this in one page.
	maxGroups = 1000
	// maxFile bounds the CA and password files.
	maxFile = 1 << 20
	// signInTimeout bounds a sign-in over all servers.
	signInTimeout = 20 * time.Second
	// avoidFor is how long a server that failed is tried after the others.
	avoidFor = 30 * time.Second
	// maxID bounds an identifier read from the directory.
	maxID = 255
)

// Options configure a Directory. The configuration package has checked them.
type Options struct {
	// URLs are the servers, ldaps://host[:port] or ldap://host[:port], in
	// the order they are tried.
	URLs []string
	// CAFile holds the PEM roots that are the only ones trusted; empty means
	// the system's. It is read for each connection, so it can be replaced.
	CAFile string
	// Plaintext leaves ldap:// connections without StartTLS.
	Plaintext bool
	// Timeout bounds each step: connecting, a bind, a search's next answer.
	Timeout time.Duration
	// BindDN is the service account. Its password is BindPassword or what is
	// in BindPasswordFile, read for each connection.
	BindDN, BindPassword, BindPasswordFile string
	// UserBaseDN and UserFilter find the person; the filter uses {username}.
	UserBaseDN string
	UserFilter Filter
	// The attributes of a person's entry. ID names the one that stays the
	// same for as long as the entry exists and is never given to another.
	IDAttribute, UsernameAttribute, NameAttribute, EmailAttribute string
	// GroupAttribute lists a person's groups in their entry. With a
	// GroupBaseDN the groups are searched for instead, with GroupFilter,
	// which uses {dn} or {username}.
	GroupAttribute string
	GroupBaseDN    string
	GroupFilter    Filter
}

// Person is somebody the directory has authenticated.
type Person struct {
	// ID is the value of Options.IDAttribute. Name and Email may be empty.
	ID, Username, Name, Email string
	// Groups are the DNs of their groups (NormalizeDN).
	Groups []string
	// GroupsUnknown is set when the directory did not list them all: what
	// the person may do is then not known, which is not the same as nothing.
	GroupsUnknown bool
}

// Refusal is the error of a sign-in the directory, or the rules here, do not
// allow. The person at the form learns none of it.
type Refusal struct {
	// ID is the person's, if an entry was found.
	ID string
	// Why is one of the constants below.
	Why string
}

func (r *Refusal) Error() string { return "ldap: refused: " + r.Why }

// Why a sign-in is refused.
const (
	WhyUnknown   = "unknown user"
	WhyAmbiguous = "more than one entry matches"
	WhyPassword  = "wrong password" //nolint:gosec // Not a credential.
	WhyNoID      = "the entry has no usable identifier"
	WhyDisabled  = "disabled in the directory"
	WhyExpired   = "account expired in the directory"
	WhyChange    = "the password has expired or must be changed"
	WhyLocked    = "locked in the directory"
	WhyHours     = "not permitted at this time or from here"
	WhyRefused   = "refused by the directory"
	WhyHeld      = "too many wrong passwords, not passed on to the directory"
)

// Attempts limits how many wrong passwords reach the directory for one
// person, by Person.ID, so that strangers cannot use up what the directory
// allows before it locks an account.
type Attempts interface {
	// Take counts an attempt before it is made and reports whether it may be.
	Take(id string) bool
	// Passed forgets the attempts of someone whose password was right.
	Passed(id string)
}

// Directory is a set of servers with the same content. It keeps no
// connection open between sign-ins and is safe for concurrent use.
type Directory struct {
	o       Options
	servers []*server
	now     func() time.Time
}

type server struct {
	scheme, host, addr string
	failed             atomic.Int64 // when it last failed, in Unix nanoseconds
}

// ParseURL returns the scheme, host and address of a server's URL.
func ParseURL(raw string) (scheme, host, addr string, err error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", "", "", errors.New("is not a URL")
	}
	port := defaultLDAPSPort
	switch u.Scheme {
	case schemeLDAPS:
	case schemeLDAP:
		port = defaultLDAPPort
	default:
		return "", "", "", errors.New("must be ldaps://host[:port] or ldap://host[:port]")
	}
	if u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Trim(u.Path, "/") != "" {
		return "", "", "", errors.New("must be a scheme, a host and an optional port alone")
	}
	if p := u.Port(); p != "" {
		port = p
	}
	return u.Scheme, u.Hostname(), net.JoinHostPort(u.Hostname(), port), nil
}

// New returns a Directory. It reads the files o names, so that a node with a
// wrong path does not start, but contacts no server: one that is down must
// not keep a node from starting.
func New(o Options) (*Directory, error) {
	d := &Directory{o: o, now: time.Now}
	for _, raw := range o.URLs {
		scheme, host, addr, err := ParseURL(raw)
		if err != nil {
			return nil, fmt.Errorf("ldap: a server's URL %w", err)
		}
		d.servers = append(d.servers, &server{scheme: scheme, host: host, addr: addr})
	}
	switch {
	case len(d.servers) == 0:
		return nil, errors.New("ldap: a server is required")
	case o.Timeout <= 0:
		return nil, errors.New("ldap: a positive timeout is required")
	case o.BindDN == "" || !o.UserFilter.Uses(PlaceholderUsername) || o.IDAttribute == "":
		return nil, errors.New("ldap: a service account, a user filter with {username} and an ID attribute are required")
	}
	if _, err := d.roots(); err != nil {
		return nil, err
	}
	if _, err := d.bindPassword(); err != nil {
		return nil, err
	}
	return d, nil
}

// CheckFiles reports whether the CA and password files, those that are
// named, can be used, as New does, for `stowhouse check-config`.
func CheckFiles(caFile, passwordFile string) error {
	d := &Directory{o: Options{CAFile: caFile, BindPasswordFile: passwordFile}}
	if _, err := d.roots(); err != nil {
		return err
	}
	if passwordFile == "" {
		return nil
	}
	_, err := d.bindPassword()
	return err
}

func readFile(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // A path the operator configured.
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err == nil && len(b) > maxFile {
		err = fmt.Errorf("%s is larger than %d bytes", path, maxFile)
	}
	return b, err
}

// roots returns the configured CAs, nil for the system's.
func (d *Directory) roots() (*x509.CertPool, error) {
	if d.o.CAFile == "" {
		return nil, nil //nolint:nilnil // nil is what tls.Config means by the system's roots.
	}
	b, err := readFile(d.o.CAFile)
	if err != nil {
		return nil, fmt.Errorf("ldap: CA file: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("ldap: CA file %s holds no PEM certificate", d.o.CAFile)
	}
	return pool, nil
}

// bindPassword returns the service account's password.
func (d *Directory) bindPassword() (string, error) {
	p := d.o.BindPassword
	if d.o.BindPasswordFile != "" {
		b, err := readFile(d.o.BindPasswordFile)
		if err != nil {
			return "", fmt.Errorf("ldap: bind password file: %w", err)
		}
		p = strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r")
	}
	if p == "" || strings.ContainsRune(p, 0) {
		return "", errors.New("ldap: the service account's password is empty or has a NUL character")
	}
	return p, nil
}

// connect connects to s and binds as the service account.
func (d *Directory) connect(ctx context.Context, s *server) (*conn, error) {
	var conf *tls.Config
	if s.scheme == schemeLDAPS || !d.o.Plaintext {
		roots, err := d.roots()
		if err != nil {
			return nil, err
		}
		conf = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: s.host, RootCAs: roots}
	}
	c, err := dial(ctx, s.scheme, s.addr, conf, d.o.Timeout)
	if err != nil {
		return nil, err
	}
	if err := d.bindService(c); err != nil {
		c.drop()
		return nil, err
	}
	return c, nil
}

func (d *Directory) bindService(c *conn) error {
	password, err := d.bindPassword()
	if err != nil {
		return err
	}
	res, err := c.bind(d.o.BindDN, password)
	switch {
	case err != nil:
		return err
	case res.code != codeSuccess:
		return &codeError{"bind of the service account", res.code}
	}
	return nil
}

// order returns the servers, those that failed lately last.
func (d *Directory) order() []*server {
	since := d.now().Add(-avoidFor).UnixNano()
	out := slices.Clone(d.servers)
	slices.SortStableFunc(out, func(a, b *server) int {
		x, y := a.failed.Load() > since, b.failed.Load() > since
		switch {
		case x == y:
			return 0
		case y:
			return -1
		}
		return 1
	})
	return out
}

// find connects to the first server that answers and searches for username.
// It returns the entry if there is exactly one, and otherwise why not.
func (d *Directory) find(ctx context.Context, username string) (*conn, entry, string, error) {
	filter := d.o.UserFilter.encode(map[string]string{PlaceholderUsername: username})
	attrs := []string{d.o.IDAttribute}
	for _, a := range []string{d.o.UsernameAttribute, d.o.NameAttribute, d.o.EmailAttribute} {
		if a != "" {
			attrs = append(attrs, a)
		}
	}
	if d.o.GroupBaseDN == "" {
		attrs = append(attrs, d.o.GroupAttribute)
	}
	var errs []error
	for _, s := range d.order() {
		c, err := d.connect(ctx, s)
		if err == nil {
			var found []entry
			var more bool
			// Two are enough to know that the name is not one person's.
			if found, more, err = c.search(d.o.UserBaseDN, filter, 2, attrs...); err == nil {
				s.failed.Store(0)
				switch {
				case more || len(found) > 1:
					return c, entry{}, WhyAmbiguous, nil
				case len(found) == 0:
					return c, entry{}, WhyUnknown, nil
				}
				return c, found[0], "", nil
			}
			c.drop()
		}
		errs = append(errs, fmt.Errorf("%s: %w", s.addr, err))
		if ctx.Err() != nil {
			break // The time was up, or nobody waits: not this server's fault.
		}
		s.failed.Store(d.now().UnixNano())
		if !errors.Is(err, ErrUnavailable) && !errors.Is(err, errBER) {
			// The server answered: a wrong password of the service account,
			// say, which asking the others would only repeat.
			break
		}
	}
	return nil, entry{}, "", fmt.Errorf("ldap: %w", errors.Join(errs...))
}

// validUsername reports whether s may be anybody's name in a directory.
func validUsername(s string) bool {
	return s != "" && len(s) <= maxUsername && utf8.ValidString(s) && !strings.ContainsFunc(s, unicode.IsControl)
}

// SignIn checks username and password. The error is a *Refusal when the
// person may not sign in, and anything else when the directory could not
// say, which is no word on the person. No error has the username, the
// password, a DN or the server's text in it.
//
// The username is compared by the directory, with its rules for letter case
// and spaces; it is a value in the request, never part of a filter's text.
//
// Every refusal of a username that was looked up costs the directory a bind,
// as a wrong password does, so that how long it takes says little about
// whether there is such a person. The caller hides the rest.
func (d *Directory) SignIn(ctx context.Context, username, password string, a Attempts) (Person, error) {
	switch {
	case !validUsername(username):
		return Person{}, &Refusal{Why: WhyUnknown}
	case password == "" || len(password) > maxPassword || strings.ContainsRune(password, 0):
		// Not a person's password, and an empty one must reach no bind.
		return Person{}, &Refusal{Why: WhyPassword}
	}
	ctx, cancel := context.WithTimeout(ctx, signInTimeout)
	defer cancel()
	c, found, refuse, err := d.find(ctx, username)
	if err != nil {
		return Person{}, err
	}
	defer c.close()
	var p Person
	if refuse == "" {
		if p, err = d.person(found); err != nil {
			refuse = WhyNoID
		} else if !a.Take(p.ID) {
			refuse = WhyHeld
		}
	}
	if refuse != "" {
		if _, err := c.bind(d.decoy(), password); err != nil {
			return Person{}, fmt.Errorf("ldap: %w", err)
		}
		return Person{}, &Refusal{ID: p.ID, Why: refuse}
	}
	// From here on no other server is asked: whether this one counted the
	// attempt is not known.
	res, err := c.bind(found.dn, password)
	if err != nil {
		return Person{}, fmt.Errorf("ldap: %w", err)
	}
	if res.code != codeSuccess {
		why, ok := refusalOf(res)
		if !ok {
			return Person{}, fmt.Errorf("ldap: %w", &codeError{"bind of a person", res.code})
		}
		return Person{}, &Refusal{ID: p.ID, Why: why}
	}
	a.Passed(p.ID)
	if d.o.GroupBaseDN != "" {
		if err := d.searchGroups(c, found.dn, &p); err != nil {
			return Person{}, fmt.Errorf("ldap: groups: %w", err)
		}
	}
	return p, nil
}

// decoy is the DN bound to where there is nobody to bind to. Nobody has it,
// and what the server says to it is not looked at.
func (d *Directory) decoy() string { return "cn=stowhouse-no-such-person," + d.o.UserBaseDN }

// refusalOf returns why the directory refused a bind, or false for a result
// that says nothing about the person.
func refusalOf(r result) (string, bool) {
	switch r.code {
	case codeInvalidCredentials:
		return adReason(r.diagnostic), true
	case codeConstraintViolation, codeInappropriateAuth, codeInsufficientAccess, codeUnwillingToPerform:
		// What servers other than Active Directory say of an account that
		// is locked, inactive or has no password.
		return WhyRefused, true
	}
	return "", false
}

// adReason reads the code Active Directory puts in the text of an "invalid
// credentials": "80090308: LdapErr: DSID-0C090439, comment:
// AcceptSecurityContext error, data 533, v4563".
func adReason(diagnostic string) string {
	_, rest, ok := strings.Cut(diagnostic, ", data ")
	if !ok {
		return WhyPassword
	}
	code, _, _ := strings.Cut(rest, ",")
	switch strings.TrimSpace(code) {
	case "530", "531":
		return WhyHours
	case "532", "773":
		return WhyChange
	case "533":
		return WhyDisabled
	case "701":
		return WhyExpired
	case "775":
		return WhyLocked
	}
	return WhyPassword
}

// person reads an entry. It fails without exactly one usable ID.
func (d *Directory) person(e entry) (Person, error) {
	ids, _ := e.values(d.o.IDAttribute)
	if len(ids) != 1 || strings.TrimSpace(e.dn) == "" {
		return Person{}, errors.New("ldap: not one identifier")
	}
	id, ok := identifier(d.o.IDAttribute, ids[0])
	if !ok {
		return Person{}, errors.New("ldap: identifier is not text")
	}
	p := Person{ID: id, Username: e.text(d.o.UsernameAttribute), Name: e.text(d.o.NameAttribute), Email: e.text(d.o.EmailAttribute)}
	if d.o.GroupBaseDN != "" {
		return p, nil
	}
	groups, whole := e.values(d.o.GroupAttribute)
	p.GroupsUnknown = !whole
	for _, g := range groups {
		p.addGroup(string(g))
	}
	return p, nil
}

// addGroup adds a group by its DN. One that is no DN leaves the list
// incomplete.
func (p *Person) addGroup(dn string) {
	n, err := NormalizeDN(dn)
	if err != nil {
		p.GroupsUnknown = true
		return
	}
	p.Groups = append(p.Groups, n)
}

// searchGroups finds the groups of the entry dn as the service account: the
// connection is bound as the person, who may not be allowed to.
func (d *Directory) searchGroups(c *conn, dn string, p *Person) error {
	if d.o.GroupFilter.Uses(PlaceholderUsername) && p.Username == "" {
		// An empty name in a filter is not this person's.
		p.GroupsUnknown = true
		return nil
	}
	if err := d.bindService(c); err != nil {
		return err
	}
	found, more, err := c.search(d.o.GroupBaseDN, d.o.GroupFilter.encode(map[string]string{PlaceholderDN: dn, PlaceholderUsername: p.Username}),
		maxGroups, oidNoAttributes)
	var ce *codeError
	switch {
	case err == nil:
	case errors.As(err, &ce) && (ce.code == codeAdminLimitExceeded || ce.code == codeTimeLimitExceeded):
		more = true
	default:
		return err
	}
	p.GroupsUnknown = more
	for _, g := range found {
		p.addGroup(g.dn)
	}
	return nil
}

// values returns the values of the attribute name, and whether they are all
// it has: Active Directory sends a long list in ranges ("memberOf;range=
// 0-1499").
func (e entry) values(name string) (values [][]byte, whole bool) {
	whole = true
	for _, a := range e.attrs {
		base, options, _ := strings.Cut(a.name, ";")
		if !strings.EqualFold(base, name) {
			continue
		}
		if strings.HasPrefix(lowerASCII(options), "range=") {
			whole = false
		}
		values = append(values, a.values...)
	}
	return values, whole
}

// text returns the first value of the attribute name as text that can be
// shown, or "".
func (e entry) text(name string) string {
	v, _ := e.values(name)
	if name == "" || len(v) == 0 || len(v[0]) > maxID || !printable(string(v[0])) {
		return ""
	}
	return strings.TrimSpace(string(v[0]))
}

func printable(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) })
}

// identifier returns an ID attribute's value as text. Active Directory's
// objectGUID is 16 bytes, written as its own tools do.
func identifier(attr string, v []byte) (string, bool) {
	if strings.EqualFold(attr, "objectGUID") {
		if len(v) != 16 {
			return "", false
		}
		h := hex.EncodeToString([]byte{v[3], v[2], v[1], v[0], v[5], v[4], v[7], v[6]}) + hex.EncodeToString(v[8:])
		return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:], true
	}
	s := string(v)
	return s, s != "" && len(s) <= maxID && printable(s) && strings.TrimSpace(s) == s
}
