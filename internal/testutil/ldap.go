package testutil

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// LDAPDirectory is a fake LDAP server for sign-in tests: simple bind, search
// with the filters stowhouse sends (Active Directory's matching rule in
// chain among them) and StartTLS. Its BER code is its own, so that a mistake
// in internal/ldap's does not cancel out.
//
// Like many real servers it answers a bind with an empty password with
// success, whatever the DN: a client that lets one through signs anybody in.
type LDAPDirectory struct {
	// URL is ldap://127.0.0.1:port or, NewLDAPDirectory with useTLS,
	// ldaps://127.0.0.1:port.
	URL string
	// CAFile is the PEM file of the certificate the server presents, with
	// ldaps and after StartTLS.
	CAFile string

	addr    string
	useTLS  bool
	conf    *tls.Config
	mu      sync.Mutex
	ln      net.Listener
	conns   map[net.Conn]bool
	entries []LDAPEntry
	binds   []LDAPBind
	answer  func(LDAPBind) (code int, diagnostic string, ok bool)
	search  func(base string) (code int, ok bool)
	limit   int
	running sync.WaitGroup
}

// LDAPEntry is an entry. Password is empty for one that cannot bind.
type LDAPEntry struct {
	DN, Password string
	Attrs        map[string][]string
}

// LDAPBind is a bind the server was asked for. TLS is whether the password
// came encrypted.
type LDAPBind struct {
	DN, Password string
	TLS          bool
}

// NewLDAPDirectory starts a server, which stops with the test.
func NewLDAPDirectory(t testing.TB, useTLS bool) *LDAPDirectory {
	t.Helper()
	d := &LDAPDirectory{useTLS: useTLS, conns: map[net.Conn]bool{}, addr: "127.0.0.1:0"}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fake directory"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		DNSNames: []string{"localhost"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	d.conf = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12}
	d.CAFile = filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(d.CAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	d.Start(t)
	t.Cleanup(d.Stop)
	return d
}

// Start starts the server again after Stop, on the same address.
func (d *LDAPDirectory) Start(t testing.TB) {
	t.Helper()
	ln, err := net.Listen("tcp", d.addr) //nolint:noctx // A test server on a loopback address.
	if err != nil {
		t.Fatal(err)
	}
	d.mu.Lock()
	d.ln, d.addr = ln, ln.Addr().String()
	d.URL = "ldap://" + d.addr
	if d.useTLS {
		d.URL = "ldaps://" + d.addr
	}
	d.mu.Unlock()
	d.running.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			d.mu.Lock()
			d.conns[c] = true
			d.mu.Unlock()
			d.running.Go(func() {
				defer func() {
					_ = c.Close()
					d.mu.Lock()
					delete(d.conns, c)
					d.mu.Unlock()
				}()
				d.serve(c)
			})
		}
	})
}

// Stop is an outage: it ends every connection and refuses new ones.
func (d *LDAPDirectory) Stop() {
	d.mu.Lock()
	_ = d.ln.Close()
	for c := range d.conns {
		_ = c.Close()
	}
	d.mu.Unlock()
	d.running.Wait()
}

// SetEntries replaces what the directory holds.
func (d *LDAPDirectory) SetEntries(e ...LDAPEntry) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.entries = slices.Clone(e)
}

// SetBindAnswer makes binds for which f reports ok end with a result code and
// text, whatever the password. Nil: none.
func (d *LDAPDirectory) SetBindAnswer(f func(LDAPBind) (code int, diagnostic string, ok bool)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.answer = f
}

// SetSearchAnswer makes searches under a base for which f reports ok end with
// a result code and nothing found. Nil: none.
func (d *LDAPDirectory) SetSearchAnswer(f func(base string) (code int, ok bool)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.search = f
}

// SetSizeLimit makes the server return at most n entries of any search, as
// Active Directory's MaxPageSize does. 0: no limit of its own.
func (d *LDAPDirectory) SetSizeLimit(n int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.limit = n
}

// Binds returns the binds since the last call.
func (d *LDAPDirectory) Binds() []LDAPBind {
	d.mu.Lock()
	defer d.mu.Unlock()
	b := d.binds
	d.binds = nil
	return b
}

// berNode is a decoded element: kids for a constructed one, else data.
type berNode struct {
	tag  byte
	data []byte
	kids []berNode
}

func (n berNode) str() string { return string(n.data) }

func (n berNode) num() int {
	v := 0
	for _, c := range n.data {
		v = v<<8 | int(c)
	}
	return v
}

func readBER(r io.Reader) (berNode, error) {
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return berNode{}, err
	}
	size := int(h[1])
	if size >= 0x80 {
		l := make([]byte, size-0x80)
		if _, err := io.ReadFull(r, l); err != nil {
			return berNode{}, err
		}
		size = berNode{data: l}.num()
	}
	n := berNode{tag: h[0], data: make([]byte, size)}
	if _, err := io.ReadFull(r, n.data); err != nil {
		return berNode{}, err
	}
	if n.tag&0x20 != 0 {
		for rest := strings.NewReader(n.str()); rest.Len() > 0; {
			kid, err := readBER(rest)
			if err != nil {
				return berNode{}, err
			}
			n.kids = append(n.kids, kid)
		}
	}
	return n, nil
}

// ber encodes an element. Lengths are always in four octets, as Active
// Directory's are.
func ber(tag byte, parts ...string) string {
	s := strings.Join(parts, "")
	n := len(s)
	return string([]byte{tag, 0x84, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}) + s //nolint:gosec // Test answers are short.
}

func ldapResult(tag byte, code int, diagnostic string) string {
	return ber(tag, ber(0x0a, string([]byte{byte(code)})), ber(0x04), ber(0x04, diagnostic)) //nolint:gosec // LDAP result codes are small.
}

func (d *LDAPDirectory) serve(c net.Conn) {
	secure := d.useTLS
	if secure {
		c = tls.Server(c, d.conf)
	}
	r := bufio.NewReader(c)
	for {
		m, err := readBER(r)
		if err != nil || len(m.kids) < 2 {
			return
		}
		id, op := m.kids[0], m.kids[1]
		send := func(op string) { _, _ = io.WriteString(c, ber(0x30, ber(0x02, id.str()), op)) }
		switch op.tag {
		case 0x60:
			code, text := d.bind(LDAPBind{DN: op.kids[1].str(), Password: op.kids[2].str(), TLS: secure})
			send(ldapResult(0x61, code, text))
		case 0x63:
			found, code := d.find(op)
			for _, e := range found {
				send(e)
			}
			// A reference to another server, as Active Directory adds.
			send(ber(0x73, ber(0x04, "ldap://elsewhere.invalid/DC=DomainDnsZones")))
			send(ldapResult(0x65, code, ""))
		case 0x77:
			if op.kids[0].str() != "1.3.6.1.4.1.1466.20037" || secure {
				send(ldapResult(0x78, 2, ""))
				continue
			}
			send(ldapResult(0x78, 0, ""))
			c, secure = tls.Server(c, d.conf), true
			r = bufio.NewReader(c)
		default:
			return
		}
	}
}

func (d *LDAPDirectory) bind(b LDAPBind) (int, string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.binds = append(d.binds, b)
	if d.answer != nil {
		if code, text, ok := d.answer(b); ok {
			return code, text
		}
	}
	if b.Password == "" {
		return 0, "" // RFC 4513 5.1.2: an unauthenticated bind.
	}
	for _, e := range d.entries {
		if strings.EqualFold(e.DN, b.DN) && e.Password != "" && e.Password == b.Password {
			return 0, ""
		}
	}
	return 49, "80090308: LdapErr: DSID-0C090439, comment: AcceptSecurityContext error, data 52e, v4563"
}

func (d *LDAPDirectory) find(op berNode) (found []string, code int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	base, limit, filter := op.kids[0].str(), op.kids[3].num(), op.kids[6]
	if d.search != nil {
		if code, ok := d.search(base); ok {
			return nil, code
		}
	}
	if d.limit > 0 && (limit == 0 || limit > d.limit) {
		limit = d.limit
	}
	for _, e := range d.entries {
		if !strings.HasSuffix(strings.ToLower(e.DN), strings.ToLower(base)) || !d.matches(e, filter) {
			continue
		}
		if limit > 0 && len(found) == limit {
			return found, 4
		}
		var attrs []string
		for _, want := range op.kids[7].kids {
			for name, values := range e.Attrs {
				if plain, _, _ := strings.Cut(name, ";"); !strings.EqualFold(plain, want.str()) {
					continue
				}
				enc := make([]string, len(values))
				for i, v := range values {
					enc[i] = ber(0x04, v)
				}
				attrs = append(attrs, ber(0x30, ber(0x04, name), ber(0x31, enc...)))
			}
		}
		found = append(found, ber(0x64, ber(0x04, e.DN), ber(0x30, attrs...)))
	}
	return found, 0
}

// matches evaluates a filter. The matching rule in chain follows "member"
// values from group to group.
func (d *LDAPDirectory) matches(e LDAPEntry, f berNode) bool {
	has := func(e LDAPEntry, attr, value string) bool {
		for name, values := range e.Attrs {
			if strings.EqualFold(name, attr) && slices.ContainsFunc(values, func(v string) bool { return strings.EqualFold(v, value) }) {
				return true
			}
		}
		return false
	}
	match := func(k berNode) bool { return d.matches(e, k) }
	switch f.tag {
	case 0xa0:
		return !slices.ContainsFunc(f.kids, func(k berNode) bool { return !match(k) })
	case 0xa1:
		return slices.ContainsFunc(f.kids, match)
	case 0xa2:
		return !match(f.kids[0])
	case 0xa3:
		return has(e, f.kids[0].str(), f.kids[1].str())
	case 0x87:
		return slices.ContainsFunc(f.kids, match) || len(e.Attrs[f.str()]) > 0
	case 0xa9:
		var rule, attr, value string
		for _, k := range f.kids {
			switch k.tag {
			case 0x81:
				rule = k.str()
			case 0x82:
				attr = k.str()
			case 0x83:
				value = k.str()
			}
		}
		if rule != "1.2.840.113556.1.4.1941" {
			return has(e, attr, value)
		}
		// Every group that holds value, then those that hold these.
		reached := []string{value}
		for i := 0; i < len(reached); i++ {
			for _, g := range d.entries {
				if has(g, attr, reached[i]) && !slices.Contains(reached, g.DN) {
					reached = append(reached, g.DN)
				}
			}
		}
		return slices.Contains(reached[1:], e.DN)
	}
	return false
}
