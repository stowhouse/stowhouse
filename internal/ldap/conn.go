package ldap

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// Result codes (RFC 4511 4.1.9) that are told apart.
const (
	codeSuccess                   = 0
	codeTimeLimitExceeded         = 3
	codeSizeLimitExceeded         = 4
	codeAdminLimitExceeded        = 11
	codeConstraintViolation       = 19
	codeInappropriateAuth         = 48
	codeInvalidCredentials        = 49
	codeInsufficientAccess        = 50
	codeBusy                      = 51
	codeUnavailable               = 52
	codeUnwillingToPerform        = 53
	oidStartTLS                   = "1.3.6.1.4.1.1466.20037"
	oidNoAttributes               = "1.1"
	scopeWholeSubtree             = 2
	defaultLDAPPort               = "389"
	defaultLDAPSPort              = "636"
	schemeLDAP, schemeLDAPS       = "ldap", "ldaps"
	maxSearchBytes                = 8 << 20
	readBuffer                    = 4096
	protocolVersion         int32 = 3
)

// ErrUnavailable is wrapped by an error that says a directory server could
// not be reached, did not answer in time or says it cannot serve now.
var ErrUnavailable = errors.New("directory server unavailable")

// codeError is an answer that is not success, where none is expected. It has
// the number alone: the server's text may name people and DNs.
type codeError struct {
	what string
	code int32
}

func (e *codeError) Error() string { return fmt.Sprintf("%s: LDAP result code %d", e.what, e.code) }

// Is makes a server that is busy or shutting down an unavailable one.
func (e *codeError) Is(target error) bool {
	return target == ErrUnavailable && (e.code == codeBusy || e.code == codeUnavailable)
}

func unavailable(what string, err error) error {
	return fmt.Errorf("%w: %s: %w", ErrUnavailable, what, err)
}

// conn is one connection. It is used by one goroutine and has one request
// outstanding at a time.
type conn struct {
	c       net.Conn
	r       *bufio.Reader
	id      int32
	timeout time.Duration
	ctx     context.Context //nolint:containedctx // A conn lives within one SignIn.
	stop    func() bool
}

// dial connects to addr, and with a tls configuration makes the connection
// secure before anything else is sent: at once for ldaps, and otherwise with
// StartTLS, whose refusal is an error and never a reason to go on without.
func dial(ctx context.Context, scheme, addr string, conf *tls.Config, timeout time.Duration) (*conn, error) {
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var d net.Dialer
	nc, err := d.DialContext(dctx, "tcp", addr)
	if err != nil {
		return nil, unavailable("connect", err)
	}
	c := &conn{c: nc, r: bufio.NewReaderSize(nc, readBuffer), timeout: timeout, ctx: ctx}
	// A deadline in the past ends a read or write in progress.
	c.stop = context.AfterFunc(ctx, func() { _ = nc.SetDeadline(time.Unix(1, 0)) })
	if conf == nil {
		return c, nil
	}
	if scheme == schemeLDAP {
		if err := c.startTLS(); err != nil {
			c.drop()
			return nil, err
		}
	}
	tc := tls.Client(nc, conf)
	if err := tc.HandshakeContext(dctx); err != nil {
		c.drop()
		return nil, unavailable("TLS", err)
	}
	c.c, c.r = tc, bufio.NewReaderSize(tc, readBuffer)
	return c, nil
}

// drop closes the connection without a word.
func (c *conn) drop() {
	c.stop()
	_ = c.c.Close()
}

// close ends the session, telling the server so.
func (c *conn) close() {
	c.id++
	if c.arm() == nil {
		_, _ = c.c.Write(tlv(tagSequence, tlvInt(tagInteger, c.id), []byte{tagUnbindRequest, 0}))
	}
	c.drop()
}

// arm gives the next step its time.
func (c *conn) arm() error {
	if err := c.ctx.Err(); err != nil {
		return unavailable("sign-in", err)
	}
	if err := c.c.SetDeadline(time.Now().Add(c.timeout)); err != nil {
		return unavailable("connection", err)
	}
	// The context may have ended just before, and its deadline be undone.
	if err := c.ctx.Err(); err != nil {
		return unavailable("sign-in", err)
	}
	return nil
}

// send sends a request, op encoded whole.
func (c *conn) send(op []byte) error {
	if err := c.arm(); err != nil {
		return err
	}
	c.id++
	if _, err := c.c.Write(tlv(tagSequence, tlvInt(tagInteger, c.id), op)); err != nil {
		return unavailable("write", err)
	}
	return nil
}

// receive reads the next answer to the last request and its size.
func (c *conn) receive() (message, int, error) {
	b, err := readMessage(c.r)
	if err != nil {
		if errors.Is(err, errBER) {
			return message{}, 0, err
		}
		return message{}, 0, unavailable("read", err)
	}
	m, err := parseMessage(b)
	switch {
	case err != nil:
		return message{}, 0, err
	case m.id == 0:
		// An unsolicited notification; the one there is says goodbye.
		return message{}, 0, unavailable("read", errors.New("the server is disconnecting"))
	case m.id != c.id:
		return message{}, 0, malformed("answer to another request")
	}
	return m, len(b), nil
}

// answer reads the only answer to a request.
func (c *conn) answer(op byte) (result, error) {
	m, _, err := c.receive()
	if err != nil {
		return result{}, err
	}
	if m.op != op {
		return result{}, malformed("unexpected operation")
	}
	return parseResult(m.elements)
}

func (c *conn) startTLS() error {
	if err := c.send(tlv(tagExtendedRequest, tlvString(tagRequestName, oidStartTLS))); err != nil {
		return err
	}
	res, err := c.answer(tagExtendedResp)
	switch {
	case err != nil:
		return err
	case res.code != codeSuccess:
		return &codeError{"StartTLS", res.code}
	case c.r.Buffered() > 0:
		// Sent before the handshake, so by anybody: it must not pass for
		// something the server said under TLS.
		return malformed("data before the TLS handshake")
	}
	return nil
}

// errEmptyBind is what bind says to a request that must never be sent.
var errEmptyBind = errors.New("ldap: a bind needs a DN and a password")

// bind binds as dn with a password. A bind with an empty password is an
// "unauthenticated bind" (RFC 4513 5.1.2), which many servers answer with
// success whatever the DN: it is refused here, whoever asks. A password with
// a NUL is, too: a server that reads it as a C string may see an empty one.
func (c *conn) bind(dn, password string) (result, error) {
	if strings.TrimSpace(dn) == "" || password == "" || strings.ContainsRune(password, 0) {
		return result{}, errEmptyBind
	}
	if err := c.send(tlv(tagBindRequest, tlvInt(tagInteger, protocolVersion), tlvString(tagOctetString, dn),
		tlvString(tagSimpleAuth, password))); err != nil {
		return result{}, err
	}
	return c.answer(tagBindResponse)
}

// search returns the entries under base that match, at most limit, and
// whether there are more, by the server's word or by count.
// Aliases are not followed, nor are references to other servers: a partial
// view of the tree is what this server has, and a password must go to no
// server but those configured.
func (c *conn) search(base string, filter []byte, limit int32, attrs ...string) (out []entry, more bool, _ error) {
	var names []byte
	for _, a := range attrs {
		names = append(names, tlvString(tagOctetString, a)...)
	}
	seconds := int32(max(1, c.timeout/time.Second)) //nolint:gosec // The timeout is seconds, not years.
	if err := c.send(tlv(tagSearchRequest, tlvString(tagOctetString, base), tlvInt(tagEnumerated, scopeWholeSubtree),
		tlvInt(tagEnumerated, 0), tlvInt(tagInteger, limit), tlvInt(tagInteger, seconds), tlvBool(tagBoolean, false),
		filter, tlv(tagSequence, names))); err != nil {
		return nil, false, err
	}
	for size := 0; ; {
		m, n, err := c.receive()
		if err != nil {
			return nil, false, err
		}
		// Every message counts, those that are thrown away too.
		if size += n; size > maxSearchBytes {
			return nil, false, malformed("search result too long")
		}
		switch m.op {
		case tagSearchEntry:
			if len(out) == int(limit) {
				more = true
				continue
			}
			e, err := parseEntry(m.elements)
			if err != nil {
				return nil, false, err
			}
			out = append(out, e)
		case tagSearchReference:
		case tagSearchDone:
			res, err := parseResult(m.elements)
			switch {
			case err != nil:
				return nil, false, err
			case res.code == codeSizeLimitExceeded:
				more = true
			case res.code != codeSuccess:
				return nil, false, &codeError{"search", res.code}
			}
			return out, more, nil
		default:
			return nil, false, malformed("unexpected operation")
		}
	}
}
