package auditlog

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/netguard"
	"github.com/stowhouse/stowhouse/internal/policy"
)

const (
	// syslogMax is the length receivers should accept (RFC 5425, 4.3.1);
	// longer messages may be cut, which would leave invalid JSON.
	syslogMax = 8192
	// syslogBye bounds the wait for the receiver to close its side once
	// everything is written.
	syslogBye = 2 * time.Second

	// The priority is the facility "log audit" (13) and the severity
	// warning for an enforced refusal or informational for the rest.
	syslogFacility = 13
	syslogWarning  = 4
	syslogInfo     = 6
)

// syslogSender sends events as RFC 5424 messages, framed by their length
// (RFC 5425, RFC 6587), on a new connection for every batch.
//
// Syslog has no acknowledgement. What is certain is that the receiver's
// host took the bytes; that the receiver read them is likely when it closes
// the connection after the sender did, which is waited for, and a reset
// then is a failure. A receiver that loses what it read loses it for good.
type syslogSender struct {
	c        config.AuditSink
	addr     string
	hostname string
	tls      *tls.Config // nil sends in the clear
	dialer   net.Dialer
}

func newSyslogSender(c config.AuditSink, u *url.URL) (*syslogSender, error) {
	s := &syslogSender{c: c, hostname: syslogHostname()}
	port := u.Port()
	if u.Scheme == config.AuditSinkSyslogTLS {
		var err error
		if s.tls, err = tlsConfig(c.CAFile); err != nil {
			return nil, err
		}
		if s.tls == nil {
			s.tls = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		s.tls.ServerName = u.Hostname()
		if port == "" {
			port = "6514"
		}
	} else if port == "" {
		port = "601"
	}
	s.addr = net.JoinHostPort(u.Hostname(), port)
	if !c.AllowPrivateAddresses {
		s.dialer.Control = netguard.Control
	}
	return s, nil
}

// syslogHostname is this machine's name as a HOSTNAME field.
func syslogHostname() string {
	h, _ := os.Hostname()
	return syslogField(h, 255)
}

// syslogField returns s as a header field: printable ASCII without spaces,
// at most n bytes, or "-".
func syslogField(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r <= ' ' || r > '~' {
			return -1
		}
		return r
	}, s)
	if s == "" {
		return "-"
	}
	return s[:min(len(s), n)]
}

// send implements sender.
func (s *syslogSender) send(ctx context.Context, events []meta.AuditEvent) (n int, err error) {
	var body bytes.Buffer
	for _, e := range events {
		if n > 0 && body.Len() >= forwardBytes {
			break
		}
		m := s.message(e)
		body.WriteString(strconv.Itoa(len(m)))
		body.WriteByte(' ')
		body.Write(m)
		n++
	}
	ctx, cancel := context.WithTimeout(ctx, s.c.Timeout.Std())
	defer cancel()
	conn, err := s.dialer.DialContext(ctx, "tcp", s.addr)
	if err != nil {
		if errors.Is(err, netguard.ErrBlocked) {
			return n, errBlocked
		}
		return n, fmt.Errorf("connect: %w", err)
	}
	defer conn.Close()
	// Reads and writes end with ctx: its deadline, or the server stopping.
	raw := conn
	defer context.AfterFunc(ctx, func() { _ = raw.SetDeadline(time.Unix(1, 0)) })()
	if s.tls != nil {
		tc := tls.Client(conn, s.tls)
		if err := tc.HandshakeContext(ctx); err != nil {
			return n, fmt.Errorf("TLS: %w", err)
		}
		conn = tc
	}
	if _, err := conn.Write(body.Bytes()); err != nil {
		return n, fmt.Errorf("write: %w", err)
	}
	return n, goodbye(ctx, conn, raw)
}

// goodbye ends the sending side and waits for the receiver to end its own.
// An error means that the receiver broke the connection off, so it may not
// have read everything. One that just stays silent is taken to have.
func goodbye(ctx context.Context, conn, raw net.Conn) error {
	if tc, ok := conn.(*tls.Conn); ok {
		if err := tc.CloseWrite(); err != nil {
			return fmt.Errorf("close: %w", err)
		}
	}
	if tc, ok := raw.(*net.TCPConn); ok {
		if err := tc.CloseWrite(); err != nil {
			return fmt.Errorf("close: %w", err)
		}
	}
	if err := conn.SetReadDeadline(tightest(ctx, syslogBye)); err != nil {
		return fmt.Errorf("close: %w", err)
	}
	_, err := io.Copy(io.Discard, io.LimitReader(conn, maxAnswer))
	var ne net.Error
	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case err == nil, errors.Is(err, io.ErrUnexpectedEOF), errors.As(err, &ne) && ne.Timeout():
		return nil
	}
	return fmt.Errorf("the receiver broke the connection off: %w", err)
}

// message returns e as an RFC 5424 message: the header, no structured data
// and the event's JSON in printable ASCII. Whatever a client got into a
// name, a version or a reason, it can neither end the message nor start
// another, nor reach a terminal as a control or bidirectional character.
func (s *syslogSender) message(e meta.AuditEvent) []byte {
	severity := syslogInfo
	if (e.Decision == string(policy.Deny) || e.Decision == string(policy.Hold)) && !e.DryRun {
		severity = syslogWarning
	}
	header := fmt.Sprintf("<%d>1 %s %s stowhouse - %s - ", syslogFacility*8+severity,
		e.Time.UTC().Format("2006-01-02T15:04:05.000000Z07:00"), s.hostname, syslogField(e.Action, 32))
	f := toForwarded(e)
	body := asciiJSON(f)
	for len(header)+len(body) > syslogMax && f.Reason != "" {
		// An escape takes at most 6 bytes for each of the reason's.
		cut := max(len(f.Reason)-max((len(header)+len(body)-syslogMax+5)/6, 16), 0)
		for cut > 0 && !utf8.RuneStart(f.Reason[cut]) {
			cut--
		}
		f.Reason, f.Truncated = f.Reason[:cut], true
		body = asciiJSON(f)
	}
	return append([]byte(header), body...)
}

// asciiJSON is appendJSON without the newline, with everything outside
// printable ASCII escaped. In JSON such characters are only ever in strings.
func asciiJSON(v forwarded) []byte {
	var b bytes.Buffer
	appendJSON(&b, v)
	in := bytes.TrimSuffix(b.Bytes(), []byte("\n"))
	out := make([]byte, 0, len(in))
	for len(in) > 0 {
		r, n := utf8.DecodeRune(in)
		in = in[n:]
		switch {
		case r >= ' ' && r <= '~':
			out = append(out, byte(r))
		case r > 0xffff:
			hi, lo := utf16.EncodeRune(r)
			out = fmt.Appendf(out, `\u%04x\u%04x`, hi, lo)
		default:
			out = fmt.Appendf(out, `\u%04x`, r)
		}
	}
	return out
}
