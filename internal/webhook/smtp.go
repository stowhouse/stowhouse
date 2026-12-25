package webhook

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/smtp"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
)

// mailer sends mail through the configured SMTP server (ADR 0146). It
// keeps no connection: a notification is rare, and a connection per mail
// needs no care for one the server closed.
type mailer struct {
	c        config.SMTP
	from     string // the address of c.From
	getenv   func(string) string
	readFile func(string) ([]byte, error)
	// dial and tlsConfig replace the dialer and the TLS configuration in
	// tests.
	dial      func(ctx context.Context, network, addr string) (net.Conn, error)
	tlsConfig *tls.Config
}

func newMailer(c config.SMTP, getenv func(string) string, readFile func(string) ([]byte, error)) (*mailer, error) {
	a, err := mail.ParseAddress(c.From)
	if err != nil {
		return nil, errors.New("notifications.smtp.from is not an address")
	}
	m := &mailer{c: c, from: a.Address, getenv: getenv, readFile: readFile}
	if _, err := m.password(); err != nil {
		return nil, err
	}
	return m, nil
}

// password returns the SMTP password. Its errors never repeat it.
func (m *mailer) password() (string, error) {
	switch {
	case m.c.Username == "":
		return "", nil
	case m.c.PasswordEnv != "":
		v := m.getenv(m.c.PasswordEnv)
		if v == "" {
			return "", fmt.Errorf("the SMTP password in environment variable %s is unset or empty", m.c.PasswordEnv)
		}
		return v, nil
	}
	b, err := m.readFile(m.c.PasswordFile)
	if err != nil {
		return "", fmt.Errorf("read the SMTP password: %w", err)
	}
	v := strings.TrimRight(string(b), "\r\n")
	if v == "" || len(v) > maxSecretBytes {
		return "", fmt.Errorf("the SMTP password in %s is empty or longer than %d bytes", m.c.PasswordFile, maxSecretBytes)
	}
	return v, nil
}

// errNoRecipient is returned when the server refused every recipient.
var errNoRecipient = errors.New("the mail server refused every recipient")

// send sends msg, a complete message, to rcpts and returns how many of
// them the server accepted. It fails when it accepted none. Its errors
// hold what the server answered, never the password.
func (m *mailer) send(ctx context.Context, rcpts []string, msg []byte) (accepted int, err error) {
	ctx, cancel := context.WithTimeout(ctx, m.c.Timeout.Std())
	defer cancel()
	addr := net.JoinHostPort(m.c.Host, strconv.Itoa(m.c.Port))
	dial := m.dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	conn, err := dial(ctx, "tcp", addr)
	if err != nil {
		return 0, fmt.Errorf("connect to the mail server: %w", err)
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	// A cancelled context ends the conversation at once.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()

	tc := m.tlsConfig
	if tc == nil {
		tc = &tls.Config{ServerName: m.c.Host, MinVersion: tls.VersionTLS12}
	}
	secure := false
	if m.c.TLS == config.SMTPTLSImplicit {
		t := tls.Client(conn, tc)
		if err := t.HandshakeContext(ctx); err != nil {
			return 0, fmt.Errorf("TLS with the mail server: %w", err)
		}
		conn, secure = t, true
	}
	c, err := smtp.NewClient(conn, m.c.Host)
	if err != nil {
		return 0, fmt.Errorf("the mail server's greeting: %w", err)
	}
	defer c.Close()
	if err := c.Hello(helloName()); err != nil {
		return 0, fmt.Errorf("EHLO: %w", err)
	}
	if m.c.TLS == config.SMTPTLSStartTLS {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return 0, errors.New("the mail server does not offer STARTTLS; notifications.smtp.tls asks for it")
		}
		if err := c.StartTLS(tc); err != nil {
			return 0, fmt.Errorf("STARTTLS: %w", err)
		}
		secure = true
	}
	if m.c.Username != "" {
		pw, err := m.password()
		if err != nil {
			return 0, err
		}
		if !secure && !loopbackHost(m.c.Host) {
			return 0, errors.New("the connection is not encrypted: the password is not sent")
		}
		_, mechs := c.Extension("AUTH")
		var auth smtp.Auth
		if !hasWord(mechs, "PLAIN") && hasWord(mechs, "LOGIN") {
			auth = &loginAuth{user: m.c.Username, password: pw}
		} else {
			auth = smtp.PlainAuth("", m.c.Username, pw, m.c.Host)
		}
		if err := c.Auth(auth); err != nil {
			return 0, fmt.Errorf("sign in to the mail server: %w", err)
		}
	}
	if err := c.Mail(m.from); err != nil {
		return 0, fmt.Errorf("MAIL FROM: %w", err)
	}
	var last error
	for _, r := range rcpts {
		if err := c.Rcpt(r); err != nil {
			last = err
			continue
		}
		accepted++
	}
	if accepted == 0 {
		if last != nil {
			return 0, fmt.Errorf("%w: %w", errNoRecipient, last)
		}
		return 0, errNoRecipient
	}
	w, err := c.Data()
	if err != nil {
		return 0, fmt.Errorf("DATA: %w", err)
	}
	if _, err := w.Write(msg); err != nil {
		return 0, fmt.Errorf("send the mail: %w", err)
	}
	if err := w.Close(); err != nil {
		return 0, fmt.Errorf("the mail server did not take the mail: %w", err)
	}
	// The mail is accepted; what QUIT answers changes nothing.
	_ = c.Quit()
	return accepted, nil
}

func helloName() string { return "localhost" }

func loopbackHost(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func hasWord(s, w string) bool {
	for _, f := range strings.Fields(s) {
		if strings.EqualFold(f, w) {
			return true
		}
	}
	return false
}

// loginAuth is AUTH LOGIN, for servers that offer no PLAIN. send has
// checked that the connection is encrypted or to a loopback address.
type loginAuth struct{ user, password string }

func (a *loginAuth) Start(*smtp.ServerInfo) (string, []byte, error) { return "LOGIN", nil, nil }

func (a *loginAuth) Next(fromServer []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	switch p := strings.ToLower(strings.TrimRight(string(fromServer), ": ")); p {
	case "username":
		return []byte(a.user), nil
	case "password":
		return []byte(a.password), nil
	}
	return nil, errors.New("the mail server asked for something other than a username and a password")
}
