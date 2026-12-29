package auditlog

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/netguard"
)

const (
	// maxAnswer is how much of an answer's body is read, and thrown away.
	maxAnswer = 4 << 10
	// maxCAFile bounds a sink's ca_file.
	maxCAFile = 1 << 20
)

// errBlocked replaces netguard's error, whose text is about repositories.
var errBlocked = errors.New("the receiver's address is loopback, private or otherwise internal; " +
	"set allow_private_addresses on the sink if it is meant to be")

// httpSender posts events as JSON lines. A 2xx answer means that the
// receiver has them all.
type httpSender struct {
	c             config.AuditSink
	authorization string
	client        *http.Client
}

func newHTTPSender(c config.AuditSink, getenv func(string) string) (*httpSender, error) {
	h := &httpSender{c: c}
	if c.AuthorizationEnv != "" {
		h.authorization = strings.TrimSpace(getenv(c.AuthorizationEnv))
		if h.authorization == "" {
			return nil, fmt.Errorf("environment variable %s, its Authorization header, is unset or empty", c.AuthorizationEnv)
		}
		if strings.ContainsFunc(h.authorization, func(r rune) bool { return r < ' ' || r > '~' }) {
			return nil, fmt.Errorf("environment variable %s, its Authorization header, has a character that is not printable ASCII", c.AuthorizationEnv)
		}
	}
	tc, err := tlsConfig(c.CAFile)
	if err != nil {
		return nil, err
	}
	base, _ := http.DefaultTransport.(*http.Transport)
	var t *http.Transport
	if c.AllowPrivateAddresses && base != nil {
		t = base.Clone()
	} else {
		t = netguard.Transport(base)
	}
	if tc != nil {
		t.TLSClientConfig = tc
	}
	t.MaxResponseHeaderBytes = 64 << 10
	h.client = &http.Client{
		Transport: t,
		Timeout:   c.Timeout.Std(),
		// A redirect would choose where the audit log goes.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return h, nil
}

// tlsConfig returns the client configuration that trusts only the
// authorities in caFile, or nil for the default without one.
func tlsConfig(caFile string) (*tls.Config, error) {
	if caFile == "" {
		return nil, nil //nolint:nilnil // Nil is net/http's and tls.Client's default.
	}
	f, err := os.Open(caFile) //nolint:gosec // The operator names the file.
	if err != nil {
		return nil, fmt.Errorf("ca_file: %w", err)
	}
	defer f.Close()
	pem, err := io.ReadAll(io.LimitReader(f, maxCAFile))
	if err != nil {
		return nil, fmt.Errorf("ca_file: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("ca_file %s holds no PEM certificate", caFile)
	}
	return &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, nil
}

// send implements sender. Its errors do not repeat the URL, the credential
// or anything the receiver answered but the status.
func (h *httpSender) send(ctx context.Context, events []meta.AuditEvent) (int, error) {
	var body bytes.Buffer
	n := 0
	for _, e := range events {
		if n > 0 && body.Len() >= forwardBytes {
			break
		}
		appendJSON(&body, toForwarded(e))
		n++
	}
	ctx, cancel := context.WithTimeout(ctx, h.c.Timeout.Std())
	defer cancel()
	if !h.c.AllowPrivateAddresses {
		// The dialer checks every direct connection; this also covers one
		// through a proxy, as far as names resolve here.
		if err := netguard.CheckURL(ctx, nil, h.c.URL); errors.Is(err, netguard.ErrBlocked) {
			return n, errBlocked
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.c.URL, &body)
	if err != nil {
		return n, errors.New("the sink's URL is not valid")
	}
	req.Header.Set("Content-Type", "application/x-ndjson")
	req.Header.Set("User-Agent", "stowhouse-audit")
	if h.authorization != "" {
		req.Header.Set("Authorization", h.authorization)
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return n, sendError(err)
	}
	defer resp.Body.Close()
	_, _ = io.CopyN(io.Discard, resp.Body, maxAnswer)
	switch {
	case resp.StatusCode == http.StatusRequestEntityTooLarge:
		return n, errTooLarge
	case resp.StatusCode < 200 || resp.StatusCode > 299:
		return n, fmt.Errorf("the receiver answered with status %d", resp.StatusCode)
	}
	return n, nil
}

// sendError takes the URL out of a client error: url.Error repeats it.
func sendError(err error) error {
	if errors.Is(err, netguard.ErrBlocked) {
		return errBlocked
	}
	if ue, ok := errors.AsType[*url.Error](err); ok {
		if ue.Timeout() {
			return errors.New("the receiver did not answer in time")
		}
		return ue.Err
	}
	return err
}

// tightest returns the earlier of ctx's deadline and now plus d.
func tightest(ctx context.Context, d time.Duration) time.Time {
	t := time.Now().Add(d)
	if dl, ok := ctx.Deadline(); ok && dl.Before(t) {
		return dl
	}
	return t
}
