// Package client talks to a running stowhouse over the HTTP surface every
// other client uses (ADR 0106): it is what `stowhouse artifact` and
// `stowhouse policy explain` are made of. It needs no server configuration
// and no database.
//
// The rules a request keeps:
//
//   - The token goes to the origin of the base URL and nowhere else. A GET or
//     HEAD follows a redirect within that origin; any other redirect is an
//     error that names where it leads.
//   - A token is not sent over plain http to another machine unless
//     Options.AllowHTTP says so.
//   - Only a request that may be repeated is, and only when the server is
//     busy (429, 502, 503, 504) or the connection fails.
//   - Every answer read into memory is bounded, and a transfer that stops
//     moving is given up.
package client

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
)

const (
	defaultAttempts = 5
	firstBackoff    = 500 * time.Millisecond
	// maxWait bounds one wait between attempts, a Retry-After's too.
	maxWait      = 30 * time.Second
	maxRedirects = 5
	// headerTimeout is how long the server may take from the end of a
	// request to the start of its answer: it stores an upload meanwhile, or
	// a proxy repository fetches the file.
	headerTimeout = 10 * time.Minute
	maxErrorBytes = 64 << 10
	maxErrorText  = 2000
	// expectBytes is from which size on an upload waits for the server to
	// ask for the body, so that a refusal costs no transfer.
	expectBytes = 256 << 10
)

// idleTimeout is how long a transfer may move nothing. Replaced by tests.
var idleTimeout = 2 * time.Minute

// Options configure a Client.
type Options struct {
	// URL is the server's base URL, with the path it is served under.
	URL string
	// Token is sent as a bearer token; "" asks anonymously.
	Token string
	// AllowHTTP lets the token be sent over plain http to a host that is not
	// this machine.
	AllowHTTP bool
	// Agent is the User-Agent.
	Agent string
	// Transport replaces the default one, for tests.
	Transport http.RoundTripper
	// Attempts replaces how often a request is sent, when positive.
	Attempts int
	// Sleep waits between attempts; nil waits on the clock.
	Sleep func(context.Context, time.Duration) error
}

// Client is a client of one server. It is safe for concurrent use.
type Client struct {
	base     *url.URL
	token    string
	agent    string
	attempts int
	sleep    func(context.Context, time.Duration) error
	http     *http.Client
}

// ParseURL checks a server's base URL. Its errors never repeat the URL,
// which may hold a password.
func ParseURL(s string) (*url.URL, error) {
	u, err := url.Parse(s)
	switch {
	case err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Hostname() == "":
		return nil, errors.New("the server's URL is not an http or https URL")
	case u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "":
		return nil, errors.New("the server's URL takes no user, query or fragment; the token is read from the environment or a file")
	}
	return u, nil
}

// New returns a Client.
func New(o Options) (*Client, error) {
	u, err := ParseURL(o.URL)
	if err != nil {
		return nil, err
	}
	if o.Token != "" && u.Scheme == "http" && !config.IsLoopbackHost(u.Hostname()) && !o.AllowHTTP {
		return nil, errors.New("the server's URL is plain http: the token would cross the network readable; use https, or allow it with -allow-plain-http")
	}
	if strings.ContainsAny(o.Token, "\r\n\x00") {
		return nil, errors.New("the token holds a line break or NUL")
	}
	rt := o.Transport
	if rt == nil {
		t := http.DefaultTransport.(*http.Transport).Clone()
		t.ResponseHeaderTimeout = headerTimeout
		t.MaxIdleConnsPerHost = MaxParallel
		// A file's bytes are what is wanted, not what they decompress to.
		t.DisableCompression = true
		rt = t
	}
	c := &Client{base: u, token: o.Token, agent: o.Agent, attempts: o.Attempts, sleep: o.Sleep}
	if c.attempts <= 0 {
		c.attempts = defaultAttempts
	}
	if c.sleep == nil {
		c.sleep = sleep
	}
	c.http = &http.Client{Transport: rt, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		// The first request's method: net/http turns some into GET.
		if m := via[0].Method; m != http.MethodGet && m != http.MethodHead {
			return http.ErrUseLastResponse
		}
		switch {
		case origin(r.URL) != origin(u):
			// Without its query, which may be a signature.
			return &redirectError{"the server redirects to " + origin(r.URL) + ", where the token is not sent; if that is the server, name it in the URL"}
		case len(via) >= maxRedirects:
			return &redirectError{"the server redirects in circles"}
		}
		return nil
	}}
	return c, nil
}

// origin is u's scheme, host and port, the port spelled out.
func origin(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	return u.Scheme + "://" + net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

type redirectError struct{ msg string }

func (e *redirectError) Error() string { return e.msg }

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// StatusError is an answer of the server that is not a success.
type StatusError struct {
	Status int
	// Code is the server's stable code of the error, or "".
	Code string
	// Message is what the server says, for people: why policy refuses.
	Message string
	// body is the whole answer (Call.FailureToo).
	body []byte
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("the server answered %d: %s", e.Status, e.Message)
}

// hasStatus reports whether err is an answer with the status.
func hasStatus(err error, status ...int) bool {
	var se *StatusError
	if !errors.As(err, &se) {
		return false
	}
	for _, s := range status {
		if se.Status == s {
			return true
		}
	}
	return false
}

// retryError is a failure that another attempt may not have. after is how
// long the server asks to wait.
type retryError struct {
	err   error
	after time.Duration
}

func (e *retryError) Error() string { return e.err.Error() }
func (e *retryError) Unwrap() error { return e.err }

// retry runs f until it succeeds, fails for good or has been tried often
// enough. It is for requests that may be repeated.
func (c *Client) retry(ctx context.Context, f func(attempt int) error) error {
	for attempt := 1; ; attempt++ {
		err := f(attempt)
		var re *retryError
		switch {
		case err == nil:
			return nil
		case ctx.Err() != nil:
			return ctx.Err()
		case !errors.As(err, &re):
			return err
		case attempt >= c.attempts:
			return fmt.Errorf("%w (tried %d times)", re.err, attempt)
		}
		d := firstBackoff << min(attempt-1, 10)
		d = d/2 + rand.N(d/2+1) //nolint:gosec // Jitter needs no unpredictability.
		if err := c.sleep(ctx, min(max(d, re.after), maxWait)); err != nil {
			return err
		}
	}
}

// request is one request below the base URL.
type request struct {
	method string
	path   string // Escaped, with a leading slash.
	query  url.Values
	header http.Header
	body   io.Reader
	size   int64 // Of body.
	// maxError bounds the answer kept of a failure, maxErrorBytes when 0.
	maxError int64
}

// send makes one request and returns its successful answer, whose body the
// caller closes, or a *StatusError. A failure worth another attempt is a
// *retryError.
func (c *Client) send(ctx context.Context, r request) (*http.Response, error) {
	u := *c.base
	u.RawPath = strings.TrimRight(c.base.EscapedPath(), "/") + r.path
	var err error
	if u.Path, err = url.PathUnescape(u.RawPath); err != nil {
		return nil, fmt.Errorf("the path %q cannot be asked for", r.path)
	}
	u.RawQuery = r.query.Encode()
	rctx, cancel := context.WithCancelCause(ctx)
	idle := &idler{cancel: cancel}
	var body io.Reader
	if r.body != nil && r.size > 0 {
		body = idle.reader(r.body)
	}
	req, err := http.NewRequestWithContext(rctx, r.method, u.String(), body)
	if err != nil {
		cancel(nil)
		return nil, errors.New("the request cannot be made")
	}
	for k, v := range r.header {
		req.Header[k] = v
	}
	if body != nil {
		req.ContentLength = r.size
		if r.size >= expectBytes {
			req.Header.Set("Expect", "100-continue")
		}
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	if c.agent != "" {
		req.Header.Set("User-Agent", c.agent)
	}
	resp, err := c.http.Do(req)
	idle.stop()
	if err != nil {
		cause := context.Cause(rctx)
		cancel(nil)
		return nil, failure(ctx, err, cause)
	}
	resp.Body = &idleBody{Reader: idle.reader(resp.Body), idle: idle, body: resp.Body, ctx: rctx}
	if resp.StatusCode/100 == 2 || resp.StatusCode == http.StatusNotModified {
		return resp, nil
	}
	defer resp.Body.Close()
	se := statusError(resp, cmp.Or(r.maxError, maxErrorBytes))
	switch resp.StatusCode {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return nil, &retryError{se, retryAfter(resp.Header.Get("Retry-After"))}
	}
	return nil, se
}

// failure says why a request had no answer, or the answer broke off.
func failure(ctx context.Context, err, cause error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(cause, errIdle) {
		return &retryError{err: errIdle}
	}
	if redirected, ok := errors.AsType[*redirectError](err); ok {
		return redirected
	}
	// url.Error repeats the URL.
	if ue, ok := errors.AsType[*url.Error](err); ok {
		err = ue.Err
	}
	var badCertificate *tls.CertificateVerificationError
	var final *finalError
	if errors.As(err, &badCertificate) || errors.As(err, &final) {
		return err
	}
	return &retryError{err: fmt.Errorf("no answer from the server: %w", err)}
}

func retryAfter(v string) time.Duration {
	if n, err := strconv.Atoi(v); err == nil && n > 0 {
		return time.Duration(min(n, 3600)) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		return max(0, time.Until(t))
	}
	return 0
}

// statusError reads why the server refused. The formats answer in the
// words their clients read: JSON with "error" or "errors", or text.
func statusError(resp *http.Response, limit int64) *StatusError {
	e := &StatusError{Status: resp.StatusCode, Code: resp.Header.Get("Stowhouse-Error-Code")}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, limit))
	e.body = b
	var one struct {
		Error any    `json:"error"`
		Code  string `json:"code"`
	}
	var many struct {
		Errors []struct {
			Message string `json:"message"`
			Detail  any    `json:"detail"`
		} `json:"errors"`
	}
	if json.Unmarshal(b, &one) == nil {
		e.Message, _ = one.Error.(string)
		if one.Code != "" {
			e.Code = one.Code
		}
	}
	if e.Message == "" && json.Unmarshal(b, &many) == nil && len(many.Errors) > 0 {
		e.Message = many.Errors[0].Message
		if d, ok := many.Errors[0].Detail.(string); ok && d != e.Message {
			e.Message = strings.TrimPrefix(e.Message+": "+d, ": ")
		}
	}
	if e.Message == "" && strings.HasPrefix(resp.Header.Get("Content-Type"), "text/plain") {
		e.Message = strings.TrimSpace(string(b))
	}
	if to, err := resp.Location(); err == nil && resp.StatusCode/100 == 3 {
		e.Message = "it redirects to " + origin(to) + ", which is not followed; if that is the server, name it in the URL"
	}
	if e.Message == "" {
		e.Message = strings.ToLower(http.StatusText(resp.StatusCode)) + ", with no reason a stowhouse gives; is the URL that of one?"
	}
	if len(e.Message) > maxErrorText {
		e.Message = strings.ToValidUTF8(e.Message[:maxErrorText], "") + "..."
	}
	return e
}

// Call is a request with a JSON answer.
type Call struct {
	Method string
	// Path is escaped, below the base URL, with a leading slash.
	Path  string
	Query url.Values
	// Body, when not nil, is sent as JSON.
	Body any
	// Repeat says that sending the request twice does what sending it once
	// does. A GET always may be.
	Repeat bool
	// Timeout bounds one attempt, when positive.
	Timeout time.Duration
	// MaxBytes bounds the answer.
	MaxBytes int64
	// FailureToo is for a call whose failure has more to say than an error:
	// its answer is decoded into out as well.
	FailureToo bool
}

// Do makes the call and decodes its answer into out, or stores it as it is
// when out is a *[]byte.
func (c *Client) Do(ctx context.Context, call Call, out any) error {
	var body []byte
	h := http.Header{"Accept": {"application/json"}}
	if call.Body != nil {
		var err error
		if body, err = json.Marshal(call.Body); err != nil {
			return err
		}
		h.Set("Content-Type", "application/json")
	}
	ask := func(ctx context.Context) error {
		req := request{method: call.Method, path: call.Path, query: call.Query, header: h, body: bytes.NewReader(body), size: int64(len(body))}
		if call.FailureToo {
			req.maxError = call.MaxBytes
		}
		resp, err := c.send(ctx, req)
		if err != nil {
			var se *StatusError
			if call.FailureToo && errors.As(err, &se) {
				_ = json.Unmarshal(se.body, out) // Whatever it is, err says enough.
			}
			return err
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(io.LimitReader(resp.Body, call.MaxBytes+1))
		switch {
		case err != nil:
			return brokeOff(err)
		case int64(len(b)) > call.MaxBytes:
			return fmt.Errorf("the server's answer is larger than %d bytes", call.MaxBytes)
		}
		if raw, ok := out.(*[]byte); ok {
			*raw = b
			return nil
		}
		if json.Unmarshal(b, out) != nil {
			return errNotJSON
		}
		return nil
	}
	once := func(int) error {
		if call.Timeout <= 0 {
			return ask(ctx)
		}
		bounded, cancel := context.WithTimeout(ctx, call.Timeout)
		defer cancel()
		err := ask(bounded)
		if err != nil && bounded.Err() != nil && ctx.Err() == nil {
			return &retryError{err: fmt.Errorf("no answer from the server within %s", call.Timeout)}
		}
		return err
	}
	if call.Repeat || call.Method == http.MethodGet {
		return c.retry(ctx, once)
	}
	err := once(1)
	var re *retryError
	switch {
	case ctx.Err() != nil && err != nil:
		return ctx.Err()
	case errors.As(err, &re):
		return re.err
	}
	return err
}

var errNotJSON = errors.New("the server's answer is not the JSON expected: is the URL that of a stowhouse?")

// errIdle is why a transfer that stopped moving was given up.
var errIdle = errors.New("the transfer made no progress and was given up")

// finalError is a failure in the middle of a transfer that another attempt
// would meet again, such as one of a local file.
type finalError struct{ err error }

func (e *finalError) Error() string { return e.err.Error() }
func (e *finalError) Unwrap() error { return e.err }

// brokeOff is an answer that ended early.
func brokeOff(err error) error {
	return &retryError{err: fmt.Errorf("the server's answer broke off: %w", err)}
}

// idler cancels a request when none of its readers has been read from for
// idleTimeout.
type idler struct {
	cancel context.CancelCauseFunc
	timer  *time.Timer
}

func (i *idler) reader(r io.Reader) io.Reader {
	if i.timer == nil {
		i.timer = time.AfterFunc(idleTimeout, func() { i.cancel(errIdle) })
	} else {
		i.timer.Reset(idleTimeout)
	}
	return readerFunc(func(p []byte) (int, error) {
		n, err := r.Read(p)
		if errors.Is(err, io.EOF) {
			// What is left is the server's: headerTimeout bounds it.
			i.timer.Stop()
		} else {
			i.timer.Reset(idleTimeout)
		}
		return n, err
	})
}

func (i *idler) stop() {
	if i.timer != nil {
		i.timer.Stop()
	}
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

// idleBody is an answer's body. Its errors say why it was given up.
type idleBody struct {
	io.Reader
	idle *idler
	body io.Closer
	ctx  context.Context // The request's, asked for its cause.
}

func (b *idleBody) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	if err != nil && !errors.Is(err, io.EOF) && errors.Is(context.Cause(b.ctx), errIdle) {
		err = errIdle
	}
	return n, err
}

func (b *idleBody) Close() error {
	b.idle.stop()
	err := b.body.Close()
	b.idle.cancel(nil)
	return err
}
