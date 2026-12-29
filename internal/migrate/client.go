package migrate

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	// maxJSONBytes bounds one JSON answer of the source: a page of a
	// listing, a repository's settings, a packument.
	maxJSONBytes = 64 << 20
	// maxRedirects bounds the redirects one request follows.
	maxRedirects = 5
	// defaultAttempts is how often a request is sent before the source
	// counts as unavailable.
	defaultAttempts = 6
	// maxBackoff bounds one wait between attempts, a Retry-After's too.
	maxBackoff = 2 * time.Minute
	// idleTimeout is how long an answer may send nothing.
	idleTimeout = 2 * time.Minute
)

// ErrSource wraps an error that says the source server cannot be read any
// further: it does not answer, or refuses the credentials. A run stops on
// one; what it wrote stays, and the next run finds it.
var ErrSource = errors.New("migrate: the source server cannot be read")

// ErrRedirect wraps the refusal of a redirect to a host the operator did
// not allow.
var ErrRedirect = errors.New("migrate: refused redirect")

// StatusError is an answer of the source with a status that is not a
// success and does not say the source is unavailable.
type StatusError struct {
	Status int
	// Path is the request's path.
	Path string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("the source answered %d for %q", e.Status, e.Path)
}

func hasStatus(err error, codes ...int) bool {
	var se *StatusError
	return errors.As(err, &se) && slices.Contains(codes, se.Status)
}

// Credentials authenticate to the source: a username and password (or user
// token), or a bearer token. The zero value is anonymous.
type Credentials struct {
	Username, Password string
	Token              string
}

func (c Credentials) header() string {
	switch {
	case c.Token != "":
		return "Bearer " + c.Token
	case c.Username != "" || c.Password != "":
		r := &http.Request{Header: http.Header{}}
		r.SetBasicAuth(c.Username, c.Password)
		return r.Header.Get("Authorization")
	}
	return ""
}

// ClientOptions configure a Client.
type ClientOptions struct {
	// URL is the source's base URL, with the context path it is served
	// under ("https://repo.example.com/artifactory").
	URL string
	// Credentials are sent to the origin of URL and to no other, whatever
	// a redirect says.
	Credentials Credentials
	// AllowHTTP lets credentials be sent to a URL that is plain http and
	// not on this machine.
	AllowHTTP bool
	// RedirectHosts are the hosts ("host" or "host:port"), besides the
	// source's own origin, a download may be redirected to: the object
	// store of a source that hands out signed URLs. They are asked
	// without credentials.
	RedirectHosts []string
	// Transport is the base transport; nil is a clone of
	// http.DefaultTransport.
	Transport http.RoundTripper
	// Attempts replaces defaultAttempts when positive.
	Attempts int
	// Sleep waits between attempts; nil waits on the clock.
	Sleep func(context.Context, time.Duration) error
	// Version is stated in the User-Agent.
	Version string
}

// Client reads the source server. It is safe for concurrent use.
type Client struct {
	base     *url.URL
	hc       *http.Client
	attempts int
	sleep    func(context.Context, time.Duration) error
	agent    string
}

// NewClient returns a client of the source at o.URL.
func NewClient(o ClientOptions) (*Client, error) {
	u, err := url.Parse(o.URL)
	switch {
	case err != nil:
		// url.Parse quotes its input, which may hold a password.
		return nil, errors.New("migrate: the source URL is not a URL")
	case u.User != nil:
		return nil, errors.New("migrate: the source URL holds credentials: name the variables or the file that hold them instead")
	case u.Scheme != "http" && u.Scheme != "https" || u.Hostname() == "":
		return nil, errors.New("migrate: the source URL must be an absolute http or https URL")
	case u.RawQuery != "" || u.Fragment != "":
		return nil, errors.New("migrate: the source URL has a query or a fragment")
	}
	u.Path, u.RawPath = strings.TrimRight(u.Path, "/"), ""
	auth := o.Credentials.header()
	if strings.ContainsAny(auth, "\r\n\x00") {
		return nil, errors.New("migrate: the source credentials hold a line break or NUL")
	}
	if auth != "" && u.Scheme == "http" && !loopback(u.Hostname()) && !o.AllowHTTP {
		return nil, errors.New("migrate: the source URL is plain http: credentials would cross the network readable; use https, or allow it explicitly")
	}
	rt := o.Transport
	if rt == nil {
		t := http.DefaultTransport.(*http.Transport).Clone()
		t.ResponseHeaderTimeout = 5 * time.Minute
		t.MaxIdleConnsPerHost = 32
		rt = t
	}
	c := &Client{base: u, attempts: o.Attempts, sleep: o.Sleep, agent: strings.TrimSpace("stowhouse-migrate " + o.Version)}
	if c.attempts <= 0 {
		c.attempts = defaultAttempts
	}
	if c.sleep == nil {
		c.sleep = sleep
	}
	for _, h := range o.RedirectHosts {
		if h == "" || strings.ContainsAny(h, "/@ ") {
			return nil, fmt.Errorf("migrate: %q is not a host to allow redirects to", h)
		}
	}
	c.hc = &http.Client{
		Transport:     &originAuth{base: rt, origin: origin(u), auth: auth},
		CheckRedirect: checkRedirect(u, o.RedirectHosts),
	}
	return c, nil
}

func loopback(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || ip != nil && ip.IsLoopback()
}

// origin is u's scheme, host and port, the port spelled out.
func origin(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	return u.Scheme + "://" + net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

// originAuth adds the credentials to requests for one origin. They are
// added here, below the redirect logic of net/http, so that no request to
// another host ever holds them: net/http itself would send a header set on
// the first request to a subdomain of its host as well.
type originAuth struct {
	base   http.RoundTripper
	origin string
	auth   string
}

func (t *originAuth) RoundTrip(r *http.Request) (*http.Response, error) {
	if t.auth == "" || origin(r.URL) != t.origin {
		return t.base.RoundTrip(r)
	}
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", t.auth)
	return t.base.RoundTrip(r)
}

func checkRedirect(base *url.URL, allowed []string) func(*http.Request, []*http.Request) error {
	return func(r *http.Request, via []*http.Request) error {
		// Where the source sent us, named without its query, which may
		// be a signature.
		to := origin(r.URL)
		switch {
		case len(via) >= maxRedirects:
			return fmt.Errorf("%w: more than %d redirects", ErrRedirect, maxRedirects)
		case to == origin(base):
			return nil
		case r.URL.Scheme != "https" && base.Scheme == "https":
			return fmt.Errorf("%w: from https to %s", ErrRedirect, to)
		case !slices.ContainsFunc(allowed, func(h string) bool {
			return strings.EqualFold(h, r.URL.Hostname()) || strings.EqualFold(h, r.URL.Host)
		}):
			return fmt.Errorf("%w: the source redirects to %s; allow that host if the source stores its files there, or name it as the source if that is where the server is", ErrRedirect, to)
		}
		// The referrer would name the source's paths to another host.
		r.Header.Del("Referer")
		return nil
	}
}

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

// escapePath escapes p, a path as the source states it, segment by segment.
// It refuses one that would name something else once a server or proxy has
// cleaned it.
func escapePath(p string) (string, error) {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		if s == "" || s == "." || s == ".." || strings.ContainsAny(s, "\\\x00") {
			return "", fmt.Errorf("%.200q is not a usable path", p)
		}
		segs[i] = url.PathEscape(s)
	}
	return strings.Join(segs, "/"), nil
}

// request is one request below the base URL.
type request struct {
	method string
	// path is escaped and has no leading slash.
	path   string
	query  url.Values
	header http.Header
	body   []byte
}

// open sends r, again while the source is unavailable, and returns its
// successful answer. The caller closes the body.
func (c *Client) open(ctx context.Context, r request) (*http.Response, error) {
	var last error
	for attempt := range c.attempts {
		if attempt > 0 {
			if err := c.sleep(ctx, backoff(attempt, last)); err != nil {
				return nil, err
			}
		}
		resp, err := c.send(ctx, r)
		if err == nil {
			return resp, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if _, ok := errors.AsType[*retryError](err); !ok {
			return nil, err
		}
		last = err
	}
	return nil, fmt.Errorf("%w: %d attempts: %w", ErrSource, c.attempts, last)
}

// retryError is a failure worth another attempt.
type retryError struct {
	err   error
	after time.Duration
}

func (e *retryError) Error() string { return e.err.Error() }
func (e *retryError) Unwrap() error { return e.err }

func (c *Client) send(ctx context.Context, r request) (*http.Response, error) {
	u := *c.base
	u.RawPath = strings.TrimRight(c.base.EscapedPath(), "/") + "/" + r.path
	p, err := url.PathUnescape(u.RawPath)
	if err != nil {
		return nil, fmt.Errorf("migrate: request path: %w", err)
	}
	u.Path, u.RawQuery = p, r.query.Encode()
	rctx, cancel := context.WithCancelCause(ctx)
	req, err := http.NewRequestWithContext(rctx, cmp.Or(r.method, http.MethodGet), u.String(), bytes.NewReader(r.body)) //nolint:gosec // The operator names the source; its paths are escaped below it.
	if err != nil {
		cancel(nil)
		return nil, fmt.Errorf("migrate: request: %w", err)
	}
	for k, v := range r.header {
		req.Header[k] = v
	}
	req.Header.Set("User-Agent", c.agent)
	resp, err := c.hc.Do(req) //nolint:gosec // As above; redirects are checked (checkRedirect).
	if err != nil {
		cancel(nil)
		if errors.Is(err, ErrRedirect) {
			return nil, redirectError(err)
		}
		// url.Error quotes the URL, a redirect target's signature
		// included: only what it wraps is kept.
		if ue, ok := errors.AsType[*url.Error](err); ok {
			err = ue.Err
		}
		return nil, &retryError{err: fmt.Errorf("%s: %w", r.path, err)}
	}
	resp.Body = newIdleBody(resp.Body, cancel)
	if resp.StatusCode/100 == 2 {
		return resp, nil
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	se := &StatusError{Status: resp.StatusCode, Path: r.path}
	switch resp.StatusCode {
	case http.StatusUnauthorized:
		return nil, fmt.Errorf("%w: %w (check the credentials)", ErrSource, se)
	case http.StatusRequestTimeout, http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return nil, &retryError{err: se, after: retryAfter(resp.Header.Get("Retry-After"))}
	}
	return nil, se
}

func redirectError(err error) error {
	if ue, ok := errors.AsType[*url.Error](err); ok {
		return ue.Err
	}
	return err
}

func retryAfter(v string) time.Duration {
	if n, err := strconv.Atoi(v); err == nil && n > 0 {
		return min(time.Duration(min(n, 3600))*time.Second, maxBackoff)
	}
	if t, err := http.ParseTime(v); err == nil {
		return max(0, min(time.Until(t), maxBackoff))
	}
	return 0
}

// backoff is the wait before an attempt: exponential from half a second
// with jitter, and no less than the source asked for.
func backoff(attempt int, last error) time.Duration {
	d := min(500*time.Millisecond<<min(attempt-1, 10), maxBackoff)
	d = d/2 + rand.N(d/2+1) //nolint:gosec // Jitter needs no unpredictability.
	if re, ok := errors.AsType[*retryError](last); ok {
		d = max(d, re.after)
	}
	return d
}

// getBytes returns a successful answer of at most limit bytes and its
// header.
func (c *Client) getBytes(ctx context.Context, r request, limit int64) ([]byte, http.Header, error) {
	var last error
	for attempt := range c.attempts {
		if attempt > 0 {
			if err := c.sleep(ctx, backoff(attempt, last)); err != nil {
				return nil, nil, err
			}
		}
		resp, err := c.open(ctx, r)
		if err != nil {
			return nil, nil, err
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		_ = resp.Body.Close()
		switch {
		case ctx.Err() != nil:
			return nil, nil, ctx.Err()
		case err != nil:
			last = fmt.Errorf("%s: %w", r.path, err)
		case int64(len(b)) > limit:
			return nil, nil, fmt.Errorf("migrate: the source's answer for %q is larger than %d bytes", r.path, limit)
		default:
			return b, resp.Header, nil
		}
	}
	return nil, nil, fmt.Errorf("%w: %w", ErrSource, last)
}

// getJSON decodes a JSON answer into v.
func (c *Client) getJSON(ctx context.Context, r request, v any) error {
	if r.header == nil {
		r.header = http.Header{"Accept": {"application/json"}}
	}
	b, _, err := c.getBytes(ctx, r, maxJSONBytes)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("migrate: the source's answer for %q is not the JSON expected: %w", r.path, err)
	}
	return nil
}

// errIdle is the cause of an answer abandoned for making no progress.
var errIdle = errors.New("the source stopped sending")

// idleBody cancels its request once no Read has returned for idleTimeout,
// and when it is closed.
type idleBody struct {
	rc     io.ReadCloser
	timer  *time.Timer
	cancel context.CancelCauseFunc
}

func newIdleBody(rc io.ReadCloser, cancel context.CancelCauseFunc) *idleBody {
	return &idleBody{rc: rc, cancel: cancel, timer: time.AfterFunc(idleTimeout, func() { cancel(errIdle) })}
}

func (b *idleBody) Read(p []byte) (int, error) {
	n, err := b.rc.Read(p)
	b.timer.Reset(idleTimeout)
	return n, err
}

func (b *idleBody) Close() error {
	b.timer.Stop()
	err := b.rc.Close()
	b.cancel(nil)
	return err
}
