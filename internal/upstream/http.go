package upstream

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/stowhouse/stowhouse/internal/requestid"
	"github.com/stowhouse/stowhouse/internal/urlguard"
)

// drainLimit bounds how much of an unwanted response body is read so the
// connection can be reused.
const drainLimit = 64 << 10

// roundTrip sends one GET through the circuit breaker; see do.
func (c *Client) roundTrip(ctx context.Context, kind Kind, rawURL string, hdr http.Header) (*http.Response, func(failed bool), error) {
	return c.do(ctx, http.MethodGet, kind, rawURL, hdr)
}

// do sends one request, a GET or a HEAD, through the circuit breaker.
//
// Redirects are followed by the http.Client under checkRedirect; one it
// refuses fails with an error wrapping ErrURLRefused, which is not a
// breaker failure.
//
// Transport errors and 5xx/429 responses are failures: do records
// them with the breaker, closes the body and returns an error wrapping
// ErrUnavailable. A 429 or 503 with a Retry-After opens the breaker at
// once, until that time (at most maxRetryAfter ahead) or open_for,
// whichever is later. Any other response is returned with done, which the caller
// must call exactly once, after consuming the body, with whether reading it
// failed for an upstream reason, and must close the body.
//
// A 401 from the upstream's origin is answered once (see answer).
// Whatever the response to the retry is, it is the answer. A token request
// that fails because the realm is unavailable is a breaker failure like
// any other.
//
// A 501 to a HEAD is an upstream that does not implement the method, not
// one that is down: it is returned like any other response, so the caller
// can fall back to a GET.
func (c *Client) do(ctx context.Context, method string, kind Kind, rawURL string, hdr http.Header) (*http.Response, func(failed bool), error) {
	if err := c.auth.usable(); err != nil {
		return nil, nil, err
	}
	done, err := c.acquire(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %s: %w", ErrUnavailable, c.repo, err)
	}
	return c.exchange(ctx, done, method, kind, rawURL, hdr)
}

// exchange is do for a request the breaker has let through: done is what
// its acquire returned. exchange has called done when it returns an error.
func (c *Client) exchange(ctx context.Context, done func(failed bool), method string, kind Kind, rawURL string, hdr http.Header) (*http.Response, func(failed bool), error) {
	resp, err := c.attempt(ctx, method, kind, rawURL, hdr)
	if err != nil {
		// A refused URL is upstream misbehaving (or hostile), not upstream
		// being down: no breaker failure, no stale fallback.
		done(upstreamDown(err))
		return nil, nil, err
	}
	if err := c.outage(ctx, done, method, rawURL, resp); err != nil {
		return nil, nil, err
	}
	return resp, done, nil
}

// upstreamDown reports whether err, of a request, counts against the
// breaker. A named credential withdrawn while the request was under way makes
// the repository unavailable too, but says nothing about the upstream: once
// the credential is back, so is the repository (ADR 0088).
func upstreamDown(err error) bool {
	return errors.Is(err, ErrUnavailable) && !errors.Is(err, ErrCredential)
}

// attempt sends one request and answers a 401 to it, without the breaker.
func (c *Client) attempt(ctx context.Context, method string, kind Kind, rawURL string, hdr http.Header) (*http.Response, error) {
	resp, sent, err := c.send(ctx, method, kind, rawURL, hdr, sentAuth{})
	switch {
	case err != nil:
	case resp.StatusCode == http.StatusUnauthorized:
		resp, err = c.answer(ctx, method, kind, rawURL, hdr, resp, sent)
	case sent.key != "" && proves(method, resp.StatusCode):
		// A token sent unasked was accepted: it may have been one a HEAD
		// left unproven.
		c.auth.proved(sent.key, sent.token)
	}
	return resp, err
}

// outage reports whether resp says the upstream is unavailable. If so it
// closes the body, records the failure with done, opens the breaker until
// a Retry-After and returns the error for the caller.
func (c *Client) outage(ctx context.Context, done func(failed bool), method, rawURL string, resp *http.Response) error {
	if !unavailableStatus(resp.StatusCode) || (method == http.MethodHead && resp.StatusCode == http.StatusNotImplemented) {
		return nil
	}
	closeBody(resp)
	done(true)
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable {
		// A rate limit (Docker Hub's pull limit) or an announced outage
		// says when to come back: no request goes out before then.
		if until, ok := retryAfter(resp.Header, c.now()); ok && !background(ctx) {
			c.breaker.trip(until)
		}
	}
	return &StatusError{URL: rawURL, Code: resp.StatusCode}
}

// answer answers resp, a 401 to a request for rawURL that carried sent,
// and returns the response to answer the caller with.
//
// A bearer challenge is answered first, unless its realm is in its refusal
// window: with a token for its scope, cached or fetched, the request is
// sent again. When that does not succeed (the token request fails for a
// reason other than the realm being down, or the upstream refuses the
// token) and the 401 offers Basic, which the request did not carry, the
// request is sent once more with the Basic credentials. A 401 offering
// only Basic gets that second step alone.
func (c *Client) answer(ctx context.Context, method string, kind Kind, rawURL string, hdr http.Header, resp *http.Response, sent sentAuth) (*http.Response, error) {
	a := c.auth
	o, ok := a.challenge(rawURL, resp, sent)
	if !ok {
		return resp, nil
	}
	if !o.hasBearer {
		// With a bearer challenge the refusal may be of Basic itself.
		a.basicRefused(sent.password)
	}
	if method == http.MethodHead && sent.token != "" {
		// A HEAD is only ever a probe before a GET (see headThenGet). One
		// refused with a token the Client holds is left at that: whether
		// the token needs replacing is for the GET to find out, so an
		// upstream that refuses HEADs does not cost a token request each
		// time, nor make the GET depend on the realm being up.
		return resp, nil
	}
	u, _ := url.Parse(rawURL) // challenge has parsed it
	basic := a.canBasic(o, sent)
	if o.hasBearer && sent.token != "" && a.unproven(o.bearer, sent.token) {
		// The request carried, unasked, the token a HEAD fetched and left
		// unproven. Its refusal here is a fresh token refused, as if this
		// request had fetched it: the refusal window starts, and the realm
		// is not asked for another first.
		a.tokenRefused(o.bearer, u, sent.token, true)
	}
	if o.hasBearer && !a.refusing(o.bearer, u) {
		closeBody(resp)
		tok, fresh, err := a.token(ctx, o.bearer, sent.token)
		if err == nil && method != http.MethodHead && a.unproven(o.bearer, tok) {
			// Fetched for a HEAD that did not settle it, and not used
			// since: it is as fresh to this request as if it had fetched it.
			fresh = true
		}
		switch {
		case err != nil && (!basic || errors.Is(err, ErrUnavailable)):
			return nil, err
		case err == nil:
			r, _, err := c.send(ctx, method, kind, rawURL, hdr, sentAuth{scheme: "bearer", token: tok})
			// A HEAD is only ever a probe before a GET (see headThenGet):
			// an upstream that refuses HEADs whatever they carry, has no
			// HEAD, answers one from a middleware that never read the
			// token, or redirects it where the Client will not follow must
			// not cost the GET its token, nor put the realm in its refusal
			// window, nor pass for the token having worked. The GET
			// decides whether the token is good, and meets it as fresh.
			if err == nil && proves(method, r.StatusCode) {
				a.bearerWorked(u, o.bearer, tok)
				return r, nil
			}
			if method == http.MethodHead && fresh {
				a.headInconclusive(o.bearer, tok)
			}
			switch {
			case err != nil:
				return nil, err
			case r.StatusCode != http.StatusUnauthorized:
				// A HEAD the upstream does not implement.
				return r, nil
			case method != http.MethodHead:
				a.tokenRefused(o.bearer, u, tok, fresh)
			}
			if !basic {
				return r, nil
			}
			closeBody(r)
		}
	} else {
		if !basic {
			return resp, nil
		}
		closeBody(resp)
	}
	r, used, err := c.send(ctx, method, kind, rawURL, hdr, sentAuth{scheme: "basic"})
	if err == nil && r.StatusCode == http.StatusUnauthorized {
		a.basicRefused(used.password)
	}
	if err == nil && proves(method, r.StatusCode) {
		// The Basic retry may be a HEAD, and a 405, 501 or a status a
		// middleware produced says nothing about the credentials: recording
		// Basic as working would unlearn the bearer path and send Basic
		// unasked where a bearer challenge is waiting.
		a.basicWorked(u)
	}
	return r, err
}

// send sends one request and reports it to the Observer. auth, when its scheme
// is set, is the Authorization to send (the caller has checked it may go
// to rawURL); otherwise the authorizer adds what it has for the URL. send
// returns what the request carried. An error wraps ErrUnavailable (that of a
// credential that cannot be used, or fetched with a cloud identity, included),
// except
// for a refused redirect (ErrURLRefused) and a request that cannot be
// built.
func (c *Client) send(ctx context.Context, method string, kind Kind, rawURL string, hdr http.Header, auth sentAuth) (*http.Response, sentAuth, error) {
	var content io.Reader = http.NoBody
	if b, ok := ctx.Value(postBodyKey{}).([]byte); ok && method == http.MethodPost {
		content = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(context.WithValue(ctx, kindKey{}, kind), method, rawURL, content)
	if err != nil {
		return nil, sentAuth{}, fmt.Errorf("upstream: build request: %w", err)
	}
	for k, v := range hdr {
		req.Header[k] = append([]string(nil), v...)
	}
	req.Header.Set("User-Agent", c.userAgent)
	if tp := requestid.FromContext(ctx).Trace.Parent; tp != "" && c.cfg.ForwardTraceparent && urlguard.SameOrigin(rawURL, c.base) {
		// As the client sent it: stowhouse records no span that a parent
		// ID of its own could name (ADR 0117).
		req.Header.Set(requestid.TraceparentHeader, tp)
	}
	switch auth.scheme {
	case "bearer":
		req.Header.Set("Authorization", "Bearer "+auth.token)
	case "basic":
		auth.password, err = c.auth.basic(req)
	default:
		auth, err = c.auth.authorize(req)
	}
	if err != nil {
		return nil, sentAuth{}, err
	}
	if auth.header != "" {
		// For checkRedirect: net/http takes the header along to any host.
		req = req.WithContext(context.WithValue(req.Context(), secretHeaderKey{}, auth.header))
	}

	start := time.Now()
	resp, err := c.http.Do(req) //nolint:gosec // The URL is the configured upstream or one checked by resolveURL.
	ev := RequestEvent{Repo: c.repo, Kind: kind, Duration: time.Since(start)}
	c.logRequest(req, resp, ev)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) && ue.URL != req.URL.String() {
			// It names where a redirect led.
			if to, perr := url.Parse(ue.URL); perr == nil {
				ue.URL = withoutQuery(to)
			}
		}
		ev.Err = err
		c.obs.ObserveRequest(ev)
		if errors.Is(err, ErrURLRefused) {
			return nil, sentAuth{}, fmt.Errorf("upstream: %s: %w", c.repo, err)
		}
		return nil, sentAuth{}, fmt.Errorf("%w: %s: %w", ErrUnavailable, c.repo, err)
	}
	ev.Status = resp.StatusCode
	c.obs.ObserveRequest(ev)
	return resp, auth, nil
}

// logRequest logs a request sent, at debug level: the host and not the URL,
// whose path or query may hold a token, nor the error, which holds the URL.
// resp is nil for a request that failed, and its status is logged as 0.
func (c *Client) logRequest(req *http.Request, resp *http.Response, ev RequestEvent) {
	status := 0
	if resp != nil {
		status = resp.StatusCode
	}
	c.log.LogAttrs(req.Context(), slog.LevelDebug, "upstream request",
		slog.String("repo", c.repo), slog.String("kind", string(ev.Kind)), slog.String("method", req.Method),
		slog.String("host", req.URL.Host), slog.Int("status", status), slog.Int64("duration_ms", ev.Duration.Milliseconds()))
}

// closeBody drains a little of an unwanted body, so the connection can be
// reused, and closes it.
func closeBody(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, drainLimit))
	_ = resp.Body.Close()
}

// body reads an upstream response body, enforcing an operator size limit
// and remembering whether a read failed for an upstream reason (a reset
// connection, the timeout), as opposed to the limit or the consumer.
type body struct {
	r     io.Reader
	limit int64 // 0: no limit
	n     int64
	err   error // first non-EOF read error from upstream
}

// newBody wraps resp.Body. It fails early with ErrTooLarge when the declared
// Content-Length already exceeds limit.
func newBody(resp *http.Response, limit int64, url string) (*body, error) {
	if limit > 0 && resp.ContentLength > limit {
		return nil, fmt.Errorf("%w: %s declares %d bytes, limit %d", ErrTooLarge, url, resp.ContentLength, limit)
	}
	return &body{r: resp.Body, limit: limit}, nil
}

func (b *body) Read(p []byte) (int, error) {
	if b.limit > 0 {
		// Read at most one byte past the limit: enough to detect it.
		if room := b.limit - b.n + 1; int64(len(p)) > room {
			p = p[:room]
		}
	}
	n, err := b.r.Read(p)
	b.n += int64(n)
	if b.limit > 0 && b.n > b.limit {
		return n, fmt.Errorf("%w: more than %d bytes", ErrTooLarge, b.limit)
	}
	if err != nil && !errors.Is(err, io.EOF) && b.err == nil {
		b.err = err
	}
	return n, err
}

// upstreamFailed reports whether reading failed for an upstream reason.
func (b *body) upstreamFailed() bool { return b.err != nil }

// wrapReadError turns a failed store of an upstream body into the error the
// caller should see: an upstream read failure wraps ErrUnavailable, anything
// else (the size limit, a blob store error) is returned wrapped as is.
func (b *body) wrapReadError(repo, what string, err error) error {
	if b.upstreamFailed() {
		return fmt.Errorf("%w: %s: reading %s: %w", ErrUnavailable, repo, what, b.err)
	}
	return fmt.Errorf("upstream: %s: storing %s: %w", repo, what, err)
}
