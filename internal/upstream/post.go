package upstream

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
)

// postBodyKey is the request context key of the body Post sends, so that a
// request answered by a challenge is sent again with it.
type postBodyKey struct{}

// redirectKey is the request context key of the Kind whose URLs the
// request's redirects may go to, when that is not its own Kind.
type redirectKey struct{}

// Post sends body as JSON to ref below the upstream's base URL, with the
// upstream's credentials, and returns the body of its 200, at most limit
// bytes. It is for questions an upstream answers from a request body (npm's
// audit); nothing is cached. The redirect rule is a document's: the
// upstream's own origin.
//
// It answers ErrNotFound for an upstream that has no such endpoint (404,
// 405, 410 or 501), ErrTooLarge for a longer body, and otherwise fails as
// Document does. An open circuit breaker refuses it, but its own failures
// do not count towards opening it: an audit service that is down must not
// stop installs, which need only packuments and tarballs.
func (c *Client) Post(ctx context.Context, ref string, body []byte, limit int64) ([]byte, error) {
	rawURL, err := c.ResolveURL(ref)
	if err != nil {
		return nil, err
	}
	return c.post(ctx, KindQuery, rawURL, "application/json", body, limit)
}

// PostForm is Post for a question sent as an HTML form, to a URL the
// upstream names: on its own origin, or on a host of
// upstream.artifact_hosts, which gets no credentials. Redirects are held to
// the same. A URL elsewhere is ErrURLRefused.
func (c *Client) PostForm(ctx context.Context, abs string, form url.Values, limit int64) ([]byte, error) {
	if !c.ArtifactURLAllowed(abs) {
		return nil, fmt.Errorf("%w: %s is neither on the upstream's own host nor on an https host in upstream.artifact_hosts", ErrURLRefused, redact(abs))
	}
	return c.post(ctx, KindArtifact, abs, "application/x-www-form-urlencoded", []byte(form.Encode()), limit)
}

// post sends body to rawURL. rule is the kind whose URLs redirects may go to.
func (c *Client) post(ctx context.Context, rule Kind, rawURL, contentType string, body []byte, limit int64) ([]byte, error) {
	if c.cfg.Offline {
		return nil, c.offline("the answer to a query")
	}
	if err := c.auth.usable(); err != nil {
		return nil, err
	}
	if c.breaker.refuses() {
		return nil, fmt.Errorf("%w: %s: %w", ErrUnavailable, c.repo, ErrBreakerOpen)
	}
	ctx, cancel := context.WithTimeout(context.WithValue(ctx, postBodyKey{}, body), c.cfg.Timeout.Std())
	defer cancel()
	resp, err := c.attempt(context.WithValue(ctx, redirectKey{}, rule), http.MethodPost, KindQuery, rawURL,
		http.Header{"Content-Type": {contentType}, "Accept": {"application/json"}})
	if err != nil {
		return nil, err
	}
	defer closeBody(resp)
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusGone, http.StatusNotImplemented:
		return nil, fmt.Errorf("%w: %s", ErrNotFound, rawURL)
	default:
		return nil, &StatusError{URL: rawURL, Code: resp.StatusCode}
	}
	b, err := newBody(resp, limit, rawURL)
	if err != nil {
		return nil, err
	}
	out, err := io.ReadAll(b)
	switch {
	case errors.Is(err, ErrTooLarge):
		return nil, err
	case err != nil:
		return nil, fmt.Errorf("%w: %s: reading %s: %w", ErrUnavailable, c.repo, rawURL, err)
	}
	return out, nil
}
