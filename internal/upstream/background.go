package upstream

import "context"

type backgroundKey struct{}

// Background returns ctx marking the requests it carries as ones that no
// client waits for (an oci proxy looking for an image's SBOM). They must not
// cost a client its download: they are sent only while the circuit breaker is
// closed, never as the probe that closes it, and their outcome neither counts
// towards opening it nor, by a Retry-After, opens it.
func Background(ctx context.Context) context.Context {
	return context.WithValue(ctx, backgroundKey{}, true)
}

func background(ctx context.Context) bool {
	on, _ := ctx.Value(backgroundKey{}).(bool)
	return on
}

// acquire is breaker.acquire for the request ctx carries (see Background).
func (c *Client) acquire(ctx context.Context) (done func(failed bool), err error) {
	if !background(ctx) {
		return c.breaker.acquire()
	}
	if c.breaker.State() != BreakerClosed {
		return nil, ErrBreakerOpen
	}
	return func(bool) {}, nil
}
