package blob

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net/http"
	"strconv"
	"time"
)

const (
	// backoffBase and backoffMax bound the delay before a retry:
	// exponential from the base, capped, with full jitter.
	backoffBase = 100 * time.Millisecond
	backoffMax  = 5 * time.Second
	// maxRetryAfter caps a Retry-After header: a longer wait would hold
	// a client request open for longer than retrying is worth.
	maxRetryAfter = 10 * time.Second
)

// transportError is a request that got no complete response: a
// connection refused, reset or timed out, or a body cut short. The request
// may or may not have reached the service; every request the stores send is
// idempotent, so sending it again is safe.
type transportError struct{ err error }

func (e *transportError) Error() string { return e.err.Error() }
func (e *transportError) Unwrap() error { return e.err }

// retrier sends the requests of a remote store again when they fail
// transiently (ADR 0028).
type retrier struct {
	maxRetries int
	// onRetry, when set, is called before each retry (RetryObserver).
	onRetry func()
	sleep   func(context.Context, time.Duration) error
}

// newRetrier applies the defaults of the MaxRetries option (0 means
// DefaultS3MaxRetries, negative never) and of the tests' sleep.
func newRetrier(maxRetries int, sleep func(context.Context, time.Duration) error) retrier {
	switch {
	case maxRetries == 0:
		maxRetries = DefaultS3MaxRetries
	case maxRetries < 0:
		maxRetries = 0
	}
	if sleep == nil {
		sleep = sleepContext
	}
	return retrier{maxRetries: maxRetries, sleep: sleep}
}

// SetRetryHook implements RetryObserver.
func (r *retrier) SetRetryHook(f func()) { r.onRetry = f }

// run runs attempt until it succeeds, fails with an error again rejects,
// or has been retried r.maxRetries times, waiting between attempts. again
// is asked about every failure, the last included, and also gives the wait
// the service asked for. It returns the last attempt's error.
//
// guard, when non-nil, runs before every attempt, the first included: if it
// fails, no attempt is made and its error is returned, with the last
// attempt's error, if any, in its message only.
func (r *retrier) run(ctx context.Context, guard func() error, attempt func() error, again func(error) (bool, time.Duration)) error {
	var last error
	for n := 0; ; n++ {
		if guard != nil {
			if gerr := guard(); gerr != nil {
				if last != nil {
					return fmt.Errorf("%w (after %v)", gerr, last) //nolint:errorlint // Context only: callers must not match the last attempt.
				}
				return gerr
			}
		}
		err := attempt()
		if err == nil {
			return nil
		}
		last = err
		retry, after := again(err)
		if n >= r.maxRetries || !retry {
			return err
		}
		if r.onRetry != nil {
			r.onRetry()
		}
		if r.sleep(ctx, retryBackoff(n, after)) != nil {
			return err
		}
	}
}

// retryBackoff is the wait before retry n (0 for the first): a random
// duration up to backoffBase doubled n times, capped at backoffMax, or
// retryAfter, what the response asked for, if that is longer (capped at
// maxRetryAfter).
func retryBackoff(n int, retryAfter time.Duration) time.Duration {
	ceiling := backoffMax
	if n < 16 {
		ceiling = min(backoffBase<<n, backoffMax)
	}
	d := rand.N(ceiling) + 1 //nolint:gosec // Jitter, not a secret.
	if retryAfter > d {
		d = min(retryAfter, maxRetryAfter)
	}
	return d
}

// parseRetryAfter reads a Retry-After header in seconds; anything else
// (absent, a date, negative) is zero.
func parseRetryAfter(h http.Header) time.Duration {
	n, err := strconv.Atoi(h.Get("Retry-After"))
	if err != nil || n <= 0 {
		return 0
	}
	return time.Duration(min(n, 3600)) * time.Second
}

// sleepContext waits for d or until ctx ends, whichever is first.
func sleepContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
