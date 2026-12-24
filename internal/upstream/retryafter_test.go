package upstream

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"
)

func TestRetryAfter(t *testing.T) {
	for _, tc := range []struct {
		value string
		want  time.Duration
		ok    bool
	}{
		{"", 0, false},
		{"120", 120 * time.Second, true},
		{" 7 ", 7 * time.Second, true},
		{"0", 0, false},
		{"-5", 0, false},
		{"86400", maxRetryAfter, true},
		{"999999999999999999999", 0, false}, // overflows: not a number, not a date
		{t0.Add(90 * time.Second).Format(http.TimeFormat), 90 * time.Second, true},
		{t0.Add(48 * time.Hour).Format(http.TimeFormat), maxRetryAfter, true},
		{t0.Add(-time.Minute).Format(http.TimeFormat), 0, false},
		{"soon", 0, false},
	} {
		h := http.Header{}
		if tc.value != "" {
			h.Set("Retry-After", tc.value)
		}
		got, ok := retryAfter(h, t0)
		if ok != tc.ok || (ok && got.Sub(t0) != tc.want) {
			t.Errorf("retryAfter(%q) = %v, %v; want +%v, %v", tc.value, got.Sub(t0), ok, tc.want, tc.ok)
		}
	}
}

func TestBreakerTrip(t *testing.T) {
	clk := &clock{t: t0}
	var changes []transition
	b := newBreaker(5, 10*time.Second, clk.Now, func(from, to BreakerState) {
		changes = append(changes, transition{from, to})
	})
	b.trip(clk.Now().Add(time.Minute))
	if b.State() != BreakerOpen || len(changes) != 1 {
		t.Fatalf("after trip: %s, %v", b.State(), changes)
	}
	// An earlier until does not shorten the window; open_for has passed
	// but the Retry-After has not.
	b.trip(clk.Now().Add(time.Second))
	clk.Advance(30 * time.Second)
	if _, err := b.acquire(); !errors.Is(err, ErrBreakerOpen) {
		t.Fatalf("acquire inside Retry-After: %v", err)
	}
	clk.Advance(31 * time.Second)
	done, err := b.acquire()
	if err != nil || b.State() != BreakerHalfOpen {
		t.Fatalf("probe after Retry-After: %v %s", err, b.State())
	}
	done(false)
	if b.State() != BreakerClosed {
		t.Fatalf("after probe: %s", b.State())
	}
	// A Retry-After shorter than open_for leaves open_for in force.
	b.trip(clk.Now().Add(time.Second))
	clk.Advance(5 * time.Second)
	if _, err := b.acquire(); !errors.Is(err, ErrBreakerOpen) {
		t.Fatalf("acquire inside open_for: %v", err)
	}
}

func TestRateLimitOpensBreaker(t *testing.T) {
	for _, code := range []int{http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		f := newFixture(t, nil)
		f.handle(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Retry-After", "120")
			w.WriteHeader(code)
		})
		_, err := f.client.Document(context.Background(), DocumentRequest{Key: "k", URL: "/doc"})
		var se *StatusError
		if !errors.As(err, &se) || se.Code != code || !errors.Is(err, ErrUnavailable) {
			t.Fatalf("%d: err = %v", code, err)
		}
		if f.client.BreakerState() != BreakerOpen {
			t.Fatalf("%d: breaker %s after one Retry-After, want open", code, f.client.BreakerState())
		}
		f.handle(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
		f.clock.Advance(119 * time.Second)
		if _, err := f.client.Document(context.Background(), DocumentRequest{Key: "k", URL: "/doc"}); !errors.Is(err, ErrBreakerOpen) {
			t.Fatalf("%d: inside Retry-After: %v", code, err)
		}
		f.clock.Advance(2 * time.Second)
		doc, err := f.client.Document(context.Background(), DocumentRequest{Key: "k", URL: "/doc"})
		if err != nil {
			t.Fatalf("%d: after Retry-After: %v", code, err)
		}
		_ = doc.Body.Close()
	}

	// A 429 without Retry-After counts as one failure, as before.
	f := newFixture(t, nil)
	f.handle(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTooManyRequests) })
	_, _ = f.client.Document(context.Background(), DocumentRequest{Key: "k", URL: "/doc"})
	if f.client.BreakerState() != BreakerClosed {
		t.Errorf("breaker %s after one 429 without Retry-After", f.client.BreakerState())
	}
}

// FuzzRetryAfter checks that an upstream's Retry-After never holds the
// breaker open for more than maxRetryAfter, nor in the past.
func FuzzRetryAfter(f *testing.F) {
	for _, s := range []string{"120", "0", "-1", "Fri, 27 Nov 2026 12:00:00 GMT", "99999999999", " 5", "x"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, v string) {
		until, ok := retryAfter(http.Header{"Retry-After": {v}}, t0)
		if ok && (!until.After(t0) || until.Sub(t0) > maxRetryAfter) {
			t.Fatalf("retryAfter(%q) = +%v", v, until.Sub(t0))
		}
	})
}
