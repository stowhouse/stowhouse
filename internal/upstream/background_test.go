package upstream

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"
)

// TestBackground: what no client waits for never opens the breaker, by its
// failures or a Retry-After, is not sent while it is open, and does not
// probe.
func TestBackground(t *testing.T) {
	f := newFixture(t, nil)
	f.handle(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "600")
		w.WriteHeader(http.StatusTooManyRequests)
	})
	fetch := func(ctx context.Context, key string) error {
		d, err := f.client.Document(ctx, DocumentRequest{Key: key, URL: key})
		if err == nil {
			_ = d.Body.Close()
		}
		return err
	}
	bg := Background(t.Context())
	for range 5 { // The threshold is 3.
		if err := fetch(bg, "doc"); !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrBreakerOpen) {
			t.Fatalf("err = %v", err)
		}
	}
	if s := f.client.BreakerState(); s != BreakerClosed {
		t.Fatalf("breaker %s after failures nobody waited for", s)
	}
	if err := fetch(t.Context(), "doc"); !errors.Is(err, ErrUnavailable) || f.client.BreakerState() != BreakerOpen {
		t.Fatalf("a client's failure: %v, breaker %s", err, f.client.BreakerState())
	}
	f.handle(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	f.clock.Advance(time.Hour)
	before := f.hits.Load()
	if err := fetch(bg, "doc"); !errors.Is(err, ErrBreakerOpen) || f.hits.Load() != before {
		t.Errorf("err = %v, %d requests", err, f.hits.Load()-before)
	}
	if err := fetch(t.Context(), "doc"); err != nil || f.client.BreakerState() != BreakerClosed {
		t.Errorf("the client's probe: %v, breaker %s", err, f.client.BreakerState())
	}
	if err := fetch(bg, "other"); err != nil {
		t.Errorf("once closed: %v", err)
	}
}
