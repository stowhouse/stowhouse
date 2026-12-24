package live

import (
	"context"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stowhouse/stowhouse/internal/inquiry"
)

const patience = 10 * time.Second

func TestLive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var l Value[int]
		calls := 0
		slow := func(v int, d time.Duration) func(context.Context, *int) (*int, error) {
			return func(ctx context.Context, _ *int) (*int, error) {
				calls++
				select {
				case <-time.After(d):
					return &v, nil
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
		}
		yes := func(*int) bool { return true }
		want := func(v *int, err error, n int, after time.Duration, start time.Time) {
			t.Helper()
			if err != nil || *v != n || time.Since(start) != after {
				t.Fatalf("got %v, %v after %s, want %d after %s", v, err, time.Since(start), n, after)
			}
		}
		// The first load is waited for, and one that nobody waits for any
		// more goes on for the next.
		start := time.Now()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if _, err := l.Get(ctx, patience, yes, slow(1, time.Minute)); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
		v, err := l.Get(t.Context(), patience, yes, slow(9, 0))
		want(v, err, 1, time.Minute, start)
		if calls != 1 {
			t.Fatalf("%d loads, want 1", calls)
		}
		// A slow load answers with the last value, a refused one waits.
		start = time.Now()
		v, err = l.Get(t.Context(), patience, yes, slow(2, time.Minute))
		want(v, err, 1, patience, start)
		v, err = l.Get(t.Context(), patience, func(*int) bool { return false }, nil)
		want(v, err, 2, time.Minute, start)
		// So does one that is too old.
		time.Sleep(MaxBehind)
		start = time.Now()
		v, err = l.Get(t.Context(), patience, yes, slow(3, time.Minute))
		want(v, err, 3, time.Minute, start)
		// A failure keeps the last value for the next slow load, and a
		// panic is a failure.
		if _, err := l.Get(t.Context(), patience, yes, func(context.Context, *int) (*int, error) { panic("oops") }); err == nil || !strings.Contains(err.Error(), "oops") {
			t.Fatal(err)
		}
		start = time.Now()
		v, err = l.Get(t.Context(), patience, yes, slow(4, time.Minute))
		want(v, err, 3, patience, start)
		time.Sleep(time.Hour)
	})
}

func TestRecent(t *testing.T) {
	c := Recent[int]{Max: 2}
	for _, k := range []string{"a", "b"} {
		c.Keep(k, c.Get(k))
	}
	a := c.Get("a")
	c.Keep("a", a)
	c.Get("missing")
	c.Drop("missing")
	c.Drop("a") // it is kept
	c.Keep("c", c.Get("c"))
	if c.Get("a") != a || len(c.kept) != 2 || len(c.m) != 2 || c.kept[0] != "a" {
		t.Errorf("kept %v of %v", c.kept, c.m)
	}
}

// TestLiveInquire: a load of an inquiry is not the one clients wait for.
func TestLiveInquire(t *testing.T) {
	var l Value[int]
	entered, release := make(chan struct{}), make(chan struct{})
	refused := make(chan error)
	go func() {
		_, err := l.Inquire(t.Context(), func(context.Context, *int) (*int, error) {
			close(entered)
			<-release
			return nil, inquiry.ErrNotAsked
		})
		refused <- err
	}()
	<-entered
	is := func(n int) func(context.Context, *int) (*int, error) {
		return func(context.Context, *int) (*int, error) { return &n, nil }
	}
	if v, err := l.Get(t.Context(), patience, nil, is(1)); err != nil || *v != 1 {
		t.Fatalf("a client was answered %v, %v", v, err)
	}
	close(release)
	if err := <-refused; !errors.Is(err, inquiry.ErrNotAsked) {
		t.Fatal(err)
	}
	// What an inquiry loads is kept, without being called current.
	at := l.at
	if v, err := l.Inquire(t.Context(), is(2)); err != nil || *v != 2 || *l.cur != 2 || !l.at.Equal(at) {
		t.Fatalf("= %v, %v; kept %d of %s, want 2 of %s", v, err, *l.cur, l.at, at)
	}
	// Unless a client's load has replaced what it began from.
	if _, err := l.Inquire(t.Context(), func(context.Context, *int) (*int, error) {
		if _, err := l.Get(t.Context(), patience, nil, is(4)); err != nil {
			t.Error(err)
		}
		n := 3
		return &n, nil
	}); err != nil || *l.cur != 4 {
		t.Fatalf("kept %d, %v; want the client's 4", *l.cur, err)
	}
}
