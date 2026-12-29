package credcache

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var start = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

// source is a credential source whose clock and answers the test sets.
// Each fetch returns the next number.
type source struct {
	mu      sync.Mutex
	now     time.Time
	fetches int
	// ttl is how long a credential lives; zero states no expiry.
	ttl  time.Duration
	fail error
}

func (s *source) clock() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.now
}

func (s *source) pass(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.now = s.now.Add(d)
}

func (s *source) set(ttl time.Duration, fail error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ttl, s.fail = ttl, fail
}

func (s *source) fetch(context.Context) (int, time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fetches++
	if s.fail != nil {
		return 0, time.Time{}, s.fail
	}
	if s.ttl == 0 {
		return s.fetches, time.Time{}, nil
	}
	return s.fetches, s.now.Add(s.ttl), nil
}

func (s *source) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.fetches
}

func newSource(ttl time.Duration) (*source, *Cache[int]) {
	s := &source{now: start, ttl: ttl}
	return s, New(Options[int]{Now: s.clock, Fetch: s.fetch})
}

// TestRefreshTimes: when a credential is fetched again depends on how long
// it says it lives.
func TestRefreshTimes(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		ttl  time.Duration
		// The credential is kept until keep after the fetch and replaced
		// by replace after it.
		keep, replace time.Duration
	}{
		{"RefreshWindow before the expiry", time.Hour, time.Hour - RefreshWindow - time.Second, time.Hour - RefreshWindow},
		{"twice the window left", 2 * RefreshWindow, RefreshWindow - time.Second, RefreshWindow},
		// What a metadata server answers shortly before the expiry.
		{"less than twice the window: halfway", 4 * time.Minute, 2*time.Minute - time.Second, 2 * time.Minute},
		{"no stated expiry: Recheck", 0, Recheck - time.Second, Recheck},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s, c := newSource(tc.ttl)
			if v, err := c.Get(t.Context()); v != 1 || err != nil {
				t.Fatalf("first Get = %d, %v", v, err)
			}
			s.pass(tc.keep)
			if v, err := c.Get(t.Context()); v != 1 || err != nil || s.count() != 1 {
				t.Errorf("after %s: Get = %d, %v after %d fetches; want the first credential kept", tc.keep, v, err, s.count())
			}
			s.pass(tc.replace - tc.keep)
			if v, err := c.Get(t.Context()); v != 2 || err != nil {
				t.Errorf("after %s: Get = %d, %v; want a new credential", tc.replace, v, err)
			}
		})
	}
}

func TestNoStatedExpiry(t *testing.T) {
	t.Parallel()
	s, c := newSource(0)
	if v, expires, err := c.GetWithExpiry(t.Context()); v != 1 || !expires.IsZero() || err != nil {
		t.Fatalf("GetWithExpiry = %d, %s, %v; want a zero expiry", v, expires, err)
	}
	// It is used for as long as the source is down, however long.
	s.set(0, errors.New("down"))
	s.pass(100 * Recheck)
	if v, err := c.Get(t.Context()); v != 1 || err != nil {
		t.Errorf("with the source down: Get = %d, %v; want the credential that does not expire", v, err)
	}
}

// TestExpirySlack: a credential stops being used ExpirySlack before it
// expires, and one that arrives so late is not used at all.
func TestExpirySlack(t *testing.T) {
	t.Parallel()
	down := errors.New("down")
	s, c := newSource(time.Hour)
	if _, err := c.Get(t.Context()); err != nil {
		t.Fatal(err)
	}
	s.set(time.Hour, down)
	s.pass(time.Hour - ExpirySlack - time.Second)
	if v, err := c.Get(t.Context()); v != 1 || err != nil {
		t.Errorf("a second before the slack: Get = %d, %v; want the old credential", v, err)
	}
	s.pass(RetryDelay)
	if v, err := c.Get(t.Context()); !errors.Is(err, down) || v != 0 {
		t.Errorf("inside the slack: Get = %d, %v; want the source's error and no credential", v, err)
	}

	for _, ttl := range []time.Duration{ExpirySlack, time.Second, -time.Minute} {
		s, c := newSource(ttl)
		v, expires, err := c.GetWithExpiry(t.Context())
		if err == nil || v != 0 || !expires.IsZero() {
			t.Errorf("a credential with %s left: GetWithExpiry = %d, %s, %v; want an error", ttl, v, expires, err)
			continue
		}
		if want := start.Add(ttl).Format(time.RFC3339); !strings.Contains(err.Error(), want) {
			t.Errorf("error %q, want it to say the expiry %s", err, want)
		}
		// It counts as a failure: not asked again at once.
		if _, err := c.Get(t.Context()); err == nil || s.count() != 1 {
			t.Errorf("a second Get: %v after %d fetches, want the same error and no new fetch", err, s.count())
		}
	}
	if s, c := newSource(ExpirySlack + time.Second); true {
		if v, err := c.Get(t.Context()); v != 1 || err != nil || s.count() != 1 {
			t.Errorf("a credential with a second more than the slack: Get = %d, %v", v, err)
		}
	}
}

// TestRetryDelay: a source that fails is not asked once per request.
func TestRetryDelay(t *testing.T) {
	t.Parallel()
	down := errors.New("down")
	t.Run("without a credential", func(t *testing.T) {
		t.Parallel()
		s, c := newSource(time.Hour)
		s.set(time.Hour, down)
		for range 5 {
			if v, err := c.Get(t.Context()); !errors.Is(err, down) || v != 0 {
				t.Fatalf("Get = %d, %v", v, err)
			}
			s.pass(time.Second)
		}
		if s.count() != 1 {
			t.Errorf("%d fetches within RetryDelay, want 1", s.count())
		}
		// Once it is over the source is asked again, and its answer used.
		s.set(time.Hour, nil)
		if v, err := c.Get(t.Context()); v != 2 || err != nil {
			t.Errorf("after RetryDelay: Get = %d, %v; want the credential of the second fetch", v, err)
		}
	})
	t.Run("with one that is still valid", func(t *testing.T) {
		t.Parallel()
		s := &source{now: start, ttl: time.Hour}
		var survived []error
		c := New(Options[int]{Now: s.clock, Fetch: s.fetch, OnError: func(err error) { survived = append(survived, err) }})
		if _, err := c.Get(t.Context()); err != nil {
			t.Fatal(err)
		}
		s.set(time.Hour, down)
		s.pass(time.Hour - RefreshWindow)
		for range 4 {
			if v, err := c.Get(t.Context()); v != 1 || err != nil {
				t.Fatalf("Get = %d, %v; want the old credential", v, err)
			}
			s.pass(time.Second)
		}
		if s.count() != 2 || len(survived) != 1 || !errors.Is(survived[0], down) {
			t.Errorf("%d fetches and OnError told %v; want one failed refresh, told once", s.count(), survived)
		}
		s.pass(RetryDelay)
		if v, err := c.Get(t.Context()); v != 1 || err != nil || s.count() != 3 || len(survived) != 2 {
			t.Errorf("after RetryDelay: Get = %d, %v, %d fetches, OnError %d times; want another try", v, err, s.count(), len(survived))
		}
		s.set(time.Hour, nil)
		s.pass(RetryDelay)
		if v, err := c.Get(t.Context()); v != 4 || err != nil || len(survived) != 2 {
			t.Errorf("with the source back: Get = %d, %v, OnError %d times", v, err, len(survived))
		}
	})
	t.Run("a failure that is not survived is not OnError's", func(t *testing.T) {
		t.Parallel()
		s := &source{now: start, fail: down}
		told := 0
		c := New(Options[int]{Now: s.clock, Fetch: s.fetch, OnError: func(error) { told++ }})
		if _, err := c.Get(t.Context()); !errors.Is(err, down) || told != 0 {
			t.Errorf("Get: %v, OnError %d times; want the error returned and not reported as survived", err, told)
		}
	})
	t.Run("a dropped credential", func(t *testing.T) {
		t.Parallel()
		s, c := newSource(time.Hour)
		if _, err := c.Get(t.Context()); err != nil {
			t.Fatal(err)
		}
		s.set(time.Hour, down)
		s.pass(time.Hour - RefreshWindow)
		if v, err := c.Get(t.Context()); v != 1 || err != nil {
			t.Fatalf("Get = %d, %v", v, err)
		}
		c.Drop(func(int, time.Duration) bool { return true })
		// The fetch that failed a moment ago is not repeated for it.
		if v, err := c.Get(t.Context()); !errors.Is(err, down) || v != 0 || s.count() != 2 {
			t.Errorf("after Drop: Get = %d, %v after %d fetches; want the last error and no new fetch", v, err, s.count())
		}
	})
}

func TestDrop(t *testing.T) {
	t.Parallel()
	s, c := newSource(time.Hour)
	called := false
	c.Drop(func(int, time.Duration) bool { called = true; return true })
	if called {
		t.Error("Drop asked about a credential before there was one")
	}
	if _, err := c.Get(t.Context()); err != nil {
		t.Fatal(err)
	}
	s.pass(90 * time.Second)
	var held int
	var age time.Duration
	c.Drop(func(v int, a time.Duration) bool { held, age = v, a; return false })
	if held != 1 || age != 90*time.Second {
		t.Errorf("Drop told of %d fetched %s ago, want 1 and 1m30s", held, age)
	}
	if v, _ := c.Get(t.Context()); v != 1 || s.count() != 1 {
		t.Errorf("a credential that was not refused is gone: Get = %d after %d fetches", v, s.count())
	}
	c.Drop(func(int, time.Duration) bool { return true })
	if v, err := c.Get(t.Context()); v != 2 || err != nil {
		t.Errorf("after Drop: Get = %d, %v; want a new credential", v, err)
	}
}

func TestWrap(t *testing.T) {
	t.Parallel()
	down, wrapped := errors.New("down"), errors.New("credentials")
	wrap := func(err error) error { return errors.Join(wrapped, err) }
	s := &source{now: start, fail: down}
	c := New(Options[int]{Now: s.clock, Fetch: s.fetch, Wrap: wrap})
	if _, err := c.Get(t.Context()); !errors.Is(err, wrapped) || !errors.Is(err, down) {
		t.Errorf("a failed fetch: %v, want it wrapped", err)
	}
	// The error kept for RetryDelay is the wrapped one too.
	if _, err := c.Get(t.Context()); !errors.Is(err, wrapped) || !errors.Is(err, down) {
		t.Errorf("the failure repeated: %v, want it wrapped", err)
	}

	block := make(chan struct{})
	defer close(block)
	c = New(Options[int]{Wrap: wrap, Fetch: func(context.Context) (int, time.Time, error) {
		<-block
		return 1, time.Time{}, nil
	}})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := c.Get(ctx); !errors.Is(err, wrapped) || !errors.Is(err, context.Canceled) {
		t.Errorf("a caller that gave up: %v, want its context's error wrapped", err)
	}
}

// TestFetchOutlivesItsCaller: the fetch serves every request, so the one
// that started it giving up neither cancels it nor loses its result.
func TestFetchOutlivesItsCaller(t *testing.T) {
	t.Parallel()
	started, release := make(chan context.Context, 1), make(chan struct{})
	var fetches atomic.Int32
	c := New(Options[string]{Fetch: func(ctx context.Context) (string, time.Time, error) {
		fetches.Add(1)
		started <- ctx
		<-release
		return "credential", time.Time{}, ctx.Err()
	}})
	ctx, cancel := context.WithCancel(t.Context())
	got := make(chan error, 1)
	go func() {
		_, err := c.Get(ctx)
		got <- err
	}()
	fctx := <-started
	cancel()
	if err := <-got; !errors.Is(err, context.Canceled) {
		t.Fatalf("the caller that gave up: %v, want context.Canceled", err)
	}
	if fctx.Err() != nil {
		t.Errorf("the fetch was canceled with its caller: %v", fctx.Err())
	}
	if _, ok := fctx.Deadline(); !ok {
		t.Error("the fetch has no deadline, want FetchTimeout")
	}
	// A second caller waits for the fetch that runs and starts none.
	second := make(chan string, 1)
	go func() {
		v, _ := c.Get(t.Context())
		second <- v
	}()
	close(release)
	if v := <-second; v != "credential" {
		t.Errorf("the next caller got %q, want the result of the fetch", v)
	}
	if n := fetches.Load(); n != 1 {
		t.Errorf("%d fetches, want 1", n)
	}
}

// TestOneFetchForAll: callers that arrive together share one fetch.
func TestOneFetchForAll(t *testing.T) {
	t.Parallel()
	release := make(chan struct{})
	var fetches atomic.Int32
	c := New(Options[int]{Fetch: func(context.Context) (int, time.Time, error) {
		<-release
		return int(fetches.Add(1)), time.Time{}, nil
	}})
	const callers = 16
	var wg sync.WaitGroup
	results := make(chan int, callers)
	for range callers {
		wg.Go(func() {
			v, err := c.Get(t.Context())
			if err != nil {
				t.Errorf("Get: %v", err)
			}
			results <- v
		})
	}
	close(release)
	wg.Wait()
	close(results)
	for v := range results {
		if v != 1 {
			t.Errorf("a caller got %d, want the one credential", v)
		}
	}
	if n := fetches.Load(); n != 1 {
		t.Errorf("%d fetches for %d callers, want 1", n, callers)
	}
}

// TestRefreshDoesNotBlockUse: while a refresh runs, the credential that is
// still valid is served without waiting for it.
func TestRefreshDoesNotBlockUse(t *testing.T) {
	t.Parallel()
	s := &source{now: start, ttl: time.Hour}
	started, release := make(chan struct{}), make(chan struct{})
	var slow atomic.Bool
	c := New(Options[int]{Now: s.clock, Fetch: func(ctx context.Context) (int, time.Time, error) {
		if slow.Load() {
			close(started)
			<-release
		}
		return s.fetch(ctx)
	}})
	if _, err := c.Get(t.Context()); err != nil {
		t.Fatal(err)
	}
	s.pass(time.Hour - RefreshWindow)
	slow.Store(true)
	refreshed := make(chan int, 1)
	go func() {
		v, _ := c.Get(t.Context())
		refreshed <- v
	}()
	<-started
	// The refresh is stalled; this returns all the same.
	if v, err := c.Get(t.Context()); v != 1 || err != nil {
		t.Errorf("during the refresh: Get = %d, %v; want the old credential", v, err)
	}
	close(release)
	if v := <-refreshed; v != 2 {
		t.Errorf("the caller that refreshed got %d, want the new credential", v)
	}
}
