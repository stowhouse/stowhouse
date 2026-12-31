package auth

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

// fakeClock is a settable clock safe for concurrent use.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *fakeClock { return &fakeClock{t: time.Date(2026, 11, 22, 0, 0, 0, 0, time.UTC)} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func TestLimiterBurstAndRefill(t *testing.T) {
	clk := newClock()
	l := newLimiter(3, time.Second, 10, clk.Now)
	const ip = "192.0.2.1"
	if blocked, _ := l.Blocked(ip); blocked {
		t.Fatal("unknown client blocked")
	}
	for i := range 3 {
		exhausted := l.Fail(ip)
		if exhausted != (i == 2) {
			t.Fatalf("failure %d: exhausted = %t", i+1, exhausted)
		}
	}
	blocked, wait := l.Blocked(ip)
	if !blocked || wait <= 0 || wait > time.Second {
		t.Fatalf("after burst: blocked %t wait %v", blocked, wait)
	}
	if blocked, _ := l.Blocked("192.0.2.2"); blocked {
		t.Error("another client blocked")
	}
	clk.Advance(time.Second)
	if blocked, _ := l.Blocked(ip); blocked {
		t.Fatal("still blocked after one refill interval")
	}
	if !l.Fail(ip) {
		t.Error("one refilled attempt used: want exhausted again")
	}
	clk.Advance(time.Hour)
	for range 2 {
		if l.Fail(ip) {
			t.Fatal("refill is not capped at the burst")
		}
	}
}

func TestLimiterKeys(t *testing.T) {
	clk := newClock()
	l := newLimiter(1, time.Hour, 100, clk.Now)
	l.Fail("2001:db8:1:2::1")
	for _, tt := range []struct {
		ip      string
		blocked bool
	}{
		{"2001:db8:1:2::1", true},
		{"2001:db8:1:2:ffff::9", true}, // same /64
		{"2001:db8:1:3::1", false},
		{"::ffff:192.0.2.7", false},
	} {
		if got, _ := l.Blocked(tt.ip); got != tt.blocked {
			t.Errorf("Blocked(%s) = %t, want %t", tt.ip, got, tt.blocked)
		}
	}
	l.Fail("::ffff:192.0.2.7")
	if got, _ := l.Blocked("192.0.2.7"); !got {
		t.Error("IPv4-mapped and plain IPv4 are different clients")
	}
	l.Fail("not-an-ip")
	if got, _ := l.Blocked("also-not-an-ip"); !got {
		t.Error("unparseable addresses do not share a bucket")
	}
}

func TestLimiterBounded(t *testing.T) {
	clk := newClock()
	const maxClients = 50
	l := newLimiter(5, time.Second, maxClients, clk.Now)
	for i := range 10 * maxClients {
		l.Fail(fmt.Sprintf("10.0.%d.%d", i/256, i%256))
		if n := l.size(); n > maxClients {
			t.Fatalf("after %d clients the limiter holds %d buckets, max %d", i+1, n, maxClients)
		}
	}
	// A client exhausted just now survives a sweep of refilled ones.
	for range 5 {
		l.Fail("192.0.2.99")
	}
	clk.Advance(10 * time.Second) // every other bucket refills
	for range 5 {
		l.Fail("192.0.2.99")
	}
	l.Fail("192.0.2.100") // map is full: sweep drops the refilled buckets
	if blocked, _ := l.Blocked("192.0.2.99"); !blocked {
		t.Error("an exhausted client was evicted while refilled buckets could be swept")
	}
	if n := l.size(); n > maxClients {
		t.Fatalf("size %d > %d", n, maxClients)
	}
}

func TestLimiterConcurrent(t *testing.T) {
	l := newLimiter(DefaultFailureBurst, DefaultFailureRefill, 64, time.Now)
	var wg sync.WaitGroup
	for w := range 8 {
		wg.Go(func() {
			for i := range 1000 {
				ip := fmt.Sprintf("10.%d.%d.%d", w, i/256, i%256)
				l.Fail(ip)
				l.Blocked(ip)
			}
		})
	}
	wg.Wait()
	if n := l.size(); n > 64 {
		t.Fatalf("size %d > 64", n)
	}
}

// TestClientLimiter spends attempts whatever their outcome: a burst, then
// one per refill, per client, with refused attempts not charged.
func TestClientLimiter(t *testing.T) {
	clk := newClock()
	l := NewClientLimiter(2, 3*time.Second, 10, clk.Now)
	for i := range 2 {
		if ok, _ := l.Take("192.0.2.1"); !ok {
			t.Fatalf("attempt %d refused within the burst", i+1)
		}
	}
	ok, retry := l.Take("192.0.2.1")
	if ok || retry != "3" {
		t.Fatalf("attempt past the burst = %t, Retry-After %q; want refused, 3", ok, retry)
	}
	if ok, _ := l.Take("192.0.2.2"); !ok {
		t.Error("another client was refused")
	}
	clk.Advance(2 * time.Second)
	if ok, retry := l.Take("192.0.2.1"); ok || retry != "1" {
		t.Errorf("after 2s = %t, Retry-After %q; want refused, 1 (refusals are not charged)", ok, retry)
	}
	clk.Advance(time.Second)
	if ok, _ := l.Take("192.0.2.1"); !ok {
		t.Error("refused after a full refill interval")
	}
	if ok, _ := l.Take("192.0.2.1"); ok {
		t.Error("a refilled attempt was spent twice")
	}
}

// size returns the number of tracked keys.
func (l *tokenBuckets[K]) size() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}
