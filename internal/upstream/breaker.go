package upstream

import (
	"fmt"
	"sync"
	"time"
)

// BreakerState is a circuit breaker state.
type BreakerState int

// Breaker states.
const (
	// BreakerClosed sends every request and counts consecutive failures.
	BreakerClosed BreakerState = iota
	// BreakerOpen refuses every request until open_for has passed.
	BreakerOpen
	// BreakerHalfOpen lets one probe request through; its outcome closes or
	// reopens the breaker. Other requests are refused meanwhile.
	BreakerHalfOpen
)

func (s BreakerState) String() string {
	switch s {
	case BreakerClosed:
		return "closed"
	case BreakerOpen:
		return "open"
	case BreakerHalfOpen:
		return "half-open"
	default:
		return fmt.Sprintf("BreakerState(%d)", int(s))
	}
}

// breaker is a consecutive-failure circuit breaker.
//
// Invariants: failures < threshold while closed; probing only while
// half-open; openedAt is set whenever the state is open. until, when set,
// keeps an open breaker open past open_for (see trip).
type breaker struct {
	threshold int
	openFor   time.Duration
	now       func() time.Time
	onChange  func(from, to BreakerState)

	mu       sync.Mutex
	state    BreakerState
	failures int
	openedAt time.Time
	until    time.Time
	probing  bool
}

func newBreaker(threshold int, openFor time.Duration, now func() time.Time, onChange func(from, to BreakerState)) *breaker {
	return &breaker{threshold: threshold, openFor: openFor, now: now, onChange: onChange}
}

// State returns the current state. An open breaker whose open_for has passed
// still reports open until the next request turns it half-open.
func (b *breaker) State() BreakerState {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.state
}

// refuses reports whether the breaker is open and its time is not up: what
// acquire would refuse, for a request that must not be the probe (Post).
func (b *breaker) refuses() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.state == BreakerOpen && b.holds()
}

// holds reports whether an open breaker stays open now. b.mu is held.
func (b *breaker) holds() bool {
	now := b.now()
	return now.Sub(b.openedAt) < b.openFor || now.Before(b.until)
}

// acquire asks to send one request. On success it returns done, which the
// caller must call exactly once with whether the request failed in a way
// that counts against upstream (see ErrUnavailable). It fails with
// ErrBreakerOpen when the request must not be sent.
func (b *breaker) acquire() (done func(failed bool), err error) {
	var changes []transition
	defer func() { b.notify(changes) }()

	b.mu.Lock()
	defer b.mu.Unlock()
	switch b.state {
	case BreakerOpen:
		if b.holds() {
			return nil, ErrBreakerOpen
		}
		changes = append(changes, b.set(BreakerHalfOpen))
		fallthrough
	case BreakerHalfOpen:
		if b.probing {
			return nil, ErrBreakerOpen
		}
		b.probing = true
		return b.doneFunc(true), nil
	default:
		return b.doneFunc(false), nil
	}
}

type transition struct{ from, to BreakerState }

func (b *breaker) doneFunc(probe bool) func(bool) {
	var once sync.Once
	return func(failed bool) {
		once.Do(func() { b.record(probe, failed) })
	}
}

func (b *breaker) record(probe, failed bool) {
	var changes []transition
	defer func() { b.notify(changes) }()

	b.mu.Lock()
	defer b.mu.Unlock()
	if probe {
		b.probing = false
		if failed {
			b.openedAt = b.now()
			changes = append(changes, b.set(BreakerOpen))
		} else {
			b.failures = 0
			changes = append(changes, b.set(BreakerClosed))
		}
		return
	}
	// A request sent while closed may finish after the breaker has opened;
	// its outcome then says nothing new and is ignored.
	if b.state != BreakerClosed {
		return
	}
	if !failed {
		b.failures = 0
		return
	}
	b.failures++
	if b.failures >= b.threshold {
		b.failures = 0
		b.openedAt = b.now()
		changes = append(changes, b.set(BreakerOpen))
	}
}

// trip opens the breaker at once, whatever its failure count, and keeps it
// open until until if that is later than open_for from now: the upstream
// has said when to come back (Retry-After). A later trip with an earlier
// until does not shorten an earlier one's.
func (b *breaker) trip(until time.Time) {
	var changes []transition
	defer func() { b.notify(changes) }()

	b.mu.Lock()
	defer b.mu.Unlock()
	if b.state != BreakerOpen {
		b.openedAt = b.now()
		b.failures = 0
		changes = append(changes, b.set(BreakerOpen))
	}
	if until.After(b.until) {
		b.until = until
	}
}

// set changes the state; b.mu is held.
func (b *breaker) set(s BreakerState) transition {
	t := transition{from: b.state, to: s}
	b.state = s
	return t
}

// notify reports transitions outside the lock, so an observer cannot
// deadlock the breaker.
func (b *breaker) notify(changes []transition) {
	for _, t := range changes {
		if t.from != t.to && b.onChange != nil {
			b.onChange(t.from, t.to)
		}
	}
}
