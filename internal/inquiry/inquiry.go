// Package inquiry marks a request made to learn what a repository would
// answer, not to be served by it (ADR 0091): the policy evaluation API
// runs a repository's own handler in process with a HEAD request for the
// file an install would download, under a context that carries an Inquiry.
// It then reads from the Inquiry what the handler's policy engine
// concluded and what it could not find out.
//
// The components a request passes through ask From for the Inquiry, and
// under one they keep three rules:
//
//   - Nothing is recorded: no decision, first sight, held name, audit
//     event, use, metric of what clients do, or cache entry other than the
//     metadata an Inquiry with Options.Fetch fetches.
//   - The upstream is asked for metadata only with Options.Fetch, and never
//     for the content of the version being judged. A fact that is left out
//     for that reason is reported with Missed.
//   - The answer is otherwise computed by the code that serves a request.
//
// The package depends on no other, so that any of them can ask.
package inquiry

import (
	"context"
	"errors"
	"sync"
)

// ErrNotAsked is wrapped by the error of a read that would have needed the
// upstream, which the Inquiry does not ask.
var ErrNotAsked = errors.New("not in the cache, and an evaluation does not ask the upstream for it")

// NotAskedError is that error, naming what was not read.
type NotAskedError struct {
	What string
}

func (e *NotAskedError) Error() string { return ErrNotAsked.Error() + ": " + e.What }
func (e *NotAskedError) Unwrap() error { return ErrNotAsked }

// Options configure an Inquiry.
type Options struct {
	// Fetch lets the upstream be asked for metadata that is not cached or
	// is past its TTL, as a client's request would have it asked.
	Fetch bool
	// Listing makes the engine allow every version and file of a listing
	// without judging it, so that the listing names the files whose
	// downloads are then judged one by one.
	Listing bool
}

// Kind is what an Event says.
type Kind int

// Event kinds.
const (
	// Judged is an artifact-stage evaluation by Repo's engine, with its
	// result as Value (a policy.Result).
	Judged Kind = iota + 1
	// Missed is a fact Repo's handler needed outside an evaluation and did
	// not get, named by What.
	Missed
	// Reached says Repo's handler, having allowed the version, went on to
	// its content: a download is served from here, content permitting.
	Reached
)

// Event is one thing that happened, in the order it did.
type Event struct {
	Repo  string
	Kind  Kind
	What  string
	Value any
}

// Inquiry collects what happens under its context. It is safe for
// concurrent use, and its methods may be called on nil.
type Inquiry struct {
	opts Options

	mu     sync.Mutex
	events []Event
	// judging is what each repository's engine is evaluating at the
	// moment, and missed what those evaluations could not find out.
	judging map[string]string
	missed  []string
	allowed map[string]bool
	stale   bool
	once    map[any]*once
}

// once is one value of Inquiry.Once.
type once struct {
	do  sync.Once
	val any
	err error
}

type key struct{}

// With returns ctx carrying a new Inquiry, and the Inquiry.
func With(ctx context.Context, o Options) (context.Context, *Inquiry) {
	q := &Inquiry{opts: o, judging: map[string]string{}, allowed: map[string]bool{}}
	return context.WithValue(ctx, key{}, q), q
}

// From returns ctx's Inquiry, or nil for a request that is to be served.
func From(ctx context.Context) *Inquiry {
	q, _ := ctx.Value(key{}).(*Inquiry)
	return q
}

// Active reports whether ctx carries an Inquiry.
func Active(ctx context.Context) bool { return From(ctx) != nil }

// Fetch is Options.Fetch.
func (q *Inquiry) Fetch() bool { return q != nil && q.opts.Fetch }

// Listing is Options.Listing.
func (q *Inquiry) Listing() bool { return q != nil && q.opts.Listing }

// Judge says that repo's engine starts evaluating the version coords;
// done ends it.
func (q *Inquiry) Judge(repo, coords string) (done func()) {
	if q == nil {
		return func() {}
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	q.judging[repo], q.allowed[repo] = coords, false
	return func() {
		q.mu.Lock()
		defer q.mu.Unlock()
		delete(q.judging, repo)
	}
}

// Judging returns the version repo's engine is evaluating, or "".
func (q *Inquiry) Judging(repo string) string {
	if q == nil {
		return ""
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.judging[repo]
}

// Conclude records the result of an artifact-stage evaluation by repo's
// engine. allowed is whether the content may follow.
func (q *Inquiry) Conclude(repo string, allowed bool, result any) {
	if q == nil {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	q.allowed[repo] = allowed
	q.events = append(q.events, Event{Repo: repo, Kind: Judged, Value: result})
}

// Allowed reports whether repo's last evaluation allowed the version, so
// that whatever its handler reads next is for the content.
func (q *Inquiry) Allowed(repo string) bool {
	if q == nil {
		return false
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.allowed[repo]
}

// Reach records that repo's handler went on to the content.
func (q *Inquiry) Reach(repo string) {
	if q == nil {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	q.reach(repo)
}

func (q *Inquiry) reach(repo string) {
	if n := len(q.events); n > 0 && q.events[n-1].Kind == Reached && q.events[n-1].Repo == repo {
		return
	}
	q.events = append(q.events, Event{Repo: repo, Kind: Reached})
}

// Miss records that repo did not find out what. During an evaluation it is
// what a rule lacked (Since); after an allowing one it was only needed for
// the content, which is then Reached.
func (q *Inquiry) Miss(repo, what string) {
	if q == nil {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	switch {
	case q.judging[repo] != "":
		q.missed = append(q.missed, what)
	case q.allowed[repo]:
		q.reach(repo)
	default:
		q.events = append(q.events, Event{Repo: repo, Kind: Missed, What: what})
	}
}

// Again reports what an evaluation missed before as missed once more, for
// a rule that reads the same facts after the one that asked for them.
func (q *Inquiry) Again(missed []string) {
	if q == nil || len(missed) == 0 {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	q.missed = append(q.missed, missed...)
}

// Mark and Since bracket a part of an evaluation: Since returns what was
// missed after Mark returned mark.
func (q *Inquiry) Mark() int {
	if q == nil {
		return 0
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.missed)
}

// Since returns what evaluations missed after mark (see Mark).
func (q *Inquiry) Since(mark int) []string {
	if q == nil {
		return nil
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if mark >= len(q.missed) {
		return nil
	}
	return append([]string(nil), q.missed[mark:]...)
}

// SetStale records that metadata past its TTL was used, which a client's
// request would have had revalidated first.
func (q *Inquiry) SetStale() {
	if q == nil {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	q.stale = true
}

// Stale reports whether metadata past its TTL was used.
func (q *Inquiry) Stale() bool {
	if q == nil {
		return false
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.stale
}

// Once returns what load returned when Once was first called with key,
// which must be comparable. It is where a component keeps what it would
// otherwise put in a cache it shares with clients' requests, so that an
// Inquiry that judges a thousand versions still reads once: the value, an
// error too, lives as long as the Inquiry. A nil Inquiry has nowhere to
// keep it, and returns what load returns each time.
func (q *Inquiry) Once(key any, load func() (any, error)) (any, error) {
	if q == nil {
		return load()
	}
	q.mu.Lock()
	o := q.once[key]
	if o == nil {
		o = &once{}
		if q.once == nil {
			q.once = map[any]*once{}
		}
		q.once[key] = o
	}
	q.mu.Unlock()
	o.do.Do(func() { o.val, o.err = load() })
	return o.val, o.err
}

// Events returns what happened so far, in order.
func (q *Inquiry) Events() []Event {
	if q == nil {
		return nil
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return append([]Event(nil), q.events...)
}
