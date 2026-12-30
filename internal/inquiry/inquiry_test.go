package inquiry

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
)

// TestOnce: a value is loaded once for each key of an Inquiry, an error
// too, and by another Inquiry again.
func TestOnce(t *testing.T) {
	_, q := With(t.Context(), Options{})
	_, other := With(t.Context(), Options{})
	loads := 0
	fail := errors.New("down")
	load := func() (any, error) { loads++; return loads, fail }
	type key struct{ n int }
	for i, tt := range []struct {
		q    *Inquiry
		key  any
		want int
	}{{q, key{1}, 1}, {q, key{1}, 1}, {q, key{2}, 2}, {other, key{1}, 3}, {q, 1, 4}, {q, key{2}, 2}} {
		if v, err := tt.q.Once(tt.key, load); v != tt.want || !errors.Is(err, fail) {
			t.Errorf("%d: %v, %v; want %d", i, v, err, tt.want)
		}
	}
}

// TestOnceConcurrently: callers that ask for a key at the same time get the
// one value of the one load.
func TestOnceConcurrently(t *testing.T) {
	t.Parallel()
	_, q := With(t.Context(), Options{})
	var loads atomic.Int32
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			v, err := q.Once("key", func() (any, error) { return loads.Add(1), nil })
			if v != int32(1) || err != nil {
				t.Errorf("Once = %v, %v; want the first load's 1", v, err)
			}
		})
	}
	wg.Wait()
	if n := loads.Load(); n != 1 {
		t.Errorf("loaded %d times, want once", n)
	}
}

func TestContext(t *testing.T) {
	t.Parallel()
	if From(t.Context()) != nil || Active(t.Context()) {
		t.Error("a context without an Inquiry has one")
	}
	ctx, q := With(t.Context(), Options{Fetch: true})
	if From(ctx) != q || !Active(ctx) {
		t.Error("With's context does not carry its Inquiry")
	}
	// A context derived from it still does, and the parent still not.
	child, cancel := context.WithCancel(ctx)
	defer cancel()
	if From(child) != q || Active(t.Context()) {
		t.Error("the Inquiry does not follow its context")
	}
	for _, o := range []Options{{}, {Fetch: true}, {Listing: true}, {Fetch: true, Listing: true}} {
		if _, q := With(t.Context(), o); q.Fetch() != o.Fetch || q.Listing() != o.Listing {
			t.Errorf("%+v: Fetch %t, Listing %t", o, q.Fetch(), q.Listing())
		}
	}
}

// TestNil: a request that is to be served has no Inquiry, and what asks
// one for something is answered as if nothing was allowed or known.
func TestNil(t *testing.T) {
	t.Parallel()
	var q *Inquiry
	if q.Fetch() || q.Listing() || q.Stale() || q.Allowed("r") || q.Judging("r") != "" || q.Mark() != 0 || q.Since(0) != nil || q.Events() != nil {
		t.Error("a nil Inquiry says something")
	}
	q.Judge("r", "npm:a@1")()
	q.Conclude("r", true, nil)
	q.Reach("r")
	q.Miss("r", "x")
	q.Again([]string{"x"})
	q.SetStale()
	if q.Allowed("r") || q.Stale() || q.Events() != nil {
		t.Error("a nil Inquiry remembers something")
	}

	// Once has nowhere to keep a value, so every call loads, and the
	// value and the error are load's own.
	calls := 0
	for i := 1; i <= 2; i++ {
		v, err := q.Once("k", func() (any, error) { calls++; return calls, nil })
		if v != i || err != nil || calls != i {
			t.Errorf("call %d of Once on nil = %v, %v after %d loads; want %d, nil after %d", i, v, err, calls, i, i)
		}
	}
	boom := errors.New("boom")
	if v, err := q.Once("k", func() (any, error) { calls++; return "partial", boom }); v != "partial" || !errors.Is(err, boom) || calls != 3 {
		t.Errorf("failing Once on nil = %v, %v after %d loads; want partial, boom after 3", v, err, calls)
	}
}

func TestNotAskedError(t *testing.T) {
	t.Parallel()
	var err error = &NotAskedError{What: "the packument of left-pad"}
	if !errors.Is(err, ErrNotAsked) {
		t.Errorf("%v does not wrap ErrNotAsked", err)
	}
	if got, want := err.Error(), ErrNotAsked.Error()+": the packument of left-pad"; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
	var as *NotAskedError
	if wrapped := fmt.Errorf("npm: %w", err); !errors.As(wrapped, &as) || as.What != "the packument of left-pad" {
		t.Errorf("errors.As through a wrap: %+v", as)
	}
}

// TestJudging: an evaluation is known by its repository from Judge until
// its done, and starting one withdraws what the last one allowed.
func TestJudging(t *testing.T) {
	t.Parallel()
	_, q := With(t.Context(), Options{})
	if got := q.Judging("npm"); got != "" {
		t.Fatalf("Judging before Judge = %q", got)
	}
	done := q.Judge("npm", "npm:a@1")
	doneOther := q.Judge("group", "npm:a@1")
	if q.Judging("npm") != "npm:a@1" || q.Judging("group") != "npm:a@1" || q.Judging("pypi") != "" {
		t.Errorf("Judging = %q, %q, %q", q.Judging("npm"), q.Judging("group"), q.Judging("pypi"))
	}
	done()
	if q.Judging("npm") != "" || q.Judging("group") != "npm:a@1" {
		t.Errorf("after npm's done: Judging = %q, %q", q.Judging("npm"), q.Judging("group"))
	}
	doneOther()

	q.Conclude("npm", true, "allowed")
	if !q.Allowed("npm") || q.Allowed("group") {
		t.Errorf("Allowed = %t, %t; want only npm's", q.Allowed("npm"), q.Allowed("group"))
	}
	// The next version is not allowed because the last one was.
	defer q.Judge("npm", "npm:a@2")()
	if q.Allowed("npm") {
		t.Error("a new evaluation starts allowed")
	}
	q.Conclude("npm", false, "denied")
	if q.Allowed("npm") {
		t.Error("a denying evaluation allows")
	}
}

// TestEvents follows a request through two repositories: what Miss means
// depends on where the repository's handler is.
func TestEvents(t *testing.T) {
	t.Parallel()
	_, q := With(t.Context(), Options{})

	// Before any evaluation, a fact that is missing is an event.
	q.Miss("npm", "the packument")

	// During one it is the evaluation's, and no event.
	done := q.Judge("npm", "npm:a@1")
	mark := q.Mark()
	q.Miss("npm", "the publish time")
	// Another repository is not evaluating: its miss is an event.
	q.Miss("group", "the member list")
	if got := q.Since(mark); !slices.Equal(got, []string{"the publish time"}) {
		t.Errorf("Since(mark) = %q, want what the evaluation missed", got)
	}
	q.Conclude("npm", true, "result 1")
	done()

	// After an allowing one, what is missing was only for the content:
	// reached, once, however much of it is read.
	q.Miss("npm", "the tarball")
	q.Miss("npm", "the tarball's digest")
	q.Reach("npm")

	// A denying one: a later miss is an event again.
	done = q.Judge("npm", "npm:a@2")
	q.Conclude("npm", false, "result 2")
	done()
	q.Miss("npm", "the signature")

	// Reached after something else happened is said again.
	q.Conclude("group", true, "result 3")
	q.Reach("group")
	q.Reach("group")
	q.Reach("npm")
	q.Reach("group")

	want := []Event{
		{Repo: "npm", Kind: Missed, What: "the packument"},
		{Repo: "group", Kind: Missed, What: "the member list"},
		{Repo: "npm", Kind: Judged, Value: "result 1"},
		{Repo: "npm", Kind: Reached},
		{Repo: "npm", Kind: Judged, Value: "result 2"},
		{Repo: "npm", Kind: Missed, What: "the signature"},
		{Repo: "group", Kind: Judged, Value: "result 3"},
		{Repo: "group", Kind: Reached},
		{Repo: "npm", Kind: Reached},
		{Repo: "group", Kind: Reached},
	}
	got := q.Events()
	if !slices.Equal(got, want) {
		t.Errorf("Events:\n got %+v\nwant %+v", got, want)
	}
	// The caller's copy is its own.
	got[0].What = "changed"
	if q.Events()[0].What != "the packument" {
		t.Error("Events returned the Inquiry's own slice")
	}
}

func TestMarkSinceAgain(t *testing.T) {
	t.Parallel()
	_, q := With(t.Context(), Options{})
	defer q.Judge("npm", "npm:a@1")()
	start := q.Mark()
	if got := q.Since(start); got != nil {
		t.Errorf("Since with nothing missed = %q", got)
	}
	q.Miss("npm", "a")
	first := q.Since(start)
	mid := q.Mark()
	q.Miss("npm", "b")
	// A rule that reads what an earlier one asked for misses it too.
	q.Again(first)
	q.Again(nil)
	for _, tc := range []struct {
		mark int
		want []string
	}{{start, []string{"a", "b", "a"}}, {mid, []string{"b", "a"}}, {q.Mark(), nil}, {q.Mark() + 5, nil}} {
		if got := q.Since(tc.mark); !slices.Equal(got, tc.want) {
			t.Errorf("Since(%d) = %q, want %q", tc.mark, got, tc.want)
		}
	}
	// What Since returned stays as it was.
	got := q.Since(start)
	got[0] = "changed"
	q.Miss("npm", "c")
	if again := q.Since(start); !slices.Equal(again, []string{"a", "b", "a", "c"}) || !slices.Equal(first, []string{"a"}) {
		t.Errorf("Since = %q and the first %q, want them apart", again, first)
	}
}

func TestStale(t *testing.T) {
	t.Parallel()
	_, q := With(t.Context(), Options{})
	_, other := With(t.Context(), Options{})
	if q.Stale() {
		t.Error("stale from the start")
	}
	q.SetStale()
	q.SetStale()
	if !q.Stale() || other.Stale() {
		t.Errorf("Stale = %t, another Inquiry's %t", q.Stale(), other.Stale())
	}
}

// TestConcurrentUse: an Inquiry is one request's, whose group members may
// be asked at the same time; -race checks the claim.
func TestConcurrentUse(t *testing.T) {
	t.Parallel()
	_, q := With(t.Context(), Options{})
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			repo := fmt.Sprintf("member-%d", i)
			for range 50 {
				done := q.Judge(repo, "npm:a@1")
				mark := q.Mark()
				q.Miss(repo, "x")
				_ = q.Since(mark)
				_ = q.Judging(repo)
				q.Conclude(repo, true, nil)
				done()
				q.Reach(repo)
				q.SetStale()
				_, _, _ = q.Allowed(repo), q.Stale(), q.Events()
			}
		})
	}
	wg.Wait()
	judged := map[string]int{}
	for _, e := range q.Events() {
		if e.Kind == Judged {
			judged[e.Repo]++
		}
	}
	if len(judged) != 8 {
		t.Errorf("events of %d repositories, want 8", len(judged))
	}
	for repo, n := range judged {
		if n != 50 {
			t.Errorf("%s: %d evaluations recorded, want 50", repo, n)
		}
	}
}
