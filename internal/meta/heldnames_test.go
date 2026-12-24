package meta

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"
)

// HeldNameConformance exposes the held name tests the way
// FederationConformance does, for the in-memory store server tests use as
// replicas' shared database.
var HeldNameConformance = map[string]func(t *testing.T, s Store){
	"HeldNames":          testHeldNames,
	"HeldNameValidation": testHeldNameValidation,
	"HeldNameConcurrent": testHeldNameConcurrent,
}

// TestPostgresHeldNames runs the held name conformance suite against
// Postgres.
func TestPostgresHeldNames(t *testing.T) {
	testDSN(t)
	for name, fn := range HeldNameConformance {
		t.Run(name, func(t *testing.T) { t.Parallel(); fn(t, newTestPostgres(t)) })
	}
}

func heldIDs(t *testing.T, s Store, f HeldNameFilter) []int64 {
	t.Helper()
	hs, err := s.ListHeldNames(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	out := []int64{}
	for _, h := range hs {
		out = append(out, h.ID)
	}
	return out
}

func testHeldNames(t *testing.T, s Store) {
	ctx := context.Background()
	if hs, g, err := s.ListHeldNameDecisions(ctx); err != nil || len(hs) != 0 || g != 0 {
		t.Fatalf("empty decisions = %v, %d, %v", hs, g, err)
	}
	if _, err := s.GetHeldName(ctx, 1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing held name: %v, want ErrNotFound", err)
	}
	rec := HeldNameRecord{Rule: "confusion", Ecosystem: "npm", Name: "acme-tol", Repo: "npm", SimilarTo: "acme-tool", Reason: "held", Time: t0}
	for _, r := range []HeldNameRecord{
		rec,
		{Rule: "confusion", Ecosystem: "pypi", Name: "acme-tol", Repo: "pypi", SimilarTo: "acme-tool", Reason: "held", Time: t0},
		{Rule: "other", Ecosystem: "npm", Name: "acme-tol", Repo: "npm", SimilarTo: "acme-tool", Reason: "held", Time: t0},
	} {
		if err := s.RecordHeldName(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	ids := heldIDs(t, s, HeldNameFilter{})
	if len(ids) != 3 || !slices.IsSortedFunc(ids, func(a, b int64) int { return int(b - a) }) {
		t.Fatalf("pending = %v, want three, newest first", ids)
	}
	first := ids[2]
	// A second hold of the same name moves last_held_at and the
	// description, not the first time, and adds no row.
	later := rec
	later.Repo, later.SimilarTo, later.Reason, later.Time = "npm-2", "acme-tool2", "held again", t0.Add(time.Hour)
	if err := s.RecordHeldName(ctx, later); err != nil {
		t.Fatal(err)
	}
	// An older hold arriving late does not move last_held_at back.
	earlier := later
	earlier.Time = t0.Add(time.Minute)
	if err := s.RecordHeldName(ctx, earlier); err != nil {
		t.Fatal(err)
	}
	h, err := s.GetHeldName(ctx, first)
	if err != nil {
		t.Fatal(err)
	}
	if h.Rule != "confusion" || h.Ecosystem != "npm" || h.Name != "acme-tol" || h.Repo != "npm-2" || h.SimilarTo != "acme-tool2" ||
		h.Reason != "held again" || !h.FirstHeldAt.Equal(us(t0)) || !h.LastHeldAt.Equal(us(t0.Add(time.Hour))) ||
		h.Decision != HeldPending || h.Version != 0 || !h.DecidedAt.IsZero() {
		t.Fatalf("held name = %+v", h)
	}
	if got := heldIDs(t, s, HeldNameFilter{All: true}); len(got) != 3 {
		t.Fatalf("all = %v", got)
	}
	if g, err := s.HeldNameGeneration(ctx); err != nil || g != 0 {
		t.Fatalf("generation after holds = %d, %v; want 0", g, err)
	}

	// A decision moves the generation and stores it as the version.
	d, changed, err := s.DecideHeldName(ctx, HeldNameDecision{ID: first, Decision: HeldApproved, Actor: "alice", Note: "real package", Time: t0.Add(2 * time.Hour)})
	if err != nil || !changed {
		t.Fatalf("approve = %+v, %v, %v", d, changed, err)
	}
	if d.Decision != HeldApproved || d.DecidedBy != "alice" || d.Note != "real package" || !d.DecidedAt.Equal(us(t0.Add(2*time.Hour))) || d.Version != 1 {
		t.Fatalf("approved = %+v", d)
	}
	// The same decision again writes nothing.
	if again, changed, err := s.DecideHeldName(ctx, HeldNameDecision{ID: first, Decision: HeldApproved, Actor: "bob", Note: "real package", Time: t0.Add(3 * time.Hour)}); err != nil || changed || again.DecidedBy != "alice" || again.Version != 1 {
		t.Fatalf("repeat = %+v, %v, %v", again, changed, err)
	}
	// A later hold leaves the decision alone.
	if err := s.RecordHeldName(ctx, later); err != nil {
		t.Fatal(err)
	}
	if h, err := s.GetHeldName(ctx, first); err != nil || h.Decision != HeldApproved || h.Version != 1 {
		t.Fatalf("after a hold = %+v, %v", h, err)
	}
	refused, changed, err := s.DecideHeldName(ctx, HeldNameDecision{ID: ids[0], Decision: HeldRefused, Actor: "bob", Time: t0})
	if err != nil || !changed || refused.Version != 2 {
		t.Fatalf("refuse = %+v, %v, %v", refused, changed, err)
	}
	if _, _, err := s.DecideHeldName(ctx, HeldNameDecision{ID: 999, Decision: HeldRefused, Actor: "bob", Time: t0}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("decide missing: %v, want ErrNotFound", err)
	}

	for _, tt := range []struct {
		f    HeldNameFilter
		want []int64
	}{
		{HeldNameFilter{}, []int64{ids[1]}},
		{HeldNameFilter{Decision: HeldApproved}, []int64{first}},
		{HeldNameFilter{Decision: HeldRefused}, []int64{ids[0]}},
		{HeldNameFilter{All: true, Rule: "confusion"}, []int64{ids[1], first}},
		{HeldNameFilter{All: true, BeforeID: ids[0]}, []int64{ids[1], first}},
		{HeldNameFilter{All: true, Limit: 1}, []int64{ids[0]}},
		{HeldNameFilter{All: true, Oldest: true}, []int64{first, ids[1], ids[0]}},
		{HeldNameFilter{All: true, Oldest: true, Limit: 1}, []int64{first}},
		{HeldNameFilter{All: true, Oldest: true, AfterID: first, Limit: 1}, []int64{ids[1]}},
		{HeldNameFilter{All: true, Oldest: true, AfterID: ids[0]}, []int64{}},
		{HeldNameFilter{Decision: HeldRefused, Oldest: true, AfterID: first}, []int64{ids[0]}},
		{HeldNameFilter{All: true, Rule: "bad\x00"}, []int64{}},
	} {
		if got := heldIDs(t, s, tt.f); !slices.Equal(got, tt.want) {
			t.Errorf("ListHeldNames(%+v) = %v, want %v", tt.f, got, tt.want)
		}
	}
	hs, g, err := s.ListHeldNameDecisions(ctx)
	if err != nil || g != 2 || len(hs) != 2 || hs[0].ID != first || hs[1].ID != ids[0] {
		t.Fatalf("decisions = %+v, %d, %v", hs, g, err)
	}
	if g, err := s.HeldNameGeneration(ctx); err != nil || g != 2 {
		t.Fatalf("generation = %d, %v; want 2", g, err)
	}
}

func testHeldNameValidation(t *testing.T, s Store) {
	ctx := context.Background()
	ok := HeldNameRecord{Rule: "r", Ecosystem: "npm", Name: "n", Repo: "npm", Time: t0}
	for _, r := range []HeldNameRecord{
		{Ecosystem: "npm", Name: "n", Repo: "npm", Time: t0},
		{Rule: "r", Ecosystem: "npm", Name: "n", Repo: "npm"},
		{Rule: "r", Ecosystem: "npm", Name: "n\x00", Repo: "npm", Time: t0},
		{Rule: "r", Ecosystem: "npm", Name: "n", Repo: "npm", Reason: "\xff", Time: t0},
	} {
		if err := s.RecordHeldName(ctx, r); !errors.Is(err, ErrInvalid) {
			t.Errorf("RecordHeldName(%+v) = %v, want ErrInvalid", r, err)
		}
	}
	if err := s.RecordHeldName(ctx, ok); err != nil {
		t.Fatal(err)
	}
	id := heldIDs(t, s, HeldNameFilter{})[0]
	for _, d := range []HeldNameDecision{
		{ID: id, Decision: "", Actor: "a", Time: t0},
		{ID: id, Decision: "maybe", Actor: "a", Time: t0},
		{ID: id, Decision: HeldApproved, Time: t0},
		{ID: id, Decision: HeldApproved, Actor: "a"},
		{ID: id, Decision: HeldApproved, Actor: "a", Note: "\x00", Time: t0},
	} {
		if _, _, err := s.DecideHeldName(ctx, d); !errors.Is(err, ErrInvalid) {
			t.Errorf("DecideHeldName(%+v) = %v, want ErrInvalid", d, err)
		}
	}
	if g, err := s.HeldNameGeneration(ctx); err != nil || g != 0 {
		t.Fatalf("generation after refused decisions = %d, %v", g, err)
	}
}

// testHeldNameConcurrent decides one name from many goroutines: every
// decision that changed something drew its own version.
func testHeldNameConcurrent(t *testing.T, s Store) {
	ctx := context.Background()
	if err := s.RecordHeldName(ctx, HeldNameRecord{Rule: "r", Ecosystem: "npm", Name: "n", Repo: "npm", Time: t0}); err != nil {
		t.Fatal(err)
	}
	id := heldIDs(t, s, HeldNameFilter{})[0]
	const n = 8
	var wg sync.WaitGroup
	versions := make(chan int64, n)
	for i := range n {
		wg.Go(func() {
			dec := HeldApproved
			if i%2 == 1 {
				dec = HeldRefused
			}
			h, changed, err := s.DecideHeldName(ctx, HeldNameDecision{ID: id, Decision: dec, Actor: "a", Time: t0})
			if err != nil {
				t.Error(err)
				return
			}
			if changed {
				versions <- h.Version
			}
		})
	}
	wg.Wait()
	close(versions)
	var got []int64
	for v := range versions {
		got = append(got, v)
	}
	slices.Sort(got)
	g, err := s.HeldNameGeneration(ctx)
	if err != nil || len(got) == 0 || int64(len(got)) != g || got[len(got)-1] != g || len(slices.Compact(got)) != len(got) {
		t.Fatalf("versions %v, generation %d, %v", got, g, err)
	}
}
