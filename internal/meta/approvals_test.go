package meta

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"
)

// PolicyApprovalConformance exposes the runtime approval tests the way
// HeldNameConformance does, for the in-memory store server tests use as
// replicas' shared database.
var PolicyApprovalConformance = map[string]func(t *testing.T, s Store){
	"PolicyApprovals":          testPolicyApprovals,
	"PolicyApprovalValidation": testPolicyApprovalValidation,
	"PolicyApprovalExpiry":     testPolicyApprovalExpiry,
	"PolicyApprovalConcurrent": testPolicyApprovalConcurrent,
	"PolicyApprovalWaiver":     testPolicyApprovalWaiver,
}

// TestPostgresPolicyApprovals runs the runtime approval conformance suite
// against Postgres.
func TestPostgresPolicyApprovals(t *testing.T) {
	testDSN(t)
	for name, fn := range PolicyApprovalConformance {
		t.Run(name, func(t *testing.T) { t.Parallel(); fn(t, newTestPostgres(t)) })
	}
}

func approvalSpec(id string) PolicyApprovalSpec {
	return PolicyApprovalSpec{
		ID: id, Repo: "npm", Ecosystem: "npm", Package: "@acme/*", Versions: []string{"2.0.0", "1.0.0", "2.0.0"},
		Rules: []string{"osv", "min-age"}, Reason: "SEC-1", Expires: t0.Add(24 * time.Hour), Actor: "alice", Time: t0,
	}
}

func approvalIDs(t *testing.T, s Store, f PolicyApprovalFilter) []string {
	t.Helper()
	as, err := s.ListPolicyApprovals(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	out := []string{}
	for _, a := range as {
		out = append(out, a.ID)
	}
	return out
}

func testPolicyApprovals(t *testing.T, s Store) {
	ctx := context.Background()
	if as, g, err := s.ListLivePolicyApprovals(ctx, t0); err != nil || len(as) != 0 || g != 0 {
		t.Fatalf("empty live approvals = %v, %d, %v", as, g, err)
	}
	if _, err := s.GetPolicyApproval(ctx, "none"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing approval: %v, want ErrNotFound", err)
	}
	if _, _, err := s.UpdatePolicyApproval(ctx, approvalSpec("none")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("update of a missing approval: %v, want ErrNotFound", err)
	}
	if _, _, err := s.RevokePolicyApproval(ctx, "none", "alice", "", t0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoke of a missing approval: %v, want ErrNotFound", err)
	}

	a, err := s.CreatePolicyApproval(ctx, approvalSpec("b-one"))
	if err != nil {
		t.Fatal(err)
	}
	// Versions and rules are stored sorted, without duplicates.
	if !slices.Equal(a.Versions, []string{"1.0.0", "2.0.0"}) || !slices.Equal(a.Rules, []string{"min-age", "osv"}) ||
		a.Version != 1 || a.CreatedBy != "alice" || !a.CreatedAt.Equal(us(t0)) || !a.UpdatedAt.Equal(us(t0)) ||
		!a.Expires.Equal(us(t0.Add(24*time.Hour))) || !a.RevokedAt.IsZero() || !a.ExpiredAt.IsZero() {
		t.Fatalf("created = %+v", a)
	}
	if got, err := s.GetPolicyApproval(ctx, "b-one"); err != nil || fmt.Sprint(got) != fmt.Sprint(a) {
		t.Fatalf("get = %+v, %v; want %+v", got, err, a)
	}
	// An id is never reused, and a conflict does not move the generation.
	if _, err := s.CreatePolicyApproval(ctx, approvalSpec("b-one")); !errors.Is(err, ErrConflict) {
		t.Fatalf("second create: %v, want ErrConflict", err)
	}
	if g, err := s.PolicyApprovalGeneration(ctx); err != nil || g != 1 {
		t.Fatalf("generation after a conflict = %d, %v; want 1", g, err)
	}

	// A name approval: no versions, any ecosystem, every repository.
	name := approvalSpec("a-name")
	name.Repo, name.Ecosystem, name.Versions, name.Rules = "*", "", nil, []string{"min-age"}
	n, err := s.CreatePolicyApproval(ctx, name)
	if err != nil || n.Versions == nil || len(n.Versions) != 0 || n.Version != 2 {
		t.Fatalf("name approval = %+v, %v", n, err)
	}

	// An equal update writes nothing; a real one moves the generation.
	same := approvalSpec("b-one")
	same.Actor, same.Time = "bob", t0.Add(time.Minute)
	if got, changed, err := s.UpdatePolicyApproval(ctx, same); err != nil || changed || got.UpdatedBy != "alice" || got.Version != 1 {
		t.Fatalf("equal update = %+v, %v, %v", got, changed, err)
	}
	same.Reason, same.Expires = "SEC-2", t0.Add(48*time.Hour)
	up, changed, err := s.UpdatePolicyApproval(ctx, same)
	if err != nil || !changed || up.Reason != "SEC-2" || up.UpdatedBy != "bob" || up.CreatedBy != "alice" || up.Version != 3 ||
		!up.UpdatedAt.Equal(us(t0.Add(time.Minute))) || !up.CreatedAt.Equal(us(t0)) {
		t.Fatalf("update = %+v, %v, %v", up, changed, err)
	}

	live, g, err := s.ListLivePolicyApprovals(ctx, t0)
	if err != nil || g != 3 || len(live) != 2 || live[0].ID != "a-name" || live[1].ID != "b-one" {
		t.Fatalf("live = %+v, %d, %v", live, g, err)
	}
	// Past a-name's expiry only b-one is live; the generation is as it was.
	if live, g, err := s.ListLivePolicyApprovals(ctx, t0.Add(24*time.Hour)); err != nil || g != 3 || len(live) != 1 || live[0].ID != "b-one" {
		t.Fatalf("live a day on = %+v, %d, %v", live, g, err)
	}

	// Revoking is audited once: the second call changes nothing.
	rv, changed, err := s.RevokePolicyApproval(ctx, "b-one", "carol", "wrong package", t0.Add(time.Hour))
	if err != nil || !changed || rv.RevokedBy != "carol" || rv.RevokeNote != "wrong package" || !rv.RevokedAt.Equal(us(t0.Add(time.Hour))) || rv.Version != 4 {
		t.Fatalf("revoke = %+v, %v, %v", rv, changed, err)
	}
	if rv, changed, err := s.RevokePolicyApproval(ctx, "b-one", "dave", "again", t0.Add(2*time.Hour)); err != nil || changed || rv.RevokedBy != "carol" {
		t.Fatalf("second revoke = %+v, %v, %v", rv, changed, err)
	}
	if _, _, err := s.UpdatePolicyApproval(ctx, same); !errors.Is(err, ErrConflict) {
		t.Fatalf("update of a revoked approval: %v, want ErrConflict", err)
	}
	if _, err := s.CreatePolicyApproval(ctx, approvalSpec("b-one")); !errors.Is(err, ErrConflict) {
		t.Fatalf("create over a revoked approval: %v, want ErrConflict", err)
	}
	if g, _ := s.PolicyApprovalGeneration(ctx); g != 4 {
		t.Fatalf("generation = %d, want 4", g)
	}
	if live, _, _ := s.ListLivePolicyApprovals(ctx, t0); len(live) != 1 || live[0].ID != "a-name" {
		t.Fatalf("live after the revoke = %+v", live)
	}

	// Listing: by state at a time, in id order, paged.
	for _, tc := range []struct {
		f    PolicyApprovalFilter
		want []string
	}{
		{PolicyApprovalFilter{}, []string{"a-name", "b-one"}},
		{PolicyApprovalFilter{State: ApprovalActive, Now: t0}, []string{"a-name"}},
		{PolicyApprovalFilter{State: ApprovalActive, Now: t0.Add(24 * time.Hour)}, []string{}},
		{PolicyApprovalFilter{State: ApprovalExpired, Now: t0.Add(24 * time.Hour)}, []string{"a-name"}},
		{PolicyApprovalFilter{State: ApprovalRevoked, Now: t0}, []string{"b-one"}},
		{PolicyApprovalFilter{Limit: 1}, []string{"a-name"}},
		{PolicyApprovalFilter{AfterID: "a-name"}, []string{"b-one"}},
		{PolicyApprovalFilter{AfterID: "b-one"}, []string{}},
		{PolicyApprovalFilter{AfterID: "a\x00"}, []string{}},
	} {
		if got := approvalIDs(t, s, tc.f); !slices.Equal(got, tc.want) {
			t.Errorf("list %+v = %v, want %v", tc.f, got, tc.want)
		}
	}
	if _, err := s.ListPolicyApprovals(ctx, PolicyApprovalFilter{State: "pending"}); !errors.Is(err, ErrInvalid) {
		t.Errorf("unknown state: %v, want ErrInvalid", err)
	}
}

func testPolicyApprovalValidation(t *testing.T, s Store) {
	ctx := context.Background()
	for name, edit := range map[string]func(*PolicyApprovalSpec){
		"no id":                        func(sp *PolicyApprovalSpec) { sp.ID = "" },
		"no repository":                func(sp *PolicyApprovalSpec) { sp.Repo = "" },
		"no package":                   func(sp *PolicyApprovalSpec) { sp.Package = "" },
		"no rules":                     func(sp *PolicyApprovalSpec) { sp.Rules = nil },
		"empty rule":                   func(sp *PolicyApprovalSpec) { sp.Rules = []string{""} },
		"empty version":                func(sp *PolicyApprovalSpec) { sp.Versions = []string{""} },
		"blank reason":                 func(sp *PolicyApprovalSpec) { sp.Reason = " " },
		"no expiry":                    func(sp *PolicyApprovalSpec) { sp.Expires = time.Time{} },
		"no actor":                     func(sp *PolicyApprovalSpec) { sp.Actor = "" },
		"no time":                      func(sp *PolicyApprovalSpec) { sp.Time = time.Time{} },
		"NUL in reason":                func(sp *PolicyApprovalSpec) { sp.Reason = "a\x00b" },
		"NUL in rule":                  func(sp *PolicyApprovalSpec) { sp.Rules = []string{"a\x00"} },
		"advisory and rules":           func(sp *PolicyApprovalSpec) { sp.Advisory = "CVE-2024-1" },
		"NUL in advisory":              func(sp *PolicyApprovalSpec) { sp.Rules, sp.Advisory = nil, "CVE\x00" },
		"known exploited, no advisory": func(sp *PolicyApprovalSpec) { sp.KnownExploited = true },
	} {
		sp := approvalSpec("v")
		edit(&sp)
		if _, err := s.CreatePolicyApproval(ctx, sp); !errors.Is(err, ErrInvalid) {
			t.Errorf("create, %s: %v, want ErrInvalid", name, err)
		}
		if _, _, err := s.UpdatePolicyApproval(ctx, sp); !errors.Is(err, ErrInvalid) {
			t.Errorf("update, %s: %v, want ErrInvalid", name, err)
		}
	}
	for name, args := range map[string][3]string{"no id": {"", "a", ""}, "no actor": {"v", "", ""}, "NUL in note": {"v", "a", "x\x00"}} {
		if _, _, err := s.RevokePolicyApproval(ctx, args[0], args[1], args[2], t0); !errors.Is(err, ErrInvalid) {
			t.Errorf("revoke, %s: %v, want ErrInvalid", name, err)
		}
	}
	if _, _, err := s.RevokePolicyApproval(ctx, "v", "a", "", time.Time{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("revoke without a time: %v, want ErrInvalid", err)
	}
	if g, err := s.PolicyApprovalGeneration(ctx); err != nil || g != 0 {
		t.Errorf("generation after refused writes = %d, %v", g, err)
	}
}

// testPolicyApprovalWaiver: a waiver is kept with its advisory, and a change
// of either of its own fields is a change.
func testPolicyApprovalWaiver(t *testing.T, s Store) {
	ctx := context.Background()
	sp := approvalSpec("w")
	sp.Rules, sp.Advisory = nil, "GHSA-1"
	a, err := s.CreatePolicyApproval(ctx, sp)
	if err != nil || a.Advisory != "GHSA-1" || a.KnownExploited || a.Rules == nil || len(a.Rules) != 0 {
		t.Fatalf("created = %+v, %v", a, err)
	}
	if _, changed, err := s.UpdatePolicyApproval(ctx, sp); err != nil || changed {
		t.Fatalf("equal update: %v, %v", changed, err)
	}
	sp.KnownExploited = true
	if a, changed, err := s.UpdatePolicyApproval(ctx, sp); err != nil || !changed || !a.KnownExploited || a.Version != 2 {
		t.Fatalf("known_exploited: %+v, %v, %v", a, changed, err)
	}
	sp.Advisory = "CVE-2024-1"
	if _, changed, err := s.UpdatePolicyApproval(ctx, sp); err != nil || !changed {
		t.Fatalf("advisory: %v, %v", changed, err)
	}
	live, g, err := s.ListLivePolicyApprovals(ctx, t0)
	if err != nil || g != 3 || len(live) != 1 || live[0].Advisory != "CVE-2024-1" || !live[0].KnownExploited {
		t.Fatalf("live = %+v, %d, %v", live, g, err)
	}
	// It can become an approval of a rule, and is no waiver then.
	if a, _, err := s.UpdatePolicyApproval(ctx, approvalSpec("w")); err != nil || a.Advisory != "" || a.KnownExploited || len(a.Rules) != 2 {
		t.Fatalf("as an approval = %+v, %v", a, err)
	}
}

// TestPostgresWaiverBesideOldReplica: what the previous release writes to
// policy_approvals during a rolling upgrade (ADR 0101). Its statements name no
// column of a waiver: its own approvals are stored as before, and it cannot
// give a waiver rules, by which it would let the version past them.
func TestPostgresWaiverBesideOldReplica(t *testing.T) {
	ctx, s := t.Context(), newTestPostgres(t)
	sp := approvalSpec("w")
	sp.Rules, sp.Advisory = nil, "GHSA-1"
	if _, err := s.CreatePolicyApproval(ctx, sp); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreatePolicyApproval(ctx, approvalSpec("a")); err != nil {
		t.Fatal(err)
	}
	const update = `UPDATE policy_approvals SET rules = $2, reason = 'edited' WHERE id = $1`
	if _, err := s.pool.Exec(ctx, update, "a", []string{"osv"}); err != nil {
		t.Errorf("an approval: %v", err)
	}
	if _, err := s.pool.Exec(ctx, update, "w", []string{"osv"}); err == nil {
		t.Error("a waiver was given a rule")
	}
	if a, err := s.GetPolicyApproval(ctx, "w"); err != nil || len(a.Rules) != 0 || a.Reason != "SEC-1" {
		t.Errorf("waiver = %+v, %v", a, err)
	}
}

// testPolicyApprovalExpiry: the sweep returns each expiry once, skips
// revoked approvals, and a change that extends an approval arms it again.
func testPolicyApprovalExpiry(t *testing.T, s Store) {
	ctx := context.Background()
	for i, id := range []string{"short", "long", "revoked"} {
		sp := approvalSpec(id)
		sp.Expires = t0.Add(time.Duration(i+1) * time.Hour)
		if _, err := s.CreatePolicyApproval(ctx, sp); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := s.RevokePolicyApproval(ctx, "revoked", "alice", "", t0); err != nil {
		t.Fatal(err)
	}
	gen, _ := s.PolicyApprovalGeneration(ctx)
	sweep := func(at time.Time) []string {
		t.Helper()
		as, err := s.ExpirePolicyApprovals(ctx, at)
		if err != nil {
			t.Fatal(err)
		}
		ids := []string{}
		for _, a := range as {
			if !a.ExpiredAt.Equal(us(at)) {
				t.Errorf("%s: ExpiredAt = %v, want %v", a.ID, a.ExpiredAt, at)
			}
			ids = append(ids, a.ID)
		}
		return ids
	}
	if got := sweep(t0.Add(30 * time.Minute)); len(got) != 0 {
		t.Fatalf("before any expiry = %v", got)
	}
	// At the instant of expiry the approval no longer applies.
	if got := sweep(t0.Add(time.Hour)); !slices.Equal(got, []string{"short"}) {
		t.Fatalf("first sweep = %v, want [short]", got)
	}
	if got := sweep(t0.Add(time.Hour)); len(got) != 0 {
		t.Fatalf("second sweep = %v, want none", got)
	}
	if got := sweep(t0.Add(10 * time.Hour)); !slices.Equal(got, []string{"long"}) {
		t.Fatalf("later sweep = %v, want [long] (never the revoked one)", got)
	}
	if g, _ := s.PolicyApprovalGeneration(ctx); g != gen {
		t.Errorf("the sweep moved the generation from %d to %d", gen, g)
	}
	// Extending an expired approval clears the record, so its next
	// expiry is returned again.
	sp := approvalSpec("short")
	sp.Expires, sp.Time = t0.Add(20*time.Hour), t0.Add(11*time.Hour)
	if a, changed, err := s.UpdatePolicyApproval(ctx, sp); err != nil || !changed || !a.ExpiredAt.IsZero() {
		t.Fatalf("extend = %+v, %v, %v", a, changed, err)
	}
	if got := sweep(t0.Add(12 * time.Hour)); len(got) != 0 {
		t.Fatalf("sweep of the extended approval = %v", got)
	}
	if got := sweep(t0.Add(20 * time.Hour)); !slices.Equal(got, []string{"short"}) {
		t.Fatalf("sweep after the new expiry = %v, want [short]", got)
	}
}

// testPolicyApprovalConcurrent: concurrent writers get distinct versions,
// and concurrent sweeps return each expiry once in total.
func testPolicyApprovalConcurrent(t *testing.T, s Store) {
	ctx := context.Background()
	const n = 8
	var wg sync.WaitGroup
	versions := make([]int64, n)
	errs := make([]error, n)
	for i := range n {
		wg.Go(func() {
			a, err := s.CreatePolicyApproval(ctx, approvalSpec(fmt.Sprintf("c-%d", i)))
			versions[i], errs[i] = a.Version, err
		})
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	slices.Sort(versions)
	for i, v := range versions {
		if v != int64(i+1) {
			t.Fatalf("versions = %v, want 1..%d", versions, n)
		}
	}
	// One id, many creators: exactly one wins.
	won := make([]bool, n)
	for i := range n {
		wg.Go(func() {
			_, err := s.CreatePolicyApproval(ctx, approvalSpec("same"))
			won[i] = err == nil
			if err != nil && !errors.Is(err, ErrConflict) {
				errs[i] = err
			}
		})
	}
	wg.Wait()
	if c := len(slices.DeleteFunc(won, func(b bool) bool { return !b })); c != 1 || errors.Join(errs...) != nil {
		t.Fatalf("%d creators of one id won (%v), want 1", c, errors.Join(errs...))
	}
	if g, _ := s.PolicyApprovalGeneration(ctx); g != n+1 {
		t.Fatalf("generation = %d, want %d", g, n+1)
	}
	swept := make([]int, n)
	for i := range n {
		wg.Go(func() {
			as, err := s.ExpirePolicyApprovals(ctx, t0.Add(48*time.Hour))
			swept[i], errs[i] = len(as), err
		})
	}
	wg.Wait()
	total := 0
	for _, c := range swept {
		total += c
	}
	if total != n+1 || errors.Join(errs...) != nil {
		t.Fatalf("concurrent sweeps returned %d expiries (%v), want %d", total, errors.Join(errs...), n+1)
	}
}
