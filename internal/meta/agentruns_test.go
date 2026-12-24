package meta

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var manyRuns = AgentRunLimits{Active: 100, Created: 100, Window: time.Hour}

func agentRun(token string) AgentRun {
	return AgentRun{SHA256: hashOf(token), Principal: "ci", ParentKey: hashOf("parent"), AgentName: "fixer", RunID: "run-" + token,
		Repositories: []string{"npm", "files"}, Scopes: []string{"read"}, Paths: []string{}, CreatedAt: t0, ExpiresAt: t0.Add(time.Hour)}
}

func testAgentRuns(t *testing.T, s Store) {
	ctx := context.Background()
	create := func(r AgentRun) AgentRun {
		t.Helper()
		got, err := s.CreateAgentRun(ctx, r, manyRuns)
		if err != nil {
			t.Fatal(err)
		}
		r.ID, r.CreatedAt, r.ExpiresAt = got.ID, us(r.CreatedAt), us(r.ExpiresAt)
		if got.ID <= 0 || !reflect.DeepEqual(got, r) {
			t.Fatalf("created %+v, want %+v", got, r)
		}
		return got
	}
	a := create(agentRun("a"))
	x := agentRun("b")
	x.Principal, x.ParentRule, x.OwnerUserID, x.Paths = "oidc:gha:repo", "gha", 7, []string{"team/**"}
	x.ExpiresAt = t0.Add(3 * time.Hour)
	b := create(x)
	x = agentRun("c")
	x.AgentName, x.ExpiresAt = "other", t0.Add(3*time.Hour)
	c := create(x)

	if _, err := s.CreateAgentRun(ctx, agentRun("a"), manyRuns); !errors.Is(err, ErrConflict) {
		t.Errorf("digest again: %v, want ErrConflict", err)
	}
	if got, err := s.GetAgentRun(ctx, b.ID); err != nil || !reflect.DeepEqual(got, b) {
		t.Errorf("get = %+v, %v; want %+v", got, err, b)
	}
	if got, err := s.GetAgentRunByDigest(ctx, b.SHA256); err != nil || !reflect.DeepEqual(got, b) {
		t.Errorf("get by digest = %+v, %v; want %+v", got, err, b)
	}
	for _, d := range []string{hashOf("none"), "", "zz"} {
		if _, err := s.GetAgentRunByDigest(ctx, d); !errors.Is(err, ErrNotFound) {
			t.Errorf("get by digest %q: %v, want ErrNotFound", d, err)
		}
	}
	if _, err := s.GetAgentRun(ctx, c.ID+1); !errors.Is(err, ErrNotFound) {
		t.Errorf("get of a missing run: %v, want ErrNotFound", err)
	}

	at := t0.Add(time.Minute)
	revoked, err := s.RevokeAgentRun(ctx, c.ID, "ada", at)
	c.RevokedAt, c.RevokedBy = us(at), "ada"
	if err != nil || !reflect.DeepEqual(revoked, c) {
		t.Errorf("revoke = %+v, %v; want %+v", revoked, err, c)
	}
	if again, err := s.RevokeAgentRun(ctx, c.ID, "bob", at.Add(time.Minute)); err != nil || !reflect.DeepEqual(again, c) {
		t.Errorf("second revoke = %+v, %v; want it unchanged", again, err)
	}
	if _, err := s.RevokeAgentRun(ctx, c.ID+1, "ada", at); !errors.Is(err, ErrNotFound) {
		t.Errorf("revoke of a missing run: %v, want ErrNotFound", err)
	}

	for name, tc := range map[string]struct {
		f    AgentRunFilter
		want []AgentRun
	}{
		"all":            {AgentRunFilter{}, []AgentRun{c, b, a}},
		"page":           {AgentRunFilter{Limit: 2}, []AgentRun{c, b}},
		"next page":      {AgentRunFilter{BeforeID: b.ID}, []AgentRun{a}},
		"principal":      {AgentRunFilter{Principal: "ci"}, []AgentRun{c, a}},
		"owner":          {AgentRunFilter{OwnerUserID: 7}, []AgentRun{b}},
		"agent":          {AgentRunFilter{AgentName: "fixer"}, []AgentRun{b, a}},
		"run":            {AgentRunFilter{RunID: "run-a"}, []AgentRun{a}},
		"active":         {AgentRunFilter{ActiveAt: at}, []AgentRun{b, a}},
		"active at end":  {AgentRunFilter{ActiveAt: a.ExpiresAt}, []AgentRun{b}},
		"unstorable run": {AgentRunFilter{RunID: "\x00"}, []AgentRun{}},
	} {
		if got, err := s.ListAgentRuns(ctx, tc.f); err != nil || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s = %+v, %v; want %+v", name, got, err, tc.want)
		}
	}
	if got, err := s.ActiveAgentRuns(ctx, []int64{c.ID, b.ID, c.ID + 1}, at); err != nil || !reflect.DeepEqual(got, []int64{b.ID}) {
		t.Errorf("active = %v, %v; want b alone", got, err)
	}
	if got, err := s.ActiveAgentRuns(ctx, []int64{a.ID, b.ID}, a.ExpiresAt); err != nil || !reflect.DeepEqual(got, []int64{b.ID}) {
		t.Errorf("active at a's end = %v, %v; want b alone", got, err)
	}

	if n, err := s.DeleteAgentRuns(ctx, a.ExpiresAt); err != nil || n != 0 {
		t.Errorf("delete before a's end = %d, %v; want 0", n, err)
	}
	if n, err := s.DeleteAgentRuns(ctx, a.ExpiresAt.Add(time.Second)); err != nil || n != 1 {
		t.Errorf("delete after a's end = %d, %v; want 1", n, err)
	}
	if got, err := s.ListAgentRuns(ctx, AgentRunFilter{}); err != nil || !reflect.DeepEqual(got, []AgentRun{c, b}) {
		t.Errorf("after the delete = %+v, %v; want c and b", got, err)
	}

	for name, breakIt := range map[string]func(r *AgentRun){
		"digest":        func(r *AgentRun) { r.SHA256 = "x" },
		"parent":        func(r *AgentRun) { r.ParentKey = "" },
		"principal":     func(r *AgentRun) { r.Principal = "" },
		"formula":       func(r *AgentRun) { r.AgentName = "=1+1" },
		"second line":   func(r *AgentRun) { r.RunID = "a\nb" },
		"long name":     func(r *AgentRun) { r.AgentName = strings.Repeat("a", MaxAgentName+1) },
		"no repository": func(r *AgentRun) { r.Repositories = nil },
		"no scope":      func(r *AgentRun) { r.Scopes = nil },
		"empty path":    func(r *AgentRun) { r.Paths = []string{""} },
		"no end":        func(r *AgentRun) { r.ExpiresAt = time.Time{} },
	} {
		r := agentRun("invalid")
		breakIt(&r)
		if _, err := s.CreateAgentRun(ctx, r, manyRuns); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
}

func testAgentRunLimits(t *testing.T, s Store) {
	ctx := context.Background()
	limits := AgentRunLimits{Active: 3, Created: 5, Window: time.Hour}
	// Creates that run at once do not get past the limit.
	var wg sync.WaitGroup
	var ok, refused atomic.Int32
	for i := range 8 {
		wg.Go(func() {
			switch _, err := s.CreateAgentRun(ctx, agentRun(fmt.Sprintf("a%d", i)), limits); {
			case err == nil:
				ok.Add(1)
			case errors.Is(err, ErrAgentRunsActive):
				refused.Add(1)
			default:
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if ok.Load() != 3 || refused.Load() != 5 {
		t.Fatalf("%d created, %d refused; want 3 and 5", ok.Load(), refused.Load())
	}
	other := agentRun("other")
	other.Principal = "somebody"
	if _, err := s.CreateAgentRun(ctx, other, limits); err != nil {
		t.Errorf("another principal: %v", err)
	}
	// Ending a run makes room, until too many were made within the window.
	at := t0
	for i := range 3 {
		runs, err := s.ListAgentRuns(ctx, AgentRunFilter{Principal: "ci", ActiveAt: at})
		if err != nil || len(runs) == 0 {
			t.Fatal(runs, err)
		}
		if _, err := s.RevokeAgentRun(ctx, runs[0].ID, "ci", at); err != nil {
			t.Fatal(err)
		}
		at = at.Add(time.Minute)
		r := agentRun("next" + string(rune('a'+i)))
		r.CreatedAt, r.ExpiresAt = at, at.Add(time.Hour)
		if _, err := s.CreateAgentRun(ctx, r, limits); (i < 2) != (err == nil) || (i == 2 && !errors.Is(err, ErrAgentRunsCreated)) {
			t.Errorf("create %d after a revoke: %v", i, err)
		}
	}
	late := agentRun("late")
	late.CreatedAt, late.ExpiresAt = t0.Add(2*time.Hour), t0.Add(3*time.Hour)
	if _, err := s.CreateAgentRun(ctx, late, limits); err != nil {
		t.Errorf("create after the window: %v", err)
	}
}

func TestValidAgentLabel(t *testing.T) {
	for s, want := range map[string]bool{
		"a": true, "fixer": true, "org/repo:run-1.2_3": true, "9": true, strings.Repeat("a", 64): true,
		"": false, strings.Repeat("a", 65): false, "=1": false, "+1": false, "-1": false, "@a": false, "/a": false, ".a": false,
		"a b": false, "a\tb": false, "a\r\nb": false, "<b>": false, `a"b`: false, "a,b": false, "é": false, "a\x00": false, "a\u202eb": false, "a%0a": false,
	} {
		if got := ValidAgentLabel(s, 64); got != want {
			t.Errorf("ValidAgentLabel(%q) = %v, want %v", s, got, want)
		}
	}
}
