package meta

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"
)

// testRuntimeReplicated checks that the mark of a replicated object is what
// the last write says: any other writer's clears it.
func testRuntimeReplicated(t *testing.T, s Store) {
	ctx := context.Background()
	rule, err := s.CreateRuntimeRule(ctx, RuntimeRuleWrite{Name: "age", Spec: []byte(`{"name": "age"}`), Replicated: true, Actor: "replication", Time: t0})
	if err != nil || !rule.Replicated {
		t.Fatalf("created rule = %+v, %v", rule, err)
	}
	repo, err := s.CreateRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "npm", Spec: []byte(`{"name": "npm"}`), Replicated: true, Actor: "replication", Time: t0})
	if err != nil || !repo.Replicated {
		t.Fatalf("created repository = %+v, %v", repo, err)
	}
	st, err := s.RuntimeSnapshot(ctx)
	if err != nil || len(st.Rules) != 1 || !st.Rules[0].Replicated || len(st.Repositories) != 1 || !st.Repositories[0].Replicated {
		t.Fatalf("snapshot = %+v, %v", st, err)
	}
	if rule, err = s.UpdateRuntimeRule(ctx, RuntimeRuleWrite{Name: "age", Spec: []byte(`{"name": "age", "a": 1}`), Version: rule.Version, Actor: "alice", Time: t0}); err != nil || rule.Replicated {
		t.Errorf("rule updated by hand = %+v, %v", rule, err)
	}
	if repo, err = s.UpdateRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "npm", Spec: []byte(`{"name": "npm", "a": 1}`), Version: repo.Version, Actor: "alice", Time: t0}); err != nil || repo.Replicated {
		t.Errorf("repository updated by hand = %+v, %v", repo, err)
	}
	if rule, err = s.UpdateRuntimeRule(ctx, RuntimeRuleWrite{Name: "age", Spec: []byte(`{"name": "age"}`), Version: rule.Version, Replicated: true, Actor: "replication", Time: t0}); err != nil || !rule.Replicated {
		t.Errorf("rule updated by replication = %+v, %v", rule, err)
	}
	if repo, err = s.UpdateRuntimeRepository(ctx, RuntimeRepositoryWrite{Name: "npm", Spec: []byte(`{"name": "npm"}`), Version: repo.Version, Replicated: true, Actor: "replication", Time: t0}); err != nil || !repo.Replicated {
		t.Errorf("repository updated by replication = %+v, %v", repo, err)
	}
	w := runtimeImport("age", `{"name": "age"}`)
	w.Replace = true
	if rule, err = s.ImportRuntimeRule(ctx, w); err != nil || rule.Replicated {
		t.Errorf("imported rule = %+v, %v", rule, err)
	}
	w = runtimeImport("npm", `{"name": "npm"}`)
	w.Replace = true
	if repo, err = s.ImportRuntimeRepository(ctx, w); err != nil || repo.Replicated {
		t.Errorf("imported repository = %+v, %v", repo, err)
	}
}

func testConfigReplicationState(t *testing.T, s Store) {
	ctx := context.Background()
	if _, err := s.GetConfigReplicationState(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("no state: %v, want ErrNotFound", err)
	}
	// A first round that failed: no installation is known yet.
	st := ConfigReplicationState{SourceURL: "https://a.example.com", LastError: "refused", UpdatedAt: us(t0)}
	put := func() {
		t.Helper()
		if err := s.PutConfigReplicationState(ctx, st); err != nil {
			t.Fatal(err)
		}
		got, err := s.GetConfigReplicationState(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(got.Refusals) == 0 {
			got.Refusals = nil
		}
		if !reflect.DeepEqual(got, st) {
			t.Errorf("state = %+v, want %+v", got, st)
		}
	}
	put()
	st = ConfigReplicationState{SourceURL: "https://a.example.com", SourceInstallID: "i1", Generation: 7, LastSuccess: us(t0), UpdatedAt: us(t0),
		Refusals: []ConfigRefusal{{Kind: ChangeKindRule, Name: "age", Reason: "file", Message: "taken", Since: us(t0)},
			{Kind: ChangeKindRepository, Name: "npm", Reason: "invalid", Since: us(t0)}}}
	put()
	st.Refusals, st.UpdatedAt = nil, us(t0.Add(time.Second))
	put()

	for name, bad := range map[string]func(*ConfigReplicationState){
		"no URL":              func(s *ConfigReplicationState) { s.SourceURL = "" },
		"no install id":       func(s *ConfigReplicationState) { s.SourceInstallID = "" },
		"negative generation": func(s *ConfigReplicationState) { s.Generation = -1 },
		"no time":             func(s *ConfigReplicationState) { s.UpdatedAt = time.Time{} },
		"NUL in the error":    func(s *ConfigReplicationState) { s.LastError = "a\x00" },
		"unknown kind": func(s *ConfigReplicationState) {
			s.Refusals = []ConfigRefusal{{Kind: "user", Name: "a", Reason: "x", Since: t0}}
		},
		"NUL in a message": func(s *ConfigReplicationState) {
			s.Refusals = []ConfigRefusal{{Kind: ChangeKindRule, Name: "a", Reason: "x", Message: "\x00", Since: t0}}
		},
		"refusal with no time": func(s *ConfigReplicationState) {
			s.Refusals = []ConfigRefusal{{Kind: ChangeKindRule, Name: "a", Reason: "x"}}
		},
	} {
		b := st
		bad(&b)
		if err := s.PutConfigReplicationState(ctx, b); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
}
