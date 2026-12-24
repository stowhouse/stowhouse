package testutil

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// agentRuns is the in-memory meta.AgentRuns of Store, in ID order.
type agentRuns struct {
	mu     sync.Mutex
	nextID int64
	runs   []meta.AgentRun
}

func cloneAgentRun(r meta.AgentRun) meta.AgentRun {
	r.Repositories, r.Scopes = slices.Clone(r.Repositories), slices.Clone(r.Scopes)
	r.Paths = append([]string{}, r.Paths...)
	return r
}

// CreateAgentRun implements meta.AgentRuns.
func (s *Store) CreateAgentRun(_ context.Context, r meta.AgentRun, limits meta.AgentRunLimits) (meta.AgentRun, error) {
	if err := r.Validate(); err != nil {
		return meta.AgentRun{}, err
	}
	x := &s.agentRuns
	x.mu.Lock()
	defer x.mu.Unlock()
	active, created := 0, 0
	for _, o := range x.runs {
		if o.SHA256 == r.SHA256 {
			return meta.AgentRun{}, fmt.Errorf("create agent run: %w", meta.ErrConflict)
		}
		if o.Principal != r.Principal {
			continue
		}
		if o.Active(dbTime(r.CreatedAt)) {
			active++
		}
		if o.CreatedAt.After(dbTime(r.CreatedAt.Add(-limits.Window))) {
			created++
		}
	}
	switch {
	case active >= limits.Active:
		return meta.AgentRun{}, fmt.Errorf("create agent run: %w", meta.ErrAgentRunsActive)
	case created >= limits.Created:
		return meta.AgentRun{}, fmt.Errorf("create agent run: %w", meta.ErrAgentRunsCreated)
	}
	x.nextID++
	r = cloneAgentRun(r)
	r.ID, r.CreatedAt, r.ExpiresAt, r.RevokedAt, r.RevokedBy = x.nextID, dbTime(r.CreatedAt), dbTime(r.ExpiresAt), time.Time{}, ""
	x.runs = append(x.runs, r)
	return cloneAgentRun(r), nil
}

// find returns the first run ok holds for.
func (x *agentRuns) find(ok func(meta.AgentRun) bool) (meta.AgentRun, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if i := slices.IndexFunc(x.runs, ok); i >= 0 {
		return cloneAgentRun(x.runs[i]), nil
	}
	return meta.AgentRun{}, notFound("agent run")
}

// GetAgentRun implements meta.AgentRuns.
func (s *Store) GetAgentRun(_ context.Context, id int64) (meta.AgentRun, error) {
	return s.agentRuns.find(func(r meta.AgentRun) bool { return r.ID == id })
}

// GetAgentRunByDigest implements meta.AgentRuns.
func (s *Store) GetAgentRunByDigest(_ context.Context, sha256Hex string) (meta.AgentRun, error) {
	return s.agentRuns.find(func(r meta.AgentRun) bool { return r.SHA256 == sha256Hex })
}

// ListAgentRuns implements meta.AgentRuns.
func (s *Store) ListAgentRuns(_ context.Context, f meta.AgentRunFilter) ([]meta.AgentRun, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = meta.DefaultAuditLimit
	}
	x := &s.agentRuns
	x.mu.Lock()
	defer x.mu.Unlock()
	out := []meta.AgentRun{}
	for _, r := range slices.Backward(x.runs) {
		if (f.Principal != "" && r.Principal != f.Principal) || (f.OwnerUserID != 0 && r.OwnerUserID != f.OwnerUserID) ||
			(f.AgentName != "" && r.AgentName != f.AgentName) || (f.RunID != "" && r.RunID != f.RunID) ||
			(!f.ActiveAt.IsZero() && !r.Active(dbTime(f.ActiveAt))) || (f.BeforeID != 0 && r.ID >= f.BeforeID) {
			continue
		}
		if out = append(out, cloneAgentRun(r)); len(out) == limit {
			break
		}
	}
	return out, nil
}

// ActiveAgentRuns implements meta.AgentRuns.
func (s *Store) ActiveAgentRuns(_ context.Context, ids []int64, now time.Time) ([]int64, error) {
	x := &s.agentRuns
	x.mu.Lock()
	defer x.mu.Unlock()
	out := []int64{}
	for _, r := range x.runs {
		if r.Active(dbTime(now)) && slices.Contains(ids, r.ID) {
			out = append(out, r.ID)
		}
	}
	return out, nil
}

// RevokeAgentRun implements meta.AgentRuns.
func (s *Store) RevokeAgentRun(_ context.Context, id int64, by string, at time.Time) (meta.AgentRun, error) {
	if by == "" || !storableAll(by) || at.IsZero() {
		return meta.AgentRun{}, fmt.Errorf("revoke agent run: %w", meta.ErrInvalid)
	}
	x := &s.agentRuns
	x.mu.Lock()
	defer x.mu.Unlock()
	i := slices.IndexFunc(x.runs, func(r meta.AgentRun) bool { return r.ID == id })
	if i < 0 {
		return meta.AgentRun{}, notFound("revoke agent run %d", id)
	}
	if r := &x.runs[i]; r.RevokedAt.IsZero() {
		r.RevokedAt, r.RevokedBy = dbTime(at), by
	}
	return cloneAgentRun(x.runs[i]), nil
}

// DeleteAgentRuns implements meta.AgentRuns.
func (s *Store) DeleteAgentRuns(_ context.Context, expiredBefore time.Time) (int64, error) {
	x := &s.agentRuns
	x.mu.Lock()
	defer x.mu.Unlock()
	n := len(x.runs)
	x.runs = slices.DeleteFunc(x.runs, func(r meta.AgentRun) bool { return r.ExpiresAt.Before(dbTime(expiredBefore)) })
	return int64(n - len(x.runs)), nil
}
