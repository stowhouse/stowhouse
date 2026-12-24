package testutil

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// policyApprovals is the in-memory meta.PolicyApprovals of Store, with the
// documented semantics, so that Servers sharing one Store see one
// another's approvals like replicas sharing a database.
type policyApprovals struct {
	mu   sync.Mutex
	gen  int64
	rows map[string]meta.PolicyApproval
}

func cloneApproval(a meta.PolicyApproval) meta.PolicyApproval {
	a.Versions, a.Rules = slices.Clone(a.Versions), slices.Clone(a.Rules)
	return a
}

// sorted returns the rows in ID order. p.mu is held.
func (p *policyApprovals) sorted() []meta.PolicyApproval {
	out := make([]meta.PolicyApproval, 0, len(p.rows))
	for _, a := range p.rows {
		out = append(out, cloneApproval(a))
	}
	slices.SortFunc(out, func(a, b meta.PolicyApproval) int {
		switch {
		case a.ID < b.ID:
			return -1
		case a.ID > b.ID:
			return 1
		}
		return 0
	})
	return out
}

// CreatePolicyApproval implements meta.PolicyApprovals.
func (s *Store) CreatePolicyApproval(_ context.Context, sp meta.PolicyApprovalSpec) (meta.PolicyApproval, error) {
	sp, err := meta.NormalizePolicyApprovalSpec(sp)
	if err != nil {
		return meta.PolicyApproval{}, err
	}
	p := &s.approvals
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, dup := p.rows[sp.ID]; dup {
		return meta.PolicyApproval{}, fmt.Errorf("testutil: create policy approval %q: the id is in use: %w", sp.ID, meta.ErrConflict)
	}
	p.gen++
	at := dbTime(sp.Time)
	a := meta.PolicyApproval{
		ID: sp.ID, Repo: sp.Repo, Ecosystem: sp.Ecosystem, Package: sp.Package, Versions: sp.Versions, Rules: sp.Rules,
		Advisory: sp.Advisory, KnownExploited: sp.KnownExploited, Reason: sp.Reason, Expires: dbTime(sp.Expires), CreatedBy: sp.Actor, CreatedAt: at, UpdatedBy: sp.Actor, UpdatedAt: at,
		Version: p.gen,
	}
	if p.rows == nil {
		p.rows = map[string]meta.PolicyApproval{}
	}
	p.rows[a.ID] = a
	return cloneApproval(a), nil
}

// UpdatePolicyApproval implements meta.PolicyApprovals.
func (s *Store) UpdatePolicyApproval(_ context.Context, sp meta.PolicyApprovalSpec) (meta.PolicyApproval, bool, error) {
	sp, err := meta.NormalizePolicyApprovalSpec(sp)
	if err != nil {
		return meta.PolicyApproval{}, false, err
	}
	p := &s.approvals
	p.mu.Lock()
	defer p.mu.Unlock()
	a, ok := p.rows[sp.ID]
	switch {
	case !ok:
		return meta.PolicyApproval{}, false, fmt.Errorf("testutil: update policy approval %q: %w", sp.ID, meta.ErrNotFound)
	case !a.RevokedAt.IsZero():
		return meta.PolicyApproval{}, false, fmt.Errorf("testutil: update policy approval %q: it is revoked: %w", sp.ID, meta.ErrConflict)
	case meta.SamePolicyApproval(sp, a):
		return cloneApproval(a), false, nil
	}
	p.gen++
	a.Repo, a.Ecosystem, a.Package, a.Versions, a.Rules = sp.Repo, sp.Ecosystem, sp.Package, sp.Versions, sp.Rules
	a.Advisory, a.KnownExploited = sp.Advisory, sp.KnownExploited
	a.Reason, a.Expires, a.UpdatedBy, a.UpdatedAt = sp.Reason, dbTime(sp.Expires), sp.Actor, dbTime(sp.Time)
	a.ExpiredAt, a.Version = time.Time{}, p.gen
	p.rows[a.ID] = a
	return cloneApproval(a), true, nil
}

// RevokePolicyApproval implements meta.PolicyApprovals.
func (s *Store) RevokePolicyApproval(_ context.Context, id, actor, note string, at time.Time) (meta.PolicyApproval, bool, error) {
	if err := meta.ValidatePolicyApprovalRevoke(id, actor, note, at); err != nil {
		return meta.PolicyApproval{}, false, err
	}
	p := &s.approvals
	p.mu.Lock()
	defer p.mu.Unlock()
	a, ok := p.rows[id]
	switch {
	case !ok:
		return meta.PolicyApproval{}, false, fmt.Errorf("testutil: revoke policy approval %q: %w", id, meta.ErrNotFound)
	case !a.RevokedAt.IsZero():
		return cloneApproval(a), false, nil
	}
	p.gen++
	a.RevokedBy, a.RevokedAt, a.RevokeNote, a.Version = actor, dbTime(at), note, p.gen
	p.rows[id] = a
	return cloneApproval(a), true, nil
}

// GetPolicyApproval implements meta.PolicyApprovals.
func (s *Store) GetPolicyApproval(_ context.Context, id string) (meta.PolicyApproval, error) {
	p := &s.approvals
	p.mu.Lock()
	defer p.mu.Unlock()
	a, ok := p.rows[id]
	if !ok {
		return meta.PolicyApproval{}, fmt.Errorf("testutil: policy approval %q: %w", id, meta.ErrNotFound)
	}
	return cloneApproval(a), nil
}

// ListPolicyApprovals implements meta.PolicyApprovals.
func (s *Store) ListPolicyApprovals(_ context.Context, f meta.PolicyApprovalFilter) ([]meta.PolicyApproval, error) {
	if err := meta.ValidatePolicyApprovalState(f.State); err != nil {
		return nil, err
	}
	out := []meta.PolicyApproval{}
	if !storableAll(f.AfterID) {
		return out, nil
	}
	limit := f.Limit
	if limit <= 0 {
		limit = meta.DefaultPolicyApprovalLimit
	}
	p := &s.approvals
	p.mu.Lock()
	defer p.mu.Unlock()
	now := dbTime(f.Now)
	for _, a := range p.sorted() {
		if a.ID <= f.AfterID || (f.State != "" && a.State(now) != f.State) {
			continue
		}
		out = append(out, a)
		if len(out) == limit {
			break
		}
	}
	return out, nil
}

// ListLivePolicyApprovals implements meta.PolicyApprovals.
func (s *Store) ListLivePolicyApprovals(_ context.Context, now time.Time) ([]meta.PolicyApproval, int64, error) {
	p := &s.approvals
	p.mu.Lock()
	defer p.mu.Unlock()
	out := []meta.PolicyApproval{}
	for _, a := range p.sorted() {
		if a.State(dbTime(now)) == meta.ApprovalActive {
			out = append(out, a)
		}
	}
	return out, p.gen, nil
}

// PolicyApprovalGeneration implements meta.PolicyApprovals.
func (s *Store) PolicyApprovalGeneration(context.Context) (int64, error) {
	p := &s.approvals
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.gen, nil
}

// ExpirePolicyApprovals implements meta.PolicyApprovals.
func (s *Store) ExpirePolicyApprovals(_ context.Context, now time.Time) ([]meta.PolicyApproval, error) {
	p := &s.approvals
	p.mu.Lock()
	defer p.mu.Unlock()
	now = dbTime(now)
	out := []meta.PolicyApproval{}
	for _, a := range p.sorted() {
		if a.RevokedAt.IsZero() && a.ExpiredAt.IsZero() && !a.Expires.After(now) {
			a.ExpiredAt = now
			p.rows[a.ID] = cloneApproval(a)
			out = append(out, a)
		}
	}
	return out, nil
}
