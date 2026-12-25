package testutil

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
)

var _ meta.AuditChain = (*Store)(nil)

// auditChain is the audit log's hash chain in memory (ADR 0146), guarded
// by Store.mu.
type auditChain struct {
	active      bool
	low         int64
	links       []meta.AuditChainEntry // Without Event.
	headSeq     int64
	headHash    string
	headMaxID   int64
	anchorSeq   int64
	anchorID    int64
	checkpoints []meta.AuditCheckpoint
}

// EditAudit lets a test change the stored audit rows behind the store's
// back, as somebody with access to the database could.
func (s *Store) EditAudit(edit func([]meta.AuditEvent) []meta.AuditEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.audit = edit(s.audit)
}

// EditAuditChain is EditAudit for the links and the checkpoints.
func (s *Store) EditAuditChain(edit func(links []meta.AuditChainEntry, checkpoints []meta.AuditCheckpoint) ([]meta.AuditChainEntry, []meta.AuditCheckpoint)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.chain.links, s.chain.checkpoints = edit(s.chain.links, s.chain.checkpoints)
}

// SetAuditChainActive implements meta.AuditChain.
func (s *Store) SetAuditChainActive(_ context.Context, active bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.chain.active = active
	return nil
}

// AuditChainState implements meta.AuditChain.
func (s *Store) AuditChainState(context.Context) (meta.AuditChainState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.chainState(), nil
}

func (s *Store) chainState() meta.AuditChainState {
	c := &s.chain
	st := meta.AuditChainState{Active: c.active, LowID: c.low, HeadSeq: c.headSeq, HeadHash: c.headHash, HeadMaxID: c.headMaxID,
		AnchorSeq: c.anchorSeq, AnchorID: c.anchorID, Now: dbTime(time.Now())}
	if st.HeadHash == "" {
		st.HeadHash = meta.AuditChainGenesis
	}
	if n := len(c.checkpoints); n > 0 {
		st.CheckpointSeq, st.CheckpointAt = c.checkpoints[n-1].Seq, c.checkpoints[n-1].Time
	}
	return st
}

func (s *Store) linked(id int64) bool {
	return slices.ContainsFunc(s.chain.links, func(l meta.AuditChainEntry) bool { return l.AuditID == id })
}

// SealAudit implements meta.AuditChain.
func (s *Store) SealAudit(_ context.Context, settledID int64, limit int) (int, error) {
	if limit <= 0 {
		return 0, fmt.Errorf("%w: seal audit: limit %d", meta.ErrInvalid, limit)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c := &s.chain
	prev := s.chainState().HeadHash
	n, last := 0, int64(0)
	for _, e := range s.audit {
		if n == limit {
			break
		}
		if e.ID <= c.low || s.linked(e.ID) {
			continue
		}
		hash, err := meta.AuditChainHash(prev, c.headSeq+1, e)
		if err != nil {
			return 0, err
		}
		c.headSeq++
		prev, last = hash, e.ID
		c.links = append(c.links, meta.AuditChainEntry{Seq: c.headSeq, AuditID: e.ID, Hash: hash})
		c.headHash, c.headMaxID = hash, max(c.headMaxID, e.ID)
		n++
	}
	through := settledID
	if n == limit {
		through = min(through, last)
	}
	c.low = max(c.low, through)
	return n, nil
}

// AuditChainEntries implements meta.AuditChain.
func (s *Store) AuditChainEntries(_ context.Context, afterSeq int64, limit int) ([]meta.AuditChainEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	links := slices.Clone(s.chain.links)
	slices.SortStableFunc(links, func(a, b meta.AuditChainEntry) int { return cmp.Compare(a.Seq, b.Seq) })
	var out []meta.AuditChainEntry
	for _, l := range links {
		if l.Seq <= afterSeq {
			continue
		}
		if len(out) == limit {
			break
		}
		if i := slices.IndexFunc(s.audit, func(e meta.AuditEvent) bool { return e.ID == l.AuditID }); i >= 0 {
			e := s.audit[i]
			l.Event = &e
		}
		out = append(out, l)
	}
	return out, nil
}

// AuditChainLinks implements meta.AuditChain.
func (s *Store) AuditChainLinks(_ context.Context, ids []int64) (map[int64]meta.AuditChainLink, int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[int64]meta.AuditChainLink{}
	for _, l := range s.chain.links {
		if slices.Contains(ids, l.AuditID) {
			out[l.AuditID] = meta.AuditChainLink{Seq: l.Seq, Hash: l.Hash}
		}
	}
	return out, s.chain.low, nil
}

// AuditUnchained implements meta.AuditChain.
func (s *Store) AuditUnchained(_ context.Context, afterID, throughID int64) (first, n int64, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.audit {
		if e.ID > afterID && e.ID <= throughID && !s.linked(e.ID) {
			if n == 0 || e.ID < first {
				first = e.ID
			}
			n++
		}
	}
	return first, n, nil
}

// PutAuditCheckpoint implements meta.AuditChain.
func (s *Store) PutAuditCheckpoint(_ context.Context, cp meta.AuditCheckpoint) error {
	if err := cp.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c := &s.chain
	if c.headSeq != cp.Seq || c.headHash != cp.Hash || c.headMaxID != cp.MaxID {
		return fmt.Errorf("%w: the audit chain's head is not at %d any more", meta.ErrConflict, cp.Seq)
	}
	if n := len(c.checkpoints); n > 0 && c.checkpoints[n-1].Seq == cp.Seq {
		return nil
	}
	cp.Time = dbTime(cp.Time)
	c.checkpoints = append(c.checkpoints, cp)
	return nil
}

// AuditCheckpoints implements meta.AuditChain.
func (s *Store) AuditCheckpoints(_ context.Context, fromSeq int64, limit int) ([]meta.AuditCheckpoint, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []meta.AuditCheckpoint
	for _, cp := range s.chain.checkpoints {
		if cp.Seq >= fromSeq && len(out) < limit {
			out = append(out, cp)
		}
	}
	return out, nil
}

// AdvanceAuditAnchor implements meta.AuditChain.
func (s *Store) AdvanceAuditAnchor(_ context.Context, cutoff time.Time) (meta.AuditChainState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := &s.chain
	if !c.active {
		return s.chainState(), nil
	}
	for _, cp := range c.checkpoints {
		if cp.Time.Before(cutoff) && cp.Seq > c.anchorSeq {
			c.anchorSeq, c.anchorID = cp.Seq, cp.MaxID
			c.low = max(c.low, cp.MaxID)
		}
	}
	c.links = slices.DeleteFunc(c.links, func(l meta.AuditChainEntry) bool { return l.Seq <= c.anchorSeq })
	c.checkpoints = slices.DeleteFunc(c.checkpoints, func(cp meta.AuditCheckpoint) bool { return cp.Seq < c.anchorSeq })
	return s.chainState(), nil
}

// RewindAuditChain sets the recorded head of the chain, as somebody who
// cut its tail and wanted to hide that would.
func (s *Store) RewindAuditChain(seq int64, hash string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.chain.headSeq, s.chain.headHash = seq, hash
}
