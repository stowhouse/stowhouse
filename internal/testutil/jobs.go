package testutil

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// PutJobRun implements meta.JobRuns.
func (s *Store) PutJobRun(ctx context.Context, job, trigger string, took time.Duration, reason string) error {
	if job == "" || trigger == "" || !storableAll(job, trigger, reason) {
		return fmt.Errorf("job run: %w", meta.ErrInvalid)
	}
	now, err := s.GCClock(ctx)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := meta.JobRun{Job: job, Trigger: trigger, StartedAt: dbTime(now.Add(-max(took, 0))), FinishedAt: now, LastSuccessAt: now, Failed: reason != "", Error: reason}
	if r.Failed {
		r.LastSuccessAt = s.jobRuns[job].LastSuccessAt
	}
	if s.jobRuns == nil {
		s.jobRuns = map[string]meta.JobRun{}
	}
	s.jobRuns[job] = r
	return nil
}

// ListJobRuns implements meta.JobRuns.
func (s *Store) ListJobRuns(context.Context) (map[string]meta.JobRun, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := maps.Clone(s.jobRuns)
	if out == nil {
		out = map[string]meta.JobRun{}
	}
	return out, nil
}

// LastGCRun implements meta.JobRuns.
func (s *Store) LastGCRun(ctx context.Context) (meta.JobRun, error) {
	runs, err := s.ListGCRuns(ctx, 10000)
	if err != nil {
		return meta.JobRun{}, err
	}
	var out meta.JobRun
	for i, r := range runs {
		if i == 0 {
			out = meta.JobRun{Trigger: r.Trigger, StartedAt: r.StartedAt, FinishedAt: r.FinishedAt, Failed: r.Error != ""}
		}
		if !r.FinishedAt.IsZero() && r.Error == "" {
			out.LastSuccessAt = r.FinishedAt
			break
		}
	}
	return out, nil
}

// LastRetentionRun implements meta.JobRuns.
func (s *Store) LastRetentionRun(ctx context.Context, triggers []string, among bool) (meta.JobRun, error) {
	runs, err := s.ListRetentionRuns(ctx, 10000)
	if err != nil {
		return meta.JobRun{}, err
	}
	var out meta.JobRun
	for _, r := range runs {
		if slices.Contains(triggers, r.Trigger) != among {
			continue
		}
		if out.StartedAt.IsZero() {
			out = meta.JobRun{Trigger: r.Trigger, StartedAt: r.StartedAt, FinishedAt: r.FinishedAt, Failed: r.State == meta.RetentionFailed}
		}
		if r.State == meta.RetentionDone {
			out.LastSuccessAt = r.FinishedAt
			break
		}
	}
	return out, nil
}

// HeldLocks implements meta.JobRuns.
func (s *Store) HeldLocks(_ context.Context, names []string) (map[string]bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]bool{}
	for _, n := range names {
		if s.locks[n] {
			out[n] = true
		}
	}
	return out, nil
}
