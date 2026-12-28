package retention

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// auditUnit records one deleted unit: its coordinates (or tag or digest),
// the reason, the run and what it held (ADR 0040, section 6).
func (r *Retention) auditUnit(ctx context.Context, run *Run, repo string, u unit) {
	action := meta.ActionRetentionDelete
	// The stored row holds the reason alone, so the unit kind is in it as
	// well as in the log line: a SNAPSHOT build and a version share the
	// coordinates' shape.
	reason := fmt.Sprintf("run %d: %s; kind %s", run.rep.ID, u.deleteReason, u.kind)
	switch u.kind {
	case meta.RetentionKindTag:
		action = meta.ActionRetentionUntag
		reason += "; named " + u.digest.String()
	default:
		if len(u.files) > 0 {
			parts := make([]string, len(u.files))
			for i, f := range u.files {
				parts[i] = fmt.Sprintf("%s %s %d", f.Path, f.Digest, f.Size)
			}
			reason += "; files: " + strings.Join(parts, ", ")
		}
	}
	r.activity(ctx, run.rep.Principal, repo, action, coord.Coordinates{Ecosystem: u.eco, Name: u.name, Version: u.version}, reason,
		slog.String("kind", u.kind))
}

// auditPackage records the units of one proxy package a run deleted, for a
// block that audits per package.
func (r *Retention) auditPackage(ctx context.Context, run *Run, repo string, t *packageTally) {
	reason := fmt.Sprintf("run %d: deleted %d cached versions, %d files, %d bytes", run.rep.ID, t.units, t.files, t.bytes)
	r.activity(ctx, run.rep.Principal, repo, meta.ActionRetentionDelete, coord.Coordinates{Ecosystem: t.eco, Name: t.name}, reason)
}

// auditRun records the run with its counts per repository and any brake,
// arming or refusal.
func (r *Retention) auditRun(ctx context.Context, rep meta.RetentionRun) {
	var b strings.Builder
	fmt.Fprintf(&b, "run %d mode=%s trigger=%s force=%t", rep.ID, rep.Mode, rep.Trigger, rep.Forced)
	if rep.Summary.Refused != "" {
		fmt.Fprintf(&b, " refused=%q", rep.Summary.Refused)
	}
	for _, s := range rep.Summary.Repos {
		fmt.Fprintf(&b, "; %s: considered=%d delete=%d deleted=%d protected=%d kept=%d dry_run=%t armed=%t",
			s.Repo, s.Considered, s.Delete, s.Deleted, s.Protected, s.KeptOnRecheck, s.DryRun, s.Armed)
		if s.Brake != "" {
			fmt.Fprintf(&b, " brake=%q", s.Brake)
		}
	}
	if rep.Error != "" {
		b.WriteString("; error=" + rep.Error)
	}
	r.activity(ctx, rep.Principal, "", meta.ActionRetentionRun, coord.Coordinates{Ecosystem: meta.AuditEcosystemRetention, Name: "run"}, b.String())
}

func (r *Retention) activity(ctx context.Context, principal, repo, action string, c coord.Coordinates, reason string, attrs ...slog.Attr) {
	if r.audit == nil {
		return
	}
	err := r.audit.Activity(ctx, audit.Request{Repo: repo, Principal: principal}, audit.Activity{Action: action, Coordinates: c, Reason: reason, Attrs: attrs})
	if err != nil {
		r.log.LogAttrs(ctx, slog.LevelWarn, "retention: audit failed", slog.String("error", err.Error()))
	}
}

// RunScheduled runs retention in the configured mode every interval until
// ctx ends, when retention.enabled is set; a run another replica holds is
// skipped.
func (r *Retention) RunScheduled(ctx context.Context) {
	if !r.cfg.Enabled {
		return
	}
	t := time.NewTicker(r.cfg.Interval.Std())
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			r.Shutdown()
			return
		case <-t.C:
			run, err := r.Start(ctx, Request{Mode: r.cfg.Mode, Trigger: TriggerSchedule})
			switch {
			case errors.Is(err, ErrBusy):
				r.log.LogAttrs(ctx, slog.LevelDebug, "retention: another replica is running")
			case errors.Is(err, context.Canceled) && ctx.Err() != nil:
			case err != nil:
				r.log.LogAttrs(ctx, slog.LevelWarn, "retention: scheduled run failed to start", slog.String("error", err.Error()))
			default:
				_, _ = run.Wait()
			}
		}
	}
}

// Runs returns the newest runs first, at most limit.
func (r *Retention) Runs(ctx context.Context, limit int) ([]meta.RetentionRun, error) {
	return r.store.ListRetentionRuns(ctx, limit)
}

// RunByID returns one run, or an error wrapping meta.ErrNotFound.
func (r *Retention) RunByID(ctx context.Context, id int64) (meta.RetentionRun, error) {
	return r.store.GetRetentionRun(ctx, id)
}

// Items returns a page of a run's items.
func (r *Retention) Items(ctx context.Context, f meta.RetentionItemFilter) (meta.RetentionItemPage, error) {
	return r.store.ListRetentionItems(ctx, f)
}

// LastReport returns the newest of the last retention runs that reported
// on repo, with its part of the summary; found is false when none of
// them did. Eviction runs are not among them (see LastEviction): the
// arming in their summaries is eviction's, not the arming of the
// repository's retention block.
func (r *Retention) LastReport(ctx context.Context, repo string) (run meta.RetentionRun, sum meta.RetentionRepoSummary, found bool, err error) {
	return r.lastReport(ctx, repo, false)
}

// LastEviction is LastReport for eviction runs (a proxy's
// cache.evict_interval, ADR 0044 section 4a): Armed and ArmedSince in
// its summary are the arming of eviction on its own schedule.
func (r *Retention) LastEviction(ctx context.Context, repo string) (run meta.RetentionRun, sum meta.RetentionRepoSummary, found bool, err error) {
	return r.lastReport(ctx, repo, true)
}

// IsEvictionTrigger reports whether a run recorded with trigger is an
// eviction run.
func IsEvictionTrigger(trigger string) bool { return trigger == TriggerEvict || trigger == TriggerFill }

func (r *Retention) lastReport(ctx context.Context, repo string, eviction bool) (run meta.RetentionRun, sum meta.RetentionRepoSummary, found bool, err error) {
	// Most repositories are in one of the newest runs. Eviction runs
	// (evictor.go) report on proxies over budget only and can be many, so
	// a repository not found there is looked for further back.
	for _, limit := range []int{lastReportRuns, lastReportRunsMax} {
		runs, err := r.store.ListRetentionRuns(ctx, limit)
		if err != nil {
			return run, sum, false, err
		}
		for _, rn := range runs {
			if IsEvictionTrigger(rn.Trigger) != eviction {
				continue
			}
			for _, s := range rn.Summary.Repos {
				if s.Repo == repo {
					return rn, s, true, nil
				}
			}
		}
		if len(runs) < limit {
			break
		}
	}
	return run, sum, false, nil
}

// lastReportRuns is how many of the newest runs LastReport looks through
// first, and lastReportRunsMax how many when the repository is in none
// of those.
const (
	lastReportRuns    = 50
	lastReportRunsMax = 2000
)
