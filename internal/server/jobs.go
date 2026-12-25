package server

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auditlog"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/exploit"
	"github.com/stowhouse/stowhouse/internal/format/oci"
	"github.com/stowhouse/stowhouse/internal/gc"
	"github.com/stowhouse/stowhouse/internal/jobs"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/osv"
	"github.com/stowhouse/stowhouse/internal/replication"
	"github.com/stowhouse/stowhouse/internal/retention"
	"github.com/stowhouse/stowhouse/internal/usage"
	"github.com/stowhouse/stowhouse/internal/webhook"
)

// setupJobs creates the service that lists and starts the background jobs
// (ADR 0116). Every job Serve starts for the cluster is in backgroundJobs;
// loops that only refresh this node's memory are not.
func (s *Server) setupJobs() (err error) {
	s.jobs, err = jobs.New(jobs.Options{Store: s.meta, Jobs: s.backgroundJobs, Logger: s.log,
		Audit: func(ctx context.Context, c jobs.Caller, id string) error {
			return s.audit.Activity(audit.WithOwner(ctx, c.Principal, c.OwnerUserID), audit.Request{Principal: c.Principal}, audit.Activity{
				Action: meta.ActionJobRun, Coordinates: coord.Coordinates{Ecosystem: meta.AuditEcosystemJobs, Name: id},
				Reason: "started the background job ahead of its schedule"})
		}})
	if err != nil {
		return fmt.Errorf("server: %w", err)
	}
	return nil
}

// unless returns why when on is false.
func unless(on bool, why string) string {
	if on {
		return ""
	}
	return why
}

// backgroundJobs are the jobs in the order they are listed.
func (s *Server) backgroundJobs() []jobs.Job {
	c := s.cfg
	collect := func(f func(context.Context) (int64, bool, error)) func(context.Context) error {
		return func(ctx context.Context) error { _, _, err := f(ctx); return err }
	}
	const gcInterval = "policy.gc_interval"
	out := []jobs.Job{
		{ID: jobs.BlobGC, Description: "Deletes stored files that nothing links any more.",
			Setting: "gc.interval", Interval: c.GC.Interval.Std(), Disabled: unless(c.GC.Enabled, "gc.enabled is false"),
			Mode: c.GC.Mode, Deletes: c.GC.Mode == meta.GCModeDelete, Lock: meta.LockBlobGC,
			Last: s.lastGC, Start: s.startGC},
		{ID: jobs.Retention, Description: "Applies the retention rules of the repositories.",
			Setting: "retention.interval", Interval: c.Retention.Interval.Std(), Disabled: unless(c.Retention.Enabled, "retention.enabled is false"),
			Mode: c.Retention.Mode, Deletes: c.Retention.Mode == meta.RetentionModeDelete, Lock: meta.LockRetention,
			Last: s.lastRetention(false), Start: s.startRetention},
		{ID: jobs.CacheEviction, Description: "Evicts files from proxies that are over cache.max_bytes. The last run is the last that had something to evict.",
			Setting: "repositories[].cache.evict_interval", Disabled: unless(s.evicts(), "no proxy has cache.max_bytes and cache.evict_interval"),
			Deletes: true, Lock: meta.LockEviction, Last: s.lastRetention(true),
			Manual: "it checks each proxy by itself, at its interval and after it stored files"},
		{ID: jobs.UsageReconcile, Description: "Recomputes the storage usage of every repository.",
			Setting: "usage.reconcile_interval", Interval: c.Usage.ReconcileInterval.Std(), Disabled: unless(c.Usage.ReconcileInterval > 0, "usage.reconcile_interval is 0"),
			Lock: meta.LockUsageReconcile, Run: func(ctx context.Context) error {
				_, err := s.usage.Reconcile(ctx)
				if errors.Is(err, usage.ErrBusy) {
					return nil
				}
				return err
			}},
		{ID: jobs.BlobScrub, Description: "Reads stored files again and reports those that are missing or damaged.",
			Setting: "gc.scrub.interval", Interval: c.GC.Scrub.Interval.Std(), Disabled: unless(c.GC.Scrub.Enabled, "gc.scrub.enabled is false"),
			Lock: meta.LockBlobScrub, Last: s.lastScrub, Run: s.blobGC.ScrubNow},
		{ID: jobs.PinPurge, Description: "Removes expired holds on files that were being stored.",
			Interval: gc.PinPurgeInterval, Lock: meta.LockBlobPinGC, Run: s.blobGC.PurgePins},
	}
	out = append(out, s.osvJobs()...)
	out = append(out, s.exploitJobs()...)
	scan := jobs.Job{ID: jobs.Rescan, Description: "Scans SBOMs that are new, or whose last scan is older than scan.interval or the scanner's database.",
		Setting: "scan.poll_interval", Interval: c.Scan.PollInterval.Std(), Disabled: unless(s.rescanner != nil, "scan.enabled is false"), Lock: meta.LockScanRescan}
	if s.rescanner != nil {
		scan.Run = func(ctx context.Context) error { _, err := s.rescanner.Round(ctx); return err }
	}
	out = append(out, scan)
	inspect := jobs.Job{ID: jobs.ContentInspect, Description: "Reads stored archives and images that have not been inspected: writes an SBOM of what is inside and reports secrets.",
		Setting: "inspect.poll_interval", Interval: c.Inspect.PollInterval.Std(), Disabled: unless(s.inspector != nil, "inspect.enabled is false"), Lock: meta.LockInspect}
	if s.inspector != nil {
		inspect.Run = func(ctx context.Context) error { _, err := s.inspector.Round(ctx); return err }
	}
	out = append(out, inspect)
	out = append(out, s.replicationJobs()...)
	out = append(out, s.auditJobs()...)
	out = append(out, s.webhookJobs()...)
	return append(out,
		jobs.Job{ID: jobs.SearchBackfill, Description: "Adds packages the search index misses to it.",
			Interval: searchBackfillInterval, Disabled: unless(s.repositoriesComplete(), "the repositories are not all loaded yet"), Lock: meta.LockSearchBackfill,
			Run: func(ctx context.Context) error { _, err := s.backfillSearch(ctx); return err }},
		jobs.Job{ID: jobs.DecisionGC, Description: "Deletes expired policy decisions.",
			Setting: gcInterval, Interval: c.Policy.GCInterval.Std(), Lock: meta.LockDecisionGC, Run: collect(s.gc.CollectOnce)},
		jobs.Job{ID: jobs.NegativeGC, Description: "Deletes expired records of what an upstream does not have.",
			Setting: gcInterval, Interval: c.Policy.GCInterval.Std(), Lock: meta.LockDocumentGC, Run: collect(s.negGC.CollectOnce)},
		jobs.Job{ID: jobs.SessionGC, Description: "Deletes expired sign-in sessions.",
			Setting: gcInterval, Interval: c.Policy.GCInterval.Std(), Lock: meta.LockSessionGC, Run: collect(s.sessGC.CollectOnce)},
		jobs.Job{ID: jobs.AgentRunGC, Description: "Deletes agent runs that expired more than 30 days ago.",
			Setting: gcInterval, Interval: c.Policy.GCInterval.Std(), Lock: meta.LockAgentRunGC, Run: collect(s.runGC.CollectOnce)},
		jobs.Job{ID: jobs.TrashPurge, Description: "Deletes for good what has been in the trash for longer than its retention.",
			Setting: "trash.purge_interval", Interval: c.Trash.PurgeInterval.Std(), Deletes: true, Lock: meta.LockTrashPurge, Run: collect(s.trash.PurgeOnce)},
		jobs.Job{ID: jobs.UploadSweep, Description: "Deletes expired container image uploads that were never finished.",
			Setting: gcInterval, Interval: c.Policy.GCInterval.Std(),
			Run: func(ctx context.Context) error { _, err := oci.SweepUploadsOnce(ctx, s.meta, s.jobRuns); return err }},
	)
}

func (s *Server) evicts() bool {
	for _, r := range s.repositories() {
		if r.CacheEvictInterval() > 0 {
			return true
		}
	}
	return false
}

// shown gives a failed run read from a history the one text that may be
// shown of it: the history's own can name hosts and paths.
func shown(r meta.JobRun, err error) (jobs.Last, error) {
	if r.Failed {
		r.Error = jobs.ReasonOther
	}
	return jobs.Last{Run: r}, err
}

func (s *Server) lastGC(ctx context.Context, _ meta.JobRun) (jobs.Last, error) {
	return shown(s.meta.LastGCRun(ctx))
}

func (s *Server) lastRetention(eviction bool) func(context.Context, meta.JobRun) (jobs.Last, error) {
	return func(ctx context.Context, _ meta.JobRun) (jobs.Last, error) {
		return shown(s.meta.LastRetentionRun(ctx, []string{retention.TriggerEvict, retention.TriggerFill}, eviction))
	}
}

// startGC and startRetention start the run the schedule starts: in the
// configured mode and never forced past a brake.
func (s *Server) startGC(c jobs.Caller) error {
	_, err := s.blobGC.StartBackground(gc.Request{Mode: s.cfg.GC.Mode, Trigger: gc.TriggerAPI, Principal: c.Principal, OwnerUserID: c.OwnerUserID})
	switch {
	case errors.Is(err, gc.ErrBusy):
		return jobs.ErrBusy
	case errors.Is(err, gc.ErrUnsupported):
		return fmt.Errorf("%w: %w", jobs.ErrNotRunnable, gc.ErrUnsupported)
	}
	return err
}

func (s *Server) startRetention(c jobs.Caller) error {
	_, err := s.retention.StartBackground(retention.Request{Mode: s.cfg.Retention.Mode, Trigger: retention.TriggerAPI, Principal: c.Principal, OwnerUserID: c.OwnerUserID})
	if errors.Is(err, retention.ErrBusy) {
		return jobs.ErrBusy
	}
	return err
}

// lastScrub adds the cycle's state to the recorded passes: a cycle can take
// days and many passes, and one from before this release is only there.
func (s *Server) lastScrub(ctx context.Context, r meta.JobRun) (jobs.Last, error) {
	st, err := s.meta.BlobScrubState(ctx)
	if err != nil {
		return jobs.Last{}, err
	}
	if r.StartedAt.IsZero() && !st.LastCompletedAt.IsZero() {
		r = meta.JobRun{StartedAt: st.LastStartedAt, FinishedAt: st.LastCompletedAt}
	}
	if st.LastCompletedAt.After(r.LastSuccessAt) {
		r.LastSuccessAt = st.LastCompletedAt
	}
	l := jobs.Last{Run: r, InProgress: !st.StartedAt.IsZero()}
	if !st.LastStartedAt.IsZero() {
		l.Next = st.LastStartedAt.Add(s.cfg.GC.Scrub.Interval.Std())
	}
	return l, nil
}

func (s *Server) osvJobs() []jobs.Job {
	const what = "Downloads the OSV feed of malicious and vulnerable packages of this ecosystem."
	if s.syncer == nil {
		return []jobs.Job{{ID: jobs.OSVSync, Description: "Downloads the OSV feeds of malicious and vulnerable packages.",
			Setting: "osv.sync_interval", Interval: s.cfg.OSV.SyncInterval.Std(), Disabled: "osv.enabled is false"}}
	}
	var out []jobs.Job
	for _, eco := range s.cfg.OSV.Ecosystems {
		out = append(out, jobs.Job{ID: jobs.ID(jobs.OSVSync, eco), Description: what,
			Setting: "osv.sync_interval", Interval: s.cfg.OSV.SyncInterval.Std(), Lock: osv.LockName(eco),
			Last: func(ctx context.Context, _ meta.JobRun) (jobs.Last, error) { return s.lastOSV(ctx, eco) },
			Run: func(ctx context.Context) error {
				r, err := s.syncer.SyncOnce(ctx, eco)
				return errors.Join(err, r.Err)
			}})
	}
	return out
}

// exploitJobs are the syncs of the exploit feeds (ADR 0099), each at its own
// interval.
func (s *Server) exploitJobs() []jobs.Job {
	var out []jobs.Job
	for _, sy := range s.exploits {
		feed, block, what := sy.Feed(), s.cfg.ExploitFeeds.KEV, "Downloads CISA's catalog of known exploited vulnerabilities."
		if feed == meta.FeedEPSS {
			block, what = s.cfg.ExploitFeeds.EPSS, "Downloads FIRST's scores of how likely vulnerabilities are to be exploited (EPSS)."
		}
		every := block.SyncInterval.Std()
		out = append(out, jobs.Job{ID: jobs.ID(jobs.ExploitSync, feed), Description: what,
			Setting: "exploit_feeds." + feed + ".sync_interval", Interval: every, Lock: exploit.LockName(feed),
			Last: func(ctx context.Context, _ meta.JobRun) (jobs.Last, error) {
				return lastFeed(ctx, feed, every, s.meta.GetExploitFeed)
			},
			Run: func(ctx context.Context) error { _, err := sy.SyncOnce(ctx); return err }})
	}
	if out == nil {
		out = append(out, jobs.Job{ID: jobs.ExploitSync, Description: "Downloads what is known about the exploitation of vulnerabilities (KEV and EPSS).",
			Setting: "exploit_feeds", Disabled: "exploit_feeds.kev.enabled and exploit_feeds.epss.enabled are false"})
	}
	return out
}

func (s *Server) lastOSV(ctx context.Context, eco string) (jobs.Last, error) {
	states := []feedState{s.meta.GetFeedState}
	if s.cfg.OSV.Vulnerabilities {
		states = append(states, s.meta.GetVulnerabilityFeed)
	}
	return lastFeed(ctx, eco, s.cfg.OSV.SyncInterval.Std(), states...)
}

// feedState reads the state of one feed.
type feedState func(ctx context.Context, feed string) (meta.FeedState, error)

// lastFeed reads the last sync, one every interval, from the states of the
// feed. A sync that was tried less than half an interval ago is not repeated
// by the schedule, so the next can be that much later.
func lastFeed(ctx context.Context, feed string, every time.Duration, states ...feedState) (jobs.Last, error) {
	var r meta.JobRun
	for i, get := range states {
		st, err := get(ctx, feed)
		if errors.Is(err, meta.ErrNotFound) {
			r.LastSuccessAt = time.Time{}
			continue
		}
		if err != nil {
			return jobs.Last{}, err
		}
		if st.LastAttempt.After(r.StartedAt) {
			r.StartedAt, r.FinishedAt = st.LastAttempt, st.LastAttempt
		}
		if i == 0 || st.LastSuccess.Before(r.LastSuccessAt) {
			r.LastSuccessAt = st.LastSuccess
		}
		r.Failed = r.Failed || st.LastError != ""
	}
	l, err := shown(r, nil)
	if !r.StartedAt.IsZero() {
		l.Next = r.StartedAt.Add(every + every/2)
	}
	return l, err
}

func (s *Server) replicationJobs() []jobs.Job {
	const setting = "repositories[].replication.interval"
	var out []jobs.Job
	for _, p := range s.pullers {
		out = append(out, jobs.Job{ID: jobs.ID(jobs.Replication, p.Repo()), Description: "Pulls the changes of this repository from its source.",
			Setting: setting, Interval: p.Interval(), Lock: meta.LockReplication(p.Repo()), Last: s.lastReplication(p.Repo()), Run: p.CatchUp})
	}
	if out == nil {
		out = append(out, jobs.Job{ID: jobs.Replication, Description: "Pulls the changes of repositories from their sources.",
			Setting: setting, Disabled: "no repository has a replication block"})
	}
	take := jobs.Job{ID: jobs.ConfigReplication, Description: "Takes over the runtime rules, proxies and groups of another installation.",
		Setting: "replication.config.interval", Lock: meta.LockConfigReplication, Disabled: unless(s.configPuller != nil, "replication.config is not set")}
	if p := s.configPuller; p != nil {
		take.Interval, take.Last, take.Run = s.cfg.Replication.Config.Interval.Std(), s.lastConfigReplication, p.Round
	}
	out = append(out, take)
	prune := jobs.Job{ID: jobs.TombstonePrune, Description: "Deletes records of deletions that are older than replication.tombstone_retention.",
		Interval: replication.DefaultPruneInterval, Lock: meta.LockReplicationPrune,
		Disabled: unless(s.tombstones != nil, "replication.source is false or replication.tombstone_retention is not set")}
	if p := s.tombstones; p != nil {
		prune.Run = func(ctx context.Context) error { _, err := p.Now(ctx); return err }
		prune.Last = func(ctx context.Context, r meta.JobRun) (jobs.Last, error) {
			sched, err := s.meta.PruneSchedule(ctx)
			if err != nil || sched.NextRun.IsZero() {
				return jobs.Last{Run: r}, err
			}
			// A replica looks once an interval whether the time has come.
			return jobs.Last{Run: r, Next: sched.NextRun.Add(replication.DefaultPruneInterval)}, nil
		}
	}
	return append(out, prune)
}

// lastConfigReplication reads the state every round leaves.
func (s *Server) lastConfigReplication(ctx context.Context, _ meta.JobRun) (jobs.Last, error) {
	st, err := s.meta.GetConfigReplicationState(ctx)
	if errors.Is(err, meta.ErrNotFound) {
		return jobs.Last{}, nil
	}
	if err != nil {
		return jobs.Last{}, err
	}
	return shown(meta.JobRun{StartedAt: st.UpdatedAt, FinishedAt: st.UpdatedAt, LastSuccessAt: st.LastSuccess, Failed: st.LastError != ""}, nil)
}

// lastReplication takes the newer of the replication state, which has every
// success, and the recorded failures.
func (s *Server) lastReplication(repo string) func(context.Context, meta.JobRun) (jobs.Last, error) {
	return func(ctx context.Context, r meta.JobRun) (jobs.Last, error) {
		st, err := s.meta.GetReplicationState(ctx, repo)
		if errors.Is(err, meta.ErrNotFound) {
			return jobs.Last{Run: r}, nil
		}
		if err != nil {
			return jobs.Last{}, err
		}
		r.LastSuccessAt = st.LastSuccess
		if !r.StartedAt.IsZero() && !st.LastSuccess.After(r.FinishedAt) {
			return jobs.Last{Run: r}, nil
		}
		return shown(meta.JobRun{StartedAt: st.UpdatedAt, FinishedAt: st.UpdatedAt, LastSuccessAt: st.LastSuccess, Failed: st.LastError != ""}, nil)
	}
}

func (s *Server) auditJobs() []jobs.Job {
	prune := jobs.Job{ID: jobs.AuditRetention, Description: "Deletes audit events that are older than audit.retention.",
		Interval: auditlog.PruneInterval, Disabled: unless(s.auditPruner != nil, "audit.retention is not set"), Deletes: true, Lock: meta.LockAuditRetention}
	if p := s.auditPruner; p != nil {
		prune.Run = func(ctx context.Context) error { _, _, err := p.PruneOnce(ctx); return err }
	}
	out := []jobs.Job{prune}
	const always = "it runs all the time"
	for _, f := range s.cfg.Audit.Forward {
		out = append(out, jobs.Job{ID: jobs.ID(jobs.AuditForward, f.Name), Description: "Sends new audit events to this receiver.",
			Setting: "audit.forward", Lock: meta.LockAuditForwardPrefix + f.Name, Manual: always})
	}
	if len(s.cfg.Audit.Forward) == 0 {
		out = append(out, jobs.Job{ID: jobs.AuditForward, Description: "Sends new audit events to other systems.",
			Setting: "audit.forward", Disabled: "audit.forward is empty"})
	}
	return out
}

func (s *Server) webhookJobs() []jobs.Job {
	on := s.webhooks != nil
	prune := jobs.Job{ID: jobs.WebhookPrune, Description: "Deletes webhook deliveries that are older than webhooks.retention.",
		Interval: webhook.PruneInterval, Disabled: unless(on, "webhooks are not available")}
	if on {
		prune.Run = s.webhooks.PruneDeliveries
	}
	return []jobs.Job{
		{ID: jobs.WebhookDelivery, Description: "Sends queued webhook deliveries.", Setting: "webhooks.endpoints",
			Disabled: unless(on && (len(s.cfg.Webhooks.Endpoints) > 0 || s.cfg.Webhooks.Runtime.Enabled || len(s.cfg.Notifications.Rules) > 0),
				"webhooks.endpoints and notifications.rules are empty and webhooks.runtime is off"), Manual: "it runs all the time"},
		prune,
	}
}
