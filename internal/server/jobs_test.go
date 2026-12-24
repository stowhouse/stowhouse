package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/jobs"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

type jobAnswer struct {
	ID       string
	Enabled  bool
	Running  *bool
	Runnable bool
	Reason   string
	Setting  *string
	LastRun  *struct {
		Trigger    *string
		StartedAt  time.Time  `json:"started_at"`
		FinishedAt *time.Time `json:"finished_at"`
		Outcome    string
		Error      string
	} `json:"last_run"`
	LastSuccessAt *time.Time `json:"last_success_at"`
	NextRunBy     *time.Time `json:"next_run_by"`
}

func (r *running) job(t *testing.T, id string) jobAnswer {
	t.Helper()
	code, body := r.get(t, "/api/v1/jobs/"+id, bearer(tokenCacheViewer)...)
	var j jobAnswer
	if err := json.Unmarshal([]byte(body), &j); code != http.StatusOK || err != nil {
		t.Fatalf("job %s = %d %s", id, code, body)
	}
	return j
}

func (r *running) runJob(t *testing.T, id, token string) (int, string) {
	t.Helper()
	return r.send(t, http.MethodPost, "/api/v1/jobs/"+id+"/run", "", bearer(token)...)
}

// waitJob waits until r answers that an API run of id has ended. A run is
// recorded before its lock is released, and until then the job is running.
func (r *running) waitJob(t *testing.T, id string) jobAnswer {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		j := r.job(t, id)
		if l := j.LastRun; l != nil && l.FinishedAt != nil && l.Trigger != nil && *l.Trigger == jobs.TriggerAPI && (j.Running == nil || !*j.Running) {
			return j
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s did not run: %+v\n%s", id, j, r.logs.String())
		}
	}
}

// TestJobsAcrossReplicas starts jobs on one replica and reads them from the
// other, over the fake store and over Postgres.
func TestJobsAcrossReplicas(t *testing.T) {
	t.Run("fake store", func(t *testing.T) {
		w := newWorld(t)
		cfg := w.adminConfig(t, "")
		cfg.GC.Enabled = true
		store := newFakeStore()
		a, b := start(t, fakeOptions(cfg, store)), start(t, fakeOptions(cfg, store))
		jobsAcrossReplicas(t, cfg, store, a, b)
	})
	t.Run("postgres", func(t *testing.T) {
		dsn := postgresDSN(t)
		t.Setenv("STOWHOUSE_SERVER_TEST_DSN", dsn)
		w := newWorld(t)
		cfg := w.adminConfig(t, "")
		cfg.GC.Enabled = true
		cfg.Storage.Metadata.Postgres.Schema = testSchema(t, dsn)
		a, b := start(t, Options{Config: cfg, Version: "test-build"}), start(t, Options{Config: cfg, Version: "test-build"})
		jobsAcrossReplicas(t, cfg, a.srv.meta, a, b)
	})
}

func jobsAcrossReplicas(t *testing.T, cfg *config.Config, store meta.Store, a, b *running) {
	a.waitReady(t)
	b.waitReady(t)
	if j := b.job(t, jobs.SessionGC); j.LastRun != nil || j.NextRunBy != nil || !j.Enabled || !j.Runnable || j.Running == nil || *j.Running || *j.Setting != "policy.gc_interval" {
		t.Errorf("before a run: %+v", j)
	}
	if code, body := a.runJob(t, jobs.SessionGC, tokenCacheAdmin); code != http.StatusAccepted {
		t.Fatalf("run = %d %s", code, body)
	}
	j := b.waitJob(t, jobs.SessionGC)
	if j.LastRun.Outcome != jobs.OutcomeSucceeded || j.LastSuccessAt == nil || j.NextRunBy == nil ||
		!j.NextRunBy.Equal(j.LastRun.StartedAt.Add(cfg.Policy.GCInterval.Std())) {
		t.Errorf("after a run: %+v", j)
	}
	if out := a.audit.String(); strings.Count(out, `"`+meta.ActionJobRun+`"`) != 1 || !strings.Contains(out, "root") {
		t.Errorf("audit log: %s", out)
	}

	// Garbage collection runs in the configured mode, a dry run by default,
	// and into its own history.
	if code, body := a.runJob(t, jobs.BlobGC, tokenCacheAdmin); code != http.StatusAccepted {
		t.Fatalf("run gc = %d %s", code, body)
	}
	b.waitJob(t, jobs.BlobGC)
	if runs, err := store.ListGCRuns(t.Context(), 10); err != nil || len(runs) != 1 || runs[0].Mode != meta.GCModeDryRun || runs[0].Forced || runs[0].Trigger != "api" || runs[0].Principal == "system" {
		t.Errorf("gc runs = %+v, %v", runs, err)
	}

	// A lock held by any session of the cluster is seen by both replicas.
	unlock, ok, err := store.TryLock(t.Context(), meta.LockSessionGC)
	if err != nil || !ok {
		t.Fatalf("TryLock = %v, %v", ok, err)
	}
	for _, r := range []*running{a, b} {
		if j := r.job(t, jobs.SessionGC); !*j.Running {
			t.Errorf("not running while its lock is held: %+v", j)
		}
	}
	if code, body := b.runJob(t, jobs.SessionGC, tokenCacheAdmin); code != http.StatusConflict || !strings.Contains(body, `"busy"`) {
		t.Errorf("run while the lock is held = %d %s", code, body)
	}
	unlock()

	for _, tc := range []struct {
		id, token string
		code      int
		want      string
	}{
		{jobs.SessionGC, tokenCacheViewer, http.StatusForbidden, "forbidden"},
		{jobs.SessionGC, tokenWriter, http.StatusForbidden, "forbidden"},
		{jobs.Retention, tokenCacheAdmin, http.StatusConflict, "retention.enabled is false"},
		{jobs.AuditRetention, tokenCacheAdmin, http.StatusConflict, "audit.retention is not set"},
		{jobs.CacheEviction, tokenCacheAdmin, http.StatusConflict, `"disabled"`},
		{"nope", tokenCacheAdmin, http.StatusNotFound, "no such"},
	} {
		if code, body := b.runJob(t, tc.id, tc.token); code != tc.code || !strings.Contains(body, tc.want) {
			t.Errorf("run %s = %d %s, want %d with %q", tc.id, code, body, tc.code, tc.want)
		}
	}
	if runs, err := store.ListRetentionRuns(t.Context(), 10); err != nil || len(runs) != 0 {
		t.Errorf("a disabled job ran: %+v, %v", runs, err)
	}
	if out := b.audit.String(); strings.Contains(out, meta.ActionJobRun) {
		t.Errorf("a refused run was audited: %s", out)
	}

	// The OSV job reads the feed's own state, which start wrote.
	if j := a.job(t, "osv-sync:npm"); j.LastRun == nil || j.LastRun.Outcome != jobs.OutcomeSucceeded || j.LastRun.Trigger != nil {
		t.Errorf("osv-sync:npm = %+v", j)
	}
}

// TestEveryJobRuns starts each job that can be, and finds it recorded
// afterwards; it also holds the list to its rules.
func TestEveryJobRuns(t *testing.T) {
	w := newWorld(t)
	cfg := w.adminConfig(t, "")
	cfg.GC.Enabled, cfg.GC.Scrub.Enabled, cfg.Retention.Enabled = true, true, true
	r := start(t, fakeOptions(cfg, newFakeStore()))
	r.waitReady(t)
	seen := map[string]bool{}
	all, err := r.srv.jobs.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, j := range all {
		switch {
		case seen[j.ID] || strings.ContainsAny(j.ID, "/ "):
			t.Errorf("job ID %q is repeated or no path segment", j.ID)
		case j.Description == "":
			t.Errorf("%s has no description", j.ID)
		case j.Runnable == (j.Why() != ""):
			t.Errorf("%s: runnable %v, reason %q", j.ID, j.Runnable, j.Why())
		}
		seen[j.ID] = true
		if !j.Runnable {
			continue
		}
		before := time.Now()
		if err := r.srv.jobs.Run(t.Context(), j.ID, jobs.Caller{Principal: "alice"}); err != nil {
			t.Errorf("run %s: %v", j.ID, err)
			continue
		}
		for deadline := before.Add(20 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			st, err := r.srv.jobs.Get(t.Context(), j.ID)
			if err != nil {
				t.Fatal(err)
			}
			if st.Last.FinishedAt.After(before.Add(-time.Millisecond)) && st.Outcome() == jobs.OutcomeSucceeded {
				break
			}
			if time.Now().After(deadline) {
				t.Errorf("%s did not succeed: %+v\n%s", j.ID, st.Last, r.logs.String())
				break
			}
		}
	}
	for _, id := range []string{jobs.BlobGC, jobs.BlobScrub, jobs.PinPurge, jobs.Retention, jobs.UsageReconcile, jobs.DecisionGC, jobs.NegativeGC,
		jobs.SessionGC, jobs.UploadSweep, jobs.SearchBackfill, "osv-sync:npm", "osv-sync:PyPI"} {
		if st, err := r.srv.jobs.Get(t.Context(), id); err != nil || !st.Runnable {
			t.Errorf("%s is not runnable: %+v, %v", id, st, err)
		}
	}
}

// TestExploitSyncJobs: each enabled exploit feed is a job of its own that
// can be started and answers from the feed's state; with none there is one
// line that says why.
func TestExploitSyncJobs(t *testing.T) {
	up := fakeupstream.NewExploits(t)
	up.SetKEV(t, map[string]string{"CVE-2099-0001": "2026-12-01"})
	up.SetEPSS(t, map[string]float64{"CVE-2099-0002": 0.5})
	w := newWorld(t)
	cfg := w.adminConfig(t, "")
	keepVulnerabilities(cfg)
	cfg.ExploitFeeds.KEV.Enabled, cfg.ExploitFeeds.KEV.URL = true, up.KEVURL
	cfg.ExploitFeeds.EPSS.Enabled, cfg.ExploitFeeds.EPSS.URL = true, up.EPSSURL
	r := start(t, fakeOptions(cfg, newFakeStore()))
	r.waitReady(t)
	for _, feed := range meta.ExploitFeeds {
		id := jobs.ID(jobs.ExploitSync, feed)
		// The node syncs the feed when it starts too, and until that is done
		// the job is busy.
		var before time.Time
		for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			before = time.Now().Add(-time.Millisecond)
			err := r.srv.jobs.Run(t.Context(), id, jobs.Caller{Principal: "alice"})
			if err == nil {
				break
			}
			if !errors.Is(err, jobs.ErrBusy) || time.Now().After(deadline) {
				t.Fatalf("run %s: %v", id, err)
			}
		}
		for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			st, err := r.srv.jobs.Get(t.Context(), id)
			if err != nil {
				t.Fatal(err)
			}
			if st.Last.FinishedAt.After(before) && st.Outcome() == jobs.OutcomeSucceeded && !st.Last.LastSuccessAt.IsZero() {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s did not succeed: %+v\n%s", id, st.Last, r.logs.String())
			}
		}
	}
	r = start(t, fakeOptions(newWorld(t).adminConfig(t, ""), newFakeStore()))
	if st, err := r.srv.jobs.Get(t.Context(), jobs.ExploitSync); err != nil || st.Runnable || !strings.Contains(st.Why(), "exploit_feeds") {
		t.Errorf("without feeds: %+v, %v", st, err)
	}
}

// TestJobErrorsHidden: a failed sync's error, which names the feed's host,
// is not in the answer.
func TestJobErrorsHidden(t *testing.T) {
	w := newWorld(t)
	cfg := w.adminConfig(t, "")
	store := newFakeStore()
	r := start(t, fakeOptions(cfg, store))
	r.waitReady(t)
	st, err := store.Store.GetFeedState(t.Context(), "npm")
	if err != nil {
		t.Fatal(err)
	}
	st.LastError, st.LastAttempt = "Get https://osv.internal: dial tcp 10.1.2.3", time.Now()
	if err := store.PutFeedState(t.Context(), st); err != nil {
		t.Fatal(err)
	}
	code, body := r.get(t, "/api/v1/jobs", bearer(tokenCacheAdmin)...)
	if code != http.StatusOK || strings.Contains(body, "10.1.2.3") || strings.Contains(body, "osv.internal") || !strings.Contains(body, jobs.ReasonOther) {
		t.Errorf("list = %d %s", code, body)
	}
}
