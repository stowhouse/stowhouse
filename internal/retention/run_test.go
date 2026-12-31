package retention

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// race runs a delete run that calls between, once, right before it
// applies the unit kind/version, and returns the run.
func (e *env) race(kind, version string, between func()) meta.RetentionRun {
	e.t.Helper()
	done := false
	e.r.beforeApply = func(u unit) {
		if !done && u.kind == kind && u.version == version {
			done = true
			between()
		}
	}
	defer func() { e.r.beforeApply = nil }()
	rep := e.apply()
	if !done {
		e.t.Fatalf("the plan never nominated %s %s", kind, version)
	}
	return rep
}

func keptReasons(t *testing.T, e *env, rep meta.RetentionRun) []string {
	t.Helper()
	var out []string
	for _, it := range e.items(rep.ID, meta.RetentionKeptOnRecheck) {
		out = append(out, it.Version+" "+it.Reason)
	}
	return out
}

func TestRaceDownload(t *testing.T) {
	e := npmStaging(t, &config.RepositoryRetention{KeepLast: 5, UnusedFor: days(7)})
	rep := e.race(meta.RetentionKindVersion, "1.0.00", func() { e.touch("staging", "app", "1.0.00", 0) })
	if !slices.Contains(e.versions("staging", "app"), "1.0.00") {
		t.Fatal("a version downloaded between plan and apply was deleted")
	}
	if got := keptReasons(t, e, rep); !slices.Equal(got, []string{"1.0.00 used"}) {
		t.Errorf("kept = %v", got)
	}
	if s := summary(t, rep, "staging"); s.KeptOnRecheck != 1 || s.Deleted != 24 {
		t.Errorf("summary = %+v", s)
	}
	if !strings.Contains(e.metrics(), `stowhouse_retention_kept_on_recheck_total{repo="staging",reason="used"} 1`) {
		t.Error("kept-on-recheck metric missing")
	}
}

func TestRaceDistTag(t *testing.T) {
	e := npmStaging(t, &config.RepositoryRetention{KeepLast: 5})
	rep := e.race(meta.RetentionKindVersion, "1.0.01", func() {
		if err := e.store.SetHostedDistTag(t.Context(), "staging", "app", "pinned", "1.0.01"); err != nil {
			t.Fatal(err)
		}
	})
	if !slices.Contains(e.versions("staging", "app"), "1.0.01") {
		t.Fatal("a version tagged between plan and apply was deleted")
	}
	if got := keptReasons(t, e, rep); !slices.Equal(got, []string{"1.0.01 tagged"}) {
		t.Errorf("kept = %v", got)
	}
}

func TestRacePromotion(t *testing.T) {
	b := &config.RepositoryRetention{KeepLast: 1, Protect: config.RetentionProtect{DistTags: &config.RetentionDistTags{Tags: []string{}}}}
	e := newEnv(t, hostedRepo("staging", config.FormatNPM, nil), hostedRepo("prod", config.FormatNPM, b))
	e.publish("staging", "app", "1.0.0", 30*day)
	e.publish("prod", "app", "0.9.0", 30*day)
	e.publish("prod", "app", "2.0.0", 20*day)
	rep := e.race(meta.RetentionKindVersion, "0.9.0", func() {
		// 0.9.0 is promoted in (again) from staging: prod's copy is
		// replaced and protected from here on.
		e.publish("staging", "app", "0.9.0", 30*day)
		files, _ := e.store.ListHostedFiles(t.Context(), meta.HostedFileFilter{Repo: "staging", Name: "app"})
		var expect []meta.HostedFile
		for _, f := range files {
			if f.Version == "0.9.0" {
				expect = append(expect, f)
			}
		}
		v, _ := e.store.GetHostedVersion(t.Context(), "staging", "app", "0.9.0")
		if _, err := e.store.PromoteHosted(t.Context(), meta.HostedPromotion{From: "staging", To: "prod", Name: "app", Version: "0.9.0",
			Expect: expect, ExpectVersion: v, Redeploy: true, Actor: "p", Time: e.clk.Now()}); err != nil {
			t.Fatal(err)
		}
	})
	if !slices.Contains(e.versions("prod", "app"), "0.9.0") {
		t.Fatal("a version promoted in between plan and apply was deleted")
	}
	if got := keptReasons(t, e, rep); len(got) != 1 || !strings.HasPrefix(got[0], "0.9.0 ") {
		t.Errorf("kept = %v", got)
	}
}

func TestRaceTagPush(t *testing.T) {
	e := ociEnv(t, &config.RepositoryRetention{KeepLastTags: 1, UntaggedAfter: days(7)})
	old := e.push("oci", "app", "old", "v1", 20*day, blob.Digest{})
	e.push("oci", "app", "new", "v2", 10*day, blob.Digest{})
	rep := e.race(meta.RetentionKindTag, "v1", func() { e.push("oci", "app", "old", "v1", 0, blob.Digest{}) })
	if got := e.tags("app"); !slices.Contains(got, "v1") {
		t.Fatalf("a tag pushed between plan and apply was removed: %v", got)
	}
	if !has(e.manifests("app"), old) {
		t.Fatal("the manifest of a tag pushed between plan and apply was deleted")
	}
	got := keptReasons(t, e, rep)
	if !slices.Contains(got, "v1 changed") || !slices.Contains(got, meta.OCIDigestVersion(old)+" tagged") {
		t.Errorf("kept = %v", got)
	}
}

func TestRaceRepublish(t *testing.T) {
	// The same version published again (a redeploy) between plan and
	// apply is new content: kept.
	e := npmStaging(t, &config.RepositoryRetention{KeepLast: 5})
	rep := e.race(meta.RetentionKindVersion, "1.0.02", func() { e.publish("staging", "app", "1.0.02", 40*day) })
	if !slices.Contains(e.versions("staging", "app"), "1.0.02") {
		t.Fatal("a version republished between plan and apply was deleted")
	}
	if got := keptReasons(t, e, rep); !slices.Equal(got, []string{"1.0.02 changed"}) {
		t.Errorf("kept = %v", got)
	}
}

func TestRaceDeletedMeanwhile(t *testing.T) {
	e := npmStaging(t, &config.RepositoryRetention{KeepLast: 5})
	rep := e.race(meta.RetentionKindVersion, "1.0.03", func() {
		if _, err := e.store.DeleteHostedVersion(t.Context(), "staging", "app", "1.0.03"); err != nil {
			t.Fatal(err)
		}
	})
	if s := summary(t, rep, "staging"); s.Deleted != 24 || s.KeptOnRecheck != 0 {
		t.Errorf("summary = %+v", s)
	}
}

func TestRaceNewVersion(t *testing.T) {
	// A version published between plan and apply is never touched by the
	// run that did not plan it; the nominated ones still go.
	e := npmStaging(t, &config.RepositoryRetention{KeepLast: 5})
	rep := e.race(meta.RetentionKindVersion, "1.0.00", func() { e.publish("staging", "app", "2.0.0", 0) })
	got := e.versions("staging", "app")
	if !slices.Contains(got, "2.0.0") || len(got) != 6 {
		t.Fatalf("kept %v", got)
	}
	if s := summary(t, rep, "staging"); s.Deleted != 25 {
		t.Errorf("summary = %+v", s)
	}
}

func TestRaceRankShrinks(t *testing.T) {
	// A newer version deleted by an admin between plan and apply moves the
	// newest nominated version back inside keep_last: it is kept.
	e := npmStaging(t, &config.RepositoryRetention{KeepLast: 5})
	rep := e.race(meta.RetentionKindVersion, "1.0.00", func() {
		if _, err := e.store.DeleteHostedVersion(t.Context(), "staging", "app", "1.0.28"); err != nil {
			t.Fatal(err)
		}
	})
	if !slices.Contains(e.versions("staging", "app"), "1.0.24") {
		t.Fatal("a version back inside keep_last was deleted")
	}
	if got := keptReasons(t, e, rep); !slices.Equal(got, []string{"1.0.24 rank"}) {
		t.Errorf("kept = %v", got)
	}
}

func TestTwoReplicasUnderLock(t *testing.T) {
	e := npmStaging(t, &config.RepositoryRetention{KeepLast: 5})
	other, err := New(Options{Config: e.cfg, Store: e.x, Repositories: func() []config.Repository { return e.repos }, Now: e.clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	var busy error
	e.r.beforeApply = func(unit) {
		if busy == nil {
			_, busy = other.Do(t.Context(), Request{Mode: meta.RetentionModeDelete, Force: true})
		}
	}
	e.apply()
	if !errors.Is(busy, ErrBusy) {
		t.Fatalf("second replica = %v, want ErrBusy", busy)
	}
	// Once the first is done, the second runs and finds nothing to do.
	rep, err := other.Do(t.Context(), Request{Mode: meta.RetentionModeDelete, Force: true})
	if err != nil || summary(t, rep, "staging").Delete != 0 {
		t.Fatalf("second run = %+v, %v", rep, err)
	}
}

func TestLockLostMidway(t *testing.T) {
	e := npmStaging(t, &config.RepositoryRetention{KeepLast: 5})
	n := 0
	e.r.beforeApply = func(unit) {
		n++
		if n == 3 {
			e.x.lose(meta.LockRetention)
			// The loss reaches the run's context asynchronously.
			time.Sleep(50 * time.Millisecond)
		}
	}
	rep, err := e.run(meta.RetentionModeDelete, true)
	if !errors.Is(err, meta.ErrLockLost) || rep.State != meta.RetentionFailed {
		t.Fatalf("run = %v, %v; want ErrLockLost", rep.State, err)
	}
	// The unit whose apply saw the loss is not deleted; nothing after it.
	if got := len(e.versions("staging", "app")); got != 28 {
		t.Errorf("%d versions left after a run that lost its lock at the third unit", got)
	}
	stored, _ := e.store.GetRetentionRun(t.Context(), rep.ID)
	if stored.State != meta.RetentionFailed || !strings.Contains(stored.Error, "lock lost") {
		t.Errorf("stored run = %+v", stored)
	}
}

func TestDryRunWritesNothing(t *testing.T) {
	e := npmStaging(t, &config.RepositoryRetention{KeepLast: 5})
	e.touch("staging", "gone", "1.0.0", 30*day) // an orphan the sweep would remove
	var report bytes.Buffer
	rep, err := e.r.Do(t.Context(), Request{Trigger: TriggerAPI, Report: &report})
	if err != nil {
		t.Fatal(err)
	}
	if got := len(e.versions("staging", "app")); got != 30 {
		t.Fatalf("a dry run deleted: %d versions left", got)
	}
	if _, err := e.store.GetAccess(t.Context(), "staging", "gone", "1.0.0"); err != nil {
		t.Error("a dry run swept an access row")
	}
	s := summary(t, rep, "staging")
	if !s.DryRun || s.Delete != 25 || s.Deleted != 0 || rep.Mode != meta.RetentionModeDryRun || rep.Principal != "system" {
		t.Errorf("report = %+v %+v", rep, s)
	}
	if n := len(e.items(rep.ID, meta.RetentionWouldDelete)); n != 25 {
		t.Errorf("%d would-delete items", n)
	}
	if len(e.auditEvents(meta.ActionRetentionDelete)) != 0 || len(e.auditEvents(meta.ActionRetentionRun)) != 1 {
		t.Error("a dry run audited deletions")
	}
	lines := strings.Split(strings.TrimSpace(report.String()), "\n")
	var first reportLine
	if len(lines) != 25 || json.Unmarshal([]byte(lines[0]), &first) != nil || first.Action != meta.RetentionWouldDelete || first.Repo != "staging" {
		t.Errorf("report lines = %d, first %q", len(lines), lines[0])
	}
}

type errReportWriter struct{ err error }

func (w errReportWriter) Write([]byte) (int, error) { return 0, w.err }

func TestReportWriteError(t *testing.T) {
	e := npmStaging(t, &config.RepositoryRetention{KeepLast: 5})
	boom := errors.New("broken pipe")
	rep, err := e.r.Do(t.Context(), Request{Trigger: TriggerAPI, Report: errReportWriter{err: boom}})
	if !errors.Is(err, boom) || !strings.Contains(err.Error(), "writing the report") {
		t.Fatalf("Do with failing report writer = %v, want error wrapping %v", err, boom)
	}
	stored, err := e.store.GetRetentionRun(t.Context(), rep.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.State != meta.RetentionFailed || !strings.Contains(stored.Error, "broken pipe") {
		t.Errorf("stored run = %+v", stored)
	}
	// Items are still recorded in the store even when the report stream fails.
	if n := len(e.items(rep.ID, meta.RetentionWouldDelete)); n != 25 {
		t.Errorf("recorded %d would-delete items, want 25", n)
	}
}

func TestRepositoryDryRun(t *testing.T) {
	e := npmStaging(t, &config.RepositoryRetention{KeepLast: 5, DryRun: true})
	rep := e.apply()
	if got := len(e.versions("staging", "app")); got != 30 || !summary(t, rep, "staging").DryRun {
		t.Fatalf("a dry_run block deleted: %d left", got)
	}
}

func TestBrake(t *testing.T) {
	e := npmStaging(t, &config.RepositoryRetention{KeepLast: 5})
	e.clk.Advance(2 * day) // armed
	e.mustRun(meta.RetentionModeDryRun, false)
	e.clk.Advance(2 * day)
	rep := e.mustRun(meta.RetentionModeDelete, false)
	s := summary(t, rep, "staging")
	if s.Brake == "" || !s.DryRun || s.Deleted != 0 || len(e.versions("staging", "app")) != 30 {
		t.Fatalf("the brake let 25 of 30 through: %+v", s)
	}
	if !strings.Contains(e.metrics(), `stowhouse_retention_brake_total{repo="staging"} 1`) {
		t.Error("brake metric missing")
	}
	// max_delete_units alone.
	e.cfg.MaxDeleteFraction, e.cfg.MaxDeleteUnits = 1, 10
	e.build()
	if s := summary(t, e.mustRun(meta.RetentionModeDelete, false), "staging"); !strings.Contains(s.Brake, "max_delete_units 10") {
		t.Errorf("unit brake = %q", s.Brake)
	}
	// force overrides.
	if s := summary(t, e.mustRun(meta.RetentionModeDelete, true), "staging"); s.Brake != "" || s.Deleted != 25 {
		t.Errorf("forced = %+v", s)
	}
	if ev := e.auditEvents(meta.ActionRetentionRun); !strings.Contains(ev[len(ev)-1]["reason"].(string), "force=true") {
		t.Errorf("forced run audit = %v", ev[len(ev)-1])
	}
}

func TestArming(t *testing.T) {
	e := npmStaging(t, &config.RepositoryRetention{KeepLast: 5})
	e.cfg.MaxDeleteFraction = 1
	e.build()
	// The first delete run only reports: the block is not armed.
	rep := e.mustRun(meta.RetentionModeDelete, false)
	if s := summary(t, rep, "staging"); s.Armed || !s.DryRun || len(e.versions("staging", "app")) != 30 {
		t.Fatalf("an unarmed block was applied: %+v", s)
	}
	if !strings.Contains(e.metrics(), `stowhouse_retention_unarmed_total{repo="staging"} 1`) {
		t.Error("unarmed metric missing")
	}
	// A changed block re-arms.
	e.clk.Advance(e.cfg.ArmAfter.Std())
	e.repos[0].Retention.KeepLast = 6
	if s := summary(t, e.mustRun(meta.RetentionModeDelete, false), "staging"); s.Armed {
		t.Fatalf("a changed block was armed at once: %+v", s)
	}
	e.clk.Advance(e.cfg.ArmAfter.Std())
	if s := summary(t, e.mustRun(meta.RetentionModeDelete, false), "staging"); !s.Armed || s.Deleted != 24 {
		t.Fatalf("an armed block was not applied: %+v", s)
	}
}

func TestUntaggedSessionsRefuse(t *testing.T) {
	e := npmStaging(t, &config.RepositoryRetention{KeepLast: 5})
	e.x.untagged = []string{"stowhouse/v0.9.0"}
	rep := e.apply()
	if !strings.Contains(rep.Summary.Refused, "stowhouse/v0.9.0") || len(e.versions("staging", "app")) != 30 || !summary(t, rep, "staging").DryRun {
		t.Fatalf("delete mode ran beside an earlier release: %+v", rep.Summary)
	}
	if ev := e.auditEvents(meta.ActionRetentionRun); !strings.Contains(ev[0]["reason"].(string), "refused=") {
		t.Errorf("run audit = %v", ev)
	}
}

func TestFactsSweep(t *testing.T) {
	e := newEnv(t, hostedRepo("staging", config.FormatNPM, &config.RepositoryRetention{KeepLast: 1}), hostedRepo("prod", config.FormatNPM, nil))
	for _, v := range []string{"1.0.0", "1.0.1", "1.0.2", "1.0.3"} {
		e.publish("staging", "app", v, 30*day)
		e.clk.Advance(time.Second)
	}
	e.promote("staging", "prod", "app", "1.0.1", 20*day)
	attest := func(v string, age time.Duration) {
		d := blob.Sum([]byte("bundle" + v))
		_, err := e.store.PutAttestation(t.Context(), meta.Attestation{Coordinates: coordOf("npm", "app", v),
			ArtifactDigest: "sha512:" + strings.Repeat("ab", 64), BundleDigest: d, BundleSize: 10, Pin: testutil.PinBlob(t, e.store, d),
			Source: "upload", Result: json.RawMessage(`{}`), CreatedAt: e.clk.Now().Add(-age)})
		if err != nil {
			t.Fatal(err)
		}
	}
	attest("1.0.0", 30*day) // deleted, held nowhere: swept
	attest("1.0.1", 30*day) // deleted from staging, prod's copy holds it: kept
	attest("1.0.2", time.Hour)
	rep := e.apply()
	if rep.Summary.Facts != 1 {
		t.Fatalf("facts swept = %d, want 1", rep.Summary.Facts)
	}
	for v, want := range map[string]int{"1.0.0": 0, "1.0.1": 1, "1.0.2": 1} {
		if got, _ := e.store.ListAttestations(t.Context(), coordOf("npm", "app", v)); len(got) != want {
			t.Errorf("%s: %d attestations, want %d", v, len(got), want)
		}
	}
	// Once past the grace, the young one goes too.
	e.clk.Advance(2 * day)
	if rep := e.apply(); rep.Summary.Facts != 1 {
		t.Errorf("second sweep = %d", rep.Summary.Facts)
	}
}

// A hosted PyPI release is deleted under its release key ("1" for
// 1.0.0), the key its attestations are filed under (ADR 0034), so the
// sweep finds them.
func TestFactsSweepPyPIRelease(t *testing.T) {
	e := newEnv(t, hostedRepo("pypi-staging", config.FormatPyPI, &config.RepositoryRetention{KeepLast: 1}))
	for _, v := range []string{"1", "2"} {
		e.publish("pypi-staging", "acme-lib", v, 30*day)
		e.clk.Advance(time.Second)
	}
	d := blob.Sum([]byte("bundle"))
	if _, err := e.store.PutAttestation(t.Context(), meta.Attestation{Coordinates: coordOf(config.FormatPyPI, "acme-lib", "1"),
		ArtifactDigest: "sha256:" + strings.Repeat("ab", 32), BundleDigest: d, BundleSize: 10, Pin: testutil.PinBlob(t, e.store, d),
		Source: "pypi-upload", Result: json.RawMessage(`{}`), CreatedAt: e.clk.Now().Add(-30 * day)}); err != nil {
		t.Fatal(err)
	}
	if rep := e.apply(); rep.Summary.Facts != 1 {
		t.Fatalf("facts swept = %d, want the deleted release's attestation", rep.Summary.Facts)
	}
}

func TestOrphanAccessSweep(t *testing.T) {
	e := newEnv(t, hostedRepo("staging", config.FormatNPM, &config.RepositoryRetention{KeepLast: 1}),
		config.Repository{Name: "all", Format: config.FormatNPM, Type: config.TypeGroup})
	e.publish("staging", "app", "1.0.0", 30*day, "latest")
	e.touch("staging", "app", "1.0.0", 10*day)
	e.touch("staging", "app", "0.0.1", 10*day) // its version was deleted by an admin
	rep := e.apply()
	if rep.Summary.OrphanAccess != 1 {
		t.Fatalf("orphans swept = %d", rep.Summary.OrphanAccess)
	}
	if _, err := e.store.GetAccess(t.Context(), "staging", "app", "1.0.0"); err != nil {
		t.Error("a live unit's access row was swept")
	}
}

func TestExplain(t *testing.T) {
	e := npmStaging(t, &config.RepositoryRetention{KeepLast: 28})
	if err := e.store.SetHostedDistTag(t.Context(), "staging", "app", "old", "1.0.00"); err != nil {
		t.Fatal(err)
	}
	x, err := e.r.Explain(t.Context(), "staging", "app", "")
	if err != nil || len(x) != 30 {
		t.Fatalf("Explain = %d, %v", len(x), err)
	}
	byVersion := map[string]Explanation{}
	for _, ex := range x {
		byVersion[ex.Version] = ex
	}
	if ex := byVersion["1.0.00"]; ex.Decision != DecisionProtect || ex.Protection != "dist-tag old" || ex.Rank != 30 {
		t.Errorf("1.0.00 = %+v", ex)
	}
	if ex := byVersion["1.0.01"]; ex.Decision != DecisionDelete || !strings.Contains(ex.Reason, "rank 29") {
		t.Errorf("1.0.01 = %+v", ex)
	}
	if ex := byVersion["1.0.29"]; ex.Decision != DecisionKeep || ex.Rank != 1 || ex.Protection != "" {
		t.Errorf("1.0.29 = %+v", ex)
	}
	one, err := e.r.Explain(t.Context(), "staging", "app", "1.0.05")
	if err != nil || len(one) != 1 || one[0].Version != "1.0.05" {
		t.Errorf("one version = %+v, %v", one, err)
	}
	if _, err := e.r.Explain(t.Context(), "nope", "app", ""); !errors.Is(err, ErrUnknownRepo) {
		t.Errorf("unknown repo = %v", err)
	}
	if len(e.versions("staging", "app")) != 30 {
		t.Error("explain deleted")
	}
}

func TestExplainKinds(t *testing.T) {
	e := newEnv(t,
		hostedRepo("gen", config.FormatGeneric, &config.RepositoryRetention{KeepLast: 1, Packages: []string{"d/**"}}),
		proxyRepo("px", config.FormatNPM, &config.RepositoryRetention{UnusedFor: days(30)}),
		hostedRepo("oci", config.FormatOCI, &config.RepositoryRetention{KeepLastTags: 1, UntaggedAfter: days(7), Protect: config.RetentionProtect{Packages: []string{"base"}}}))
	e.putFile("gen", "d/a.zip", 10*day)
	e.putFile("gen", "d/b.zip", 5*day)
	e.putFile("gen", "d-x/c.zip", 10*day)
	e.putFile("gen", "d/sub/c.zip", 10*day)
	e.cache("px", "npm", "lib", "1.0.0", "lib.tgz", 100*day)
	e.push("oci", "app", "m1", "v1", 20*day, blob.Digest{})
	e.push("oci", "app", "m2", "v2", 10*day, blob.Digest{})
	e.push("oci", "base", "b", "", 20*day, blob.Digest{})
	if x, err := e.r.Explain(t.Context(), "gen", "d/a.zip", ""); err != nil || len(x) != 1 || x[0].Decision != DecisionDelete || x[0].Rank != 2 {
		t.Errorf("generic = %+v, %v", x, err)
	}
	if x, err := e.r.Explain(t.Context(), "gen", "d-x/c.zip", ""); err != nil || len(x) != 0 {
		t.Errorf("out of scope = %+v, %v", x, err)
	}
	if x, err := e.r.Explain(t.Context(), "px", "lib", ""); err != nil || len(x) != 1 || x[0].Decision != DecisionDelete {
		t.Errorf("proxy = %+v, %v", x, err)
	}
	x, err := e.r.Explain(t.Context(), "oci", "app", "")
	if err != nil || len(x) != 4 {
		t.Fatalf("oci = %+v, %v", x, err)
	}
	decisions := map[string]string{}
	for _, ex := range x {
		decisions[ex.Kind+" "+ex.Version] = ex.Decision
	}
	if decisions["tag v1"] != DecisionDelete || decisions["tag v2"] != DecisionKeep {
		t.Errorf("oci decisions = %v", decisions)
	}
	if x, err := e.r.Explain(t.Context(), "oci", "base", ""); err != nil || len(x) != 1 || x[0].Decision != DecisionProtect {
		t.Errorf("protected image = %+v, %v", x, err)
	}
}

func TestStartValidation(t *testing.T) {
	e := npmStaging(t, &config.RepositoryRetention{KeepLast: 5})
	for name, req := range map[string]Request{
		"mode":           {Mode: "nope"},
		"force dry run":  {Force: true},
		"unknown repo":   {Repo: "nope"},
		"a group's repo": {Repo: "all"},
	} {
		if _, err := e.r.Start(t.Context(), req); err == nil {
			t.Errorf("%s: started", name)
		}
	}
	if _, err := New(Options{}); err == nil {
		t.Error("New without a store")
	}
	e.x.setFail("TryLock", errors.New("db down"))
	if _, err := e.r.Start(t.Context(), Request{}); err == nil || errors.Is(err, ErrBusy) {
		t.Errorf("lock failure = %v", err)
	}
	e.x.setFail("TryLock", nil)
	e.x.setFail("StartRetentionRun", errors.New("db down"))
	if _, err := e.r.Start(t.Context(), Request{}); err == nil {
		t.Error("a run that could not be recorded started")
	}
	e.x.setFail("StartRetentionRun", nil)
	// One repository only.
	e.repos = append(e.repos, hostedRepo("other", config.FormatNPM, &config.RepositoryRetention{KeepLast: 1}))
	rep, err := e.r.Do(t.Context(), Request{Repo: "staging"})
	if err != nil || len(rep.Summary.Repos) != 1 {
		t.Errorf("one repo = %+v, %v", rep.Summary, err)
	}
}

func TestClockSkew(t *testing.T) {
	e := npmStaging(t, &config.RepositoryRetention{KeepLast: 5})
	e.store.SetGCClock(func() time.Time { return e.clk.Now().Add(time.Hour) })
	if _, err := e.run(meta.RetentionModeDryRun, false); !errors.Is(err, ErrClockSkew) {
		t.Fatalf("err = %v", err)
	}
}

func TestStoreFailures(t *testing.T) {
	for _, method := range []string{"GCClock", "AccessTrackingSince", "PreRetentionSessions", "ArmRetention", "ListHostedNames",
		"RetentionHostedVersions", "DeleteHostedVersionIf", "AddRetentionItems", "SweepOrphanAccess", "SweepOrphanFacts", "PurgeRetentionHistory", "FinishRetentionRun"} {
		t.Run(method, func(t *testing.T) {
			e := npmStaging(t, &config.RepositoryRetention{KeepLast: 5})
			e.x.setFail(method, errors.New("db down"))
			rep, err := e.run(meta.RetentionModeDelete, true)
			if err == nil {
				t.Fatalf("run succeeded with %s failing: %+v", method, rep)
			}
			if !strings.Contains(err.Error(), "db down") {
				t.Errorf("err = %v", err)
			}
		})
	}
	for _, c := range []struct {
		method string
		repo   config.Repository
	}{
		{"RetentionHostedFiles", hostedRepo("gen", config.FormatGeneric, &config.RepositoryRetention{KeepLast: 1})},
		{"ListPackages", proxyRepo("px", config.FormatNPM, &config.RepositoryRetention{UnusedFor: days(2)})},
		{"RetentionCachedVersions", proxyRepo("px", config.FormatNPM, &config.RepositoryRetention{UnusedFor: days(2)})},
		{"ListOCINames", hostedRepo("oci", config.FormatOCI, &config.RepositoryRetention{KeepLastTags: 1})},
		{"RetentionOCIImage", hostedRepo("oci", config.FormatOCI, &config.RepositoryRetention{KeepLastTags: 1})},
	} {
		t.Run(c.method, func(t *testing.T) {
			e := newEnv(t, c.repo)
			e.putFile("gen", "a.zip", day)
			e.cache("px", "npm", "lib", "1", "lib.tgz", day)
			e.push("oci", "app", "m", "v1", day, blob.Digest{})
			e.x.setFail(c.method, errors.New("db down"))
			if _, err := e.run(meta.RetentionModeDryRun, false); err == nil || !strings.Contains(err.Error(), "db down") {
				t.Errorf("err = %v", err)
			}
		})
	}
	e := npmStaging(t, &config.RepositoryRetention{KeepLast: 5})
	e.x.setFail("GCClock", errors.New("db down"))
	if _, err := e.r.Explain(t.Context(), "staging", "app", ""); err == nil {
		t.Error("explain without a clock")
	}
	e.x.setFail("GCClock", nil)
	e.x.setFail("AccessTrackingSince", errors.New("db down"))
	if _, err := e.r.Explain(t.Context(), "staging", "app", ""); err == nil {
		t.Error("explain without a tracking start")
	}
	e.x.setFail("AccessTrackingSince", nil)
	e.x.setFail("RetentionHostedVersions", errors.New("db down"))
	if _, err := e.r.Explain(t.Context(), "staging", "app", ""); err == nil {
		t.Error("explain without versions")
	}
}

func TestCancelledRun(t *testing.T) {
	e := npmStaging(t, &config.RepositoryRetention{KeepLast: 5})
	ctx, cancel := context.WithCancel(t.Context())
	e.r.beforeApply = func(unit) { cancel() }
	if _, err := e.r.Do(ctx, Request{Mode: meta.RetentionModeDelete, Force: true}); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if got := len(e.versions("staging", "app")); got < 29 {
		t.Errorf("a cancelled run went on deleting: %d left", got)
	}
}

// TestBackgroundOwner checks the audit events of a background run started
// with an owned token carry the owner (ADR 0062).
func TestBackgroundOwner(t *testing.T) {
	e := npmStaging(t, &config.RepositoryRetention{KeepLast: 5})
	if _, err := e.r.StartBackground(Request{Mode: meta.RetentionModeDelete, Force: true, Trigger: TriggerAPI, Principal: "bob", OwnerUserID: 7}); err != nil {
		t.Fatal(err)
	}
	e.r.Shutdown()
	if err := e.rec.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if a := e.audit.String(); !strings.Contains(a, `"principal":"bob","owner":7`) {
		t.Errorf("no audit event carries the owner: %s", a)
	}
}

func TestBackgroundAndHistory(t *testing.T) {
	e := npmStaging(t, &config.RepositoryRetention{KeepLast: 5})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	e.r.Bind(ctx)
	id, err := e.r.StartBackground(Request{Trigger: TriggerAPI, Principal: "bob"})
	if err != nil || id == 0 {
		t.Fatalf("StartBackground = %d, %v", id, err)
	}
	e.r.Shutdown()
	run, err := e.r.RunByID(t.Context(), id)
	if err != nil || run.State != meta.RetentionDone || run.Principal != "bob" {
		t.Fatalf("run = %+v, %v", run, err)
	}
	runs, err := e.r.Runs(t.Context(), 10)
	if err != nil || len(runs) != 1 {
		t.Fatalf("Runs = %+v, %v", runs, err)
	}
	page, err := e.r.Items(t.Context(), meta.RetentionItemFilter{RunID: id, Limit: 100})
	if err != nil || len(page.Items) != 25 {
		t.Fatalf("Items = %d, %v", len(page.Items), err)
	}
	got, sum, found, err := e.r.LastReport(t.Context(), "staging")
	if err != nil || !found || got.ID != id || sum.Delete != 25 {
		t.Errorf("LastReport = %+v %+v %v %v", got, sum, found, err)
	}
	if _, _, found, err := e.r.LastReport(t.Context(), "nope"); err != nil || found {
		t.Errorf("LastReport of an unreported repo = %v, %v", found, err)
	}
	// A busy lock refuses a background start too.
	unlock, _, _ := e.x.TryLock(t.Context(), meta.LockRetention)
	if _, err := e.r.StartBackground(Request{}); !errors.Is(err, ErrBusy) {
		t.Errorf("busy = %v", err)
	}
	unlock()
	// History older than retention.history is purged by the next run.
	e.clk.Advance(e.cfg.History.Std() + day)
	e.mustRun(meta.RetentionModeDryRun, false)
	if runs, _ := e.r.Runs(t.Context(), 10); len(runs) != 1 {
		t.Errorf("%d runs after the purge, want only the newest", len(runs))
	}
}

func TestBackgroundUnbound(t *testing.T) {
	e := npmStaging(t, &config.RepositoryRetention{KeepLast: 5})
	if _, err := e.r.StartBackground(Request{}); err != nil {
		t.Fatal(err)
	}
	e.r.Shutdown()
}

func TestRunScheduled(t *testing.T) {
	e := npmStaging(t, &config.RepositoryRetention{KeepLast: 5})
	// Disabled: returns at once.
	e.r.RunScheduled(t.Context())
	e.cfg.Enabled, e.cfg.Interval = true, config.Duration(10*time.Millisecond)
	e.build()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { e.r.RunScheduled(ctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		runs, _ := e.store.ListRetentionRuns(t.Context(), 10)
		if len(runs) >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no scheduled runs")
		}
		time.Sleep(5 * time.Millisecond)
	}
	// A tick while another replica holds the lock is skipped.
	// A scheduled run may hold the lock right now: wait for it.
	var unlock func()
	for {
		u, ok, err := e.x.TryLock(t.Context(), meta.LockRetention)
		if err != nil {
			t.Fatal(err)
		}
		if ok {
			unlock = u
			break
		}
		time.Sleep(time.Millisecond)
	}
	time.Sleep(30 * time.Millisecond)
	unlock()
	cancel()
	<-done
	runs, _ := e.store.ListRetentionRuns(t.Context(), 100)
	if runs[0].Trigger != TriggerSchedule || runs[0].Mode != meta.RetentionModeDryRun {
		t.Errorf("scheduled run = %+v", runs[0])
	}
}

func TestRunScheduledLogsStartErrors(t *testing.T) {
	e := npmStaging(t, &config.RepositoryRetention{KeepLast: 5})
	e.cfg.Enabled, e.cfg.Interval = true, config.Duration(5*time.Millisecond)
	e.build()
	var logs testutil.SyncBuffer
	e.r.log = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))

	// Start() fails with a non-ErrBusy error: logged at WARN.
	e.x.setFail("TryLock", errors.New("lock store down"))
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { e.r.RunScheduled(ctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(logs.String(), "retention: scheduled run failed to start") {
		if time.Now().After(deadline) {
			cancel()
			<-done
			t.Fatalf("expected Start() error to be logged, got:\n%s", logs.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	if !strings.Contains(logs.String(), "level=WARN") || !strings.Contains(logs.String(), "lock store down") {
		t.Errorf("unexpected log output:\n%s", logs.String())
	}

	// Start() succeeds, run() fails: logged once by run(), not
	// double-logged as failed to start.
	var runLogs testutil.SyncBuffer
	e.r.log = slog.New(slog.NewTextHandler(&runLogs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	e.x.setFail("TryLock", nil)
	e.x.setFail("GCClock", errors.New("clock failed"))
	ctx2, cancel2 := context.WithCancel(t.Context())
	done2 := make(chan struct{})
	go func() { e.r.RunScheduled(ctx2); close(done2) }()
	deadline = time.Now().Add(5 * time.Second)
	for !strings.Contains(runLogs.String(), "retention: run failed") {
		if time.Now().After(deadline) {
			cancel2()
			<-done2
			t.Fatalf("expected run() failure log, got:\n%s", runLogs.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel2()
	<-done2
	if strings.Contains(runLogs.String(), "retention: scheduled run failed to start") {
		t.Errorf("run() error was double-logged as Start() failure:\n%s", runLogs.String())
	}
}

func TestPlanHelpers(t *testing.T) {
	if !earlier(time.Unix(2, 0), time.Time{}).Equal(time.Unix(2, 0)) || !earlier(time.Unix(2, 0), time.Unix(1, 0)).Equal(time.Unix(1, 0)) {
		t.Error("earlier")
	}
	var r reasons
	if r.String() != "" {
		t.Error("empty reasons delete")
	}
	r.need(true, "a %d", 1)
	r.need(true, "b")
	if r.String() != "a 1; b" {
		t.Errorf("reasons = %q", r.String())
	}
	r.need(false, "c")
	if r.String() != "" {
		t.Error("a disagreeing criterion was ignored")
	}
	for _, c := range []struct {
		repo config.Repository
		want string
	}{
		{config.Repository{Type: config.TypeProxy}, meta.RetentionKindCached},
		{config.Repository{Type: config.TypeGroup}, ""},
		{config.Repository{Type: config.TypeHosted, Format: config.FormatOCI}, meta.RetentionKindManifest},
		{config.Repository{Type: config.TypeHosted, Format: config.FormatGeneric}, meta.RetentionKindFile},
		{config.Repository{Type: config.TypeHosted, Format: config.FormatPyPI}, meta.RetentionKindVersion},
	} {
		if got := unitKind(c.repo); got != c.want {
			t.Errorf("unitKind(%+v) = %q", c.repo, got)
		}
	}
	var m *Metrics
	m.run(meta.RetentionRun{}, true, 0, time.Now())
	m.deleted("r", "k", 1)
	m.kept("r", "x")
	m.braked("r")
	m.unarmed("r")
	r2 := &Retention{log: nil}
	r2.activity(t.Context(), "", "", "", coordOf("", "", ""), "") // no recorder: nothing
	_ = fmt.Sprint(r2)
}

func TestPagedPlanning(t *testing.T) {
	// More packages, files and images than one page.
	e := newEnv(t,
		hostedRepo("staging", config.FormatNPM, &config.RepositoryRetention{KeepLast: 1}),
		hostedRepo("gen", config.FormatGeneric, &config.RepositoryRetention{KeepLast: 1}),
		proxyRepo("px", config.FormatNPM, &config.RepositoryRetention{UnusedFor: days(30)}),
		hostedRepo("oci", config.FormatOCI, &config.RepositoryRetention{UntaggedAfter: days(7)}))
	e.cfg.Batch = 2
	e.build()
	for i := range 5 {
		n := fmt.Sprintf("p%d", i)
		e.publish("staging", n, "1.0.0", 10*day)
		e.publish("staging", n, "1.0.1", 9*day, "latest")
		e.putFile("gen", "d/"+n, time.Duration(10+i)*day)
		e.cache("px", "npm", n, "1.0.0", n+".tgz", 100*day)
		e.push("oci", n, "m"+n, "", 30*day, blob.Digest{})
	}
	rep := e.apply()
	for repo, want := range map[string]int64{"staging": 5, "gen": 4, "px": 5, "oci": 5} {
		if s := summary(t, rep, repo); s.Deleted != want {
			t.Errorf("%s deleted %d, want %d", repo, s.Deleted, want)
		}
	}
}

// TestUnlockedBeforeFinished checks a run's lock is free by the time the run
// is recorded as finished: a client that sees it finished can start the next.
func TestUnlockedBeforeFinished(t *testing.T) {
	for _, tc := range []struct {
		name, lock string
		evict      bool
	}{
		{"retention", meta.LockRetention, false},
		{"eviction", meta.LockEviction, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := npmStaging(t, &config.RepositoryRetention{})
			calls := 0
			e.x.onFinish = func() {
				calls++
				unlock, ok, err := e.x.TryLock(t.Context(), tc.lock)
				if err != nil || !ok {
					t.Errorf("lock while the run is recorded: ok %v, err %v; want it free", ok, err)
					return
				}
				unlock()
			}
			if _, err := e.r.Do(t.Context(), Request{Mode: meta.RetentionModeDryRun, Trigger: TriggerAPI, Evict: tc.evict}); err != nil {
				t.Fatal(err)
			}
			if calls != 1 {
				t.Errorf("FinishRetentionRun calls = %d, want 1", calls)
			}
		})
	}
}
