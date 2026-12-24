package replication

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/bundle"
	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/gc"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// pageApplier applies a batch with bundle import's apply path, as a
// node's does, so the target holds real references to what it pulls.
type pageApplier struct {
	o bundle.PageOptions
}

func (a pageApplier) Apply(ctx context.Context, b Batch) (ApplyReport, error) {
	_, err := bundle.ApplyPage(ctx, a.o, bundle.Page{Repo: b.Repo, Lines: b.Lines, Pins: b.Pins, Actor: b.Actor,
		SkipPublishPolicy: b.SkipPublishPolicy})
	return ApplyReport{}, err
}

// TestGCAfterRoundFreesSuperseded is REPL-4's exit: a garbage collection
// run straight after a replication round frees the blob the round
// superseded, without waiting out the pins the round took (gc.pin_ttl).
func TestGCAfterRoundFreesSuperseded(t *testing.T) {
	s := newSource(t)
	s.publish("npm", "lib", "1.0.0", nil)
	cfg, err := config.Parse(strings.NewReader(`version: 1
file_definitions_enabled: true
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
  - {name: mirror, format: npm, type: hosted}
auth: {anonymous_read: true}
`))
	if err != nil {
		t.Fatal(err)
	}
	// The target's database and GC clock: two days past the blobs'
	// mtimes, so they are past min_age, and never moved, so no pin
	// lapses.
	now := time.Now().Add(48 * time.Hour)
	clock := func() time.Time { return now }
	tg := newTarget(t, s, func(o *PullerOptions) {
		o.Repo.Replication.SkipPublishPolicy = true
	})
	tg.store.SetGCClock(clock)
	if err := tg.store.SetGCEnforce(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	tg.p.o.Applier = pageApplier{o: bundle.PageOptions{Store: tg.store, Blobs: tg.blobs, Config: cfg}}

	tg.round(t)
	old, err := tg.store.GetHostedFile(t.Context(), "mirror", "lib/-/lib-1.0.0.tgz")
	if err != nil {
		t.Fatalf("first round: %v", err)
	}
	// The source redeploys the version with other bytes: the next round
	// replaces the target's file, and the old blob is referenced by
	// nothing.
	if _, err := s.store.PutHosted(t.Context(), meta.HostedPublish{Repo: "npm", Name: "lib",
		Version: &meta.HostedVersion{Version: "1.0.0", Metadata: []byte(`{"name":"lib"}`)},
		Files:   []meta.HostedFile{s.file("lib/-/lib-1.0.0.tgz", "rebuilt lib")}, Actor: "ci", Time: t0, Redeploy: true}); err != nil {
		t.Fatal(err)
	}
	tg.round(t)
	cur, err := tg.store.GetHostedFile(t.Context(), "mirror", "lib/-/lib-1.0.0.tgz")
	if err != nil || cur.Digest == old.Digest {
		t.Fatalf("second round: %+v, %v", cur, err)
	}
	if x, err := tg.store.ExplainBlob(t.Context(), old.Digest); err != nil || x.LivePins != 0 {
		t.Fatalf("the superseded blob after the round: %+v, %v; want no live pin", x, err)
	}

	gcCfg := config.DefaultGC()
	gcCfg.SweepDelay, gcCfg.MaxDeleteFraction, gcCfg.MaxWindowFraction = 0, 100, 100
	g, err := gc.New(gc.Options{Config: gcCfg, Store: tg.store, Blobs: tg.blobs, Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 { // the first run marks, the second deletes
		if rep, err := g.Do(t.Context(), gc.Request{Mode: meta.GCModeDelete, Trigger: gc.TriggerCLI, Principal: "t"}); err != nil || rep.Error != "" {
			t.Fatalf("GC run = %+v, %v", rep, err)
		}
	}
	if ok, err := tg.blobs.Exists(t.Context(), old.Digest); err != nil || ok {
		t.Errorf("the superseded blob survived GC: %t, %v", ok, err)
	}
	if ok, err := tg.blobs.Exists(t.Context(), cur.Digest); err != nil || !ok {
		t.Errorf("the current blob was deleted: %t, %v", ok, err)
	}
}

// TestRefusedKeepPinsAfterRelease checks the page's release spares the
// records it refused: their blobs stay pinned, by the retry list's own
// pin, until they are admitted, and then that pin is released too. The
// blobs of the records the page wrote are released with the page.
func TestRefusedKeepPinsAfterRelease(t *testing.T) {
	s := newSource(t)
	s.publish("npm", "lib", "1.0.0", nil)
	s.publish("npm", "app", "2.0.0", nil)
	tg := newTarget(t, s, nil)
	admit := false
	tg.applier.refuse = refuseVersion(&admit)
	refused, written := blob.Sum([]byte("npmlib1.0.0")), blob.Sum([]byte("npmapp2.0.0"))
	livePins := func(d blob.Digest) int64 {
		t.Helper()
		x, err := tg.store.ExplainBlob(t.Context(), d)
		if err != nil {
			t.Fatal(err)
		}
		return x.LivePins
	}

	tg.round(t)
	if got := retryNames(tg.p); len(got) != 1 {
		t.Fatalf("retry list %q, want lib", got)
	}
	if n := livePins(refused); n != 1 {
		t.Errorf("the refused record's blob has %d live pins, want the retry list's one", n)
	}
	if n := livePins(written); n != 0 {
		t.Errorf("the written record's blob has %d live pins, want none", n)
	}
	// The retry list's pin is the one the next apply passes.
	if pin := tg.p.retryPins[refused]; pin == 0 {
		t.Fatal("the refused record's blob has no retry pin")
	}

	admit = true
	tg.round(t)
	if !tg.applier.has(record.KindHostedVersion, "mirror", "lib", "1.0.0") || len(tg.p.retry) != 0 {
		t.Fatalf("lib not admitted: retry %q", retryNames(tg.p))
	}
	if n := livePins(refused); n != 0 {
		t.Errorf("the admitted record's blob has %d live pins, want none", n)
	}
}
