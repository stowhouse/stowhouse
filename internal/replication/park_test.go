package replication

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// pinCounter counts the PinBlobs calls of a target's store.
type pinCounter struct {
	TargetStore
	calls int
}

func (c *pinCounter) PinBlobs(ctx context.Context, ds []blob.Digest, ttl time.Duration) ([]blob.PinID, []bool, error) {
	c.calls++
	return c.TargetStore.PinBlobs(ctx, ds, ttl)
}

// TestRetryParksBlobGone checks that a refused record whose blob the
// source no longer serves (404: deleted there since the record was
// refused, its delete still to come) is parked: kept in the retry list,
// in its place and stored with the cursor, while the round goes on and
// applies the other retried records. A parked record costs nothing per
// round (issue 146): until the time stored with it, no round, of this
// puller or of another replica's, asks the source for the blob or pins
// anything; then it is asked for again, after twice as long each time.
// Once the source serves the blob again and the record is due, it is
// fetched and applied.
func TestRetryParksBlobGone(t *testing.T) {
	s := newSource(t)
	s.publish("npm", "lib", "1.0.0", nil)
	s.publish("npm", "app", "1.0.0", nil)
	var pins *pinCounter
	tg := newTarget(t, s, func(o *PullerOptions) {
		pins = &pinCounter{TargetStore: o.Store}
		o.Store = pins
	})
	admit := false
	tg.applier.refuse = func(l record.Line) string {
		if _, ok := l.Rec.(*record.HostedVersion); ok && !admit {
			return "min-age: too new"
		}
		return ""
	}
	tg.round(t)
	if got := retryNames(tg.p); len(got) != 2 {
		t.Fatalf("retry list %q, want both versions", got)
	}

	// The target lost lib's tarball (GC once its pin lapsed), and the
	// source no longer serves it.
	gone := blob.Sum([]byte("npmlib1.0.0"))
	if err := tg.blobs.Delete(t.Context(), gone); err != nil {
		t.Fatal(err)
	}
	blobGets := 0
	s.failWith(func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/api/v1/blobs/"+gone.String() {
			return false
		}
		blobGets++
		http.Error(w, "not found", http.StatusNotFound)
		return true
	})
	admit = true
	tg.now = tg.now.Add(DefaultPinTTL / 2)
	parkedAt := tg.now
	if _, err := tg.p.Round(t.Context()); err != nil {
		t.Fatalf("a parked record failed the round: %v", err)
	}
	if blobGets != 1 {
		t.Errorf("the gone blob was asked for %d times", blobGets)
	}
	if !tg.applier.has(record.KindHostedVersion, "mirror", "app", "1.0.0") {
		t.Error("the other retried record was not applied")
	}
	if tg.applier.has(record.KindHostedVersion, "mirror", "lib", "1.0.0") {
		t.Fatal("a record whose blob is gone was applied")
	}
	if got := retryNames(tg.p); !slices.Equal(got, []string{"put hosted_version mirror|lib|1.0.0"}) {
		t.Fatalf("retry list %q, want lib parked", got)
	}
	if _, pinned := tg.p.retryPins[gone]; pinned {
		t.Error("the gone blob keeps a pin, so it would not be fetched when it is due")
	}
	stored := func() meta.ReplicationRefusal {
		t.Helper()
		rs, err := tg.store.GetReplicationRefusals(t.Context(), "mirror")
		if err != nil || len(rs) != 1 || !strings.Contains(rs[0].Reason, "not on the source (404)") || !rs[0].FirstRefusedAt.Equal(t0) {
			t.Fatalf("stored refusals %+v, %v", rs, err)
		}
		return rs[0]
	}
	// The wait starts at minParkDelay (the test's interval is shorter).
	if r := stored(); !r.ParkedAt.Equal(parkedAt) || !r.ParkedUntil.Equal(parkedAt.Add(minParkDelay)) {
		t.Fatalf("parked from %s until %s, want from %s for %s", r.ParkedAt, r.ParkedUntil, parkedAt, minParkDelay)
	}

	// Until then a round asks for nothing and pins nothing, whether this
	// puller runs it or another replica's, which has only what is stored.
	pinsBefore := pins.calls
	other, err := NewPuller(tg.p.o)
	if err != nil {
		t.Fatal(err)
	}
	other.o.Now = func() time.Time { return tg.now }
	for i, p := range []*Puller{tg.p, tg.p, other, tg.p} {
		if _, err := p.Round(t.Context()); err != nil {
			t.Fatalf("round %d with a parked record: %v", i, err)
		}
		if blobGets != 1 || pins.calls != pinsBefore {
			t.Fatalf("round %d with a parked record asked for the blob %d times and pinned %d times", i, blobGets-1, pins.calls-pinsBefore)
		}
		if got := retryNames(p); !slices.Equal(got, []string{"put hosted_version mirror|lib|1.0.0"}) {
			t.Fatalf("round %d: retry list %q, want lib parked", i, got)
		}
	}

	// Due and still gone: asked for once, then parked for as long again
	// as it has been parked, so the wait doubles.
	for i, wait := range []time.Duration{minParkDelay, minParkDelay, 2 * minParkDelay} {
		tg.now = tg.now.Add(wait)
		if _, err := tg.p.Round(t.Context()); err != nil || blobGets != 2+i {
			t.Fatalf("due round %d: %v, %d gets", i, err, blobGets)
		}
		want := max(tg.now.Sub(parkedAt), minParkDelay)
		if r := stored(); !r.ParkedAt.Equal(parkedAt) || !r.ParkedUntil.Equal(tg.now.Add(want)) {
			t.Fatalf("due round %d: parked from %s until %s, want until %s", i, r.ParkedAt, r.ParkedUntil, tg.now.Add(want))
		}
	}
	// The wait never passes maxParkDelay.
	tg.now = tg.now.Add(3 * maxParkDelay)
	tg.round(t)
	if r := stored(); !r.ParkedUntil.Equal(tg.now.Add(maxParkDelay)) {
		t.Fatalf("parked until %s, want %s after %s", r.ParkedUntil, maxParkDelay, tg.now)
	}

	// The source serves it again: nothing until the record is due, then
	// it is fetched and applied, and nothing stays stored.
	gets := blobGets
	s.failWith(nil)
	tg.round(t)
	if tg.applier.has(record.KindHostedVersion, "mirror", "lib", "1.0.0") || blobGets != gets {
		t.Fatal("a parked record was retried before it was due")
	}
	tg.now = tg.now.Add(maxParkDelay)
	tg.round(t)
	if !tg.applier.has(record.KindHostedVersion, "mirror", "lib", "1.0.0") || len(tg.p.retry) != 0 {
		t.Fatalf("the parked record was not applied: retry %q", retryNames(tg.p))
	}
	if ok, err := tg.blobs.Exists(t.Context(), gone); err != nil || !ok {
		t.Errorf("the blob was not fetched again: %t %v", ok, err)
	}
	if rs, err := tg.store.GetReplicationRefusals(t.Context(), "mirror"); err != nil || len(rs) != 0 {
		t.Errorf("stored refusals after the record was applied: %+v, %v", rs, err)
	}
}

// TestParkedRecordSuperseded checks a parked record does not wait for its
// time when the source changes its key: the page's delete drops it.
func TestParkedRecordSuperseded(t *testing.T) {
	s := newSource(t)
	s.publish("npm", "lib", "1.0.0", nil)
	tg := newTarget(t, s, nil)
	tg.applier.refuse = func(l record.Line) string {
		if _, ok := l.Rec.(*record.HostedVersion); ok {
			return "min-age: too new"
		}
		return ""
	}
	tg.round(t)
	gone := blob.Sum([]byte("npmlib1.0.0"))
	if err := tg.blobs.Delete(t.Context(), gone); err != nil {
		t.Fatal(err)
	}
	s.failWith(func(w http.ResponseWriter, r *http.Request) bool {
		if !strings.HasPrefix(r.URL.Path, "/api/v1/blobs/") {
			return false
		}
		http.Error(w, "not found", http.StatusNotFound)
		return true
	})
	tg.now = tg.now.Add(DefaultPinTTL / 2)
	tg.round(t)
	if len(tg.p.retry) != 1 || tg.p.retry[0].parkedUntil.IsZero() {
		t.Fatalf("retry list %+v, want the version parked", tg.p.retry)
	}
	// The source deletes the version: the next page, long before the
	// record is due, supersedes it.
	if _, err := s.store.DeleteHostedVersion(t.Context(), "npm", "lib", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	tg.round(t)
	if got := retryNames(tg.p); len(got) != 0 {
		t.Fatalf("retry list %q after the key's delete", got)
	}
	if rs, err := tg.store.GetReplicationRefusals(t.Context(), "mirror"); err != nil || len(rs) != 0 {
		t.Errorf("stored refusals %+v, %v", rs, err)
	}
}

// TestPageBlobGoneFailsRound checks a blob of the new page that the
// source answers 404 for still refuses the page (ADR 0045 section 8):
// the next round reads the current state, in which the key is a delete.
func TestPageBlobGoneFailsRound(t *testing.T) {
	s := newSource(t)
	s.publish("npm", "lib", "1.0.0", nil)
	tg := newTarget(t, s, nil)
	s.failWith(func(w http.ResponseWriter, r *http.Request) bool {
		if !strings.HasPrefix(r.URL.Path, "/api/v1/blobs/") {
			return false
		}
		http.Error(w, "not found", http.StatusNotFound)
		return true
	})
	_, err := tg.p.Round(t.Context())
	if err == nil || !isNotFound(err) {
		t.Fatalf("Round = %v, want the source's 404", err)
	}
	if isNotFound(nil) || isNotFound(&statusError{code: http.StatusForbidden}) {
		t.Error("isNotFound accepts other answers")
	}
}

// TestPullerCountsKeptDeletes checks a delete the target keeps (something
// of its own still refers to the key) does not fail the round and is
// counted, so a target diverging from its source shows it.
func TestPullerCountsKeptDeletes(t *testing.T) {
	s := newSource(t)
	s.publish("npm", "lib", "1.0.0", nil)
	tg := newTarget(t, s, nil)
	tg.applier.keep = func(l record.Line) string {
		if l.Kind == record.KindHostedName {
			return "kept: the package still has versions"
		}
		return ""
	}
	tg.round(t)
	if _, err := s.store.DeleteHostedVersion(t.Context(), "npm", "lib", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.store.DeleteHostedClaim(t.Context(), "npm", "lib"); err != nil {
		t.Fatal(err)
	}
	tg.round(t)
	if !tg.applier.has(record.KindHostedName, "mirror", "lib") || tg.applier.has(record.KindHostedVersion, "mirror", "lib", "1.0.0") {
		t.Fatal("the mirror did not keep the claim and delete the version")
	}
	if m := tg.metrics(); !strings.Contains(m, `stowhouse_replication_deletes_kept_total{repo="mirror"} 1`) {
		t.Errorf("metrics:\n%s", m)
	}
}

// TestRetryTellsApplierPreviousReason checks the puller tells its applier
// which lines are retries and what each was last refused with, across a
// restart, so the applier can leave a dependant's unchanged refusal out
// of the audit log (issue 146); a page's lines are never retries.
func TestRetryTellsApplierPreviousReason(t *testing.T) {
	s := newSource(t)
	s.publish("npm", "lib", "1.0.0", map[string]string{"latest": "1.0.0"})
	tg := newTarget(t, s, nil)
	tg.applier.refuse = func(l record.Line) string {
		if _, ok := l.Rec.(*record.HostedVersion); ok {
			return "min-age: too new"
		}
		return ""
	}
	tg.round(t)
	if b := tg.applier.batches[len(tg.applier.batches)-1]; b.Retried != nil {
		t.Fatal("a page was handed over as a retry")
	}
	restarted, err := NewPuller(tg.p.o)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.Round(t.Context()); err != nil {
		t.Fatal(err)
	}
	b := tg.applier.batches[len(tg.applier.batches)-1]
	if b.Retried == nil || len(b.Lines) != 2 {
		t.Fatalf("the retry batch: %d lines, Retried set %t", len(b.Lines), b.Retried != nil)
	}
	for key, want := range map[string]string{record.KindHostedVersion: "min-age: too new", record.KindHostedDistTag: "depends on a refused version"} {
		i := slices.IndexFunc(b.Lines, func(l record.Line) bool { return l.Kind == key })
		if i < 0 {
			t.Fatalf("the retry batch has no %s", key)
		}
		if got, ok := b.Retried(key, b.Lines[i].Rec.Key()); !ok || got != want {
			t.Errorf("Retried(%s) = %q, %t; want %q", key, got, ok, want)
		}
	}
	if _, ok := b.Retried(record.KindHostedName, []string{"mirror", "lib"}); ok {
		t.Error("a record that was not refused reads as a retry")
	}
}
