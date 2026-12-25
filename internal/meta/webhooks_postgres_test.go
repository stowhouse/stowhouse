package meta

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// fakeSource plans one delivery to "hook" per event and records both.
type fakeSource struct {
	max int
	// body replaces the planned body, when set.
	body func() []byte

	mu       sync.Mutex
	n        int
	events   []StoreEvent
	outcomes []EnqueueOutcome
}

func (f *fakeSource) WantsEvent(string) bool { return true }

func (f *fakeSource) PlanEvent(_ context.Context, e StoreEvent) []WebhookEnqueue {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n++
	f.events = append(f.events, e)
	b, _ := json.Marshal(e.Type)
	if f.body != nil {
		b = f.body()
	}
	return []WebhookEnqueue{{Webhook: "hook", EventID: fmt.Sprintf("evt_%d", f.n), Event: e.Type, Body: b, MaxPending: f.max}}
}

func (f *fakeSource) Enqueued(_ WebhookEnqueue, o EnqueueOutcome) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.outcomes = append(f.outcomes, o)
}

// take returns the events since the last call.
func (f *fakeSource) take() []StoreEvent {
	f.mu.Lock()
	defer f.mu.Unlock()
	es := f.events
	f.events = nil
	return es
}

func newWebhookStore(t *testing.T) (*Postgres, *fakeSource) {
	t.Helper()
	s := newTestPostgres(t)
	f := &fakeSource{max: 1000}
	s.SetWebhookSource(f)
	return s, f
}

func testDelivery(webhook, id string) WebhookEnqueue {
	return WebhookEnqueue{Webhook: webhook, EventID: id, Event: EventTest, Body: []byte(`{"a": 1}`), MaxPending: 100}
}

func enqueue(t *testing.T, s *Postgres, ds ...WebhookEnqueue) []EnqueueOutcome {
	t.Helper()
	out, err := s.EnqueueWebhooks(context.Background(), ds)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func claim(t *testing.T, s *Postgres, limit, attempts int, lease time.Duration) []WebhookDelivery {
	t.Helper()
	ds, err := s.ClaimWebhookDeliveries(context.Background(), "hook", limit, attempts, lease)
	if err != nil {
		t.Fatal(err)
	}
	return ds
}

// TestWebhookEvents checks the event of every change of content, and that
// a change that did nothing has none.
func TestWebhookEvents(t *testing.T) {
	ctx := context.Background()
	pg, f := newWebhookStore(t)
	s := autoPin(pg)
	one := func(what string, want StoreEvent) StoreEvent {
		t.Helper()
		es := f.take()
		if len(es) != 1 {
			t.Fatalf("%s: %d events, want 1: %+v", what, len(es), es)
		}
		got := es[0]
		if got.Type != want.Type || !slices.Equal(got.Repos, want.Repos) || got.Name != want.Name || got.Version != want.Version ||
			!slices.Equal(got.Tags, want.Tags) || got.Replaced != want.Replaced || got.Moved != want.Moved ||
			got.VersionDeleted != want.VersionDeleted || got.Retention != want.Retention || got.Actor != want.Actor {
			t.Errorf("%s: event\n%+v, want\n%+v", what, got, want)
		}
		return got
	}

	publishForPromotion(t, s, "staging", "lib", "1.0.0", "ci", t0, "lib/-/lib-1.0.0.tgz", "tarball")
	e := one("publish", StoreEvent{Type: EventPublished, Repos: []string{"staging"}, Name: "lib", Version: "1.0.0", Tags: []string{"latest"}, Actor: "ci"})
	if want := []EventFile{{Path: "lib/-/lib-1.0.0.tgz", Digest: blob.Sum([]byte("tarball")), Size: 7}}; !reflect.DeepEqual(e.Files, want) {
		t.Errorf("files = %+v, want %+v", e.Files, want)
	}
	src := publishForPromotion(t, s, "staging", "lib", "1.0.0", "ci", t0, "lib/-/lib-1.0.0.tgz", "other")
	one("overwrite", StoreEvent{Type: EventPublished, Repos: []string{"staging"}, Name: "lib", Version: "1.0.0", Tags: []string{"latest"}, Replaced: true, Actor: "ci"})

	p := promotion(s, "staging", "prod", "lib", "1.0.0", src)
	p.Move = true
	if _, err := s.PromoteHosted(ctx, p); err != nil {
		t.Fatal(err)
	}
	one("move", StoreEvent{Type: EventPromoted, Repos: []string{"prod", "staging"}, Name: "lib", Version: "1.0.0", Moved: true, Actor: "promoter"})

	if _, err := s.DeleteHostedVersion(ctx, "prod", "lib", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	one("delete version", StoreEvent{Type: EventDeleted, Repos: []string{"prod"}, Name: "lib", Version: "1.0.0", VersionDeleted: true})
	if _, err := s.DeleteHostedVersion(ctx, "prod", "lib", "1.0.0"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete again: %v", err)
	}
	if es := f.take(); len(es) != 0 {
		t.Errorf("a delete of nothing has events %+v", es)
	}

	publishForPromotion(t, s, "py", "tool", "2.0", "ci", t0, "tool-2.0.whl", "whl", "tool-2.0.tar.gz", "sdist")
	f.take()
	for i, path := range []string{"tool-2.0.whl", "tool-2.0.tar.gz"} {
		if _, err := s.DeleteHostedFile(ctx, "py", path); err != nil {
			t.Fatal(err)
		}
		one("delete file", StoreEvent{Type: EventDeleted, Repos: []string{"py"}, Name: "tool", Version: "2.0", VersionDeleted: i == 1})
	}

	for i, v := range []string{"1.0.0", "2.0.0"} {
		retPublish(t, s, "npm", "old", v, t0.Add(time.Duration(i)*time.Hour), nil)
	}
	f.take()
	if _, err := s.DeleteHostedVersionIf(ctx, retVersionCond("npm", "old", "1.0.0", t0)); err != nil {
		t.Fatal(err)
	}
	one("retention", StoreEvent{Type: EventDeleted, Repos: []string{"npm"}, Name: "old", Version: "1.0.0", VersionDeleted: true, Retention: true, Actor: AuditPrincipalSystem})

	d := retManifest(t, s, "oci", "app", "manifest", "v1", blob.Digest{}, nil, t0)
	version := OCIDigestVersion(d)
	one("push", StoreEvent{Type: EventPublished, Repos: []string{"oci"}, Name: "app", Version: version, Tags: []string{"v1"}, Actor: "ci"})
	if _, err := s.DeleteOCITag(ctx, "oci", "app", "v1"); err != nil {
		t.Fatal(err)
	}
	one("delete tag", StoreEvent{Type: EventDeleted, Repos: []string{"oci"}, Name: "app", Version: version, Tags: []string{"v1"}})
	if _, err := s.DeleteOCITag(ctx, "oci", "app", "v1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete tag again: %v", err)
	}
}

// TestWebhookEventNeedsCommit checks the outbox's promise in both
// directions: a publish that fails leaves no delivery, and a delivery that
// cannot be written fails the publish.
func TestWebhookEventNeedsCommit(t *testing.T) {
	ctx := context.Background()
	pg, f := newWebhookStore(t)
	s := autoPin(pg)
	count := func() (n int) {
		t.Helper()
		if err := pg.pool.QueryRow(ctx, `SELECT count(*) FROM webhook_deliveries`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	put := func(version string) error {
		_, err := s.PutHosted(ctx, HostedPublish{Repo: "npm", Name: "a", Version: &HostedVersion{Version: version},
			Files: []HostedFile{hostedFile("a-"+version+".tgz", version)}, Actor: "ci", Time: t0})
		return err
	}
	if err := put("1.0.0"); err != nil || count() != 1 {
		t.Fatalf("publish: %v, %d deliveries; want 1", err, count())
	}
	if err := put("1.0.0"); err == nil {
		t.Fatal("the version was published twice")
	}
	if n := count(); n != 1 {
		t.Errorf("a refused publish left %d deliveries, want 1", n)
	}

	// The event is written, then the transaction rolls back.
	boom := errors.New("boom")
	err := pg.inTx(ctx, "test", func(tx pgx.Tx) error {
		if err := pg.emit(ctx, tx, StoreEvent{Type: EventPublished, Repos: []string{"npm"}, Name: "b"}); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) || count() != 1 {
		t.Errorf("rolled back: %v, %d deliveries; want 1", err, count())
	}

	f.body = func() []byte { return nil }
	if err := put("2.0.0"); err == nil {
		t.Error("the publish committed without its event")
	}
	if _, err := s.GetHostedVersion(ctx, "npm", "a", "2.0.0"); !errors.Is(err, ErrNotFound) {
		t.Errorf("version 2.0.0 after a failed event: %v", err)
	}
}

// TestWebhookFindings checks that only findings reported for the first
// time are an event, with the repositories that hold the artifact.
func TestWebhookFindings(t *testing.T) {
	ctx := context.Background()
	pg, f := newWebhookStore(t)
	s := autoPin(pg)
	sb := putTestSBOM(t, s, "npm:@acme/app@1.0.0", "tarball", "doc-1")
	for _, repo := range []string{"prod", "staging"} {
		if _, err := s.PutHosted(ctx, HostedPublish{Repo: repo, Name: "@acme/app", Version: &HostedVersion{Version: "1.0.0"},
			Files: []HostedFile{hostedFile("@acme/app/-/app-1.0.0.tgz", "tarball")}, Actor: "ci", Time: t0}); err != nil {
			t.Fatal(err)
		}
	}
	f.take()
	scan := func(at time.Time, fs []ScanFinding) []StoreEvent {
		t.Helper()
		if _, err := s.PutScanResult(ctx, testScanResult(sb.ID, "trivy", at, fs)); err != nil {
			t.Fatal(err)
		}
		return f.take()
	}
	es := scan(t0, testFindings[1:])
	if len(es) != 1 {
		t.Fatalf("first scan: %d events, want 1", len(es))
	}
	e := es[0]
	if e.Type != EventFinding || !slices.Equal(e.Repos, []string{"prod", "staging"}) || e.Ecosystem != "npm" || e.Name != "@acme/app" ||
		e.Version != "1.0.0" || e.ArtifactHash != blob.Sum([]byte("tarball")) || e.Scanner != "trivy" ||
		!reflect.DeepEqual(e.SeverityNew, map[string]int{SeverityLow: 1}) || len(e.Findings) != 1 || e.Findings[0].ID != "CVE-2024-0002" {
		t.Errorf("first scan: %+v", e)
	}
	if es := scan(t0.Add(time.Hour), testFindings[1:]); len(es) != 0 {
		t.Errorf("the same findings again: %+v", es)
	}
	es = scan(t0.Add(2*time.Hour), testFindings)
	if len(es) != 1 || len(es[0].Findings) != 1 || es[0].Findings[0].ID != "CVE-2024-0001" || es[0].Findings[0].Severity != SeverityCritical {
		t.Errorf("one more finding: %+v", es)
	}
	if es := scan(t0.Add(3*time.Hour), nil); len(es) != 0 {
		t.Errorf("no findings: %+v", es)
	}
}

// TestWebhookSecretFindings: a secret content inspection found (ADR 0140)
// is a finding.detected event like a scanner's, with what only a secret
// has and never more of it than the result holds.
func TestWebhookSecretFindings(t *testing.T) {
	ctx := context.Background()
	pg, f := newWebhookStore(t)
	s := autoPin(pg)
	sb := putTestSBOM(t, s, "npm:@acme/app@1.0.0", "tarball", "doc-1")
	if _, err := s.PutHosted(ctx, HostedPublish{Repo: "prod", Name: "@acme/app", Version: &HostedVersion{Version: "1.0.0"},
		Files: []HostedFile{hostedFile("@acme/app/-/app-1.0.0.tgz", "tarball")}, Actor: "ci", Time: t0}); err != nil {
		t.Fatal(err)
	}
	f.take()
	secret := ScanFinding{ID: "secret:private-key", Package: "package/id_rsa", Severity: SeverityHigh, Kind: FindingKindSecret,
		Layer: "sha256:abc", Line: 3, Excerpt: "RSA private key (PEM), body not stored"}
	if _, err := s.PutScanResult(ctx, ScanResult{SBOMID: sb.ID, Scanner: "stowhouse-secrets", Driver: ScanDriverSecrets,
		Findings: []ScanFinding{secret}, ScannedAt: t0}); err != nil {
		t.Fatal(err)
	}
	es := f.take()
	if len(es) != 1 || es[0].Type != EventFinding || es[0].Scanner != "stowhouse-secrets" || len(es[0].Findings) != 1 {
		t.Fatalf("events = %+v", es)
	}
	got := es[0].Findings[0]
	got.Aliases, got.FixedVersions = nil, nil
	if !reflect.DeepEqual(got, secret) {
		t.Errorf("finding = %+v, want %+v", got, secret)
	}
}

func TestWebhookOutboxBounds(t *testing.T) {
	s, _ := newWebhookStore(t)
	d := func(id string) WebhookEnqueue {
		e := testDelivery("hook", id)
		e.MaxPending = 2
		return e
	}
	got := enqueue(t, s, d("a"), d("a"), d("b"), d("c"), testDelivery("other", "a"))
	want := []EnqueueOutcome{EnqueueStored, EnqueueDuplicate, EnqueueStored, EnqueueFull, EnqueueStored}
	if !slices.Equal(got, want) {
		t.Fatalf("outcomes = %v, want %v", got, want)
	}
	// Room again once one is delivered.
	ds := claim(t, s, 1, 3, time.Minute)
	if ok, err := s.FinishWebhookDelivery(context.Background(), ds[0], WebhookResult{StatusCode: 204}); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if got := enqueue(t, s, d("c")); got[0] != EnqueueStored {
		t.Errorf("after a delivery: %v", got)
	}
	big := testDelivery("hook", "big")
	big.Body = make([]byte, MaxWebhookBody+1)
	if _, err := s.EnqueueWebhooks(context.Background(), []WebhookEnqueue{big}); !errors.Is(err, ErrInvalid) {
		t.Errorf("too large: %v", err)
	}
}

// TestWebhookLease checks that a claimed delivery is nobody else's until
// its lease ends, that a holder that lost it records nothing, and that one
// whose last attempt died with its replica is dead.
func TestWebhookLease(t *testing.T) {
	ctx := context.Background()
	s, _ := newWebhookStore(t)
	enqueue(t, s, testDelivery("hook", "a"))
	first := claim(t, s, 8, 2, 50*time.Millisecond)
	if len(first) != 1 || first[0].Attempts != 1 || !first[0].Sending || string(first[0].Body) != `{"a": 1}` {
		t.Fatalf("claimed %+v", first)
	}
	if again := claim(t, s, 8, 2, time.Minute); len(again) != 0 {
		t.Fatalf("a leased delivery was claimed twice: %+v", again)
	}
	time.Sleep(80 * time.Millisecond)
	second := claim(t, s, 8, 2, 50*time.Millisecond)
	if len(second) != 1 || second[0].Attempts != 2 {
		t.Fatalf("after the lease: %+v", second)
	}
	if ok, err := s.FinishWebhookDelivery(ctx, first[0], WebhookResult{StatusCode: 200}); ok || err != nil {
		t.Errorf("the lost lease recorded an outcome: %v, %v", ok, err)
	}
	if err := s.ReleaseWebhookDelivery(ctx, first[0]); err != nil {
		t.Fatal(err)
	}
	time.Sleep(80 * time.Millisecond)
	if third := claim(t, s, 8, 2, time.Minute); len(third) != 0 {
		t.Errorf("claimed past its attempts: %+v", third)
	}
	d, err := s.GetWebhookDelivery(ctx, second[0].ID)
	if err != nil || d.State != WebhookDead || d.Error == "" || d.FinishedAt.IsZero() || d.Sending {
		t.Errorf("delivery = %+v, %v; want dead", d, err)
	}
}

func TestWebhookFinishRetryRedeliver(t *testing.T) {
	ctx := context.Background()
	s, _ := newWebhookStore(t)
	enqueue(t, s, testDelivery("hook", "a"))
	d := claim(t, s, 1, 3, time.Minute)[0]
	if err := s.ReleaseWebhookDelivery(ctx, d); err != nil {
		t.Fatal(err)
	}
	d = claim(t, s, 1, 3, time.Minute)[0]
	if d.Attempts != 1 {
		t.Errorf("a released attempt counts: %d attempts", d.Attempts)
	}
	if _, err := s.FinishWebhookDelivery(ctx, d, WebhookResult{StatusCode: 500, Error: "bad\x00\xff", Retry: time.Hour}); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetWebhookDelivery(ctx, d.ID)
	if err != nil || got.State != WebhookPending || got.StatusCode != http.StatusInternalServerError || got.Error != "bad??" || got.NextAttemptAt.Sub(got.AttemptedAt) < 59*time.Minute {
		t.Errorf("after a failure: %+v, %v", got, err)
	}
	if ds := claim(t, s, 1, 3, time.Minute); len(ds) != 0 {
		t.Errorf("claimed before its retry: %+v", ds)
	}
	if _, err := s.RedeliverWebhook(ctx, d.ID); !errors.Is(err, ErrConflict) {
		t.Errorf("redeliver a pending one: %v", err)
	}
	if _, err := s.RedeliverWebhook(ctx, d.ID+99); !errors.Is(err, ErrNotFound) {
		t.Errorf("redeliver a missing one: %v", err)
	}
	if _, err := s.pool.Exec(ctx, `UPDATE webhook_deliveries SET next_attempt_at = now()`); err != nil {
		t.Fatal(err)
	}
	d = claim(t, s, 1, 3, time.Minute)[0]
	if _, err := s.FinishWebhookDelivery(ctx, d, WebhookResult{Error: "gone", Dead: true}); err != nil {
		t.Fatal(err)
	}
	st, err := s.WebhookStats(ctx, []string{"hook", "none"})
	if err != nil || st["hook"].Dead != 1 || st["hook"].Pending != 0 || len(st) != 2 {
		t.Errorf("stats = %+v, %v", st, err)
	}
	got, err = s.RedeliverWebhook(ctx, d.ID)
	if err != nil || got.State != WebhookPending || got.Attempts != 0 || got.EventID != "a" {
		t.Errorf("redelivered: %+v, %v", got, err)
	}
	if st, _ = s.WebhookStats(ctx, []string{"hook"}); st["hook"].Pending != 1 || st["hook"].OldestPending.IsZero() {
		t.Errorf("stats = %+v", st)
	}
}

func TestWebhookListAndPrune(t *testing.T) {
	ctx := context.Background()
	s, _ := newWebhookStore(t)
	enqueue(t, s, testDelivery("hook", "a"), testDelivery("hook", "b"), testDelivery("removed", "a"), testDelivery("hook", "c"))
	list := func(f WebhookFilter) (ids []string) {
		t.Helper()
		ds, err := s.ListWebhookDeliveries(ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range ds {
			if d.Body != nil {
				t.Error("a list has bodies")
			}
			ids = append(ids, d.Webhook+"/"+d.EventID)
		}
		return ids
	}
	if got := list(WebhookFilter{}); !slices.Equal(got, []string{"hook/c", "removed/a", "hook/b", "hook/a"}) {
		t.Errorf("list = %v", got)
	}
	if got := list(WebhookFilter{Oldest: true, Limit: 2}); !slices.Equal(got, []string{"hook/a", "hook/b"}) {
		t.Errorf("oldest first = %v", got)
	}
	d := claim(t, s, 1, 3, time.Minute)[0] // hook/a
	if got := list(WebhookFilter{Webhook: "hook", Oldest: true, AfterID: d.ID}); !slices.Equal(got, []string{"hook/b", "hook/c"}) {
		t.Errorf("after the oldest = %v", got)
	}
	if _, err := s.FinishWebhookDelivery(ctx, d, WebhookResult{StatusCode: 200}); err != nil {
		t.Fatal(err)
	}
	if got := list(WebhookFilter{Webhook: "hook", State: WebhookPending, Limit: 1}); !slices.Equal(got, []string{"hook/c"}) {
		t.Errorf("filtered = %v", got)
	}
	if got := list(WebhookFilter{State: WebhookDelivered, BeforeID: d.ID}); len(got) != 0 {
		t.Errorf("before = %v", got)
	}
	// Two days ago: one finished, one nobody has taken since.
	if _, err := s.pool.Exec(ctx, `UPDATE webhook_deliveries SET finished_at = finished_at - interval '2 days',
		next_attempt_at = next_attempt_at - CASE WHEN webhook = 'removed' THEN interval '2 days' ELSE interval '0' END`); err != nil {
		t.Fatal(err)
	}
	if n, err := s.PruneWebhookDeliveries(ctx, 24*time.Hour, 1); n != 1 || err != nil {
		t.Errorf("prune with limit 1 = %d, %v", n, err)
	}
	if n, err := s.PruneWebhookDeliveries(ctx, 24*time.Hour, 100); n != 1 || err != nil {
		t.Errorf("prune = %d, %v", n, err)
	}
	if got := list(WebhookFilter{}); !slices.Equal(got, []string{"hook/c", "hook/b"}) {
		t.Errorf("after pruning: %v", got)
	}
}
