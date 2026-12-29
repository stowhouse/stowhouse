package webhook

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/jobs"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil/pgtest"
)

// pgTemplate is the migrated database the Postgres tests copy. TestMain
// drops it.
var pgTemplate = pgtest.Template{Migrate: func(ctx context.Context, dsn string) error {
	s, err := meta.OpenPostgres(ctx, dsn, config.PostgresMetadata{Schema: pgtest.Schema})
	if err != nil {
		return err
	}
	return s.Close()
}}

func TestMain(m *testing.M) {
	code := m.Run()
	if err := pgTemplate.Drop(); err != nil {
		fmt.Fprintf(os.Stderr, "drop template database: %v\n", err)
		code = max(code, 1)
	}
	os.Exit(code)
}

// newSchema returns the connection string and the schema of a store of
// this test's own at the latest schema version, dropped when it ends; it
// skips the test without STOWHOUSE_TEST_POSTGRES_DSN.
func newSchema(t *testing.T) (dsn, schema string) {
	t.Helper()
	return pgTemplate.Open(t, "webhook")
}

func openStore(t *testing.T, dsn, schema string) *meta.Postgres {
	t.Helper()
	s, err := meta.OpenPostgres(context.Background(), dsn, config.PostgresMetadata{Schema: schema, MaxConns: 8})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// receiver is a fake receiver. It verifies every signature the way the
// documentation tells receivers to, and answers what answer says.
type receiver struct {
	*httptest.Server
	answer func(attempt int) int

	mu   sync.Mutex
	got  map[string]int // attempts by webhook-id
	bad  int            // requests with a wrong signature
	body []byte
}

func newReceiver(t *testing.T, answer func(attempt int) int) *receiver {
	t.Helper()
	r := &receiver{answer: answer, got: map[string]int{}}
	r.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		id := req.Header.Get(HeaderID)
		sec, _ := strconv.ParseInt(req.Header.Get(HeaderTimestamp), 10, 64)
		r.mu.Lock()
		if req.Method != http.MethodPost || time.Since(time.Unix(sec, 0)).Abs() > time.Minute ||
			req.Header.Get(HeaderSignature) != signature(testKey, id, time.Unix(sec, 0), body) {
			r.bad++
		}
		r.got[id]++
		n := r.got[id]
		r.body = body
		r.mu.Unlock()
		w.WriteHeader(r.answer(n))
	}))
	t.Cleanup(r.Close)
	return r
}

func (r *receiver) attempts() (events, attempts, bad int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, n := range r.got {
		attempts += n
	}
	return len(r.got), attempts, r.bad
}

// run runs s until the test ends or stop is called.
func run(t *testing.T, s *Service) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); s.Run(ctx) }()
	stop = func() { cancel(); <-done }
	t.Cleanup(stop)
	return stop
}

func fastOptions(st *meta.Postgres) Options {
	return Options{Outbox: st, Poll: 10 * time.Millisecond, Backoff: func(int) time.Duration { return 20 * time.Millisecond }}
}

func waitState(t *testing.T, s *Service, state string) meta.WebhookDelivery {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		ds, err := s.Deliveries(context.Background(), meta.WebhookFilter{})
		if err != nil {
			t.Fatal(err)
		}
		if len(ds) == 1 && ds[0].State == state {
			return ds[0]
		}
		if time.Now().After(deadline) {
			t.Fatalf("deliveries = %+v, want one %s", ds, state)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestDeliverRetriesAfter500(t *testing.T) {
	dsn, schema := newSchema(t)
	rc := newReceiver(t, func(n int) int {
		if n == 1 {
			return http.StatusInternalServerError
		}
		return http.StatusNoContent
	})
	s := newService(t, fastOptions(openStore(t, dsn, schema)), endpoint("ci", rc.URL, meta.EventPublished))
	run(t, s)
	id, err := s.Test(context.Background(), "admin", "ci")
	if err != nil {
		t.Fatal(err)
	}
	d := waitState(t, s, meta.WebhookDelivered)
	if d.EventID != id || d.Attempts != 2 || d.StatusCode != http.StatusNoContent || d.Error != "" {
		t.Errorf("delivery = %+v; want event %s delivered at the second attempt", d, id)
	}
	if events, attempts, bad := rc.attempts(); events != 1 || attempts != 2 || bad != 0 {
		t.Errorf("the receiver got %d events in %d attempts, %d badly signed", events, attempts, bad)
	}
	full, err := s.Delivery(context.Background(), d.ID)
	if err != nil || string(full.Body) != string(rc.body) {
		t.Errorf("stored body %s, sent %s (%v)", full.Body, rc.body, err)
	}
}

func TestDeadThenRedelivered(t *testing.T) {
	dsn, schema := newSchema(t)
	rc := newReceiver(t, func(n int) int {
		if n <= 3 {
			return http.StatusBadGateway
		}
		return http.StatusOK
	})
	s := newService(t, fastOptions(openStore(t, dsn, schema)), endpoint("ci", rc.URL, meta.EventPublished))
	run(t, s)
	ctx := context.Background()
	if _, err := s.Test(ctx, "admin", "ci"); err != nil {
		t.Fatal(err)
	}
	d := waitState(t, s, meta.WebhookDead)
	if d.Attempts != 3 || d.StatusCode != http.StatusBadGateway || d.Error == "" {
		t.Errorf("dead delivery = %+v; want 3 attempts and a 502", d)
	}
	time.Sleep(100 * time.Millisecond)
	if _, attempts, _ := rc.attempts(); attempts != 3 {
		t.Errorf("a dead delivery was sent again: %d attempts", attempts)
	}
	if _, err := s.Redeliver(ctx, "admin", d.ID); err != nil {
		t.Fatal(err)
	}
	if d = waitState(t, s, meta.WebhookDelivered); d.Attempts != 1 {
		t.Errorf("redelivered = %+v", d)
	}
	if events, _, bad := rc.attempts(); events != 1 || bad != 0 {
		t.Errorf("a redelivery has another event ID (%d) or signature (%d bad)", events, bad)
	}
}

// TestTwoReplicas checks that two replicas share the work: each delivery
// is sent once, whichever replica takes it.
func TestTwoReplicas(t *testing.T) {
	dsn, schema := newSchema(t)
	rc := newReceiver(t, func(int) int { time.Sleep(5 * time.Millisecond); return http.StatusOK })
	hook := endpoint("ci", rc.URL, meta.EventPublished)
	hook.MaxPending = 1000
	a := newService(t, fastOptions(openStore(t, dsn, schema)), hook)
	b := newService(t, fastOptions(openStore(t, dsn, schema)), hook)
	const n = 200
	for range n {
		if _, err := a.Test(context.Background(), "admin", "ci"); err != nil {
			t.Fatal(err)
		}
	}
	run(t, a)
	run(t, b)
	deadline := time.Now().Add(30 * time.Second)
	for {
		if events, _, _ := rc.attempts(); events == n {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("not every event arrived")
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if events, attempts, bad := rc.attempts(); events != n || attempts != n || bad != 0 {
		t.Errorf("%d events in %d attempts, %d bad; want %d once each", events, attempts, bad, n)
	}
}

// TestCrashedReplica checks that a delivery whose replica died is taken
// over once its lease ends.
func TestCrashedReplica(t *testing.T) {
	dsn, schema := newSchema(t)
	rc := newReceiver(t, func(int) int { return http.StatusOK })
	st := openStore(t, dsn, schema)
	s := newService(t, fastOptions(st), endpoint("ci", rc.URL, meta.EventPublished))
	ctx := context.Background()
	if _, err := s.Test(ctx, "admin", "ci"); err != nil {
		t.Fatal(err)
	}
	// The replica that crashes: it takes the delivery and never reports.
	if ds, err := st.ClaimWebhookDeliveries(ctx, "ci", 1, 3, 500*time.Millisecond); err != nil || len(ds) != 1 {
		t.Fatal(ds, err)
	}
	run(t, s)
	time.Sleep(150 * time.Millisecond)
	if _, attempts, _ := rc.attempts(); attempts != 0 {
		t.Fatal("sent while the other replica held the lease")
	}
	if d := waitState(t, s, meta.WebhookDelivered); d.Attempts != 2 {
		t.Errorf("delivery = %+v, want the second attempt", d)
	}
}

// TestStopGivesBack checks that stopping a replica in the middle of an
// attempt leaves the delivery due at once and the attempt uncounted.
func TestStopGivesBack(t *testing.T) {
	dsn, schema := newSchema(t)
	arrived := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		arrived <- struct{}{}
		<-r.Context().Done()
	}))
	defer srv.Close()
	s := newService(t, fastOptions(openStore(t, dsn, schema)), endpoint("ci", srv.URL, meta.EventPublished))
	stop := run(t, s)
	if _, err := s.Test(context.Background(), "admin", "ci"); err != nil {
		t.Fatal(err)
	}
	<-arrived
	stop()
	if d := waitState(t, s, meta.WebhookPending); d.Attempts != 0 || d.Sending || time.Until(d.NextAttemptAt) > time.Second {
		t.Errorf("after stopping: %+v", d)
	}
}

// TestPruneRecordsRuns: a prune is on record when it ends.
func TestPruneRecordsRuns(t *testing.T) {
	dsn, schema := newSchema(t)
	st := openStore(t, dsn, schema)
	s := newService(t, Options{Outbox: st, Jobs: jobs.NewRecorder(st, nil)})
	if err := s.PruneDeliveries(t.Context()); err != nil {
		t.Fatal(err)
	}
	m, err := st.ListJobRuns(t.Context())
	if r, ok := m[jobs.WebhookPrune]; err != nil || !ok || r.Failed {
		t.Errorf("recorded %+v, %v", m, err)
	}
}
