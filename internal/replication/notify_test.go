package replication

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/metrics"
	"github.com/stowhouse/stowhouse/internal/webhook"
)

// notifySecretValue is the secret the test source and target share.
const notifySecretValue = "a-notification-secret-of-enough-bytes"

// notified is a source and a target joined by notifications: the target's
// interval is an hour, so whatever it applies after its first round came
// by a notification.
type notified struct {
	src *source
	tg  *target
	rc  *Receiver
	// srv serves the target's NotifyRoute.
	srv      *httptest.Server
	n        *Notifier
	registry *metrics.Registry
	sm       *SourceMetrics
	// requests counts the notifications the target's server saw.
	mu       sync.Mutex
	requests int
}

func env(name string) string {
	if name == "NOTIFY_SECRET" {
		return notifySecretValue
	}
	return ""
}

// newNotified builds the pair. interval is the target's pull interval and
// check the source's check interval.
func newNotified(t *testing.T, interval, check time.Duration) *notified {
	t.Helper()
	nt := &notified{src: newSource(t), registry: metrics.NewRegistry()}
	nt.sm = NewSourceMetrics(nt.registry)
	nt.tg = newTarget(t, nt.src, func(o *PullerOptions) {
		o.Repo.Replication.Interval = config.Duration(interval)
		o.Repo.Replication.NotifySecretEnv = "NOTIFY_SECRET"
		o.Getenv = env
		o.Now = time.Now
	})
	nt.rc = &Receiver{Pullers: []*Puller{nt.tg.p}, Store: nt.tg.store, Logger: testLogger(), Metrics: nt.tg.p.o.Metrics}
	mux := http.NewServeMux()
	mux.Handle(NotifyRoute, nt.rc)
	nt.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nt.mu.Lock()
		nt.requests++
		nt.mu.Unlock()
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(nt.srv.Close)
	nt.n = nt.notifier(nt.srv.URL, true, check)
	return nt
}

// notifier returns a source notifier of repository npm for a target at url.
func (nt *notified) notifier(url string, private bool, check time.Duration) *Notifier {
	return NewNotifier(NotifierOptions{
		Targets: []config.ReplicationNotify{{Name: "eu", URL: url, Repositories: []string{"npm"}, SecretEnv: "NOTIFY_SECRET",
			AllowPrivateAddresses: private, Timeout: config.Duration(5 * time.Second), CheckInterval: config.Duration(check)}},
		Store: nt.src.store, Logger: testLogger(), Metrics: nt.sm, Getenv: env,
		InstallID: func(ctx context.Context) (string, error) {
			st, err := nt.src.store.GCState(ctx)
			return st.InstallID, err
		},
	})
}

func (nt *notified) seen() int {
	nt.mu.Lock()
	defer nt.mu.Unlock()
	return nt.requests
}

// run starts f until the test ends.
func run(t *testing.T, f func(ctx context.Context)) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		f(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
}

// within waits for ok, at most d.
func within(t *testing.T, d time.Duration, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("%s: not within %s", what, d)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func metricLine(t *testing.T, r *metrics.Registry, prefix string) string {
	t.Helper()
	var b bytes.Buffer
	r.WriteTo(&b)
	for line := range strings.SplitSeq(b.String(), "\n") {
		if strings.HasPrefix(line, prefix) {
			return line
		}
	}
	return ""
}

// TestNotifiedPull checks the event-driven path end to end: a change on
// the source reaches a target whose interval is an hour within moments,
// through the feed alone, and the lag it leaves is recorded.
func TestNotifiedPull(t *testing.T) {
	nt := newNotified(t, time.Hour, time.Hour)
	nt.src.publish("npm", "first", "1.0.0", nil)
	run(t, nt.tg.p.Run)
	run(t, nt.n.Run)
	within(t, 5*time.Second, "the first round", func() bool { return nt.tg.applier.has(record.KindHostedVersion, "mirror", "first", "1.0.0") })

	start := time.Now()
	nt.src.publish("npm", "lib", "1.0.0", nil)
	nt.n.Changed("npm")
	within(t, 5*time.Second, "the notified pull", func() bool { return nt.tg.applier.has(record.KindHostedVersion, "mirror", "lib", "1.0.0") })
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("took %s", took)
	}
	within(t, 5*time.Second, "the state", func() bool {
		st, err := nt.tg.store.GetReplicationState(t.Context(), "mirror")
		return err == nil && st.SourceHead > 0 && st.Cursor == st.SourceHead && !st.CaughtUpAt.IsZero()
	})
	st := nt.tg.state(t)
	if since, behind, known := st.Lag(time.Now()); !known || behind != 0 || since > time.Minute {
		t.Errorf("lag = %s, %d behind, known %t", since, behind, known)
	}
	within(t, 5*time.Second, "the metrics", func() bool {
		return metricLine(t, nt.tg.registry, `stowhouse_replication_notified_pull_seconds_count{repo="mirror"}`) != ""
	})
	for _, want := range []string{
		`stowhouse_replication_notifications_received_total{repo="mirror",result="pulling"}`,
		`stowhouse_replication_propagation_seconds_count{repo="mirror"}`,
	} {
		if metricLine(t, nt.tg.registry, want) == "" {
			t.Errorf("no metric %s", want)
		}
	}
	if metricLine(t, nt.registry, `stowhouse_replication_notifications_sent_total{target="eu",result="delivered"}`) == "" {
		t.Error("the source counted no delivered notification")
	}

	// A delete travels the same way.
	if _, err := nt.src.store.DeleteHostedVersion(t.Context(), "npm", "lib", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	nt.n.Changed("npm")
	within(t, 5*time.Second, "the notified delete", func() bool { return !nt.tg.applier.has(record.KindHostedVersion, "mirror", "lib", "1.0.0") })

	// A burst is told of once or twice, not once per change.
	before := nt.seen()
	for i := range 20 {
		nt.src.publish("npm", "burst", "1.0."+string(rune('a'+i)), nil)
		nt.n.Changed("npm")
	}
	within(t, 5*time.Second, "the burst", func() bool { return nt.tg.applier.has(record.KindHostedVersion, "mirror", "burst", "1.0.t") })
	time.Sleep(3 * notifyDebounce)
	if got := nt.seen() - before; got < 1 || got > 6 {
		t.Errorf("20 changes in a burst made %d notifications", got)
	}
}

// TestNotifyWithoutChanged checks the source's own check finds a change no
// request to this replica made (another replica's, retention's).
func TestNotifyWithoutChanged(t *testing.T) {
	nt := newNotified(t, time.Hour, 20*time.Millisecond)
	run(t, nt.tg.p.Run)
	run(t, nt.n.Run)
	nt.src.publish("npm", "lib", "1.0.0", nil)
	within(t, 5*time.Second, "the checked change", func() bool { return nt.tg.applier.has(record.KindHostedVersion, "mirror", "lib", "1.0.0") })
}

// TestNotifyWhileLocked checks a notification that arrives while another
// replica of the target holds the repository's lock (its round may have
// asked the source before the change) is still pulled for once the lock
// is free, without waiting for the interval.
func TestNotifyWhileLocked(t *testing.T) {
	nt := newNotified(t, time.Hour, time.Hour)
	run(t, nt.tg.p.Run)
	run(t, nt.n.Run)
	within(t, 5*time.Second, "the first round", func() bool {
		_, err := nt.tg.store.GetReplicationState(t.Context(), "mirror")
		return err == nil
	})
	_, unlock, ok, err := meta.TryLockContext(t.Context(), nt.tg.store, meta.LockReplication("mirror"))
	if err != nil || !ok {
		t.Fatalf("lock: %t %v", ok, err)
	}
	nt.src.publish("npm", "lib", "1.0.0", nil)
	nt.n.Changed("npm")
	within(t, 5*time.Second, "the notification", func() bool { return nt.seen() > 0 })
	time.Sleep(150 * time.Millisecond)
	if nt.tg.applier.has(record.KindHostedVersion, "mirror", "lib", "1.0.0") {
		t.Fatal("applied under another replica's lock")
	}
	unlock()
	within(t, 5*time.Second, "the pull after the lock", func() bool { return nt.tg.applier.has(record.KindHostedVersion, "mirror", "lib", "1.0.0") })
}

// TestNotifiedPullRetried checks a pull the source's notification asked
// for and that failed is tried again without waiting for the interval:
// the source has said its news once and will not repeat it.
func TestNotifiedPullRetried(t *testing.T) {
	nt := newNotified(t, time.Hour, time.Hour)
	run(t, nt.tg.p.Run)
	run(t, nt.n.Run)
	within(t, 5*time.Second, "the first round", func() bool {
		_, err := nt.tg.store.GetReplicationState(t.Context(), "mirror")
		return err == nil
	})
	var failed atomic.Int32
	nt.src.failWith(func(w http.ResponseWriter, _ *http.Request) bool {
		if failed.Add(1) > 2 {
			return false
		}
		http.Error(w, "the replication feed is being prepared; retry", http.StatusServiceUnavailable)
		return true
	})
	nt.src.publish("npm", "lib", "1.0.0", nil)
	nt.n.Changed("npm")
	within(t, 5*time.Second, "the pull after two failures", func() bool { return nt.tg.applier.has(record.KindHostedVersion, "mirror", "lib", "1.0.0") })
	if nt.seen() != 1 {
		t.Errorf("the target was notified %d times, want once", nt.seen())
	}
	if pending(nt.tg.p) {
		t.Error("the notification is still pending after the pull")
	}
}

// TestNotificationLost checks a notification that cannot be delivered
// costs latency only: the target's interval brings the change, the source
// counts the failure and leaves the target alone for a while.
func TestNotificationLost(t *testing.T) {
	nt := newNotified(t, 30*time.Millisecond, time.Hour)
	dead := httptest.NewServer(http.NotFoundHandler())
	url := dead.URL
	dead.Close()
	n := nt.notifier(url, true, time.Hour)
	run(t, nt.tg.p.Run)
	run(t, n.Run)
	nt.src.publish("npm", "lib", "1.0.0", nil)
	n.Changed("npm")
	within(t, 5*time.Second, "the interval's pull", func() bool { return nt.tg.applier.has(record.KindHostedVersion, "mirror", "lib", "1.0.0") })
	within(t, 5*time.Second, "the failure", func() bool {
		return metricLine(t, nt.registry, `stowhouse_replication_notifications_sent_total{target="eu",result="failed"}`) != ""
	})
	if nt.seen() != 0 {
		t.Errorf("the target saw %d notifications", nt.seen())
	}
	tg := n.targets[0]
	tg.mu.Lock()
	failures, retry := tg.failures, tg.retryAt
	tg.mu.Unlock()
	if failures == 0 || !retry.After(time.Now()) {
		t.Errorf("no backoff: %d failures, retry at %s", failures, retry)
	}

	// A target that answers with an error is a failure too.
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }))
	defer bad.Close()
	res, err := nt.notifier(bad.URL, true, time.Hour).NotifyNow(t.Context(), nil, 0)
	if err != nil || len(res) != 1 || !strings.Contains(res[0].Error, "status 502") || res[0].Caught() {
		t.Errorf("NotifyNow = %+v, %v", res, err)
	}
}

// TestNotifierGuardsAddresses checks the outbound call is refused for an
// internal address unless the target allows it, and never follows a
// redirect.
func TestNotifierGuardsAddresses(t *testing.T) {
	nt := newNotified(t, time.Hour, time.Hour)
	nt.src.publish("npm", "lib", "1.0.0", nil)
	res, err := nt.notifier(nt.srv.URL, false, time.Hour).NotifyNow(t.Context(), nil, 0)
	if err != nil || len(res) != 1 || !strings.Contains(res[0].Error, "allow_private_addresses") {
		t.Fatalf("to a loopback address: %+v, %v", res, err)
	}
	if nt.seen() != 0 {
		t.Errorf("the target was reached %d times", nt.seen())
	}
	if metricLine(t, nt.registry, `stowhouse_replication_notifications_sent_total{target="eu",result="blocked"}`) == "" {
		t.Error("no blocked metric")
	}
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, nt.srv.URL+notifyPath, http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()
	res, err = nt.notifier(redirect.URL, true, time.Hour).NotifyNow(t.Context(), nil, 0)
	if err != nil || len(res) != 1 || !strings.Contains(res[0].Error, "status 307") || nt.seen() != 0 {
		t.Errorf("a redirect: %+v, %v, target reached %d times", res, err, nt.seen())
	}
}

// post sends body to the target's NotifyRoute with the headers hdr.
func (nt *notified) post(t *testing.T, body []byte, hdr http.Header) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, nt.srv.URL+notifyPath, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header = hdr.Clone()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// signed returns the headers of body signed with secret at the time at.
func signed(secret string, at time.Time, body []byte) http.Header {
	h := http.Header{}
	webhook.Sign(h, []byte(secret), "ntf_test", at, body)
	return h
}

// pending reports whether a notification waits for the puller.
func pending(p *Puller) bool {
	p.notified.Lock()
	defer p.notified.Unlock()
	return p.notified.head != 0 || len(p.wake) > 0
}

// TestNotificationRefused checks what the target refuses: a forged,
// tampered, unsigned, stale or oversized notification and one for a
// repository it does not replicate. None wakes the puller, and the answers
// do not say which repositories exist.
func TestNotificationRefused(t *testing.T) {
	nt := newNotified(t, time.Hour, time.Hour)
	nt.src.publish("npm", "lib", "1.0.0", nil)
	id, err := nt.n.installID(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	good, _ := json.Marshal(Notification{InstallID: id, Repository: "npm", Head: 7})
	other, _ := json.Marshal(Notification{InstallID: id, Repository: "other", Head: 7})
	tampered := bytes.Replace(good, []byte(`"head":7`), []byte(`"head":9`), 1)
	big := append(bytes.TrimSuffix(good, []byte("}")), []byte(`,"pad":"`+strings.Repeat("x", maxNotifyBody)+`"}`)...)
	for _, tc := range []struct {
		name   string
		body   []byte
		hdr    http.Header
		status int
		reason string
	}{
		{"forged with another secret", good, signed("another-secret-of-enough-bytes-here", now, good), http.StatusUnauthorized, rejectSignature},
		{"signed for another body", tampered, signed(notifySecretValue, now, good), http.StatusUnauthorized, rejectSignature},
		{"unsigned", good, http.Header{}, http.StatusUnauthorized, rejectUnsigned},
		{"a signature that is not one", good, http.Header{webhook.HeaderID: {"x"}, webhook.HeaderTimestamp: {"soon"}, webhook.HeaderSignature: {"v1,AAAA"}}, http.StatusUnauthorized, rejectUnsigned},
		{"stale", good, signed(notifySecretValue, now.Add(-time.Hour), good), http.StatusUnauthorized, rejectStale},
		{"from the future", good, signed(notifySecretValue, now.Add(time.Hour), good), http.StatusUnauthorized, rejectStale},
		{"unknown repository", other, signed(notifySecretValue, now, other), http.StatusUnauthorized, rejectUnknown},
		{"oversized", big, signed(notifySecretValue, now, big), http.StatusRequestEntityTooLarge, rejectTooLarge},
		{"not JSON", []byte("head=7"), signed(notifySecretValue, now, []byte("head=7")), http.StatusBadRequest, rejectMalformed},
		{"negative head", []byte(`{"install_id":"a","repository":"npm","head":-1}`), signed(notifySecretValue, now, []byte(`{"install_id":"a","repository":"npm","head":-1}`)), http.StatusBadRequest, rejectMalformed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := metricLine(t, nt.tg.registry, `stowhouse_replication_notifications_rejected_total{reason="`+tc.reason+`"}`)
			status, out := nt.post(t, tc.body, tc.hdr)
			if status != tc.status {
				t.Errorf("status %d, want %d: %s", status, tc.status, out)
			}
			if tc.status == http.StatusUnauthorized && !strings.Contains(out, errNotAccepted) {
				t.Errorf("the refusal says more than the others: %s", out)
			}
			if strings.Contains(out, "mirror") || strings.Contains(out, notifySecretValue) {
				t.Errorf("the refusal names a repository or the secret: %s", out)
			}
			if after := metricLine(t, nt.tg.registry, `stowhouse_replication_notifications_rejected_total{reason="`+tc.reason+`"}`); after == before {
				t.Errorf("reason %s not counted (%q)", tc.reason, after)
			}
			if pending(nt.tg.p) {
				t.Error("the refused notification woke the puller")
			}
		})
	}
	// The same request, signed, is accepted: the cases above failed for
	// their one fault.
	if status, out := nt.post(t, good, signed(notifySecretValue, now, good)); status != http.StatusOK || !strings.Contains(out, NotifyPulling) {
		t.Errorf("a good notification: %d %s", status, out)
	}
	if !pending(nt.tg.p) {
		t.Error("a good notification did not wake the puller")
	}
}

// TestNotificationReplayed checks a notification sent again does nothing
// once the target holds what it named, that one from an installation the
// cursor is not of is ignored, and that a head the feed does not have
// costs one round and no more.
func TestNotificationReplayed(t *testing.T) {
	nt := newNotified(t, time.Hour, time.Hour)
	nt.src.publish("npm", "lib", "1.0.0", nil)
	nt.tg.round(t)
	st := nt.tg.state(t)
	now := time.Now()
	body, _ := json.Marshal(Notification{InstallID: st.SourceInstallID, Repository: "npm", Head: st.Cursor})
	hdr := signed(notifySecretValue, now, body)
	for i := range 3 {
		status, out := nt.post(t, body, hdr)
		var ans NotifyAnswer
		if err := json.Unmarshal([]byte(out), &ans); status != http.StatusOK || err != nil || len(ans.Repositories) != 1 ||
			ans.Repositories[0] != (NotifiedRepo{Repository: "mirror", Cursor: st.Cursor, State: NotifyCurrent}) {
			t.Fatalf("replay %d: %d %s", i, status, out)
		}
		if pending(nt.tg.p) {
			t.Fatalf("replay %d woke the puller", i)
		}
	}
	foreign, _ := json.Marshal(Notification{InstallID: "another-installation", Repository: "npm", Head: st.Cursor + 100})
	if status, out := nt.post(t, foreign, signed(notifySecretValue, now, foreign)); status != http.StatusOK || !strings.Contains(out, NotifyIgnored) || pending(nt.tg.p) {
		t.Errorf("another installation's notification: %d %s", status, out)
	}

	// A head beyond the feed's: the round it starts reaches the feed's
	// end and the notification is done; the target does not spin.
	rounds := 0
	nt.src.failWith(func(_ http.ResponseWriter, r *http.Request) bool {
		if strings.HasSuffix(r.URL.Path, "/feed") {
			rounds++
		}
		return false
	})
	ahead, _ := json.Marshal(Notification{InstallID: st.SourceInstallID, Repository: "npm", Head: st.Cursor + 1000})
	if status, out := nt.post(t, ahead, signed(notifySecretValue, now, ahead)); status != http.StatusOK || !strings.Contains(out, NotifyPulling) {
		t.Fatalf("a head beyond the feed: %d %s", status, out)
	}
	<-nt.tg.p.wake
	nt.tg.p.chase(t.Context())
	if pending(nt.tg.p) || rounds != 1 {
		t.Errorf("after the chase: pending %t, %d feed requests", pending(nt.tg.p), rounds)
	}
	if got := nt.tg.state(t).Cursor; got != st.Cursor {
		t.Errorf("the cursor moved to %d on a notification's word", got)
	}
}

// TestNotifyNow checks the push-shaped action: it tells the targets
// whether or not they were told before, reports each one's cursor, waits
// for them when asked, and refuses a repository no target is told of.
func TestNotifyNow(t *testing.T) {
	nt := newNotified(t, time.Hour, time.Hour)
	nt.src.publish("npm", "lib", "1.0.0", nil)
	if _, err := nt.n.NotifyNow(t.Context(), []string{"pypi"}, 0); err == nil || !strings.Contains(err.Error(), "pypi") {
		t.Errorf("a repository no target is told of: %v", err)
	}
	if _, err := (*Notifier)(nil).NotifyNow(t.Context(), nil, 0); err == nil {
		t.Error("no notifier, no error")
	}
	res, err := nt.n.NotifyNow(t.Context(), nil, 0)
	if err != nil || len(res) != 1 || res[0].Target != "eu" || res[0].Repository != "npm" || res[0].Head == 0 || res[0].Caught() ||
		len(res[0].Repositories) != 1 || res[0].Repositories[0].State != NotifyPulling || res[0].Repositories[0].Cursor != 0 {
		t.Fatalf("before the pull: %+v, %v", res, err)
	}
	run(t, nt.tg.p.Run)
	res, err = nt.n.NotifyNow(t.Context(), []string{"npm"}, 10*time.Second)
	if err != nil || len(res) != 1 || !res[0].Caught() || res[0].Repositories[0].Cursor < res[0].Head || res[0].Repositories[0].State != NotifyCurrent {
		t.Fatalf("after waiting: %+v, %v", res, err)
	}
	if !nt.tg.applier.has(record.KindHostedVersion, "mirror", "lib", "1.0.0") {
		t.Error("caught up, and the version is not there")
	}
}

// TestNotifySecretRotation checks the target reads its secret file for
// every notification, and refuses all of them while it cannot.
func TestNotifySecretRotation(t *testing.T) {
	nt := newNotified(t, time.Hour, time.Hour)
	file := map[string]string{"/secret": "whsec_" + "Zmlyc3Qtc2VjcmV0LW9mLWVub3VnaC1ieXRlcy1oZXJl"}
	nt.tg.p.rp.NotifySecretEnv, nt.tg.p.rp.NotifySecretFile = "", "/secret"
	nt.tg.p.o.ReadFile = func(name string) ([]byte, error) { return []byte(file[name]), nil }
	body, _ := json.Marshal(Notification{InstallID: "a", Repository: "npm", Head: 1})
	now := time.Now()
	if status, _ := nt.post(t, body, signed("first-secret-of-enough-bytes-here", now, body)); status != http.StatusOK {
		t.Errorf("the first secret: %d", status)
	}
	file["/secret"] = "second-secret-of-enough-bytes-here"
	if status, _ := nt.post(t, body, signed("first-secret-of-enough-bytes-here", now, body)); status != http.StatusUnauthorized {
		t.Errorf("the first secret after rotation: %d", status)
	}
	if status, _ := nt.post(t, body, signed("second-secret-of-enough-bytes-here", now, body)); status != http.StatusOK {
		t.Errorf("the second secret: %d", status)
	}
	file["/secret"] = "short"
	if status, out := nt.post(t, body, signed("short", now, body)); status != http.StatusUnauthorized || strings.Contains(out, "short") {
		t.Errorf("a secret that is too short: %d %s", status, out)
	}
}
