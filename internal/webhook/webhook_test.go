package webhook

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/metrics"
)

var testKey = []byte("0123456789abcdef0123456789abcdef")

// memOutbox is an outbox that keeps what is enqueued. The store's own
// behaviour is tested against Postgres.
type memOutbox struct {
	meta.WebhookOutbox
	mu  sync.Mutex
	ds  []meta.WebhookEnqueue
	err error
}

func (m *memOutbox) EnqueueWebhooks(_ context.Context, ds []meta.WebhookEnqueue) ([]meta.EnqueueOutcome, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return nil, m.err
	}
	out := make([]meta.EnqueueOutcome, len(ds))
	for i, d := range ds {
		out[i] = meta.EnqueueStored
		if slices.ContainsFunc(m.ds, func(o meta.WebhookEnqueue) bool { return o.Webhook == d.Webhook && o.EventID == d.EventID }) {
			out[i] = meta.EnqueueDuplicate
			continue
		}
		m.ds = append(m.ds, d)
	}
	return out, nil
}

func endpoint(name, url string, events ...string) config.Webhook {
	return config.Webhook{Name: name, URL: url, Events: events, MinSeverity: "high", SecretEnv: "SECRET",
		AllowPrivateAddresses: true, Timeout: config.Duration(5 * time.Second), MaxAttempts: 3, MaxPending: 100}
}

func newService(t *testing.T, o Options, hooks ...config.Webhook) *Service {
	t.Helper()
	o.Config = config.Webhooks{Retention: config.Duration(24 * time.Hour), RefusalWindow: config.Duration(time.Hour), Endpoints: hooks}
	if o.Outbox == nil {
		o.Outbox = &memOutbox{}
	}
	if o.Getenv == nil {
		o.Getenv = func(string) string { return string(testKey) }
	}
	if o.Metrics == nil {
		o.Metrics = NewMetrics(metrics.NewRegistry())
	}
	s, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// TestSignature checks the format against the example of the Standard
// Webhooks specification, so that its libraries verify a delivery.
func TestSignature(t *testing.T) {
	key, err := parseSecret("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw\n")
	if err != nil {
		t.Fatal(err)
	}
	got := signature(key, "msg_p5jXN8AQM9LWM0D4loKWxJek", time.Unix(1614265330, 0), []byte(`{"test": 2432232314}`))
	if want := "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE="; got != want {
		t.Errorf("signature = %s, want %s", got, want)
	}
}

func TestSecretErrors(t *testing.T) {
	for name, s := range map[string]string{
		"empty": "", "newline": "\n", "short": "tooshort-tooshort", "not base64": "whsec_!!!!notbase64!!!!notbase64!!!!",
		"short base64": "whsec_" + base64.StdEncoding.EncodeToString([]byte("short")),
	} {
		_, err := New(Options{Outbox: &memOutbox{}, Getenv: func(string) string { return s },
			Config: config.Webhooks{Endpoints: []config.Webhook{endpoint("ci", "https://example.com", meta.EventPublished)}}})
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if !strings.Contains(err.Error(), "SECRET") || (len(s) > 5 && strings.Contains(err.Error(), strings.TrimSpace(s))) {
			t.Errorf("%s: error %q must name the variable and not the secret", name, err)
		}
	}
	e := endpoint("ci", "https://example.com", meta.EventPublished)
	e.SecretEnv, e.SecretFile = "", filepath.Join(t.TempDir(), "secret")
	o := Options{Outbox: &memOutbox{}, Config: config.Webhooks{Endpoints: []config.Webhook{e}}}
	if _, err := New(o); err == nil {
		t.Error("a missing secret file was accepted")
	}
	// A file is read again for each delivery, so replacing it rotates.
	for _, want := range []string{strings.Repeat("a", 32), strings.Repeat("b", 32)} {
		if err := os.WriteFile(e.SecretFile, []byte(want+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		s, err := New(o)
		if err != nil {
			t.Fatal(err)
		}
		if key, err := s.secret(e); err != nil || string(key) != want {
			t.Errorf("key = %q, %v; want %q", key, err, want)
		}
	}
}

func TestPlanEventFilters(t *testing.T) {
	npm, all, other := endpoint("npm", "https://a.example", meta.EventPublished, meta.EventPromoted), endpoint("all", "https://b.example", meta.EventPublished),
		endpoint("deletes", "https://c.example", meta.EventDeleted)
	npm.Repositories = []string{"npm", "prod"}
	s := newService(t, Options{Ecosystem: func(string) string { return "npm" }}, npm, all, other)
	hooks := func(e meta.StoreEvent) (names []string) {
		for _, d := range s.PlanEvent(context.Background(), e) {
			names = append(names, d.Webhook)
		}
		return names
	}
	if got := hooks(meta.StoreEvent{Type: meta.EventPublished, Repos: []string{"npm"}}); !slices.Equal(got, []string{"npm", "all"}) {
		t.Errorf("publish in npm goes to %v", got)
	}
	if got := hooks(meta.StoreEvent{Type: meta.EventPublished, Repos: []string{"pypi"}}); !slices.Equal(got, []string{"all"}) {
		t.Errorf("publish in pypi goes to %v", got)
	}
	// A promotion matches by its source or its target.
	for _, repos := range [][]string{{"prod", "x"}, {"x", "npm"}} {
		if got := hooks(meta.StoreEvent{Type: meta.EventPromoted, Repos: repos}); !slices.Equal(got, []string{"npm"}) {
			t.Errorf("promotion %v goes to %v", repos, got)
		}
	}
	if got := hooks(meta.StoreEvent{Type: meta.EventPromoted, Repos: []string{"x", "y"}}); got != nil {
		t.Errorf("promotion elsewhere goes to %v", got)
	}
	if s.WantsEvent(meta.EventRefused) || !s.WantsEvent(meta.EventDeleted) {
		t.Error("WantsEvent does not follow the configuration")
	}
}

func TestPlanEventPayload(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	s := newService(t, Options{Ecosystem: func(string) string { return "npm" }, Now: func() time.Time { return now }},
		endpoint("all", "https://a.example", config.WebhookEvents...))
	e := meta.StoreEvent{Type: meta.EventPromoted, Repos: []string{"prod", "staging"}, Name: "lib", Version: "1.0.0",
		Files: []meta.EventFile{{Path: "lib-1.0.0.tgz", Size: 3}}, Moved: true}
	ctx := auth.WithPrincipal(context.Background(), "ci-token")
	ds := s.PlanEvent(ctx, e)
	if len(ds) != 1 || ds[0].MaxPending != 100 {
		t.Fatalf("deliveries = %+v", ds)
	}
	want := `{"version":1,"id":"` + ds[0].EventID + `","type":"package.promoted","time":"2026-12-01T10:00:00Z","repositories":["prod","staging"],` +
		`"actor":"ci-token","data":{"ecosystem":"npm","name":"lib","version":"1.0.0","tags":[],"files":[{"path":"lib-1.0.0.tgz","sha256":"` +
		strings.Repeat("0", 64) + `","size":3}],"file_count":1,"from":"staging","to":"prod","moved":true}}`
	if got := string(ds[0].Body); got != want {
		t.Errorf("body\n%s\nwant\n%s", got, want)
	}

	// A generic file's promotion to another path has both.
	e.Files[0].SourcePath = "rc/lib.tgz"
	if ds = s.PlanEvent(ctx, e); len(ds) != 1 || !strings.Contains(string(ds[0].Body), `"source_path":"rc/lib.tgz"`) {
		t.Errorf("renamed = %+v", ds)
	}

	// Lists are cut until the body fits; the count stays.
	e.Files = nil
	for i := range 5000 {
		e.Files = append(e.Files, meta.EventFile{Path: strings.Repeat("d/", 1000) + strconv.Itoa(i)})
	}
	ds = s.PlanEvent(ctx, e)
	var p struct{ Data PackageData }
	if len(ds) != 1 || len(ds[0].Body) > meta.MaxWebhookBody || json.Unmarshal(ds[0].Body, &p) != nil || p.Data.FileCount != 5000 || len(p.Data.Files) == 0 {
		t.Errorf("a large event: %d deliveries, %d files of %d", len(ds), len(p.Data.Files), p.Data.FileCount)
	}
	e.Name = strings.Repeat("n", meta.MaxWebhookBody)
	if ds = s.PlanEvent(ctx, e); ds != nil {
		t.Error("an event that cannot fit was planned")
	}
}

func TestActor(t *testing.T) {
	bg := context.Background()
	for want, got := range map[string]string{
		"named":  actor(auth.WithPrincipal(bg, "tok"), "named"),
		"tok":    actor(auth.WithPrincipal(bg, "tok"), ""),
		"system": actor(bg, ""),
	} {
		if got != want {
			t.Errorf("actor = %q, want %q", got, want)
		}
	}
}

func TestPlanFinding(t *testing.T) {
	high, low := endpoint("high", "https://a.example", meta.EventFinding), endpoint("low", "https://b.example", meta.EventFinding)
	low.MinSeverity, low.Repositories = "low", []string{"prod"}
	s := newService(t, Options{}, high, low)
	e := meta.StoreEvent{Type: meta.EventFinding, Repos: []string{"prod", "staging"}, SeverityNew: map[string]int{"low": 1},
		Findings: []meta.ScanFinding{{ID: "CVE-1", Severity: "low"}}}
	ds := s.PlanEvent(context.Background(), e)
	if len(ds) != 1 || ds[0].Webhook != "low" {
		t.Fatalf("a low finding goes to %+v", ds)
	}
	var p Payload
	if err := json.Unmarshal(ds[0].Body, &p); err != nil || !slices.Equal(p.Repositories, []string{"prod"}) {
		t.Errorf("repositories = %v, %v; a webhook limited to prod must not learn of others", p.Repositories, err)
	}
}

// TestPlanSecretFinding: a secret's finding carries its kind and where it
// is; a vulnerability's body has none of those members.
func TestPlanSecretFinding(t *testing.T) {
	s := newService(t, Options{}, endpoint("all", "https://a.example", meta.EventFinding))
	e := meta.StoreEvent{Type: meta.EventFinding, Repos: []string{"prod"}, Scanner: "stowhouse-secrets", SeverityNew: map[string]int{"high": 1},
		Findings: []meta.ScanFinding{{ID: "secret:private-key", Package: "root/.ssh/id_rsa", Severity: "high", Kind: meta.FindingKindSecret,
			Layer: "sha256:abc", Line: 2, Excerpt: "RSA private key (PEM)"}}}
	ds := s.PlanEvent(context.Background(), e)
	if len(ds) != 1 {
		t.Fatalf("deliveries = %+v", ds)
	}
	if want := `"package":"root/.ssh/id_rsa","version":"","purl":"","fixed_versions":[],"kind":"secret","layer":"sha256:abc","line":2,"excerpt":"RSA private key (PEM)"}]}}`; !strings.HasSuffix(string(ds[0].Body), want) {
		t.Errorf("body %s does not end in %s", ds[0].Body, want)
	}
	e.Findings = []meta.ScanFinding{{ID: "CVE-1", Severity: "high"}}
	if ds = s.PlanEvent(context.Background(), e); len(ds) != 1 || strings.Contains(string(ds[0].Body), `"kind"`) || strings.Contains(string(ds[0].Body), `"excerpt"`) {
		t.Errorf("a vulnerability's body = %+v", ds)
	}
}

// TestPlanRelease: a webhook limited to a repository learns of a release that
// touches it, and not which other repositories it does.
func TestPlanRelease(t *testing.T) {
	limited, other := endpoint("limited", "https://a.example", meta.EventReleasePromoted), endpoint("other", "https://b.example", meta.EventReleasePromoted)
	limited.Repositories, other.Repositories = []string{"prod-npm"}, []string{"dev"}
	s := newService(t, Options{}, limited, other)
	ds := s.PlanEvent(context.Background(), meta.StoreEvent{Type: meta.EventReleasePromoted, Name: "web", Version: "2.4", Actor: "ci",
		Repos: []string{"prod-npm", "prod-oci", "staging"}})
	if len(ds) != 1 || ds[0].Webhook != "limited" {
		t.Fatalf("deliveries = %+v", ds)
	}
	if want := `"repositories":["prod-npm"],"actor":"ci","data":{"name":"web","version":"2.4"}}`; !strings.HasSuffix(string(ds[0].Body), want) {
		t.Errorf("body %s does not end in %s", ds[0].Body, want)
	}
}

func refusal1(repo, name, version, rule string, at time.Time) meta.AuditEvent {
	return meta.AuditEvent{Time: at, Repo: repo, Action: meta.ActionDecision, Decision: "deny", Rule: rule, Reason: "too new", Principal: "ci",
		Coordinates: coord.Coordinates{Ecosystem: "npm", Name: name, Version: version}}
}

// TestRefusalsCoalesce checks that however many requests are refused, a
// package, rule and repository make one event per window, on every replica
// together.
func TestRefusalsCoalesce(t *testing.T) {
	ctx := context.Background()
	at := time.Date(2026, 12, 1, 10, 30, 0, 0, time.UTC)
	out := &memOutbox{}
	hook := endpoint("sec", "https://a.example", meta.EventRefused)
	hook.Repositories = []string{"npm"}
	a, b := newService(t, Options{Outbox: out}, hook), newService(t, Options{Outbox: out}, hook)
	for i := range 10000 {
		a.ObserveAudit(refusal1("npm", "evil", fmt.Sprintf("1.0.%d", i%30), "age", at.Add(time.Duration(i)*time.Millisecond)))
	}
	b.ObserveAudit(refusal1("npm", "evil", "9.9.9", "age", at))
	a.ObserveAudit(refusal1("elsewhere", "evil", "1.0.0", "age", at))
	allowed := refusal1("npm", "good", "1.0.0", "", at)
	allowed.Decision = "allow"
	a.ObserveAudit(allowed)
	flush := func(want int) {
		t.Helper()
		if err := errors.Join(a.flushRefusals(ctx), b.flushRefusals(ctx)); err != nil {
			t.Fatal(err)
		}
		if len(out.ds) != want {
			t.Fatalf("%d events, want %d", len(out.ds), want)
		}
	}
	flush(1)
	var p struct {
		Actor string
		Data  RefusedData
	}
	if err := json.Unmarshal(out.ds[0].Body, &p); err != nil {
		t.Fatal(err)
	}
	if p.Actor != "ci" || p.Data.Operation != OperationRead || p.Data.Decision != "deny" || p.Data.Rule != "age" || len(p.Data.Versions) != maxVersions ||
		!p.Data.WindowEnd.Equal(time.Date(2026, 12, 1, 11, 0, 0, 0, time.UTC)) {
		t.Errorf("payload = %+v", p)
	}
	if out.ds[0].MaxPending != 50 {
		t.Errorf("refusals may fill %d of 100", out.ds[0].MaxPending)
	}
	// After the flush the window is still closed.
	a.ObserveAudit(refusal1("npm", "evil", "2.0.0", "age", at.Add(time.Minute)))
	flush(1)
	a.ObserveAudit(refusal1("npm", "evil", "2.0.0", "other-rule", at))
	flush(2)
	a.ObserveAudit(refusal1("npm", "evil", "2.0.0", "age", at.Add(time.Hour)))
	flush(3)

	publish := refusal1("npm", "evil", "1.0.0", "age", at)
	publish.Action, publish.Decision = meta.ActionHostedRefuse, ""
	a.ObserveAudit(publish)
	flush(4)
}

func TestRefusalsBoundedAndKeptOnError(t *testing.T) {
	ctx := context.Background()
	at := time.Date(2026, 12, 1, 10, 30, 0, 0, time.UTC)
	out := &memOutbox{err: errors.New("down")}
	s := newService(t, Options{Outbox: out}, endpoint("sec", "https://a.example", meta.EventRefused))
	for i := range maxPendingRefusals + 500 {
		s.ObserveAudit(refusal1("npm", fmt.Sprintf("p%d", i), "1", "age", at))
	}
	if n := len(s.refusals.pending); n != maxPendingRefusals {
		t.Errorf("%d refusals in memory, want %d", n, maxPendingRefusals)
	}
	if err := s.flushRefusals(ctx); err == nil {
		t.Fatal("no error from a store that is down")
	}
	out.err = nil
	if err := s.flushRefusals(ctx); err != nil || len(out.ds) != maxPendingRefusals {
		t.Errorf("after the store is back: %d events, %v", len(out.ds), err)
	}
}

func TestBackoff(t *testing.T) {
	var total time.Duration
	for n := 1; n < 12; n++ {
		d := backoff(n)
		want := min(firstRetry<<(n-1), maxRetry)
		if d < want*8/10 || d > want*12/10 {
			t.Errorf("backoff(%d) = %s, want about %s", n, d, want)
		}
		total += want
	}
	if total < 12*time.Hour || total > 13*time.Hour {
		t.Errorf("12 attempts span %s; the documentation says about 12 hours", total)
	}
	if d := backoff(1000); d > maxRetry*12/10 {
		t.Errorf("backoff(1000) = %s", d)
	}
}

func sendTo(t *testing.T, s *Service) (int, error) {
	t.Helper()
	return s.send(context.Background(), s.hooks()[0], meta.WebhookDelivery{ID: 1, EventID: "evt_1", Body: []byte(`{}`)})
}

// TestSendFollowsNoRedirect also checks that a large answer is not read,
// and that nothing of it reaches the error.
func TestSendFollowsNoRedirect(t *testing.T) {
	var followed bool
	mux := http.NewServeMux()
	mux.HandleFunc("/hook", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "/elsewhere")
		w.WriteHeader(http.StatusTemporaryRedirect)
		_, _ = io.WriteString(w, strings.Repeat("receiver-secret", 1<<16))
	})
	mux.HandleFunc("/elsewhere", func(http.ResponseWriter, *http.Request) { followed = true })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	status, err := sendTo(t, newService(t, Options{}, endpoint("ci", srv.URL+"/hook", meta.EventPublished)))
	if status != http.StatusTemporaryRedirect || err == nil || strings.Contains(err.Error(), "receiver-secret") || followed {
		t.Errorf("send = %d, %v, followed %v; want a failed 307", status, err, followed)
	}
}

func TestSendRefusesPrivateAddress(t *testing.T) {
	var asked bool
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked = true }))
	defer srv.Close()
	_, port, _ := strings.Cut(strings.TrimPrefix(srv.URL, "http://"), ":")
	for _, url := range []string{srv.URL, "http://localhost:" + port + "/x?token=t0ken", "http://169.254.169.254/latest", "http://[::ffff:127.0.0.1]:" + port} {
		e := endpoint("ci", url, meta.EventPublished)
		e.AllowPrivateAddresses = false
		_, err := sendTo(t, newService(t, Options{}, e))
		if !errors.Is(err, errBlocked) || asked {
			t.Errorf("%s: %v, receiver asked %v; want the address refused", url, err, asked)
		}
	}
	// The dialer refuses by itself what the check before it let through: a
	// name that resolves to another address by then.
	e := endpoint("ci", "http://localhost:"+port, meta.EventPublished)
	e.AllowPrivateAddresses = false
	s := newService(t, Options{}, e)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://localhost:"+port, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := s.hooks()[0].client.Do(req)
	if err == nil {
		_ = resp.Body.Close()
	}
	if err == nil || !errors.Is(sendError(err), errBlocked) || asked {
		t.Errorf("dial: %v, receiver asked %v", err, asked)
	}
}

// TestSendErrorsHideURL checks that no failure repeats the URL, whose path
// or query may be a credential.
func TestSendErrorsHideURL(t *testing.T) {
	slow := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		<-r.Context().Done()
	}))
	defer slow.Close()
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	for _, base := range []string{slow.URL, closed.URL} {
		e := endpoint("ci", base+"/T0KEN/path?key=T0KEN", meta.EventPublished)
		e.Timeout = config.Duration(100 * time.Millisecond)
		_, err := sendTo(t, newService(t, Options{}, e))
		if err == nil || strings.Contains(err.Error(), "T0KEN") {
			t.Errorf("error = %v", err)
		}
	}
}

func TestInfoHidesURL(t *testing.T) {
	s := newService(t, Options{Outbox: statsOutbox{}}, endpoint("ci", "https://hooks.example:8443/services/T0KEN?x=T0KEN", meta.EventPublished))
	got, err := s.Webhooks(context.Background())
	if err != nil || len(got) != 1 || got[0].Target != "https://hooks.example:8443" || strings.Contains(fmt.Sprintf("%+v", got), "T0KEN") {
		t.Errorf("webhooks = %+v, %v", got, err)
	}
}

type statsOutbox struct{ meta.WebhookOutbox }

func (statsOutbox) WebhookStats(context.Context, []string) (map[string]meta.WebhookStats, error) {
	return map[string]meta.WebhookStats{"ci": {Pending: 1}}, nil
}

// TestNoSecretInLogs is a guard: nothing a Service logs holds the secret.
func TestNoSecretInLogs(t *testing.T) {
	var log bytes.Buffer
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) }))
	defer srv.Close()
	s := newService(t, Options{Logger: slog.New(slog.NewTextHandler(&log, nil)), Outbox: finishOutbox{}},
		endpoint("ci", srv.URL+"/T0KEN", meta.EventPublished))
	s.deliver(context.Background(), s.hooks()[0], meta.WebhookDelivery{ID: 1, EventID: "evt_1", Body: []byte(`{}`), Attempts: 1})
	if out := log.String(); !strings.Contains(out, "status 500") || strings.Contains(out, string(testKey)) || strings.Contains(out, "T0KEN") {
		t.Errorf("log = %s", out)
	}
}

type finishOutbox struct{ meta.WebhookOutbox }

func (finishOutbox) FinishWebhookDelivery(context.Context, meta.WebhookDelivery, meta.WebhookResult) (bool, error) {
	return true, nil
}

// TestConfigLists checks that the configuration's copies of the store's
// lists are right: internal/config does not import internal/meta.
func TestConfigLists(t *testing.T) {
	if !reflect.DeepEqual(config.WebhookSeverities, meta.Severities) {
		t.Errorf("severities = %v, want %v", config.WebhookSeverities, meta.Severities)
	}
	want := []string{meta.EventPublished, meta.EventDeleted, meta.EventPromoted, meta.EventReleasePromoted, meta.EventRefused, meta.EventFinding,
		meta.EventRepositoryCreated, meta.EventRepositoryChanged, meta.EventRepositoryDeleted, meta.EventPolicyRuleChanged,
		meta.EventApprovalGranted, meta.EventApprovalRevoked, meta.EventApprovalExpired, meta.EventPropertiesChanged,
		meta.EventTrashMoved, meta.EventTrashRestored, meta.EventTrashPurged, meta.EventBuildRecorded, meta.EventReleaseCreated,
		meta.EventTokenCreated, meta.EventTokenRotated, meta.EventTokenRevoked, meta.EventTokenExpiring,
		meta.EventUserCreated, meta.EventUserDisabled, meta.EventUserEnabled, meta.EventUserDeleted, meta.EventUserLockedOut,
		meta.EventGroupMembers, meta.EventRoleBinding, meta.EventRetentionFinished, meta.EventInspectionDone,
		meta.EventBreakerOpened, meta.EventBreakerClosed, meta.EventQuotaThreshold}
	if !slices.Equal(config.WebhookEvents, want) {
		t.Errorf("events = %v, want %v", config.WebhookEvents, want)
	}
}

// TestRefusalsRememberedAreBounded checks that a full memory drops new
// refusals until the next window makes room.
func TestRefusalsRememberedAreBounded(t *testing.T) {
	ctx := context.Background()
	at := time.Date(2026, 12, 1, 10, 30, 0, 0, time.UTC)
	out := &memOutbox{}
	s := newService(t, Options{Outbox: out}, endpoint("sec", "https://a.example", meta.EventRefused))
	for i := range maxSeenRefusals {
		s.refusals.seen[refusalKey{Name: strconv.Itoa(i)}] = at.Truncate(time.Hour)
	}
	s.ObserveAudit(refusal1("npm", "one-more", "1", "age", at))
	if err := s.flushRefusals(ctx); err != nil || len(out.ds) != 0 {
		t.Fatalf("full: %d events, %v", len(out.ds), err)
	}
	s.ObserveAudit(refusal1("npm", "one-more", "1", "age", at.Add(time.Hour)))
	if err := s.flushRefusals(ctx); err != nil || len(out.ds) != 1 || len(s.refusals.seen) != 1 {
		t.Fatalf("next window: %d events, %d remembered, %v", len(out.ds), len(s.refusals.seen), err)
	}
}

type emptyOutcomeOutbox struct{ meta.WebhookOutbox }

func (emptyOutcomeOutbox) EnqueueWebhooks(context.Context, []meta.WebhookEnqueue) ([]meta.EnqueueOutcome, error) {
	return nil, nil
}

// TestServiceTestGuardsEmptyPlanAndOutcome checks that Test returns an error
// instead of panicking when planning drops the payload or the outbox returns
// no outcomes.
func TestServiceTestGuardsEmptyPlanAndOutcome(t *testing.T) {
	ep := endpoint("badtmpl", "https://example.com", meta.EventTest)
	ep.BodyTemplate = "not json"
	s := newService(t, Options{}, ep)
	if _, err := s.Test(t.Context(), "admin", "badtmpl"); err == nil {
		t.Fatal("Test with failing body_template succeeded")
	}

	s2 := newService(t, Options{Outbox: emptyOutcomeOutbox{}}, endpoint("ci", "https://example.com", meta.EventTest))
	if _, err := s2.Test(t.Context(), "admin", "ci"); err == nil {
		t.Fatal("Test with empty outbox outcomes succeeded")
	}
}
