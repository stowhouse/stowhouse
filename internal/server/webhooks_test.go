package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

const (
	webhookSecretEnv = "STOWHOUSE_SERVER_TEST_WEBHOOK_SECRET" //nolint:gosec // A variable's name.
	webhookSecret    = "server-test-webhook-secret-0123456789"
)

// webhookBody is a delivery as a receiver reads it.
type webhookBody struct {
	Version      int
	ID, Type     string
	Repositories []string
	Actor        string
	Data         struct {
		Ecosystem, Name, Version, Operation, Decision, Rule string
		Versions                                            []string
		VersionDeleted                                      *bool `json:"version_deleted"`
	}
}

// webhookReceiver records the events whose signature is right.
type webhookReceiver struct {
	*httptest.Server
	t  *testing.T
	mu sync.Mutex
	es []webhookBody
}

func newWebhookReceiver(t *testing.T) *webhookReceiver {
	t.Helper()
	rc := &webhookReceiver{t: t}
	rc.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mac := hmac.New(sha256.New, []byte(webhookSecret))
		fmt.Fprintf(mac, "%s.%s.%s", r.Header.Get("webhook-id"), r.Header.Get("webhook-timestamp"), b)
		var e webhookBody
		if err := json.Unmarshal(b, &e); err != nil || e.ID != r.Header.Get("webhook-id") ||
			r.Header.Get("webhook-signature") != "v1,"+base64.StdEncoding.EncodeToString(mac.Sum(nil)) {
			t.Errorf("bad delivery: %v, headers %v, body %s", err, r.Header, b)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		rc.mu.Lock()
		defer rc.mu.Unlock()
		rc.es = append(rc.es, e)
	}))
	t.Cleanup(rc.Close)
	return rc
}

// wait returns the first event that matches, waiting for it.
func (rc *webhookReceiver) wait(what string, match func(webhookBody) bool) webhookBody {
	rc.t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		rc.mu.Lock()
		i := slices.IndexFunc(rc.es, match)
		all := slices.Clone(rc.es)
		rc.mu.Unlock()
		if i >= 0 {
			return all[i]
		}
		if time.Now().After(deadline) {
			rc.t.Fatalf("no event for %s; got %+v", what, all)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestWebhooksPostgres runs a node with webhooks: what clients do arrives
// at the receiver, signed, and the admin API shows it. A second webhook
// whose address is internal is never connected to, and the secret is in no
// answer, log or audit line.
func TestWebhooksPostgres(t *testing.T) {
	dsn := postgresDSN(t)
	t.Setenv("STOWHOUSE_SERVER_TEST_DSN", dsn)
	t.Setenv(webhookSecretEnv, webhookSecret)
	rc, internal := newWebhookReceiver(t), newWebhookReceiver(t)
	w := newWorld(t)
	extra := fmt.Sprintf(`webhooks:
  endpoints:
    - {name: all, url: "%s/hook/T0KEN?key=T0KEN", events: [package.published, package.deleted, package.refused], secret_env: %s, allow_private_addresses: true}
    - {name: pypi, url: "%[1]s/pypi", events: [package.published], repositories: [pypi], secret_env: %[2]s, allow_private_addresses: true}
    - {name: ssrf, url: "%[3]s", events: [package.published], secret_env: %[2]s, allow_private_addresses: true}
`, rc.URL, webhookSecretEnv, internal.URL)
	cfg := w.adminConfig(t, extra)
	cfg.Storage.Metadata.Postgres.Schema = testSchema(t, dsn)
	// The configuration refuses http without allow_private_addresses, so
	// the switch is turned off behind it.
	cfg.Webhooks.Endpoints[2].AllowPrivateAddresses = false
	h := config.DefaultHosted()
	cfg.Repositories = append(cfg.Repositories, config.Repository{Name: "files", Format: config.FormatGeneric, Type: config.TypeHosted, Hosted: &h})
	r := start(t, Options{Config: cfg, Version: "test-build"})
	r.waitReady(t)

	writer := []string{"Authorization", "Bearer " + tokenWriter}
	if code, body := r.send(t, http.MethodPut, "/repository/files/rel/a.txt", "hello", writer...); code/100 != 2 {
		t.Fatalf("publish: %d %s", code, body)
	}
	e := rc.wait("the publish", func(e webhookBody) bool { return e.Type == meta.EventPublished })
	if e.Version != 1 || !slices.Equal(e.Repositories, []string{"files"}) || e.Actor != "writer" || e.Data.Ecosystem != "generic" {
		t.Errorf("published: %+v", e)
	}
	if code, body := r.send(t, http.MethodDelete, "/repository/files/rel/a.txt", "", writer...); code/100 != 2 {
		t.Fatalf("delete: %d %s", code, body)
	}
	e = rc.wait("the delete", func(e webhookBody) bool { return e.Type == meta.EventDeleted })
	if e.Actor != "writer" || e.Data.VersionDeleted == nil {
		t.Errorf("deleted: %+v", e)
	}
	for range 5 {
		r.get(t, "/repository/npm/left-pad")
	}
	refused := func(e webhookBody) bool { return e.Type == meta.EventRefused && e.Data.Name == "left-pad" }
	e = rc.wait("the refusal", refused)
	if e.Data.Rule != "osv" || e.Data.Operation != "read" || e.Data.Decision != "deny" || len(e.Data.Versions) == 0 {
		t.Errorf("refused: %+v", e)
	}

	admin := []string{"Authorization", "Bearer " + tokenCacheAdmin}
	code, body := r.send(t, http.MethodPost, "/api/v1/webhooks/pypi/test", "", admin...)
	if code != http.StatusAccepted {
		t.Fatalf("test event: %d %s", code, body)
	}
	rc.wait("the test event", func(e webhookBody) bool { return e.Type == meta.EventTest && strings.Contains(body, e.ID) })

	// The internal receiver: a failed attempt, no connection.
	var list struct {
		Deliveries []struct {
			ID    int64
			State string
			Error string
		}
	}
	deadline := time.Now().Add(20 * time.Second)
	for len(list.Deliveries) != 1 || list.Deliveries[0].Error == "" {
		if time.Now().After(deadline) {
			t.Fatalf("deliveries to ssrf = %+v", list)
		}
		time.Sleep(20 * time.Millisecond)
		if _, body := r.get(t, "/api/v1/webhook-deliveries?webhook=ssrf", admin...); json.Unmarshal([]byte(body), &list) != nil {
			t.Fatalf("deliveries: %s", body)
		}
	}
	if d := list.Deliveries[0]; d.State != meta.WebhookPending || !strings.Contains(d.Error, "allow_private_addresses") || len(internal.es) != 0 {
		t.Errorf("delivery to an internal address = %+v; it got %d", d, len(internal.es))
	}

	_, hooks := r.get(t, "/api/v1/webhooks", admin...)
	_, deliveries := r.get(t, "/api/v1/webhook-deliveries", admin...)
	_, settings := r.get(t, "/api/v1/settings", admin...)
	_, metrics := r.get(t, "/metrics")
	if !strings.Contains(metrics, `stowhouse_webhook_deliveries_total{webhook="all",result="delivered"}`) || !strings.Contains(hooks, rc.URL) {
		t.Errorf("metrics or webhooks lack the deliveries:\n%s", hooks)
	}
	if err := r.stop(t); err != nil {
		t.Fatal(err)
	}
	rc.mu.Lock()
	defer rc.mu.Unlock()
	n := 0
	for _, e := range rc.es {
		if refused(e) {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d events for one package's refusals, want 1", n)
	}
	for what, s := range map[string]string{"webhooks": hooks, "deliveries": deliveries, "settings": settings, "metrics": metrics,
		"log": r.logs.String(), "audit": r.audit.String()} {
		if strings.Contains(s, webhookSecret) || strings.Contains(s, "T0KEN") {
			t.Errorf("%s holds the secret or the URL's token", what)
		}
	}
	if !strings.Contains(r.audit.String(), meta.ActionWebhookTest) {
		t.Error("the test event is not audited")
	}
}

// TestWebhooksNeedOutbox checks that a store that cannot deliver refuses a
// configuration with webhooks instead of losing their events.
func TestWebhooksNeedOutbox(t *testing.T) {
	t.Setenv(webhookSecretEnv, webhookSecret)
	w := newWorld(t)
	cfg := w.configWith(t, "public", "auth: {anonymous_read: true}\nwebhooks:\n  endpoints:\n"+
		`    - {name: ci, url: "https://ci.example", events: [package.published], secret_env: `+webhookSecretEnv+"}\n")
	_, err := New(t.Context(), Options{Config: cfg, AuditOutput: &testutil.SyncBuffer{},
		OpenMeta: func(context.Context, config.Metadata) (meta.Store, error) { return testutil.NewStore(), nil }})
	if err == nil || !strings.Contains(err.Error(), "outbox") {
		t.Errorf("New = %v", err)
	}
}
