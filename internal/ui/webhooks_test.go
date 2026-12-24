package ui_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/ui"
	"github.com/stowhouse/stowhouse/internal/webhook"
)

// fakeWebhooks has one webhook, "ci", and n deliveries to it.
type fakeWebhooks struct {
	n                  int
	err                error
	tested, redelivery string
}

func (f *fakeWebhooks) delivery(id int64) meta.WebhookDelivery {
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	return meta.WebhookDelivery{ID: id, Webhook: "ci", EventID: "evt_1", Event: meta.EventPublished, State: meta.WebhookDead, Attempts: 12,
		CreatedAt: at, AttemptedAt: at, FinishedAt: at, Error: "dial tcp 10.1.2.3:443: refused", Body: []byte(`{"name":"<script>x"}`)}
}

func (f *fakeWebhooks) Webhooks(context.Context) ([]webhook.Info, error) {
	if f.n == 0 {
		return nil, f.err
	}
	return []webhook.Info{{Name: "ci", Target: "https://ci.example", Events: []string{meta.EventPublished}, WebhookStats: meta.WebhookStats{Dead: 3}}}, f.err
}

func (f *fakeWebhooks) Deliveries(_ context.Context, fl meta.WebhookFilter) ([]meta.WebhookDelivery, error) {
	var out []meta.WebhookDelivery
	for i := range min(f.n, fl.Limit) {
		out = append(out, f.delivery(int64(f.n-i)))
	}
	return out, nil
}

func (f *fakeWebhooks) Delivery(_ context.Context, id int64) (meta.WebhookDelivery, error) {
	if id < 1 || id > int64(f.n) {
		return meta.WebhookDelivery{}, fmt.Errorf("fake: %w", meta.ErrNotFound)
	}
	return f.delivery(id), nil
}

func (f *fakeWebhooks) Redeliver(_ context.Context, principal string, id int64) (meta.WebhookDelivery, error) {
	f.redelivery = fmt.Sprintf("%d by %s", id, principal)
	return f.delivery(id), f.err
}

func (f *fakeWebhooks) Test(_ context.Context, principal, name string) (string, error) {
	f.tested = name + " by " + principal
	return "evt_2", f.err
}

func newWebhookEnv(t *testing.T, w api.Webhooks) *opsEnv {
	t.Helper()
	o := newOpsEnv(t, nil, nil, nil)
	cfg, err := config.Parse(strings.NewReader(testConfig(t, o.url, o.idp.URL, true)))
	if err != nil {
		t.Fatal(err)
	}
	h, err := ui.New(ui.Options{Config: cfg, API: o.srv.API(), Sessions: o.srv.Sessions(), Webhooks: w})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.Mount(mux.Handle)
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	o.base = ts.URL
	return o
}

func TestWebhooksPage(t *testing.T) {
	o := newWebhookEnv(t, &fakeWebhooks{n: 60})
	r := o.get(t, "/ui/webhooks", o.admin)
	expect(t, "admin", r, http.StatusOK, `aria-current="page">Webhooks`, "https://ci.example", `href="/ui/webhooks?webhook=ci&amp;state=dead">3`,
		`action="/ui/webhooks/ci/test"`, `href="/ui/webhooks/deliveries/60"`, "10.1.2.3", `before=11`)
	r = o.get(t, "/ui/webhooks", o.viewer)
	expect(t, "viewer", r, http.StatusOK, "https://ci.example", "an admin can see why")
	opsLacks(t, "viewer", r, "10.1.2.3", "/test\"")

	none := newWebhookEnv(t, &fakeWebhooks{})
	expect(t, "none", none.get(t, "/ui/webhooks", none.admin), http.StatusOK, "No webhooks are configured.", "No deliveries yet.")
}

func TestWebhookDeliveryPage(t *testing.T) {
	o := newWebhookEnv(t, &fakeWebhooks{n: 7})
	r := o.get(t, "/ui/webhooks/deliveries/7", o.admin)
	expect(t, "admin", r, http.StatusOK, "evt_1", "10.1.2.3", `action="/ui/webhooks/deliveries/7/redeliver"`, "&lt;script&gt;x")
	opsLacks(t, "admin", r, "<script>x")
	r = o.get(t, "/ui/webhooks/deliveries/7", o.viewer)
	expect(t, "viewer", r, http.StatusOK, "evt_1", "an admin can see why")
	opsLacks(t, "viewer", r, "10.1.2.3", "redeliver")
	for _, id := range []string{"8", "0", "x"} {
		expect(t, id, o.get(t, "/ui/webhooks/deliveries/"+id, o.admin), http.StatusNotFound, "no such delivery")
	}
}

func TestWebhookActions(t *testing.T) {
	f := &fakeWebhooks{n: 7}
	o := newWebhookEnv(t, f)
	csrf := url.Values{"csrf": {o.adminCSRF}}
	for _, path := range []string{"/ui/webhooks/ci/test", "/ui/webhooks/deliveries/7/redeliver"} {
		expect(t, "viewer", o.post(t, path, url.Values{"csrf": {o.viewerCSRF}}, o.viewer), http.StatusForbidden, "Forbidden")
		expect(t, "no CSRF", o.post(t, path, url.Values{}, o.admin), http.StatusForbidden, "Request refused")
	}
	if f.tested != "" || f.redelivery != "" {
		t.Fatalf("a refused request acted: %+v", f)
	}
	opsRedirect(t, "test", o.post(t, "/ui/webhooks/ci/test", csrf, o.admin), "/ui/webhooks?done=tested&webhook=ci")
	opsRedirect(t, "redeliver", o.post(t, "/ui/webhooks/deliveries/7/redeliver", csrf, o.admin), "/ui/webhooks/deliveries/7?done=redelivered")
	if !strings.HasPrefix(f.tested, "ci by ") || !strings.HasPrefix(f.redelivery, "7 by ") {
		t.Errorf("acted: %+v", f)
	}
	f.err = meta.ErrConflict
	expect(t, "pending", o.post(t, "/ui/webhooks/deliveries/7/redeliver", csrf, o.admin), http.StatusConflict, "still pending")
	f.err = webhook.ErrUnknown
	expect(t, "unknown", o.post(t, "/ui/webhooks/nope/test", csrf, o.admin), http.StatusNotFound, "no webhook of that name")
	f.err = errors.New("db down at 10.1.2.3")
	expectInternal(t, "fails", o.post(t, "/ui/webhooks/ci/test", csrf, o.admin))
}

func TestWebhooksNotAvailable(t *testing.T) {
	o := newWebhookEnv(t, nil)
	expect(t, "list", o.get(t, "/ui/webhooks", o.admin), http.StatusOK, "Webhooks are not available on this server.")
	expect(t, "delivery", o.get(t, "/ui/webhooks/deliveries/1", o.admin), http.StatusNotFound, "Webhooks are not available on this server.")
}
