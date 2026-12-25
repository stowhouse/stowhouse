package server

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/stowhouse/stowhouse/internal/config"
)

const (
	eventsWebhookKeyEnv = "STOWHOUSE_SERVER_TEST_WEBHOOK_KEY" //nolint:gosec // A variable's name.
)

// TestEventsServerPostgres starts a node with webhooks.runtime: a webhook
// is made, listed without its URL or secret, and refused for an internal
// address.
func TestEventsServerPostgres(t *testing.T) {
	dsn := postgresDSN(t)
	t.Setenv("STOWHOUSE_SERVER_TEST_DSN", dsn)
	seal := make([]byte, 32)
	_, _ = rand.Read(seal)
	t.Setenv(eventsWebhookKeyEnv, base64.StdEncoding.EncodeToString(seal))

	w := newWorld(t)
	schema := testSchema(t, dsn)
	cfg := w.adminConfig(t, "")
	cfg.Storage.Metadata.Postgres.Schema = schema
	cfg.Webhooks.Runtime = config.WebhooksRuntime{Enabled: true, KeyEnvs: []string{eventsWebhookKeyEnv}}
	a := start(t, Options{Config: cfg, Version: "test-build"})
	a.waitReady(t)
	admin := bearer(tokenCacheAdmin)
	conn, err := pgx.Connect(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	s := pgx.Identifier{schema}.Sanitize()
	// A webhook made at runtime.
	json1 := []string{"Content-Type", "application/json"}
	hdr := append(append([]string{}, admin...), json1...)
	for _, internal := range []string{"https://127.0.0.1/h", "https://10.0.0.8/h", "https://169.254.169.254/latest", "https://[::1]/h", "http://93.184.216.34/h"} {
		code, body := a.send(t, http.MethodPost, "/api/v1/webhooks", `{"name":"bad","url":"`+internal+`","events":["token.created"]}`, hdr...)
		if code != http.StatusBadRequest {
			t.Errorf("a webhook to %s = %d %s", internal, code, body)
		}
	}
	const path = "/in/" + "T0" + "/B0/" + "abcdef"
	code, body := a.send(t, http.MethodPost, "/api/v1/webhooks", `{"name":"chat","url":"https://93.184.216.34`+path+`","events":["token.created"]}`, hdr...)
	var made struct {
		Webhook struct {
			Name, Target, Source string
			Version              int64
		}
		Secret string
	}
	if err := json.Unmarshal([]byte(body), &made); code != http.StatusCreated || err != nil || !strings.HasPrefix(made.Secret, "whsec_") ||
		made.Webhook.Source != "runtime" || made.Webhook.Target != "https://93.184.216.34" {
		t.Fatalf("create: %d %s", code, body)
	}
	if code, _ := a.send(t, http.MethodPost, "/api/v1/webhooks", `{"name":"v","url":"https://93.184.216.34/h","events":["token.created"]}`,
		append(bearer(tokenCacheViewer), json1...)...); code != http.StatusForbidden {
		t.Errorf("create as a viewer = %d", code)
	}
	code, list := a.get(t, "/api/v1/webhooks", admin...)
	if code != http.StatusOK || !strings.Contains(list, `"name":"chat"`) || strings.Contains(list, path) || strings.Contains(list, made.Secret) {
		t.Errorf("list: %d %s", code, list)
	}
	// Neither the database nor the logs have the secret or the URL's path
	// in the clear... the path is in the stored definition, the secret is
	// sealed.
	var spec, sealed []byte
	if err := conn.QueryRow(t.Context(), "SELECT spec, secret FROM "+s+".runtime_webhooks WHERE name = 'chat'").Scan(&spec, &sealed); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(spec), "whsec") || strings.Contains(string(sealed), made.Secret) || len(sealed) == 0 {
		t.Error("the stored webhook has its secret in the clear")
	}
	if logs := a.logs.String(); strings.Contains(logs, made.Secret) || strings.Contains(logs, path) {
		t.Error("the logs hold the webhook's secret or its URL's path")
	}
	if code, body := a.send(t, http.MethodDelete, "/api/v1/webhooks/chat?version=999", "", admin...); code != http.StatusConflict {
		t.Errorf("delete at a wrong version = %d %s", code, body)
	}
	if code, body := a.send(t, http.MethodDelete, "/api/v1/webhooks/chat?version=1", "", admin...); code != http.StatusNoContent {
		t.Errorf("delete = %d %s", code, body)
	}
}
