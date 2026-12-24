package config

import (
	"strings"
	"testing"
	"time"
)

const webhookBase = `version: 1
file_definitions_enabled: true
auth: {anonymous_read: true}
repositories:
  - {name: files, format: generic, type: hosted}
storage:
  blob: {type: fs, fs: {path: /tmp/blobs}}
  metadata: {type: postgres}
`

func parseWebhooks(block string) (*Config, error) {
	return Parse(strings.NewReader(webhookBase + block))
}

func TestWebhookDefaults(t *testing.T) {
	c, err := parseWebhooks(`webhooks:
  endpoints:
    - {name: ci, url: "https://ci.example.com/hook?token=x", events: [package.published], secret_env: CI_SECRET}
`)
	if err != nil {
		t.Fatal(err)
	}
	w := c.Webhooks
	if w.Retention.Std() != 168*time.Hour || w.RefusalWindow.Std() != time.Hour || len(w.Endpoints) != 1 {
		t.Fatalf("webhooks = %+v", w)
	}
	e := w.Endpoints[0]
	if e.MinSeverity != "high" || e.Timeout.Std() != 10*time.Second || e.MaxAttempts != 12 || e.MaxPending != 10000 || e.AllowPrivateAddresses || e.Repositories != nil {
		t.Errorf("endpoint = %+v", e)
	}
	if got := c.reservedSecretEnv()["CI_SECRET"]; got == "" {
		t.Error("the signing secret's variable is not reserved: an upstream could be told to send it")
	}
}

func TestWebhookValidation(t *testing.T) {
	endpoint := func(fields string) string {
		return "webhooks:\n  endpoints:\n    - {" + fields + "}\n"
	}
	const ok = `name: ci, events: [package.published], secret_env: S`
	for name, tc := range map[string]struct{ block, want string }{
		"http":            {endpoint(ok + `, url: "http://ci.example.com"`), "webhooks.endpoints[0].url: must be https"},
		"http, private":   {endpoint(ok + `, url: "http://ci.internal", allow_private_addresses: true`), ""},
		"user info":       {endpoint(ok + `, url: "https://user:T0KEN@ci.example.com"`), "must not contain user info"},
		"scheme":          {endpoint(ok + `, url: "ftp://ci.example.com"`), "must be an https URL"},
		"no host":         {endpoint(ok + `, url: "https:///T0KEN"`), "has no host"},
		"fragment":        {endpoint(ok + `, url: "https://ci.example.com/T0KEN#x"`), "must not contain a fragment"},
		"bad URL":         {endpoint(ok + `, url: "https://ci.example.com/%zzT0KEN"`), "is not a valid URL"},
		"no URL":          {endpoint(ok), "url: required"},
		"no name":         {endpoint(`url: "https://a.example", events: [package.published], secret_env: S`), "endpoints[0].name: required"},
		"no events":       {endpoint(`name: ci, url: "https://a.example", secret_env: S`), "endpoints[0].events: required"},
		"unknown event":   {endpoint(`name: ci, url: "https://a.example", secret_env: S, events: [webhook.test]`), "is not an event type"},
		"event twice":     {endpoint(`name: ci, url: "https://a.example", secret_env: S, events: [package.deleted, package.deleted]`), "listed twice"},
		"no secret":       {endpoint(`name: ci, url: "https://a.example", events: [package.published]`), "set exactly one of secret_env and secret_file"},
		"two secrets":     {endpoint(ok + `, url: "https://a.example", secret_file: /s`), "set exactly one of secret_env and secret_file"},
		"secret env":      {endpoint(`name: ci, url: "https://a.example", events: [package.published], secret_env: "a-b"`), "not an environment variable name"},
		"repository":      {endpoint(ok + `, url: "https://a.example", repositories: ["*"]`), "endpoints[0].repositories[0]"},
		"severity":        {endpoint(ok + `, url: "https://a.example", min_severity: bad`), "min_severity: must be one of"},
		"timeout":         {endpoint(ok + `, url: "https://a.example", timeout: 2m`), "timeout: must be from 1s to 1m0s"},
		"zero attempts":   {endpoint(ok + `, url: "https://a.example", max_attempts: 0`), "max_attempts: must be from 1 to 30"},
		"pending":         {endpoint(ok + `, url: "https://a.example", max_pending: 1`), "max_pending: must be from 100"},
		"unknown field":   {endpoint(ok + `, url: "https://a.example", secret: T0KEN`), "field secret not found"},
		"retention":       {"webhooks: {retention: 1m}\n", "webhooks.retention: must be at least"},
		"window":          {"webhooks: {refusal_window: 48h}\n", "webhooks.refusal_window: must be from"},
		"window too long": {"webhooks: {retention: 1h, refusal_window: 2h}\n", "must be at most retention"},
		"same name": {"webhooks:\n  endpoints:\n    - {" + ok + `, url: "https://a.example"}` + "\n    - {" + ok + `, url: "https://b.example"}` + "\n",
			"is used twice"},
	} {
		_, err := parseWebhooks(tc.block)
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s: %v", name, err)
		case tc.want == "":
		case err == nil || !strings.Contains(err.Error(), tc.want):
			t.Errorf("%s: error %v, want %q", name, err, tc.want)
		case strings.Contains(err.Error(), "T0KEN"):
			t.Errorf("%s: the error repeats the URL or secret: %v", name, err)
		}
	}
}
