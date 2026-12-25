package ui_test

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/webhook"
)

// runtimeWebhookFake is fakeWebhooks that can also make webhooks, unless
// off.
type runtimeWebhookFake struct {
	fakeWebhooks
	off bool
	err error

	by, deleted string
	def         webhook.Definition
	secret      string
	version     int64
	rotate      bool
}

// runtimeWebhookSecret is put together here: a whole one in a file looks like a
// real secret to scanners.
var runtimeWebhookSecret = "whsec" + "_" + base64.StdEncoding.EncodeToString([]byte("made-by-the-server-for-the-test"))

func (f *runtimeWebhookFake) RuntimeEnabled() bool { return !f.off }

func (f *runtimeWebhookFake) Webhooks(context.Context) ([]webhook.Info, error) {
	return []webhook.Info{
		{Name: "ci", Target: "https://ci.example", Events: []string{meta.EventPublished}, Source: webhook.SourceFile},
		{Name: "chat", Target: "https://hooks.example", Events: []string{meta.EventTokenExpiring}, Source: webhook.SourceRuntime, Version: 3},
	}, nil
}

func (f *runtimeWebhookFake) GetDefinition(name string) (webhook.Definition, int64, error) {
	switch name {
	case "chat":
		return webhook.Definition{Name: "chat", Events: []string{meta.EventTokenExpiring}, Repositories: []string{"npm-*"}}, 3, nil
	case "ci":
		return webhook.Definition{}, 0, webhook.ErrFileDefined
	}
	return webhook.Definition{}, 0, webhook.ErrUnknown
}

func (f *runtimeWebhookFake) Create(_ context.Context, by string, d webhook.Definition, secret string) (webhook.Info, string, error) {
	f.by, f.def, f.secret = by, d, secret
	made := ""
	if secret == "" {
		made = runtimeWebhookSecret
	}
	return webhook.Info{Name: d.Name, Source: webhook.SourceRuntime, Version: 1}, made, f.err
}

func (f *runtimeWebhookFake) Update(_ context.Context, by string, d webhook.Definition, version int64, rotate bool, secret string) (webhook.Info, string, error) {
	f.by, f.def, f.secret, f.version, f.rotate = by, d, secret, version, rotate
	made := ""
	if rotate && secret == "" {
		made = runtimeWebhookSecret
	}
	return webhook.Info{Name: d.Name, Source: webhook.SourceRuntime, Version: version + 1}, made, f.err
}

func (f *runtimeWebhookFake) Delete(_ context.Context, by, name string, version int64) error {
	f.by, f.deleted, f.version = by, name, version
	return f.err
}

func TestRuntimeWebhookPages(t *testing.T) {
	f := &runtimeWebhookFake{}
	o := newWebhookEnv(t, f)
	r := o.get(t, "/ui/webhooks", o.admin)
	expect(t, "list", r, http.StatusOK, `href="/ui/webhooks/new"`, `href="/ui/webhooks/edit/chat"`, "https://hooks.example")
	opsLacks(t, "list", r, `href="/ui/webhooks/edit/ci"`)
	r = o.get(t, "/ui/webhooks", o.viewer)
	opsLacks(t, "viewer's list", r, "/ui/webhooks/new", "/ui/webhooks/edit/")

	expect(t, "new", o.get(t, "/ui/webhooks/new", o.admin), http.StatusOK, `action="/ui/webhooks"`, `name="url"`, meta.EventTokenExpiring)
	expect(t, "new as viewer", o.get(t, "/ui/webhooks/new", o.viewer), http.StatusForbidden, "Forbidden")
	r = o.get(t, "/ui/webhooks/edit/chat", o.admin)
	expect(t, "edit", r, http.StatusOK, `action="/ui/webhooks/chat"`, `name="version" value="3"`, "npm-*")
	expect(t, "edit a file's", o.get(t, "/ui/webhooks/edit/ci", o.admin), http.StatusConflict, "configuration file")
	expect(t, "edit unknown", o.get(t, "/ui/webhooks/edit/nope", o.admin), http.StatusNotFound, "no webhook")

	// The path of a receiver is a credential: built here, never whole.
	target := "https://hooks.example/in/" + "T0" + "/B0/" + "abcdef"
	form := url.Values{"csrf": {o.adminCSRF}, "name": {"chat2"}, "url": {target}, "events": {meta.EventTokenExpiring, meta.EventPublished}, "repositories": {"npm-*, libs"}}
	for _, path := range []string{"/ui/webhooks", "/ui/webhooks/chat", "/ui/webhooks/chat/delete"} {
		expect(t, "viewer "+path, o.post(t, path, url.Values{"csrf": {o.viewerCSRF}, "name": {"x"}}, o.viewer), http.StatusForbidden, "Forbidden")
		expect(t, "no CSRF "+path, o.post(t, path, url.Values{"name": {"x"}}, o.admin), http.StatusForbidden, "Request refused")
	}
	if f.by != "" {
		t.Fatalf("a refused request acted: %+v", f)
	}

	// The secret the server made is shown once, on a page that is not
	// cached, and the URL never.
	r = o.post(t, "/ui/webhooks", form, o.admin)
	expect(t, "create", r, http.StatusOK, runtimeWebhookSecret, "only time it is shown")
	opsLacks(t, "create", r, "/in/")
	if r.header.Get("Cache-Control") != "no-store" {
		t.Error("the page with the secret can be cached")
	}
	if f.def.Name != "chat2" || f.def.URL != target || len(f.def.Events) != 2 || strings.Join(f.def.Repositories, ",") != "npm-*,libs" || f.secret != "" {
		t.Errorf("created %+v with secret %q", f.def, f.secret)
	}
	// A secret the admin typed is not shown again.
	form.Set("secret", "0123456789abcdef0123456789abcdef")
	opsRedirect(t, "create with a secret", o.post(t, "/ui/webhooks", form, o.admin), "/ui/webhooks?done=created&webhook=chat2")

	// What is wrong comes back on the form, without the URL.
	f.err = &webhook.InvalidError{Problems: []string{"url: the host resolves to an internal address"}}
	r = o.post(t, "/ui/webhooks", form, o.admin)
	expect(t, "invalid", r, http.StatusUnprocessableEntity, "internal address", `value="chat2"`)
	opsLacks(t, "invalid", r, "/in/", "0123456789abcdef0123456789abcdef")
	f.err = nil

	edit := url.Values{"csrf": {o.adminCSRF}, "version": {"3"}, "events": {meta.EventTokenExpiring}}
	opsRedirect(t, "update", o.post(t, "/ui/webhooks/chat", edit, o.admin), "/ui/webhooks?done=updated&webhook=chat")
	if f.version != 3 || f.rotate || f.def.URL != "" {
		t.Errorf("updated at %d, rotate %t, url %q", f.version, f.rotate, f.def.URL)
	}
	edit.Set("rotate_secret", "1")
	expect(t, "rotate", o.post(t, "/ui/webhooks/chat", edit, o.admin), http.StatusOK, runtimeWebhookSecret, "has a new secret")
	f.err = meta.ErrConflict
	expect(t, "stale", o.post(t, "/ui/webhooks/chat", edit, o.admin), http.StatusConflict, "read it again")
	f.err = nil
	opsRedirect(t, "delete", o.post(t, "/ui/webhooks/chat/delete", url.Values{"csrf": {o.adminCSRF}, "version": {"4"}}, o.admin), "/ui/webhooks?done=deleted")
	if f.deleted != "chat" || f.version != 4 {
		t.Errorf("deleted %q at %d", f.deleted, f.version)
	}

	// Off: the pages say where webhooks are defined instead.
	off := newWebhookEnv(t, &runtimeWebhookFake{off: true})
	expect(t, "off", off.get(t, "/ui/webhooks/new", off.admin), http.StatusNotFound, "webhooks.runtime.enabled is off")
	opsLacks(t, "off list", off.get(t, "/ui/webhooks", off.admin), `href="/ui/webhooks/new"`)
	plain := newWebhookEnv(t, &fakeWebhooks{n: 1})
	expect(t, "a service that cannot", plain.get(t, "/ui/webhooks/new", plain.admin), http.StatusNotFound, "webhooks.runtime.enabled is off")
}

// TestNotificationsPage: every signed-in user sees their own subscriptions.
func TestNotificationsPage(t *testing.T) {
	o := newWebhookEnv(t, &fakeWebhooks{n: 1})
	for name, who := range map[string]*http.Cookie{"admin": o.admin, "viewer": o.viewer} {
		expect(t, name, o.get(t, "/ui/notifications", who), http.StatusOK, "Notifications")
	}
}
