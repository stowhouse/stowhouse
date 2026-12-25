package ui_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/session"
	"github.com/stowhouse/stowhouse/internal/ui"
)

// TestSecurityKeyForms: the pages of two-step sign-in show a user's security
// keys and the form that asks one, in the layout (ADR 0142). The options are
// an escaped attribute and the only script is the site's own file.
func TestSecurityKeyForms(t *testing.T) {
	rec := httptest.NewRecorder()
	ui.PageWriter(&config.Config{})(rec, http.StatusOK, session.Page{Title: "Two-step sign-in", Message: "On.",
		Keys: []session.KeyRow{{Name: `Key "<1>"`, Detail: "added 1 December 2026, never used",
			Remove: session.Form{Action: "/ui/auth/mfa/keys/remove", CSRF: "tok", Submit: "Remove", Hidden: []session.Hidden{{Name: "key", Value: "a2V5"}}}}},
		Key: &session.KeyForm{Action: "/ui/auth/key", CSRF: "tok", Submit: "Use a security key", Options: `{"challenge":"abc","x":"</script><script>alert(1)"}`,
			Hidden: []session.Hidden{{Name: "challenge", Value: "sealed"}}}})
	body := rec.Body.String()
	for _, want := range []string{
		`Key &#34;&lt;1&gt;&#34;`, `action="/ui/auth/mfa/keys/remove"`, `name="key" value="a2V5"`,
		`<form method="post" action="/ui/auth/key" class="edit" data-webauthn="get" data-options="{&#34;challenge&#34;:&#34;abc&#34;,&#34;x&#34;:&#34;&lt;/script&gt;&lt;script&gt;alert(1)&#34;}">`,
		`name="challenge" value="sealed"`, `<input type="hidden" name="response" value="">`,
		`disabled>Use a security key</button>`, `data-webauthn-status>Security keys need a browser with JavaScript.`,
		`<script src="/ui/auth/webauthn.js" defer></script>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %s:\n%s", want, body)
		}
	}
	if strings.Contains(body, "<script>") || strings.Contains(rec.Header().Get("Content-Security-Policy"), "unsafe-inline") {
		t.Error("the page has an inline script, or allows one")
	}

	rec = httptest.NewRecorder()
	ui.PageWriter(&config.Config{})(rec, http.StatusOK, session.Page{Title: "Add a security key",
		Key: &session.KeyForm{Action: "/ui/auth/mfa/keys/add", CSRF: "tok", Submit: "Add the key", Create: true, Options: `{}`}})
	if body := rec.Body.String(); !strings.Contains(body, `data-webauthn="create"`) || strings.Contains(body, "Security keys</h2>") {
		t.Errorf("the page of a new key:\n%s", body)
	}
}
