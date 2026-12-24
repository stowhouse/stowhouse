package ui_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

const rotatePath = "/ui/tokens/deployer/rotate"

// rotateForm is the rotate form as the page shows it, with overlap.
func (e *env) rotateForm(t *testing.T, c *http.Cookie, csrf, overlap string) url.Values {
	t.Helper()
	r := e.get(t, rotatePath, c)
	expect(t, "rotate form", r, http.StatusOK, `action="`+rotatePath+`"`, `value="24h"`)
	_, rotated, _ := strings.Cut(r.body, `name="rotated" value="`)
	rotated, _, _ = strings.Cut(rotated, `"`)
	return url.Values{"csrf": {csrf}, "overlap": {overlap}, "expires": {""}, "rotated": {rotated}}
}

func shownSecret(t *testing.T, r reply) string {
	t.Helper()
	i := strings.Index(r.body, auth.TokenPrefix)
	if i < 0 {
		t.Fatalf("no secret shown:\n%s", r.body)
	}
	s := r.body[i:]
	return s[:strings.IndexAny(s, "\"<& \n")]
}

func TestTokenRotate(t *testing.T) {
	e := newEnv(t, true)
	admin, csrf := e.signIn(t, "alice", "admins")
	first := e.createToken(t, admin, tokenForm(csrf, "deployer"))
	expect(t, "token page", e.get(t, "/ui/tokens/deployer", admin), http.StatusOK, `href="`+rotatePath+`"`)

	form := e.rotateForm(t, admin, csrf, "2d")
	r := e.post(t, rotatePath, form, admin)
	expect(t, "rotate", r, http.StatusOK, "Token deployer rotated", "The old secret works until", "rotate the token again", `class="secret"`)
	wantHeaders(t, "rotate", r)
	second := shownSecret(t, r)
	if second == first {
		t.Fatal("the secret did not change")
	}
	for _, s := range []string{first, second} {
		if code := e.bearerMe(t, s); code != http.StatusOK {
			t.Errorf("in the overlap a secret answers %d", code)
		}
	}
	// A reload posts the form again: it does not rotate, whatever it asks.
	for _, overlap := range []string{"2d", "0"} {
		form.Set("overlap", overlap)
		r = e.post(t, rotatePath, form, admin)
		expect(t, "posted again", r, http.StatusConflict, "deployer was not rotated", "Nothing has changed now")
		if strings.Contains(r.body, auth.TokenPrefix) {
			t.Error("the repeated post shows a secret")
		}
	}
	if code := e.bearerMe(t, first); code != http.StatusOK {
		t.Errorf("a repeated post ended the replaced secret: %d", code)
	}
	for _, p := range []string{"/ui/tokens", "/ui/tokens/deployer", rotatePath} {
		r := e.get(t, p, admin)
		expect(t, p, r, http.StatusOK, "wo secrets")
		if strings.Contains(r.body, second) || strings.Contains(r.body, auth.Hash(second)) || strings.Contains(r.body, auth.Hash(first)) {
			t.Errorf("%s shows a secret or digest", p)
		}
	}
	expect(t, "again in the overlap", e.post(t, rotatePath, e.rotateForm(t, admin, csrf, "1h"), admin), http.StatusConflict, "Not rotated", "overlap of 0")
	r = e.post(t, rotatePath, e.rotateForm(t, admin, csrf, "0"), admin)
	expect(t, "overlap 0", r, http.StatusOK, "refuses the old secret now")
	third := shownSecret(t, r)
	for s, want := range map[string]int{first: http.StatusUnauthorized, second: http.StatusUnauthorized, third: http.StatusOK} {
		if code := e.bearerMe(t, s); code != want {
			t.Errorf("after overlap 0 a secret answers %d, want %d", code, want)
		}
	}

	for field, bad := range map[string]string{"overlap": "8d", "expires": "yesterday"} {
		form := e.rotateForm(t, admin, csrf, "0")
		form.Set(field, bad)
		expect(t, "bad "+field, e.post(t, rotatePath, form, admin), http.StatusBadRequest, "Not rotated", `id="`+field+`-error"`, `value="`+bad+`"`)
	}
	damaged := e.rotateForm(t, admin, csrf, "0")
	damaged.Set("rotated", "x")
	expect(t, "damaged form", e.post(t, rotatePath, damaged, admin), http.StatusBadRequest, "damaged")
	noCSRF := e.rotateForm(t, admin, "", "0")
	expect(t, "without CSRF", e.post(t, rotatePath, noCSRF, admin), http.StatusForbidden)
	viewer, viewerCSRF := e.signIn(t, "victor", "viewers")
	expect(t, "viewer form", e.get(t, rotatePath, viewer), http.StatusForbidden)
	expect(t, "viewer", e.post(t, rotatePath, url.Values{"csrf": {viewerCSRF}, "overlap": {"0"}}, viewer), http.StatusForbidden)
	if code := e.bearerMe(t, third); code != http.StatusOK {
		t.Errorf("a refused rotation ended the secret: %d", code)
	}

	form = e.rotateForm(t, admin, csrf, "0")
	expect(t, "revoke", e.post(t, "/ui/tokens/deployer/revoke", url.Values{"csrf": {csrf}}, admin), http.StatusSeeOther)
	expect(t, "revoked", e.post(t, rotatePath, form, admin), http.StatusConflict, "revoked or expired")
	if r := e.get(t, "/ui/tokens/deployer", admin); strings.Contains(r.body, rotatePath) {
		t.Error("a revoked token's page offers to rotate it")
	}
	if got := strings.Join(e.tokenEvents(t, first, second, third), " "); got != "token_create/alice/deployer token_rotate/alice/deployer token_rotate/alice/deployer token_revoke/alice/deployer" {
		t.Errorf("audited %s", got)
	}
}

// TestTokenRotateOwner: only its owner rotates a personal token; an admin is
// told so and offered no button.
func TestTokenRotateOwner(t *testing.T) {
	e := newEnv(t, true)
	admin, csrf := e.signIn(t, "alice", "admins")
	_, _ = e.signIn(t, "carol", "admins")
	e.addToken(t, "carols", e.ssoID(t, "carol"))
	e.addToken(t, "deployer", e.ssoID(t, "alice"))
	r := e.get(t, "/ui/tokens/carols", admin)
	expect(t, "carol's page", r, http.StatusOK, `/ui/tokens/carols/revoke"`)
	if strings.Contains(r.body, "/ui/tokens/carols/rotate") {
		t.Error("an admin is offered to rotate another person's token")
	}
	expect(t, "carol's form", e.get(t, "/ui/tokens/carols/rotate", admin), http.StatusForbidden, "only its owner can")
	expect(t, "carol's", e.post(t, "/ui/tokens/carols/rotate", url.Values{"csrf": {csrf}, "overlap": {"0"}}, admin), http.StatusForbidden, "only its owner can")
	expect(t, "her own", e.post(t, rotatePath, e.rotateForm(t, admin, csrf, "0"), admin), http.StatusOK, "Token deployer rotated")
}

func TestTokenLifetimeForms(t *testing.T) {
	e := newEnvConfig(t, true, nil, func(c *config.Config) { c.Auth.MaxTokenLifetime = config.Duration(30 * 24 * time.Hour) })
	admin, csrf := e.signIn(t, "alice", "admins")
	expect(t, "form", e.get(t, "/ui/robots/new", admin), http.StatusOK, `value="30d"`, "Empty means 30 days from now; no token may live longer than 30 days")
	form := tokenForm(csrf, "deployer")
	for _, bad := range []string{"31d", "never"} {
		form.Set("expires", bad)
		expect(t, bad, e.post(t, "/ui/robots/new", form, admin), http.StatusBadRequest, `id="expires-error"`, "auth.max_token_lifetime")
	}
	if _, err := e.store.CreateRobotToken(t.Context(), meta.RobotToken{Name: "deployer", SHA256: auth.Hash("stw_x"), Repositories: []string{"npm"},
		Scopes: []string{"read"}, CreatedAt: time.Now(), CreatedBy: "x"}); err != nil {
		t.Fatal(err)
	}
	expect(t, "list", e.get(t, "/ui/tokens", admin), http.StatusOK, "over the maximum lifetime")
	expect(t, "page", e.get(t, "/ui/tokens/deployer", admin), http.StatusOK, "Longer than allowed.", "more than 30 days")
	expect(t, "rotate form", e.get(t, rotatePath, admin), http.StatusOK, "at most 30 days")
	expect(t, "rotate", e.post(t, rotatePath, e.rotateForm(t, admin, csrf, "0"), admin), http.StatusOK)
	if r := e.get(t, "/ui/tokens/deployer", admin); strings.Contains(r.body, "Longer than allowed.") {
		t.Error("a rotated token is still over the maximum")
	}
}

// TestNPMLoginLifetime: nobody chooses a login's lifetime, so the
// configuration's default stands in for 90 days and its maximum caps it.
func TestNPMLoginLifetime(t *testing.T) {
	for _, tt := range []struct {
		max, def, want time.Duration
		text           string
	}{
		{0, 30 * 24 * time.Hour, 30 * 24 * time.Hour, "works for 30 days"},
		{36 * time.Hour, 0, 36 * time.Hour, "works for 36h"},
		{365 * 24 * time.Hour, 0, 90 * 24 * time.Hour, "works for 90 days"},
	} {
		repos := hostedRepos(t)
		e := newEnvConfig(t, true, nil, func(c *config.Config) {
			repos(c)
			c.Auth.MaxTokenLifetime, c.Auth.DefaultTokenLifetime = config.Duration(tt.max), config.Duration(tt.def)
		})
		c, csrf := e.signIn(t, "alice", "admins")
		page, done := e.npmStart(t, "team")
		expect(t, "approval", e.get(t, page, c), http.StatusOK, tt.text)
		expect(t, "approve", e.post(t, "/ui/npm-login", url.Values{"csrf": {csrf}, "id": {loginID(page)}, "decision": {"approve"}}, c), http.StatusOK)
		if tok, r := e.npmPoll(t, done); tok == "" {
			t.Fatalf("poll = %d %s", r.code, r.body)
		}
		ts, _, err := e.store.ListRobotTokens(t.Context())
		if err != nil || len(ts) != 1 || (time.Until(ts[0].ExpiresAt)-tt.want).Abs() > time.Minute {
			t.Errorf("max %s, default %s: %+v, %v", tt.max, tt.def, ts, err)
		}
	}
}
