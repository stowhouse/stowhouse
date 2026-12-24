//go:build e2e

package e2e

import (
	"encoding/base32"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/mfa"
)

const mfaKeyEnv = "STOWHOUSE_E2E_MFA_KEY"

var (
	totpKey      = regexp.MustCompile(`<dt>Key</dt><dd><code>([A-Z2-7 ]+)</code>`)
	enrolment    = regexp.MustCompile(`name="enrolment" value="([^"]+)"`)
	recoveryCode = regexp.MustCompile(`<li><code>([a-z2-7-]+)</code></li>`)
)

// TestLocalMFA is an admin of whom a second factor is required, on two
// replicas (ADR 0120): the password alone lets them do nothing but set it up,
// then signing in takes a code, which works once, or a recovery code, which
// works once too. The password opens nothing else, a token stays a credential
// of its own, and a reset by an admin starts over.
//
// The codes are of the server's real clock: the one that enrols is of the
// current time step and the one that signs in of the next, which the allowed
// drift accepts, so the test neither waits nor minds a stall of under 30 s.
func TestLocalMFA(t *testing.T) {
	key := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	t.Setenv(mfaKeyEnv, key)
	ops, digest := newToken(t)
	a, b := uiNodes(t, func(baseURL string) string {
		return strings.Replace(fmt.Sprintf(localUsersConfig, baseURL, digest), "local_users: {enabled: true}",
			"local_users: {enabled: true, mfa: {key_envs: ["+mfaKeyEnv+"], required_for: admins}}", 1)
	})
	const oneTime, chosen = "first passphrase of ada", "second passphrase of ada"
	if code, body := bearer(t, http.MethodPost, a.url+"/api/v1/users", ops, `{"username": "ada", "role": "admin", "password": "`+oneTime+`"}`); code != http.StatusCreated {
		t.Fatalf("create ada = %d %s", code, body)
	}
	newBrowser := func(n *node) *browser {
		jar, err := cookiejar.New(nil)
		if err != nil {
			t.Fatal(err)
		}
		return &browser{client: &http.Client{Jar: jar, Timeout: 30 * time.Second}, base: n.url}
	}
	csrfIn := func(what, body string) string {
		t.Helper()
		m := csrfField.FindStringSubmatch(body)
		if m == nil {
			t.Fatalf("no form at %s\n%s", what, body)
		}
		return m[1]
	}
	submit := func(br *browser, path string, form url.Values) page {
		t.Helper()
		form.Set("csrf", csrfIn(path, br.do(t, http.MethodGet, path, "", "", nil).body))
		return br.postForm(t, path, form)
	}
	password := func(br *browser, pw string) page {
		t.Helper()
		return submit(br, "/ui/auth/local", url.Values{"username": {"ada"}, "password": {pw}})
	}
	api := func(br *browser) int { return br.do(t, http.MethodGet, "/api/v1/users", "", "", nil).code }
	codeAt := func(secret []byte, ahead int64) string { return mfa.Code(secret, mfa.Step(time.Now())+ahead) }

	// The password change first, then the enrolment; nothing else until then.
	ada := newBrowser(a)
	if p := password(ada, oneTime); p.path != "/ui/auth/password" {
		t.Fatalf("first sign-in ended at %d %s\n%s", p.code, p.path, p.body)
	}
	submit(ada, "/ui/auth/password", url.Values{"current_password": {oneTime}, "new_password": {chosen}, "confirm_password": {chosen}})
	if p := ada.do(t, http.MethodGet, "/ui/users", "", "", nil); p.path != "/ui/auth/mfa" || !strings.Contains(p.body, "requires two-step sign-in") {
		t.Fatalf("the Users page before enrolling = %d %s\n%s", p.code, p.path, p.body)
	}
	if code := api(ada); code != http.StatusForbidden {
		t.Errorf("the API before enrolling = %d, want 403", code)
	}
	p := submit(ada, "/ui/auth/mfa/enrol", url.Values{"current_password": {chosen}})
	k, e := totpKey.FindStringSubmatch(p.body), enrolment.FindStringSubmatch(p.body)
	if p.code != http.StatusOK || k == nil || e == nil || !strings.Contains(p.body, "otpauth://totp/") || !strings.Contains(p.body, "<svg") {
		t.Fatalf("enrol = %d\n%s", p.code, p.body)
	}
	secret, err := base32.StdEncoding.DecodeString(strings.ReplaceAll(k[1], " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	first := codeAt(secret, 0)
	p = ada.postForm(t, "/ui/auth/mfa/confirm", url.Values{"csrf": {csrfIn("enrol", p.body)}, "enrolment": {e[1]}, "code": {first}})
	var recovery []string
	for _, m := range recoveryCode.FindAllStringSubmatch(p.body, -1) {
		recovery = append(recovery, m[1])
	}
	if p.code != http.StatusOK || len(recovery) != mfa.RecoveryCodes {
		t.Fatalf("confirm = %d with %d recovery codes\n%s", p.code, len(recovery), p.body)
	}
	secrets := append([]string{k[1], strings.ReplaceAll(k[1], " ", ""), e[1], key, oneTime, chosen}, recovery...)
	if code := api(ada); code != http.StatusOK {
		t.Errorf("the API after enrolling = %d", code)
	}
	r := ada.do(t, http.MethodPost, "/api/v1/tokens", "application/json", `{"name": "ada-ci", "repositories": ["files"], "scopes": ["read"]}`,
		map[string]string{"X-CSRF-Token": ada.apiCSRF(t)})
	_, rest, _ := strings.Cut(r.body, `"token":"`)
	token, _, _ := strings.Cut(rest, `"`)
	if r.code != http.StatusCreated || token == "" {
		t.Fatalf("mint = %d\n%s", r.code, r.body)
	}

	// Signing in, on the other replica.
	br := newBrowser(b)
	if p := password(br, chosen); p.path != "/ui/auth/code" || !strings.Contains(p.body, `autocomplete="one-time-code"`) {
		t.Fatalf("the password ended at %d %s, want the code\n%s", p.code, p.path, p.body)
	}
	if code := api(br); code != http.StatusUnauthorized {
		t.Errorf("the API between password and code = %d, want 401", code)
	}
	if p := submit(br, "/ui/auth/code", url.Values{"code": {first}}); p.code != http.StatusUnauthorized {
		t.Errorf("the code that enrolled = %d, want 401", p.code)
	}
	next := codeAt(secret, 1)
	if p := submit(br, "/ui/auth/code", url.Values{"code": {next}}); p.code != http.StatusOK || api(br) != http.StatusOK {
		t.Fatalf("a right code = %d %s\n%s", p.code, p.path, p.body)
	}
	again := newBrowser(a)
	password(again, chosen)
	if p := submit(again, "/ui/auth/code", url.Values{"code": {next}}); p.code != http.StatusUnauthorized || api(again) != http.StatusUnauthorized {
		t.Errorf("the same code on the other replica = %d", p.code)
	}
	withRecovery := url.Values{"code": {recovery[0]}, "with": {"recovery"}}
	if p := submit(again, "/ui/auth/code", withRecovery); p.path != "/ui/auth/mfa" || !strings.Contains(p.body, "9 of 10") {
		t.Errorf("a recovery code = %d %s\n%s", p.code, p.path, p.body)
	}
	other := newBrowser(b)
	password(other, chosen)
	if p := submit(other, "/ui/auth/code", withRecovery); p.code != http.StatusUnauthorized {
		t.Errorf("the same recovery code = %d", p.code)
	}

	// No other door takes the password; the token is a credential of its own.
	for name, tc := range map[string]struct {
		user, secret string
		want         int
	}{"the password": {"ada", chosen, http.StatusUnauthorized}, "the token": {"ada", token, http.StatusNotFound}} {
		for _, n := range []*node{a, b} {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, n.url+"/repository/files/none.txt", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.SetBasicAuth(tc.user, tc.secret)
			if name == "the token" {
				waitStatus(t, []*node{n}, "/repository/files/none.txt", token, tc.want, "ada's token is known")
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != tc.want {
				t.Errorf("basic auth with %s = %d, want %d", name, resp.StatusCode, tc.want)
			}
		}
	}

	// A reset ends the sessions; the password then only sets it up again.
	if dsn := os.Getenv(dsnEnv); dsn != "" {
		cmd := exec.CommandContext(t.Context(), buildStowhouse(t), "admin", "reset-mfa", "-config", a.cfgPath, "ada") //nolint:gosec // Test binary.
		cmd.Env = append(os.Environ(), nodeDSNEnv+"="+dsn)
		if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "removed the second factor") {
			t.Fatalf("reset-mfa: %v\n%s", err, out)
		}
	} else if code, body := bearer(t, http.MethodDelete, a.url+"/api/v1/users/1/mfa", ops, ""); code != http.StatusOK {
		t.Fatalf("reset = %d %s", code, body)
	}
	if code := api(br); code != http.StatusUnauthorized {
		t.Errorf("a session after the reset = %d, want 401", code)
	}
	last := newBrowser(b)
	if p := password(last, chosen); p.path != "/ui/auth/mfa" || api(last) != http.StatusForbidden {
		t.Errorf("sign-in after the reset ended at %d %s", p.code, p.path)
	}

	for _, n := range []*node{a, b} {
		log, err := os.ReadFile(n.auditPath)
		if err != nil {
			t.Fatal(err)
		}
		// The codes are left out: six digits can be part of a time.
		for _, s := range secrets {
			if strings.Contains(string(log), s) || strings.Contains(n.logs.String(), s) {
				t.Error("a secret or a code is in a log")
			}
		}
	}
}
