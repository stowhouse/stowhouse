//go:build e2e

package e2e

import (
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

	"github.com/jackc/pgx/v5"
)

var (
	endSession = regexp.MustCompile(`action="(/ui/sessions/[0-9]+/end)"`)
	schemaName = regexp.MustCompile(`schema: (e2e_[0-9a-f]+)`)
)

// TestSessionsAndPasswordExpiry is the only admin of a registry on two
// replicas (ADR 0122): they are signed in three times, end one session on the
// other replica and the rest from the command line, and when their password
// expires, no open session does anything until they chose a new one, which
// they still can.
func TestSessionsAndPasswordExpiry(t *testing.T) {
	t.Parallel()
	dsn := os.Getenv(dsnEnv)
	if dsn == "" {
		t.Skipf("%s unset: the command line and the age of a password need the servers' database", dsnEnv)
	}
	ops, digest := newToken(t)
	a, b := uiNodes(t, func(baseURL string) string {
		return strings.Replace(fmt.Sprintf(localUsersConfig, baseURL, digest), "local_users: {enabled: true}",
			"local_users: {enabled: true, password_max_age: 90d}", 1)
	})
	const oneTime, chosen, renewed = "first passphrase of ada", "second passphrase of ada", "third passphrase of ada"
	if code, body := bearer(t, http.MethodPost, a.url+"/api/v1/users", ops, `{"username": "ada", "role": "admin", "password": "`+oneTime+`"}`); code != http.StatusCreated {
		t.Fatalf("create ada = %d %s", code, body)
	}
	admin := func(args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), buildStowhouse(t), append([]string{"admin", args[0], "-config", a.cfgPath}, args[1:]...)...) //nolint:gosec // Test binary.
		cmd.Env = append(os.Environ(), nodeDSNEnv+"="+dsn)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("stowhouse admin %s: %v\n%s", args[0], err, out)
		}
		return string(out)
	}
	submit := func(br *browser, path string, form url.Values) page {
		t.Helper()
		p := br.do(t, http.MethodGet, path, "", "", nil)
		m := csrfField.FindStringSubmatch(p.body)
		if m == nil {
			t.Fatalf("no form at %s: %d %s\n%s", path, p.code, p.path, p.body)
		}
		form.Set("csrf", m[1])
		return br.postForm(t, path, form)
	}
	signIn := func(n *node, password string) (*browser, page) {
		t.Helper()
		jar, err := cookiejar.New(nil)
		if err != nil {
			t.Fatal(err)
		}
		br := &browser{client: &http.Client{Jar: jar, Timeout: 30 * time.Second}, base: n.url}
		return br, submit(br, "/ui/auth/local", url.Values{"username": {"ada"}, "password": {password}})
	}
	change := func(br *browser, from, to string) page {
		t.Helper()
		return submit(br, "/ui/auth/password", url.Values{"current_password": {from}, "new_password": {to}, "confirm_password": {to}})
	}
	wantAPI := func(what string, br *browser, want int) {
		t.Helper()
		if p := br.do(t, http.MethodGet, "/api/v1/users", "", "", nil); p.code != want {
			t.Errorf("%s: the API = %d, want %d", what, p.code, want)
		}
	}

	first, _ := signIn(a, oneTime)
	if p := change(first, oneTime, chosen); p.path != "/ui/" {
		t.Fatalf("the first change ended at %d %s\n%s", p.code, p.path, p.body)
	}
	second, _ := signIn(b, chosen)
	third, _ := signIn(b, chosen)

	// The second sees the two others, last seen first, and ends one.
	p := second.do(t, http.MethodGet, "/ui/sessions", "", "", nil)
	ends := endSession.FindAllStringSubmatch(p.body, -1)
	if p.code != http.StatusOK || len(ends) != 2 || !strings.Contains(p.body, "this session") {
		t.Fatalf("the sessions page = %d with %d End buttons, want 2\n%s", p.code, len(ends), p.body)
	}
	csrf := csrfField.FindStringSubmatch(p.body)[1]
	if p := second.postForm(t, ends[0][1], url.Values{"csrf": {csrf}}); p.code != http.StatusOK || !strings.Contains(p.body, "The session has ended.") {
		t.Fatalf("end = %d %s\n%s", p.code, p.path, p.body)
	}
	alive := 0
	for _, br := range []*browser{first, third} {
		if p := br.do(t, http.MethodGet, "/api/v1/users", "", "", nil); p.code == http.StatusOK {
			alive++
		}
	}
	if alive != 1 {
		t.Errorf("%d of the 2 other sessions work after one was ended, want 1", alive)
	}
	wantAPI("the one that ended it", second, http.StatusOK)
	if p := second.postForm(t, "/ui/sessions/end-others", url.Values{"csrf": {csrf}}); !strings.Contains(p.body, "Every other session has ended.") {
		t.Errorf("end the others = %d %s\n%s", p.code, p.path, p.body)
	}
	wantAPI("the first", first, http.StatusUnauthorized)
	wantAPI("the third", third, http.StatusUnauthorized)

	// Without the UI.
	if out := admin("sessions", "ada"); !strings.Contains(out, "127.0.0.1  another client") {
		t.Errorf("sessions:\n%s", out)
	}
	admin("end-sessions", "ada")
	wantAPI("after end-sessions", second, http.StatusUnauthorized)

	// The password expires under an open session.
	open, _ := signIn(a, chosen)
	wantAPI("before the expiry", open, http.StatusOK)
	cfg, err := os.ReadFile(a.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(t.Context()) }()
	if tag, err := conn.Exec(t.Context(), "UPDATE "+pgx.Identifier{schemaName.FindStringSubmatch(string(cfg))[1], "users"}.Sanitize()+
		" SET password_changed_at = now() - interval '91 days' WHERE username = 'ada'"); err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("age the password: %v, %v", tag, err)
	}
	wantAPI("the open session after the expiry", open, http.StatusForbidden)
	if p := open.do(t, http.MethodGet, "/ui/users", "", "", nil); p.path != "/ui/auth/password" || !strings.Contains(p.body, "Your password has expired") {
		t.Errorf("a page in the open session = %d %s\n%s", p.code, p.path, p.body)
	}
	br, p := signIn(b, chosen)
	if p.path != "/ui/auth/password" {
		t.Fatalf("sign-in with the expired password ended at %d %s\n%s", p.code, p.path, p.body)
	}
	if p := change(br, chosen, renewed); p.path != "/ui/" {
		t.Fatalf("the change ended at %d %s\n%s", p.code, p.path, p.body)
	}
	wantAPI("after the change", br, http.StatusOK)
	wantAPI("the open session after it", open, http.StatusUnauthorized)
	again, _ := signIn(a, renewed)
	wantAPI("the new password on the other replica", again, http.StatusOK)
}
