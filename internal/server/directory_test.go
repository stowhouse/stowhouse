package server

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

const ldapSecretEnv = "STOWHOUSE_SERVER_TEST_LDAP_PASSWORD"

// TestDirectoryWiring: a node with ui.ldap alone does not start without the
// service account's password or a usable CA file, saying which, starts while
// the directory is down, and signs people in through it.
func TestDirectoryWiring(t *testing.T) {
	w := newWorld(t)
	dir := testutil.NewLDAPDirectory(t, false) // ldap://, so StartTLS
	const service, password = "cn=svc,dc=example", "service-pass"
	dir.SetEntries([]testutil.LDAPEntry{{DN: service, Password: password},
		{DN: "uid=ada,dc=example", Password: "adas-pass", Attrs: map[string][]string{"objectClass": {"inetOrgPerson"}, "uid": {"ada"},
			"entryUUID": {"u-1"}, "memberOf": {"cn=admins,dc=example"}}}}...)
	block := func(more string) string {
		return "ui:\n  enabled: false\n  ldap:\n    urls: [\"" + dir.URL + "\"]\n    bind_dn: " + service + "\n    user_base_dn: dc=example\n" +
			"    admin_groups: [\"cn=admins,dc=example\"]\n" + more
	}
	ln := listen(t)
	build := func(more string) *config.Config {
		cfg := w.configWith(t, "public", "auth: {anonymous_read: true}\n"+block(more))
		cfg.UI.Enabled, cfg.Server.BaseURL = true, "http://"+ln.Addr().String()
		return cfg
	}
	store := testutil.NewStore()
	openMeta := func(context.Context, config.Metadata) (meta.Store, error) { return store, nil }
	junk := filepath.Join(t.TempDir(), "junk")
	if err := os.WriteFile(junk, []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(ldapSecretEnv, "")
	for more, want := range map[string]string{
		"    bind_password_env: " + ldapSecretEnv + "\n":                       ldapSecretEnv,
		"    bind_password_file: " + filepath.Join(t.TempDir(), "none") + "\n": "bind password file",
		"    bind_password_file: " + junk + "\n    ca_file: " + junk + "\n":    "CA file",
	} {
		o := Options{Config: build(more), OpenMeta: openMeta, Logger: newJSONLogger(&testutil.SyncBuffer{}), AuditOutput: &testutil.SyncBuffer{}}
		if _, err := New(t.Context(), o); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("New with %q: %v, want an error about %q", more, err, want)
		}
	}

	t.Setenv(ldapSecretEnv, password)
	dir.Stop()
	r := startOn(t, ln, Options{Config: build("    bind_password_env: " + ldapSecretEnv + "\n    ca_file: " + dir.CAFile + "\n"), OpenMeta: openMeta})
	signIn := func() reply {
		t.Helper()
		f := send(t, http.MethodGet, r.url+session.DirectoryLoginPath, "", nil)
		if f.code != http.StatusOK || len(f.cookies) != 1 {
			t.Fatalf("form = %d with %d cookies", f.code, len(f.cookies))
		}
		return send(t, http.MethodPost, r.url+session.DirectoryLoginPath,
			url.Values{session.CSRFField: {f.cookies[0].Value}, "username": {"ada"}, "password": {"adas-pass"}}.Encode(),
			map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Origin": r.url}, f.cookies...)
	}
	if got := signIn(); got.code != http.StatusServiceUnavailable {
		t.Errorf("with the directory down = %d", got.code)
	}
	dir.Start(t)
	got := signIn()
	if got.code != http.StatusSeeOther {
		t.Fatalf("sign-in = %d\n%s", got.code, r.logs.String())
	}
	for _, b := range dir.Binds() {
		if !b.TLS {
			t.Errorf("a password in the clear for %s", b.DN)
		}
	}
	for _, s := range []string{password, "adas-pass", service} {
		if strings.Contains(r.logs.String(), s) || strings.Contains(r.audit.String(), s) {
			t.Errorf("%q is in the log", s)
		}
	}
}
