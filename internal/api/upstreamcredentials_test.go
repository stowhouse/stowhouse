package api_test

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/session"
)

// TestUpstreamCredentials checks the list of the credentials directory
// (ADR 0088): admins only, names and hosts, never a secret, which no other
// answer has either.
func TestUpstreamCredentials(t *testing.T) {
	const path, value = "/api/v1/upstream-credentials", "dir-s3cret-value"
	has := func(what string, r *reply, status int, want string) {
		t.Helper()
		expect(t, what, r, status, "")
		if !strings.Contains(string(r.Body), want) {
			t.Errorf("%s: %s lacks %q", what, r.Body, want)
		}
	}
	e := newEnv(t, true)
	r := e.do(t, http.MethodGet, path, admin(), nil)
	has("not configured", r, http.StatusOK, `"configured":false`)

	dir := t.TempDir()
	for name, content := range map[string]string{
		"corp":   "hosts: [93.184.215.14]\nrepositories: [private]\nusername: svc\npassword: " + value,
		"broken": value,
	} {
		if err := os.WriteFile(filepath.Join(dir, name+".yaml"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	e = newEnvWith(t, true, "upstream_credentials: {dir: "+dir+"}\n")
	r = e.do(t, http.MethodGet, path, admin(), nil)
	has("admin", r, http.StatusOK, `"configured":true`)
	var list struct {
		Credentials []struct {
			Name, Type, Problem string
			Hosts, Repositories []string
		} `json:"credentials"`
	}
	if err := decode(t, r, &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Credentials) != 2 || list.Credentials[0].Name != "broken" || list.Credentials[0].Problem == "" ||
		list.Credentials[1].Type != "basic" || strings.Join(list.Credentials[1].Hosts, " ") != "93.184.215.14" || strings.Join(list.Credentials[1].Repositories, " ") != "private" {
		t.Errorf("list = %+v", list)
	}
	bodies := string(r.Body)

	viewer, _ := e.signIn(t, "victor", "viewers")
	expect(t, "viewer", e.do(t, http.MethodGet, path, nil, nil, viewer), http.StatusForbidden, "")
	expect(t, "anonymous", e.do(t, http.MethodGet, path, nil, nil), http.StatusUnauthorized, "")

	sc, csrf := e.signIn(t, "ada", "admins")
	hdr := map[string]string{"Origin": e.url, session.CSRFHeader: csrf}
	repo := func(name, url string) map[string]any {
		return map[string]any{"name": name, "format": "npm", "type": "proxy", "upstream": map[string]any{"url": url, "credentials": map[string]any{"name": "corp"}}}
	}
	for what, body := range map[string]map[string]any{
		"another host": repo("private", "https://93.184.215.15/"), "another repository": repo("other", publicUpstream),
	} {
		r = e.do(t, http.MethodPost, "/api/v1/repositories", hdr, body, sc)
		expect(t, what, r, http.StatusBadRequest, "upstream.credentials.name")
		bodies += string(r.Body)
	}
	r = e.do(t, http.MethodPost, "/api/v1/repositories", hdr, repo("private", publicUpstream), sc)
	has("create", r, http.StatusCreated, `"name":"corp"`)
	bodies += string(r.Body)
	if err := os.Remove(filepath.Join(dir, "corp.yaml")); err != nil {
		t.Fatal(err)
	}
	// A write reads the directory again; this one is refused for it.
	r = e.do(t, http.MethodPost, "/api/v1/repositories", hdr, repo("private2", publicUpstream), sc)
	expect(t, "removed", r, http.StatusBadRequest, "upstream.credentials.name")
	r = e.do(t, http.MethodGet, "/api/v1/repositories/private", admin(), nil)
	has("a repository without its credential", r, http.StatusOK, `"credential_problem":`)
	bodies += string(r.Body)
	r = e.do(t, http.MethodGet, "/api/v1/settings", admin(), nil)
	has("settings", r, http.StatusOK, dir)
	bodies += string(r.Body) + string(e.do(t, http.MethodGet, "/api/v1/audit", admin(), nil).Body)
	if _ = e.srv.Audit().Flush(t.Context()); !strings.Contains(e.auditLog.String(), "upstream_credential_use") {
		t.Errorf("no audit event:\n%s", e.auditLog.String())
	}
	if strings.Contains(bodies+e.auditLog.String(), value) {
		t.Error("an answer or the audit log holds the secret")
	}
}
