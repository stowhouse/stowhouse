package api_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/session"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// TestSigningKeys lists signing_keys (ADR 0111) for admins only, creates
// a hosted apt repository that names one, which signs with it at once, and
// checks that no answer holds a key or the name of its variable.
func TestSigningKeys(t *testing.T) {
	const path, env = "/api/v1/signing-keys", "STOWHOUSE_TEST_API_SIGNING_KEY"
	e := newEnv(t, true)
	if r := e.do(t, http.MethodGet, path, admin(), nil); r.StatusCode != http.StatusOK || strings.TrimSpace(string(r.Body)) != `{"keys":[]}` {
		t.Errorf("none configured: %d %s", r.StatusCode, r.Body)
	}
	key := testutil.NewPGPKey(t)
	t.Setenv(env, string(key.SecretKey(t)))
	e = newEnvWith(t, true, "signing_keys: [{name: packages, key_envs: ["+env+"], repositories: [debs]}, {name: gone, key_envs: ["+env+"_GONE], repositories: ['*']}]\n")
	r := e.do(t, http.MethodGet, path, admin(), nil)
	expect(t, "admin", r, http.StatusOK, "")
	var list struct {
		Keys []struct {
			Name, Problem              string
			Repositories, Fingerprints []string
		} `json:"keys"`
	}
	if err := decode(t, r, &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Keys) != 2 || list.Keys[0].Name != "packages" || len(list.Keys[0].Fingerprints) != 1 || list.Keys[0].Problem != "" ||
		strings.Join(list.Keys[0].Repositories, " ") != "debs" || list.Keys[1].Problem == "" || list.Keys[1].Fingerprints == nil {
		t.Errorf("list = %s", r.Body)
	}
	viewer, _ := e.signIn(t, "victor", "viewers")
	expect(t, "viewer", e.do(t, http.MethodGet, path, nil, nil, viewer), http.StatusForbidden, "")
	expect(t, "anonymous", e.do(t, http.MethodGet, path, nil, nil), http.StatusUnauthorized, "")

	sc, csrf := e.signIn(t, "ada", "admins")
	hdr := map[string]string{"Origin": e.url, session.CSRFHeader: csrf}
	apt := func(name string, sign map[string]any) map[string]any {
		sign["distributions"] = []string{"stable"}
		return map[string]any{"name": name, "format": "apt", "type": "hosted", "apt": sign}
	}
	const repos = "/api/v1/repositories"
	expect(t, "not for it", e.do(t, http.MethodPost, repos, hdr, apt("other", map[string]any{"signing_key": "packages"}), sc), http.StatusBadRequest, "apt.signing_key")
	expect(t, "a variable", e.do(t, http.MethodPost, repos, hdr, apt("debs", map[string]any{"signing_key_env": env}), sc), http.StatusBadRequest, "apt.signing_key_env")
	expect(t, "variables", e.do(t, http.MethodPost, repos, hdr, apt("debs", map[string]any{"signing_key_envs": []string{env}}), sc), http.StatusBadRequest, "apt.signing_key_envs")
	r = e.do(t, http.MethodPost, repos, hdr, apt("debs", map[string]any{"signing_key": "packages"}), sc)
	if r.StatusCode != http.StatusCreated || !strings.Contains(string(r.Body), `"signing_key":"packages"`) {
		t.Fatalf("create = %d %s", r.StatusCode, r.Body)
	}
	bodies := string(r.Body)
	r = e.do(t, http.MethodGet, "/repository/debs/dists/stable/InRelease", admin(), nil)
	if r.StatusCode != http.StatusOK || !strings.Contains(string(r.Body), "BEGIN PGP SIGNATURE") {
		t.Errorf("InRelease = %d %s", r.StatusCode, r.Body)
	}
	for _, p := range []string{path, "/api/v1/settings", "/api/v1/repositories", "/api/v1/repositories/debs", "/api/v1/audit"} {
		bodies += string(e.do(t, http.MethodGet, p, admin(), nil).Body)
	}
	if !strings.Contains(bodies, `"signing_keys"`) {
		t.Error("the settings do not count signing_keys")
	}
	bodies = strings.ReplaceAll(bodies, env+`_GONE\" holds no signing key`, "") // The problem names what is missing, to admins.
	if strings.Contains(bodies, "PRIVATE KEY") || strings.Contains(bodies, env) {
		t.Errorf("an answer holds the key or names its variable:\n%s", bodies)
	}
}
