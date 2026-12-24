package api_test

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
)

// clientConfig is the body of GET /repositories/{name}/client-config.
type clientConfig struct {
	Repository       string `json:"repository"`
	Format           string `json:"format"`
	Type             string `json:"type"`
	URL              string `json:"url"`
	AnonymousRead    *bool  `json:"anonymous_read"`
	Publishes        bool   `json:"publishes"`
	PublishTo        string `json:"publish_to"`
	TokenEnv         string `json:"token_env"`
	TokenPlaceholder string `json:"token_placeholder"`
	Snippets         []struct {
		ID, Title, Where, Text, Note string
	} `json:"snippets"`
}

// TestClientConfig checks GET /api/v1/repositories/{name}/client-config:
// the configuration the CLI setup page shows, built from server.base_url,
// for a proxy, a hosted repository and a writable group; that it holds no
// token; and who may read it.
func TestClientConfig(t *testing.T) {
	e := newEnv(t, true)
	h := config.DefaultHosted()
	for _, repo := range []config.Repository{
		{Name: "npm-int", Format: config.FormatNPM, Type: config.TypeHosted, Hosted: &h},
		{Name: "npm-pub", Format: config.FormatNPM, Type: config.TypeGroup, Group: &config.Group{Members: []string{"npm-int", "npm"}, WritableMember: "npm-int"}},
	} {
		if _, err := e.srv.Admin().Create(t.Context(), "alice", repo); err != nil {
			t.Fatalf("create %s: %v", repo.Name, err)
		}
	}
	host := strings.TrimPrefix(e.url, "http://")
	get := func(name string) clientConfig {
		t.Helper()
		r := e.do(t, http.MethodGet, "/api/v1/repositories/"+name+"/client-config", admin(), nil)
		expect(t, name, r, http.StatusOK, "")
		var cc clientConfig
		if err := decode(t, r, &cc); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if cc.Repository != name || cc.Format != config.FormatNPM || cc.URL != e.url+"/repository/"+name+"/" ||
			cc.AnonymousRead == nil || *cc.AnonymousRead || cc.TokenEnv != "STOWHOUSE_TOKEN" || cc.TokenPlaceholder != "<YOUR_TOKEN>" {
			t.Errorf("%s: %+v", name, cc)
		}
		if len(cc.Snippets) == 0 || cc.Snippets[0].ID != "npmrc" || cc.Snippets[0].Where != ".npmrc" || cc.Snippets[0].Title == "" || cc.Snippets[0].Note == "" ||
			cc.Snippets[0].Text != "registry="+e.url+"/repository/"+name+"/\n//"+host+"/repository/"+name+"/:_authToken=${STOWHOUSE_TOKEN}\n" {
			t.Errorf("%s: snippets %+v", name, cc.Snippets)
		}
		// No token is in the answer: not the caller's, not any other.
		for _, secret := range []string{tokenAdmin, tokenRead, tokenViewer, "stw_"} {
			if strings.Contains(body(r), secret) {
				t.Errorf("%s: the answer has %q", name, secret)
			}
		}
		return cc
	}
	if cc := get("npm"); cc.Type != config.TypeProxy || cc.Publishes || cc.PublishTo != "" || len(cc.Snippets) != 1 {
		t.Errorf("proxy: %+v", cc)
	}
	if cc := get("npm-int"); cc.Type != config.TypeHosted || !cc.Publishes || cc.PublishTo != "" || len(cc.Snippets) != 2 ||
		cc.Snippets[1].ID != "npm-publish" || cc.Snippets[1].Where != "shell" || cc.Snippets[1].Text != "npm publish --registry "+e.url+"/repository/npm-int/\n" {
		t.Errorf("hosted: %+v", cc)
	}
	if cc := get("npm-pub"); cc.Type != config.TypeGroup || !cc.Publishes || cc.PublishTo != "npm-int" || len(cc.Snippets) != 2 {
		t.Errorf("writable group: %+v", cc)
	}

	path := "/api/v1/repositories/npm/client-config"
	expect(t, "unknown repository", e.do(t, http.MethodGet, "/api/v1/repositories/nope/client-config", admin(), nil), http.StatusNotFound, "")
	expect(t, "viewer token", e.do(t, http.MethodGet, path, map[string]string{"Authorization": "Bearer " + tokenViewer}, nil), http.StatusOK, "")
	viewer, _ := e.signIn(t, "victor", "viewers")
	expect(t, "viewer session", e.do(t, http.MethodGet, path, nil, nil, viewer), http.StatusOK, "")
	expect(t, "anonymous", e.do(t, http.MethodGet, path, nil, nil), http.StatusUnauthorized, "")
	expect(t, "repository token", e.do(t, http.MethodGet, path, map[string]string{"Authorization": "Bearer " + tokenRead}, nil), http.StatusForbidden, "")
	expect(t, "write", e.do(t, http.MethodPost, path, admin(), map[string]any{}), http.StatusNotFound, "")
}

// TestEffectiveAnonymousRead: the API stores a repository's own
// anonymous_read and answers with the effective setting, a group's
// following its members, for the repository and its client configuration.
func TestEffectiveAnonymousRead(t *testing.T) {
	e := newEnv(t, true)
	hosted := func(name string, own any) map[string]any {
		return map[string]any{"name": name, "format": "npm", "type": "hosted", "anonymous_read": own}
	}
	group := func(name string, members ...string) map[string]any {
		return map[string]any{"name": name, "format": "npm", "type": "group", "anonymous_read": true, "group": map[string]any{"members": members}}
	}
	want := map[string]bool{"npm": false, "npm-open": true, "npm-shut": false, "npm-all": true, "npm-mixed": false}
	for _, spec := range []map[string]any{hosted("npm-open", true), hosted("npm-shut", nil), group("npm-all", "npm-open"), group("npm-mixed", "npm-open", "npm-shut")} {
		r := e.do(t, http.MethodPost, "/api/v1/repositories", admin(), spec)
		name := spec["name"].(string) //nolint:errcheck,forcetypeassert // Set above.
		expect(t, "create "+name, r, http.StatusCreated, fmt.Sprintf(`"anonymous_read":%t,"config"`, want[name]))
	}
	expect(t, "not a boolean", e.do(t, http.MethodPost, "/api/v1/repositories", admin(), hosted("npm-bad", "sometimes")), http.StatusBadRequest, "")

	type repository struct {
		Name          string `json:"name"`
		AnonymousRead *bool  `json:"anonymous_read"`
	}
	var list struct {
		Repositories []repository `json:"repositories"`
	}
	if err := decode(t, e.do(t, http.MethodGet, "/api/v1/repositories", admin(), nil), &list); err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, r := range list.Repositories {
		open, ok := want[r.Name]
		if !ok {
			continue
		}
		seen++
		if r.AnonymousRead == nil || *r.AnonymousRead != open {
			t.Errorf("listed %s: %v, want %t", r.Name, r.AnonymousRead, open)
		}
	}
	if seen != len(want) {
		t.Errorf("listed %d of %d repositories", seen, len(want))
	}
	for name, open := range want {
		var one repository
		if err := decode(t, e.do(t, http.MethodGet, "/api/v1/repositories/"+name, admin(), nil), &one); err != nil || one.AnonymousRead == nil || *one.AnonymousRead != open {
			t.Errorf("get %s: %v, %v, want %t", name, one.AnonymousRead, err, open)
		}
		var cc clientConfig
		if err := decode(t, e.do(t, http.MethodGet, "/api/v1/repositories/"+name+"/client-config", admin(), nil), &cc); err != nil || cc.AnonymousRead == nil || *cc.AnonymousRead != open {
			t.Errorf("client-config of %s: %v, %v, want %t", name, cc.AnonymousRead, err, open)
		}
	}
}
