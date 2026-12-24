package ui_test

import (
	"html"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
)

func TestExportDownload(t *testing.T) {
	e := newEnv(t, true)
	admin, csrf := e.signIn(t, "alice", "admins")
	viewer, _ := e.signIn(t, "victor", "viewers")
	e.createRemote(t, admin, csrf)

	expect(t, "export page", e.get(t, "/ui/export", admin), http.StatusOK, `href="/ui/export.yaml"`)
	r := e.get(t, "/ui/export.yaml", admin)
	expect(t, "download", r, http.StatusOK, "repositories:", "name: npm2")
	for k, want := range map[string]string{
		"Content-Type":        "application/yaml; charset=utf-8",
		"Content-Disposition": `attachment; filename="repositories.yaml"`,
	} {
		if got := r.header.Get(k); got != want {
			t.Errorf("download %s = %q, want %q", k, got, want)
		}
	}
	page := html.UnescapeString(e.get(t, "/ui/export", admin).body)
	if !strings.Contains(page, r.body) {
		t.Errorf("the download differs from the export page:\n%s", r.body)
	}
	r = e.get(t, "/ui/export.yaml", viewer)
	expect(t, "viewer download", r, http.StatusForbidden, "Forbidden")
	if strings.Contains(r.body, "npm2") || r.header.Get("Content-Disposition") != "" {
		t.Errorf("a viewer got the export: %v\n%s", r.header, r.body)
	}
}

// textarea returns the unescaped content of the spec textarea in body.
func textarea(t *testing.T, body string) string {
	t.Helper()
	_, rest, ok := strings.Cut(body, `name="spec"`)
	if ok {
		_, rest, ok = strings.Cut(rest, ">")
	}
	if ok {
		rest, _, ok = strings.Cut(rest, "</textarea>")
	}
	if !ok {
		t.Fatalf("no spec textarea in\n%s", body)
	}
	return html.UnescapeString(rest)
}

// TestJSONRoundTrip creates and edits a remote through the JSON editor,
// setting fields the form does not show, and checks the stale and
// identity-changing edits are refused with the text kept.
func TestJSONRoundTrip(t *testing.T) {
	e := newEnv(t, true)
	admin, csrf := e.signIn(t, "alice", "admins")

	r := e.get(t, "/ui/remotes/new/json?format=go", admin)
	expect(t, "new JSON page", r, http.StatusOK, `href="/ui/remotes/new?format=go"`, `aria-current="page">JSON`)
	if start := textarea(t, r.body); !strings.Contains(start, `"format": "go"`) || !strings.Contains(start, `"url": "`+config.DefaultGoProxyURL+`"`) {
		t.Errorf("new JSON page starts with\n%s", start)
	}
	expect(t, "form links to JSON", e.get(t, "/ui/remotes/new?format=cargo", admin), http.StatusOK, `href="/ui/remotes/new/json?format=cargo"`)

	spec := `{"name": "npmj", "format": "npm", "type": "proxy", "policy": ["cooldown"], "dry_run": true,
  "upstream": {"url": "` + publicUpstream + `", "timeout": "20s", "artifact_hosts": ["93.184.215.15"], "max_artifact_bytes": 1048576}}`
	r = e.post(t, "/ui/remotes/new/json", url.Values{"csrf": {csrf}, "spec": {spec}}, admin)
	if r.code != http.StatusSeeOther || r.header.Get("Location") != "/ui/repositories/npmj?done=created" {
		t.Fatalf("JSON create = %d to %q\n%s", r.code, r.header.Get("Location"), r.body)
	}
	got, err := e.srv.Admin().Get(t.Context(), "npmj")
	if err != nil {
		t.Fatal(err)
	}
	u := got.Config.Upstream
	if u.Timeout.Std() != 20*time.Second || len(u.ArtifactHosts) != 1 || u.ArtifactHosts[0] != "93.184.215.15" ||
		u.MaxArtifactBytes != 1<<20 || got.Config.DryRun == nil || !*got.Config.DryRun || u.MetadataTTL.Std() != 5*time.Minute {
		t.Fatalf("after JSON create: %+v", got.Config)
	}

	r = e.get(t, "/ui/repositories/npmj/edit/json", admin)
	expect(t, "edit JSON page", r, http.StatusOK, `name="version" value="`+strconv.FormatInt(got.Version, 10)+`"`, `href="/ui/repositories/npmj/edit"`)
	current := textarea(t, r.body)
	parsed, err := config.ParseRepositoryJSON([]byte(current))
	if err != nil || parsed.Name != "npmj" || parsed.Upstream.ArtifactHosts[0] != "93.184.215.15" {
		t.Fatalf("edit JSON page holds %v\n%s", err, current)
	}
	expect(t, "form links to JSON", e.get(t, "/ui/repositories/npmj/edit", admin), http.StatusOK, `href="/ui/repositories/npmj/edit/json"`)

	v1 := strconv.FormatInt(got.Version, 10)
	edited := strings.Replace(current, `"timeout": "20s"`, `"timeout": "45s"`, 1)
	if edited == current {
		t.Fatalf("no timeout to edit in\n%s", current)
	}
	r = e.post(t, "/ui/repositories/npmj/edit/json", url.Values{"csrf": {csrf}, "version": {v1}, "spec": {edited}}, admin)
	if r.code != http.StatusSeeOther || r.header.Get("Location") != "/ui/repositories/npmj?done=updated" {
		t.Fatalf("JSON edit = %d to %q\n%s", r.code, r.header.Get("Location"), r.body)
	}
	after, err := e.srv.Admin().Get(t.Context(), "npmj")
	if err != nil || after.Config.Upstream.Timeout.Std() != 45*time.Second || after.Version == got.Version {
		t.Fatalf("after JSON edit: %+v %v", after, err)
	}

	// Stale: the page was rendered from v1, which is gone.
	stale := strings.Replace(edited, `"45s"`, `"10s"`, 1)
	r = e.post(t, "/ui/repositories/npmj/edit/json", url.Values{"csrf": {csrf}, "version": {v1}, "spec": {stale}}, admin)
	expect(t, "stale JSON edit", r, http.StatusPreconditionFailed, "Someone changed this repository", `href="/ui/repositories/npmj/edit/json"`)
	if textarea(t, r.body) != stale {
		t.Errorf("stale edit lost the text:\n%s", r.body)
	}
	expect(t, "JSON edit without a version", e.post(t, "/ui/repositories/npmj/edit/json", url.Values{"csrf": {csrf}, "spec": {stale}}, admin),
		http.StatusPreconditionRequired, "Someone changed this repository")

	v2 := strconv.FormatInt(after.Version, 10)
	for _, tc := range []struct{ what, from, to, want string }{
		{"rename", `"name": "npmj"`, `"name": "other"`, `name: cannot change from &#34;npmj&#34;`},
		{"format change", `"format": "npm"`, `"format": "pypi"`, `format: cannot change from &#34;npm&#34;`},
	} {
		text := strings.Replace(edited, tc.from, tc.to, 1)
		r = e.post(t, "/ui/repositories/npmj/edit/json", url.Values{"csrf": {csrf}, "version": {v2}, "spec": {text}}, admin)
		expect(t, tc.what, r, http.StatusBadRequest, tc.want, `aria-invalid="true"`)
		if textarea(t, r.body) != text {
			t.Errorf("%s lost the text:\n%s", tc.what, r.body)
		}
	}
	if final, _ := e.srv.Admin().Get(t.Context(), "npmj"); final.Version != after.Version {
		t.Fatalf("a refused JSON edit was saved: %+v", final)
	}
}

// TestJSONErrors checks text that does not parse, or names a field the
// schema does not have, or fails validation, is refused with the text kept.
func TestJSONErrors(t *testing.T) {
	e := newEnv(t, true)
	admin, csrf := e.signIn(t, "alice", "admins")
	for _, tc := range []struct {
		what, text string
		want       []string
	}{
		{"not JSON", `{"name": "x", <b>`, []string{"not a JSON object"}},
		{"unknown field", `{"name": "x", "format": "npm", "type": "proxy", "bogus": 1, "upstream": {"url": "` + publicUpstream + `"}}`, []string{"bogus"}},
		{"unknown upstream field", `{"name": "x", "format": "npm", "type": "proxy", "upstream": {"url": "` + publicUpstream + `", "tiemout": "5s"}}`, []string{"tiemout"}},
		{"invalid values", `{"name": "x", "format": "npm", "type": "proxy", "policy": ["nope"], "upstream": {"url": "http://127.0.0.1:8080/"}}`, []string{"policy[0]: "}},
		{"internal upstream", `{"name": "x", "format": "npm", "type": "proxy", "upstream": {"url": "http://127.0.0.1:8080/"}}`, []string{"upstream.url: ", "allow_private_upstreams"}},
	} {
		r := e.post(t, "/ui/remotes/new/json", url.Values{"csrf": {csrf}, "spec": {tc.text}}, admin)
		expect(t, tc.what, r, http.StatusBadRequest, append(tc.want, "Not saved.", `id="spec-error"`)...)
		if got := textarea(t, r.body); got != tc.text {
			t.Errorf("%s: text not kept: %q", tc.what, got)
		}
	}
	if list, _ := e.srv.Admin().List(t.Context()); len(list) != 1 {
		t.Fatalf("a refused JSON create created a repository: %+v", list)
	}
}

// TestJSONViewerAndCSRF checks a viewer gets 403 on every JSON page and
// post, and a post without the CSRF token is refused before it runs.
func TestJSONViewerAndCSRF(t *testing.T) {
	e := newEnv(t, true)
	admin, csrf := e.signIn(t, "alice", "admins")
	viewer, viewerCSRF := e.signIn(t, "victor", "viewers")
	v := strconv.FormatInt(e.createRemote(t, admin, csrf), 10)
	spec := `{"name": "npm3", "format": "npm", "type": "proxy", "upstream": {"url": "` + publicUpstream + `"}}`
	editSpec := strings.Replace(spec, "npm3", "npm2", 1)

	for _, p := range []string{"/ui/remotes/new/json", "/ui/repositories/npm2/edit/json"} {
		expect(t, "viewer GET "+p, e.get(t, p, viewer), http.StatusForbidden, "Forbidden", "viewer")
	}
	expect(t, "viewer JSON create", e.post(t, "/ui/remotes/new/json", url.Values{"csrf": {viewerCSRF}, "spec": {spec}}, viewer),
		http.StatusForbidden, "Forbidden")
	expect(t, "viewer JSON edit", e.post(t, "/ui/repositories/npm2/edit/json", url.Values{"csrf": {viewerCSRF}, "version": {v}, "spec": {editSpec}}, viewer),
		http.StatusForbidden, "Forbidden")

	expect(t, "JSON create without CSRF", e.post(t, "/ui/remotes/new/json", url.Values{"spec": {spec}}, admin),
		http.StatusForbidden, "Request refused")
	expect(t, "JSON edit without CSRF", e.post(t, "/ui/repositories/npm2/edit/json", url.Values{"version": {v}, "spec": {editSpec}}, admin),
		http.StatusForbidden, "Request refused")

	list, err := e.srv.Admin().List(t.Context())
	if err != nil || len(list) != 2 || strconv.FormatInt(list[1].Version, 10) != v {
		t.Fatalf("a refused JSON post changed something: %+v %v", list, err)
	}
}
