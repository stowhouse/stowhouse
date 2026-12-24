package ui_test

import (
	"net/http"
	"net/url"
	"strconv"
	"testing"
)

// TestOCIRemoteForm creates and edits an oci remote through the form: oci
// is a format choice, its token realm hosts are a field (Docker Hub's
// bearer realm is on another host), kept through an edit and refused next
// to the field when invalid.
func TestOCIRemoteForm(t *testing.T) {
	e := newEnv(t, true)
	admin, csrf := e.signIn(t, "alice", "admins")
	expect(t, "new oci form", e.get(t, "/ui/remotes/new?format=oci", admin), http.StatusOK,
		`<option value="oci" selected>oci</option>`, `href="/ui/remotes/new?format=oci"`, `id="token_realm_hosts"`)
	expect(t, "new oci JSON", e.get(t, "/ui/remotes/new/json?format=oci", admin), http.StatusOK, `&#34;format&#34;: &#34;oci&#34;`)

	expect(t, "bad realm host", e.post(t, "/ui/remotes/new", url.Values{"csrf": {csrf}, "format": {"oci"}, "name": {"hub"},
		"url": {publicUpstream}, "token_realm_hosts": {"Auth Host"}}, admin),
		http.StatusBadRequest, `id="token_realm_hosts-error"`, "<details open>", "Auth Host")

	r := e.post(t, "/ui/remotes/new", url.Values{"csrf": {csrf}, "format": {"oci"}, "name": {"hub"},
		"url": {publicUpstream}, "token_realm_hosts": {"93.184.215.16\n93.184.215.17"}}, admin)
	if r.code != http.StatusSeeOther || r.header.Get("Location") != "/ui/repositories/hub?done=created" {
		t.Fatalf("create = %d to %q\n%s", r.code, r.header.Get("Location"), r.body)
	}
	got, err := e.srv.Admin().Get(t.Context(), "hub")
	if err != nil || got.Config.Format != "oci" || len(got.Config.Upstream.TokenRealmHosts) != 2 {
		t.Fatalf("created = %+v, %v", got.Config, err)
	}
	expect(t, "repository page", e.get(t, "/ui/repositories/hub", admin), http.StatusOK, "/v2/hub/")
	expect(t, "edit form", e.get(t, "/ui/repositories/hub/edit", admin), http.StatusOK, "93.184.215.16\n93.184.215.17</textarea>")

	r = e.post(t, "/ui/repositories/hub/edit", url.Values{"csrf": {csrf}, "version": {strconv.FormatInt(got.Version, 10)},
		"url": {publicUpstream}, "timeout": {"10m"}, "token_realm_hosts": {"93.184.215.16"}}, admin)
	if r.code != http.StatusSeeOther {
		t.Fatalf("edit = %d\n%s", r.code, r.body)
	}
	if got, err = e.srv.Admin().Get(t.Context(), "hub"); err != nil || len(got.Config.Upstream.TokenRealmHosts) != 1 || got.Config.Upstream.Timeout.Std().Minutes() != 10 {
		t.Fatalf("edited = %+v, %v", got.Config.Upstream, err)
	}
}
