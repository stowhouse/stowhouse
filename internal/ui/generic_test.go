package ui_test

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

// TestGenericRemoteForm creates a generic remote through the form, pins a
// file in JSON mode, and edits the form again: the pin is kept, and the
// repository page says that no policy rules apply.
func TestGenericRemoteForm(t *testing.T) {
	e := newEnv(t, true)
	admin, csrf := e.signIn(t, "alice", "admins")
	expect(t, "new generic form", e.get(t, "/ui/remotes/new?format=generic", admin), http.StatusOK,
		`<option value="generic" selected>generic</option>`, "5 GiB for generic")

	// A rule would not apply, so it is refused next to its field.
	expect(t, "with a rule", e.post(t, "/ui/remotes/new", url.Values{"csrf": {csrf}, "format": {"generic"}, "name": {"raw"},
		"url": {publicUpstream}, "policy": {"cooldown"}}, admin), http.StatusBadRequest, `id="policy-error">a generic proxy cannot have policy rules`)

	r := e.post(t, "/ui/remotes/new", url.Values{"csrf": {csrf}, "format": {"generic"}, "name": {"raw"}, "url": {publicUpstream}}, admin)
	if r.code != http.StatusSeeOther {
		t.Fatalf("create = %d\n%s", r.code, r.body)
	}
	sum := strings.Repeat("ab", 32)
	r = e.post(t, "/ui/repositories/raw/edit/json", url.Values{"csrf": {csrf}, "version": {"1"}, "spec": {
		`{"name": "raw", "format": "generic", "type": "proxy", "upstream": {"url": "` + publicUpstream + `"},
		  "generic": {"immutable": ["v*/**"], "checksums": {"v1/a.tgz": "` + sum + `"}}}`}}, admin)
	if r.code != http.StatusSeeOther {
		t.Fatalf("JSON edit = %d\n%s", r.code, r.body)
	}
	got, err := e.srv.Admin().Get(t.Context(), "raw")
	if err != nil {
		t.Fatal(err)
	}
	r = e.post(t, "/ui/repositories/raw/edit", url.Values{"csrf": {csrf}, "version": {strconv.FormatInt(got.Version, 10)},
		"url": {publicUpstream}, "timeout": {"10m"}}, admin)
	if r.code != http.StatusSeeOther {
		t.Fatalf("edit = %d\n%s", r.code, r.body)
	}
	if got, err = e.srv.Admin().Get(t.Context(), "raw"); err != nil || got.Config.Generic == nil || got.Config.Generic.Checksums["v1/a.tgz"] != sum {
		t.Fatalf("edited = %+v, %v", got.Config.Generic, err)
	}
	expect(t, "repository page", e.get(t, "/ui/repositories/raw", admin), http.StatusOK,
		"rules do not apply to a generic proxy", "Immutable paths", "<code>v*/**</code>", "Pinned files")
}
