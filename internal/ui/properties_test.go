package ui_test

import (
	"maps"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// TestPropertiesPanel shows, sets and removes properties of a version and of
// a generic file, for who may publish there.
func TestPropertiesPanel(t *testing.T) {
	e, faults := hpEnv(t)
	admin, csrf := e.signIn(t, "alice", "admins")
	viewer, viewerCSRF := e.signIn(t, "victor", "viewers")
	const widget, file = "/ui/hosted/npm-int/packages/@acme%2Fwidget", "/ui/hosted/files/packages/dist%2Fa.txt"
	props := func(repo, name, version string) meta.Properties {
		t.Helper()
		if version == "" {
			f, err := e.store.GetHostedFile(t.Context(), repo, name)
			if err != nil {
				t.Fatal(err)
			}
			return f.Properties
		}
		v, err := e.store.GetHostedVersion(t.Context(), repo, name, version)
		if err != nil {
			t.Fatal(err)
		}
		return v.Properties
	}
	form := func(kv ...string) url.Values {
		v := url.Values{"csrf": {csrf}}
		for i := 0; i+1 < len(kv); i += 2 {
			v.Set(kv[i], kv[i+1])
		}
		return v
	}

	for _, u := range []struct{ page, repo, name, version string }{{widget, "npm-int", "@acme/widget", "1.0.0"}, {file, "files", "dist/a.txt", ""}} {
		hpAbsent(t, "viewer, none", e.get(t, u.page, viewer), `>Properties</h3>`)
		expect(t, "admin, none", e.get(t, u.page, admin), http.StatusOK, `id="properties-`+u.version+`">Properties</h3>`, `action="`+u.page+`/properties"`,
			`name="version" value="`+u.version+`"`, "Set property")
		hpRedirect(t, "set", e.post(t, u.page+"/properties", form("version", u.version, "key", " build ", "value", ` <b>"7"</b> `), admin),
			u.page+"?done=properties-changed#properties-"+u.version)
		hpRedirect(t, "set another", e.post(t, u.page+"/properties", form("version", u.version, "key", "empty"), admin),
			u.page+"?done=properties-changed#properties-"+u.version)
		if got := props(u.repo, u.name, u.version); !maps.Equal(got, meta.Properties{"build": `<b>"7"</b>`, "empty": ""}) {
			t.Errorf("%s has %v", u.name, got)
		}
		search := `href="/ui/search/assets?property=build%3D%3Cb%3E%227%22%3C%2Fb%3E"`
		r := e.get(t, u.page+"?done=properties-changed", admin)
		expect(t, "admin", r, http.StatusOK, "Properties changed.", `<th scope="row">build</th>`, `&lt;b&gt;&#34;7&#34;&lt;/b&gt;`, search,
			`name="remove" value="build"`, `>empty</span>`)
		hpAbsent(t, "admin", r, "<b>")
		r = e.get(t, u.page, viewer)
		expect(t, "viewer", r, http.StatusOK, `&lt;b&gt;&#34;7&#34;&lt;/b&gt;`, search)
		hpAbsent(t, "viewer", r, `name="remove"`, "Set property")
		expect(t, "the search", e.get(t, "/ui/search/assets?property=build%3D%3Cb%3E%227%22%3C%2Fb%3E", viewer), http.StatusOK,
			u.repo, `value="build=&lt;b&gt;&#34;7&#34;&lt;/b&gt;"`)

		expect(t, "a viewer sets", e.post(t, u.page+"/properties", url.Values{"csrf": {viewerCSRF}, "version": {u.version}, "key": {"a"}}, viewer), http.StatusForbidden)
		expect(t, "without the CSRF token", e.post(t, u.page+"/properties", url.Values{"version": {u.version}, "key": {"a"}}, admin), http.StatusForbidden)
		expect(t, "a bad key", e.post(t, u.page+"/properties", form("version", u.version, "key", "a b", "value", "s3cret"), admin), http.StatusBadRequest,
			"The properties were not changed: property key &#34;a b&#34;", `href="`+u.page+`"`)
		expect(t, "a control character", e.post(t, u.page+"/properties", form("version", u.version, "key", "a", "value", "x\ny"), admin), http.StatusBadRequest, "The properties were not changed: property a: the value has the character")
		hpRedirect(t, "remove", e.post(t, u.page+"/properties", form("version", u.version, "remove", "build"), admin),
			u.page+"?done=properties-changed#properties-"+u.version)
		if got := props(u.repo, u.name, u.version); !maps.Equal(got, meta.Properties{"empty": ""}) {
			t.Errorf("%s has %v after the removal and the refusals", u.name, got)
		}
	}
	expect(t, "missing version", e.post(t, widget+"/properties", form("version", "9.9.9", "key", "a"), admin), http.StatusNotFound, "@acme/widget 9.9.9 is not in npm-int.")
	expect(t, "a file's, in a repository of versions", e.post(t, widget+"/properties", form("key", "a"), admin), http.StatusBadRequest, "belong to a version")
	expect(t, "signed out", e.post(t, widget+"/properties", form("version", "1.0.0", "key", "a"), nil), http.StatusUnauthorized)
	faults.set(true, "ChangeHostedProperties")
	expectInternal(t, "ChangeHostedProperties", e.post(t, widget+"/properties", form("version", "1.0.0", "key", "a"), admin))
	if n := strings.Count(e.audit.String(), `"`+meta.ActionHostedProperties+`"`); n != 6 {
		t.Errorf("%d audit events, want one for each of 6 changes", n)
	}

	// A replica or another read-only repository shows them and takes none.
	createHosted(t, e, "frozen", config.FormatGeneric, func(r *config.Repository) { r.Hosted.Deployment = config.DeployReadOnly })
	p := meta.HostedPublish{Repo: "frozen", Name: "f", Files: []meta.HostedFile{hpFile("f", "f")}, Actor: "ci", Time: time.Now()}
	p.Files[0].Properties = meta.Properties{"build": "9"}
	testutil.PinFiles(t, e.store, p.Files)
	if _, err := e.store.PutHosted(t.Context(), p); err != nil {
		t.Fatal(err)
	}
	r := e.get(t, "/ui/hosted/frozen/packages/f", admin)
	expect(t, "read-only", r, http.StatusOK, `<th scope="row">build</th>`)
	hpAbsent(t, "read-only", r, "Set property", `name="remove"`)
	expect(t, "set in a read-only one", e.post(t, "/ui/hosted/frozen/packages/f/properties", form("key", "a"), admin), http.StatusConflict, "frozen is read-only")
}

// TestAssetsPageProperties: the form keeps every property asked for, and the
// links to other pages do.
func TestAssetsPageProperties(t *testing.T) {
	e, _ := hpEnv(t)
	viewer, _ := e.signIn(t, "victor", "viewers")
	expect(t, "form", e.get(t, "/ui/search/assets?property=&property=+", viewer), http.StatusOK, `<input id="property-0" name="property" value=""`)
	r := e.get(t, "/ui/search/assets?property=a%3D1&property=b%3D%3C2%3E", viewer)
	expect(t, "two", r, http.StatusOK, `id="property-0" name="property" value="a=1"`, `id="property-1" name="property" value="b=&lt;2&gt;"`, "No file matches")
	expect(t, "bad", e.get(t, "/ui/search/assets?property=a", viewer), http.StatusBadRequest)
}
