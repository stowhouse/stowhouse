package ui_test

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

const createButton = `<a class="button create" href="/ui/new">Create repository</a>`

// TestCreateButtonAndChooser checks the top bar's "Create repository"
// button is shown to admins only and leads to the chooser of the three
// repository types.
func TestCreateButtonAndChooser(t *testing.T) {
	e := newEnv(t, true)
	admin, _ := e.signIn(t, "alice", "admins")
	viewer, _ := e.signIn(t, "victor", "viewers")

	for _, p := range []string{"/ui/", "/ui/repositories", "/ui/audit"} {
		expect(t, "admin "+p, e.get(t, p, admin), http.StatusOK, createButton)
		if r := e.get(t, p, viewer); r.code != http.StatusOK || strings.Contains(r.body, "Create repository") {
			t.Errorf("viewer %s = %d, shows the create button", p, r.code)
		}
	}
	expect(t, "chooser", e.get(t, "/ui/new", admin), http.StatusOK, "<h1>Create repository</h1>",
		`href="/ui/remotes/new">Create a remote</a>`, `href="/ui/new/hosted">Create a hosted repository</a>`,
		`href="/ui/new/group">Create a group</a>`, `<a href="/ui/repositories" aria-current="page">`)
	for _, p := range []string{"/ui/new", "/ui/new/hosted", "/ui/new/group"} {
		expect(t, "viewer GET "+p, e.get(t, p, viewer), http.StatusForbidden, "Forbidden", "viewer")
		if r := e.get(t, p, nil); r.code != http.StatusSeeOther {
			t.Errorf("anonymous GET %s = %d, want a redirect to sign-in", p, r.code)
		}
	}
}

// TestCreateHostedForm creates a hosted repository through the form and
// checks its refusals: field errors next to their fields, with the form
// as submitted.
func TestCreateHostedForm(t *testing.T) {
	e := newEnv(t, true)
	admin, csrf := e.signIn(t, "alice", "admins")

	expect(t, "hosted form", e.get(t, "/ui/new/hosted?format=pypi", admin), http.StatusOK, "<h1>New hosted repository</h1>",
		`<option value="pypi" selected>`, `<option value="generic">`, `<option value="helm">`, `<option value="nuget">`, `<option value="conda">`, `<option value="rubygems">`, `<option value="terraform">`, `<option value="composer">`, `<option value="conan">`, `<option value="pub">`, `<option value="swift">`, `value="disable_redeploy" checked`, `id="rule-cooldown"`,
		`href="/ui/remotes/new/json?format=pypi&amp;type=hosted"`)
	// This server has no signing_keys, which an apt or rpm one needs.
	expect(t, "hosted form without signing keys", e.get(t, "/ui/new/hosted", admin), http.StatusOK, `<option value="apt">`, `<option value="rpm">`,
		"an operator adds it to <code>signing_keys</code>")
	expect(t, "hosted apt JSON start", e.get(t, "/ui/remotes/new/json?type=hosted&format=apt", admin), http.StatusOK,
		"<h1>New hosted repository</h1>", "&#34;signing_key&#34;: &#34;KEY&#34;", "&#34;stable&#34;")
	expect(t, "group rpm JSON start", e.get(t, "/ui/remotes/new/json?type=group&format=rpm", admin), http.StatusOK,
		"<h1>New group</h1>", "&#34;signing_key&#34;: &#34;KEY&#34;")
	expect(t, "hosted JSON start", e.get(t, "/ui/remotes/new/json?type=hosted&format=pypi", admin), http.StatusOK,
		"&#34;hosted&#34;", "&#34;disable_redeploy&#34;", `href="/ui/new/hosted?format=pypi"`)

	r := e.post(t, "/ui/new/hosted", url.Values{"csrf": {csrf}, "format": {"npm"}, "name": {"npm-int"},
		"deployment": {"allow_redeploy"}, "max_upload_bytes": {"1048576"}, "policy": {"cooldown"}, "dry_run": {"on"}}, admin)
	if r.code != http.StatusSeeOther || r.header.Get("Location") != "/ui/repositories/npm-int?done=created" {
		t.Fatalf("create hosted = %d to %q\n%s", r.code, r.header.Get("Location"), r.body)
	}
	got, err := e.srv.Admin().Get(t.Context(), "npm-int")
	if err != nil {
		t.Fatal(err)
	}
	c := got.Config
	if c.Type != config.TypeHosted || c.Format != config.FormatNPM || c.Hosted == nil || c.Hosted.Deployment != config.DeployAllowRedeploy ||
		c.Hosted.MaxUploadBytes != 1<<20 || !slices.Equal(c.Policy, []string{"cooldown"}) || c.DryRun == nil || !*c.DryRun || got.CreatedBy == "" {
		t.Errorf("created hosted = %+v (hosted %+v), by %q", c, c.Hosted, got.CreatedBy)
	}
	expect(t, "created page", e.get(t, "/ui/repositories/npm-int?done=created", admin), http.StatusOK, "Repository created.", "<dd>hosted</dd>")

	// Blank deployment and limit take the defaults; oci's limit is its own.
	r = e.post(t, "/ui/new/hosted", url.Values{"csrf": {csrf}, "format": {"oci"}, "name": {"images"}}, admin)
	if r.code != http.StatusSeeOther {
		t.Fatalf("create oci hosted = %d\n%s", r.code, r.body)
	}
	if got, err = e.srv.Admin().Get(t.Context(), "images"); err != nil || got.Config.Hosted.Deployment != config.DeployDisableRedeploy ||
		got.Config.Hosted.MaxUploadBytes != config.DefaultOCIMaxUploadBytes || got.Config.DryRun != nil {
		t.Errorf("oci defaults = %+v, %v", got.Config.Hosted, err)
	}

	// go and cargo have hosted repositories (ADR 0053); pub and swift ones
	// sign nothing, so the form asks for no key.
	for _, f := range []string{config.FormatGo, config.FormatCargo, config.FormatPub, config.FormatSwift} {
		r = e.post(t, "/ui/new/hosted", url.Values{"csrf": {csrf}, "format": {f}, "name": {f + "-int"}}, admin)
		if r.code != http.StatusSeeOther {
			t.Fatalf("create %s hosted = %d\n%s", f, r.code, r.body)
		}
		if got, err = e.srv.Admin().Get(t.Context(), f+"-int"); err != nil || got.Config.Type != config.TypeHosted || got.Config.Format != f {
			t.Errorf("created %s hosted = %+v, %v", f, got.Config, err)
		}
	}

	for _, tc := range []struct {
		what string
		form url.Values
		code int
		want []string
	}{
		{"a size that is not a number", url.Values{"format": {"npm"}, "name": {"x"}, "max_upload_bytes": {"1 GiB"}}, http.StatusBadRequest,
			[]string{`id="max_upload_bytes-error">must be a whole number of bytes`, `value="1 GiB"`}},
		{"a zero limit and a bad deployment", url.Values{"format": {"npm"}, "name": {"x"}, "max_upload_bytes": {"0"}, "deployment": {"sometimes"}}, http.StatusBadRequest,
			[]string{`id="max_upload_bytes-error">must be positive`, "must be allow_redeploy, disable_redeploy or read_only"}},
		{"a format whose hosted repositories need a key", url.Values{"format": {"apt"}, "name": {"x"}}, http.StatusBadRequest,
			[]string{`id="signing_key-error">required`}},
		{"a signing key for a format that has none", url.Values{"format": {"npm"}, "name": {"x"}, "signing_key": {"k"}, "distributions": {"s"}, "architectures": {"amd64"}}, http.StatusBadRequest,
			[]string{`id="signing_key-error">only an apt, rpm or apk`, `id="distributions-error">only an apt`, `id="architectures-error">only a hosted apt`}},
		{"a bad name", url.Values{"format": {"npm"}, "name": {"Bad Name"}}, http.StatusBadRequest, []string{`id="name-error">`, `value="Bad Name"`}},
		{"a taken name", url.Values{"format": {"npm"}, "name": {"npm"}}, http.StatusBadRequest, []string{`id="name-error">`}},
		{"an unknown rule", url.Values{"format": {"npm"}, "name": {"x"}, "policy": {"nope"}}, http.StatusBadRequest,
			[]string{`id="policy-error">&#34;nope&#34; is not a rule of this server`}},
		{"hostile input", url.Values{"format": {hostile}, "name": {hostile}, "deployment": {hostile}, "max_upload_bytes": {hostile}}, http.StatusBadRequest,
			[]string{"Not saved."}},
	} {
		tc.form.Set("csrf", csrf)
		r := e.post(t, "/ui/new/hosted", tc.form, admin)
		expect(t, tc.what, r, tc.code, append(tc.want, "<h1>New hosted repository</h1>")...)
		if strings.Contains(r.body, "<script>alert") {
			t.Errorf("%s: input is not escaped", tc.what)
		}
	}
	if _, err := e.srv.Admin().Get(t.Context(), "x"); err == nil {
		t.Error("a refused form created a repository")
	}
}

// TestCreateGroupForm creates a group through the form, members in the
// order typed, and checks its refusals.
func TestCreateGroupForm(t *testing.T) {
	e := newEnv(t, true)
	admin, csrf := e.signIn(t, "alice", "admins")
	h := config.DefaultHosted()
	for _, name := range []string{"npm-int", "pypi-int"} {
		format := strings.TrimSuffix(name, "-int")
		if _, err := e.srv.Admin().Create(t.Context(), "alice", config.Repository{Name: name, Format: format, Type: config.TypeHosted, Hosted: &h}); err != nil {
			t.Fatal(err)
		}
	}

	expect(t, "group form", e.get(t, "/ui/new/group", admin), http.StatusOK, "<h1>New group</h1>", `<option value="npm" selected>`,
		"<code>npm-int</code> (npm hosted)", "<code>npm</code> (npm proxy)", `href="/ui/remotes/new/json?format=npm&amp;type=group"`)
	if r := e.get(t, "/ui/new/group", admin); !strings.Contains(r.body, `<option value="apt"`) || !strings.Contains(r.body, `<option value="go"`) || !strings.Contains(r.body, `<option value="cargo"`) || strings.Contains(r.body, `name="policy"`) {
		t.Error("group form does not offer apt, go or cargo, or offers policy rules")
	}
	expect(t, "group JSON start", e.get(t, "/ui/remotes/new/json?type=group&format=npm", admin), http.StatusOK,
		"&#34;group&#34;", "&#34;members&#34;", `href="/ui/new/group?format=npm"`)

	r := e.post(t, "/ui/new/group", url.Values{"csrf": {csrf}, "format": {"npm"}, "name": {"npm-all"},
		"members": {"npm-int\r\nnpm\r\n"}, "writable_member": {"npm-int"}}, admin)
	if r.code != http.StatusSeeOther || r.header.Get("Location") != "/ui/repositories/npm-all?done=created" {
		t.Fatalf("create group = %d to %q\n%s", r.code, r.header.Get("Location"), r.body)
	}
	got, err := e.srv.Admin().Get(t.Context(), "npm-all")
	if err != nil {
		t.Fatal(err)
	}
	if g := got.Config.Group; got.Config.Type != config.TypeGroup || g == nil || !slices.Equal(g.Members, []string{"npm-int", "npm"}) || g.WritableMember != "npm-int" {
		t.Errorf("created group = %+v (group %+v)", got.Config, g)
	}
	// The group cannot be a member of another.
	if r := e.get(t, "/ui/new/group", admin); strings.Contains(r.body, "<code>npm-all</code>") {
		t.Error("group form lists a group as a possible member")
	}

	for _, tc := range []struct {
		what string
		form url.Values
		want []string
	}{
		{"no members", url.Values{"format": {"npm"}, "name": {"g"}}, []string{`id="members-error">at least one member is required`}},
		{"an unknown member and one of another format", url.Values{"format": {"npm"}, "name": {"g"}, "members": {"npm\nnope\npypi-int"}},
			[]string{`no repository named &#34;nope&#34;`, "members of a npm group must be npm repositories", "npm\nnope\npypi-int</textarea>"}},
		{"a group as member", url.Values{"format": {"npm"}, "name": {"g"}, "members": {"npm-all"}}, []string{`id="members-error">`}},
		{"a writable member that is a proxy", url.Values{"format": {"npm"}, "name": {"g"}, "members": {"npm"}, "writable_member": {"npm"}},
			[]string{`id="writable_member-error">&#34;npm&#34; is a proxy repository`}},
		{"a writable member that is not a member", url.Values{"format": {"npm"}, "name": {"g"}, "members": {"npm"}, "writable_member": {"npm-int"}},
			[]string{`id="writable_member-error">&#34;npm-int&#34; is not one of members`}},
		{"a member of another format in a cargo group", url.Values{"format": {"cargo"}, "name": {"g"}, "members": {"npm"}}, []string{"members of a cargo group must be cargo repositories"}},
		{"hostile input", url.Values{"format": {hostile}, "name": {hostile}, "members": {hostile}, "writable_member": {hostile}}, []string{"Not saved."}},
	} {
		tc.form.Set("csrf", csrf)
		r := e.post(t, "/ui/new/group", tc.form, admin)
		expect(t, tc.what, r, http.StatusBadRequest, append(tc.want, "<h1>New group</h1>")...)
		if strings.Contains(r.body, "<script>alert") {
			t.Errorf("%s: input is not escaped", tc.what)
		}
	}
	if _, err := e.srv.Admin().Get(t.Context(), "g"); err == nil {
		t.Error("a refused form created a group")
	}
}

// TestTypedJSONKeepsFormLink checks the JSON editor opened from the hosted
// or group form still links back to that form after a refused
// submission, and that an unknown type or format falls back to a remote
// without being reflected.
func TestTypedJSONKeepsFormLink(t *testing.T) {
	e := newEnv(t, true)
	admin, csrf := e.signIn(t, "alice", "admins")
	for _, tc := range []struct{ typ, format, form, heading, spec string }{
		{"hosted", "pypi", "/ui/new/hosted?format=pypi", "New hosted repository", `{"name": "Bad Name", "format": "pypi", "type": "hosted"}`},
		{"group", "oci", "/ui/new/group?format=oci", "New group", `{"name": "g", "format": "oci", "type": "group", "group": {"members": []}}`},
		{"hosted", "npm", "/ui/new/hosted?format=npm", "New hosted repository", `not json`},
	} {
		action := "/ui/remotes/new/json?format=" + tc.format + "&type=" + tc.typ
		want := []string{`<li><a href="` + tc.form + `">Form</a></li>`, "<h1>" + tc.heading + "</h1>",
			`action="` + strings.ReplaceAll(action, "&", "&amp;") + `"`}
		expect(t, tc.typ+" JSON page", e.get(t, action, admin), http.StatusOK, want...)
		r := e.post(t, action, url.Values{"csrf": {csrf}, "spec": {tc.spec}}, admin)
		expect(t, tc.typ+" JSON refused", r, http.StatusBadRequest, append(want, "Not saved.")...)
	}
	// A remote keeps its own link and heading; unknown values are a remote.
	for _, q := range []string{"", "?type=group&format=nope", "?type=" + url.QueryEscape(hostile) + "&format=" + url.QueryEscape(hostile)} {
		r := e.post(t, "/ui/remotes/new/json"+q, url.Values{"csrf": {csrf}, "spec": {"{"}}, admin)
		expect(t, "remote JSON refused "+q, r, http.StatusBadRequest, `<li><a href="/ui/remotes/new">Form</a></li>`, "<h1>New remote</h1>",
			`action="/ui/remotes/new/json"`)
		if strings.Contains(r.body, "alert(") {
			t.Errorf("query %q is reflected", q)
		}
	}
	// A typed page still creates.
	r := e.post(t, "/ui/remotes/new/json?type=hosted&format=pypi", url.Values{"csrf": {csrf}, "spec": {`{"name": "pypi-int", "format": "pypi", "type": "hosted"}`}}, admin)
	if r.code != http.StatusSeeOther || r.header.Get("Location") != "/ui/repositories/pypi-int?done=created" {
		t.Errorf("typed JSON create = %d to %q", r.code, r.header.Get("Location"))
	}
}

// TestCreateFormsViewerAndCSRF checks a viewer's post is refused with 403
// and a post without the CSRF token, or from another origin, is refused
// before it runs.
func TestCreateFormsViewerAndCSRF(t *testing.T) {
	e := newEnv(t, true)
	admin, csrf := e.signIn(t, "alice", "admins")
	viewer, viewerCSRF := e.signIn(t, "victor", "viewers")
	forms := map[string]url.Values{
		"/ui/new/hosted": {"format": {"npm"}, "name": {"npm-int"}},
		"/ui/new/group":  {"format": {"npm"}, "name": {"npm-all"}, "members": {"npm"}},
	}
	for p, f := range forms {
		with := func(token string) url.Values {
			v := url.Values{}
			for k, x := range f {
				v[k] = x
			}
			if token != "" {
				v.Set("csrf", token)
			}
			return v
		}
		expect(t, "viewer POST "+p, e.post(t, p, with(viewerCSRF), viewer), http.StatusForbidden, "Forbidden")
		expect(t, "POST without CSRF "+p, e.post(t, p, with(""), admin), http.StatusForbidden, "Request refused")
		expect(t, "POST with another session's CSRF "+p, e.post(t, p, with(viewerCSRF), admin), http.StatusForbidden, "Request refused")
		expect(t, "cross-origin POST "+p, e.send(t, http.MethodPost, p, with(csrf), map[string]string{"Origin": "https://evil.example"}, admin),
			http.StatusForbidden, "Request refused")
		expect(t, "anonymous POST "+p, e.post(t, p, with(csrf), nil), http.StatusUnauthorized, "Sign in")
	}
	list, err := e.srv.Admin().List(t.Context())
	if err != nil || len(list) != 1 {
		t.Fatalf("a refused post created something: %+v %v", list, err)
	}
}

// TestAnonymousReadForms sets a repository's anonymous_read through each
// form and shows the effective setting on its page. An edit form sent
// without the field keeps the setting: it must not open a closed one.
func TestAnonymousReadForms(t *testing.T) {
	e := newEnv(t, true)
	admin, csrf := e.signIn(t, "alice", "admins")
	own := func(name string) string {
		t.Helper()
		got, err := e.srv.Admin().Get(t.Context(), name)
		if err != nil {
			t.Fatal(err)
		}
		if got.Config.AnonymousRead == nil {
			return "inherit"
		}
		return map[bool]string{true: "on", false: "off"}[*got.Config.AnonymousRead]
	}
	for _, tc := range []struct{ path, name, choice, want, page string }{
		{"/ui/remotes/new", "r-on", "on", "on", "readable without a token <"},
		{"/ui/remotes/new", "r-off", "off", "off", "every read needs a token <"},
		{"/ui/new/hosted", "h-on", "on", "on", "readable without a token <"},
		{"/ui/new/hosted", "h-none", "", "inherit", "inherited from auth.anonymous_read"},
		{"/ui/new/group", "g-on", "on", "on", "readable without a token <"},
		{"/ui/new/group", "g-mixed", "on", "on", "a member is closed, so the group is too"},
	} {
		expect(t, tc.path, e.get(t, tc.path, admin), http.StatusOK, `name="anonymous_read" value="inherit" checked`, "(now closed)")
		form := url.Values{"csrf": {csrf}, "format": {"npm"}, "name": {tc.name}, "url": {publicUpstream}, "members": {"h-on"}}
		if tc.name == "g-mixed" {
			form.Set("members", "h-on\nh-none")
		}
		if tc.choice != "" {
			form.Set("anonymous_read", tc.choice)
		}
		if r := e.post(t, tc.path, form, admin); r.code != http.StatusSeeOther {
			t.Fatalf("create %s = %d\n%s", tc.name, r.code, r.body)
		}
		if got := own(tc.name); got != tc.want {
			t.Errorf("%s: anonymous_read %s, want %s", tc.name, got, tc.want)
		}
		expect(t, tc.name, e.get(t, "/ui/repositories/"+tc.name, admin), http.StatusOK, "<dt>Anonymous read</dt>", tc.page)
		form.Set("anonymous_read", "sometimes")
		form.Set("name", "x")
		expect(t, "a bad choice", e.post(t, tc.path, form, admin), http.StatusBadRequest, "choose inherit, on or off")
	}

	expect(t, "edit form", e.get(t, "/ui/repositories/r-off/edit", admin), http.StatusOK, `name="anonymous_read" value="off" checked`)
	for _, tc := range []struct{ choice, want string }{{"", "off"}, {"on", "on"}, {"inherit", "inherit"}} {
		got, err := e.srv.Admin().Get(t.Context(), "r-off")
		if err != nil {
			t.Fatal(err)
		}
		form := url.Values{"csrf": {csrf}, "url": {publicUpstream}, "version": {strconv.FormatInt(got.Version, 10)}, "timeout": {"7s"}}
		if tc.choice != "" {
			form.Set("anonymous_read", tc.choice)
		}
		if r := e.post(t, "/ui/repositories/r-off/edit", form, admin); r.code != http.StatusSeeOther {
			t.Fatalf("edit with %q = %d\n%s", tc.choice, r.code, r.body)
		}
		if got := own("r-off"); got != tc.want {
			t.Errorf("edit with %q: anonymous_read %s, want %s", tc.choice, got, tc.want)
		}
	}
}

// TestCreateSignedForms creates a hosted apt repository, hosted rpm and apk
// ones and a group of the first through the forms, each with a key of
// signing_keys (ADR 0111). A key that is not for a repository, or cannot
// be used on this server, is refused at its field.
func TestCreateSignedForms(t *testing.T) {
	const env, rsaEnv, unset = "STOWHOUSE_TEST_UI_SIGNING_KEY", "STOWHOUSE_TEST_UI_RSA_KEY", "STOWHOUSE_TEST_UI_NO_KEY"
	key := testutil.NewPGPKey(t)
	t.Setenv(env, string(key.SecretKey(t)))
	t.Setenv(rsaEnv, fakeupstream.NewAPKKey(t, 1).PrivateKey(t))
	e := newEnvConfig(t, true, nil, func(c *config.Config) {
		c.SigningKeys = config.SigningKeys{
			{Name: "packages", KeyEnvs: []string{env}, Repositories: []string{"debs", "rpms", "all-debs"}},
			{Name: "alpine", KeyEnvs: []string{rsaEnv}, Repositories: []string{"rpms", "apks"}},
			{Name: "broken", KeyEnvs: []string{unset}, Repositories: []string{"*"}},
		}
	})
	admin, csrf := e.signIn(t, "alice", "admins")
	expect(t, "form", e.get(t, "/ui/new/hosted?format=apt", admin), http.StatusOK, `<option value="packages">packages (for debs, rpms, all-debs)</option>`,
		`<option value="alpine">alpine (for rpms, apks; an RSA key, for apk)</option>`,
		`<option value="broken">broken (for every repository), cannot be used</option>`)
	for _, tc := range []struct {
		what, path string
		form       url.Values
		want       string // "" is created
	}{
		{"not for it", "/ui/new/hosted", url.Values{"format": {"apt"}, "name": {"other"}, "signing_key": {"packages"}, "distributions": {"stable"}}, `id="signing_key-error">key &#34;packages&#34; is not for repository`},
		{"unusable", "/ui/new/hosted", url.Values{"format": {"rpm"}, "name": {"rpms"}, "signing_key": {"broken"}}, `id="signing_key-error">pgp: unusable signing key`},
		{"no distribution", "/ui/new/hosted", url.Values{"format": {"apt"}, "name": {"debs"}, "signing_key": {"packages"}}, `id="distributions-error">`},
		{"apt", "/ui/new/hosted", url.Values{"format": {"apt"}, "name": {"debs"}, "signing_key": {"packages"}, "distributions": {"stable testing"}, "architectures": {"amd64, arm64"}}, ""},
		{"rpm", "/ui/new/hosted", url.Values{"format": {"rpm"}, "name": {"rpms"}, "signing_key": {"packages"}}, ""},
		{"another kind", "/ui/new/hosted", url.Values{"format": {"rpm"}, "name": {"rpms"}, "signing_key": {"alpine"}}, `id="signing_key-error">`},
		{"apk", "/ui/new/hosted", url.Values{"format": {"apk"}, "name": {"apks"}, "signing_key": {"alpine"}}, ""},
		{"apt group", "/ui/new/group", url.Values{"format": {"apt"}, "name": {"all-debs"}, "members": {"debs"}, "signing_key": {"packages"}, "distributions": {"stable"}}, ""},
	} {
		tc.form.Set("csrf", csrf)
		r := e.post(t, tc.path, tc.form, admin)
		if tc.want != "" {
			expect(t, tc.what, r, http.StatusBadRequest, tc.want)
			continue
		}
		if r.code != http.StatusSeeOther {
			t.Fatalf("%s: %d\n%s", tc.what, r.code, r.body)
		}
		got, err := e.srv.Admin().Get(t.Context(), tc.form.Get("name"))
		if err != nil || got.Problem != "" || got.Config.SigningKeyName() != tc.form.Get("signing_key") {
			t.Errorf("%s: created %+v, %v", tc.what, got, err)
		}
	}
	got, err := e.srv.Admin().Get(t.Context(), "debs")
	if err != nil || !slices.Equal(got.Config.Apt.Distributions, []string{"stable", "testing"}) || !slices.Equal(got.Config.Apt.Architectures, []string{"amd64", "arm64"}) {
		t.Errorf("created apt = %+v, %v", got.Config.Apt, err)
	}
	if logs := e.logs.String() + e.audit.String(); strings.Contains(logs, "PRIVATE KEY") {
		t.Error("a log holds a private key")
	}
}
