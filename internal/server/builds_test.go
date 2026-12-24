package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/builds"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

const (
	tokenBuildOwner = "stw_server_builds_owner" //nolint:gosec // Test token.
	tokenBuildA     = "stw_server_builds_a"     //nolint:gosec // Test token.
	tokenBuildB     = "stw_server_builds_b"     //nolint:gosec // Test token.
	tokenBuildOnlyA = "stw_server_builds_onlya" //nolint:gosec // Test token.
)

// buildsWorld is latestWorld with npm repositories "dev", "prod" and "gated",
// whose promotions take a week, and "vault". Team A may do everything but
// delete with packages app-*, team B with web-*; onlya reads app-* in dev.
func buildsWorld(t *testing.T) (*running, *fakeStore) {
	t.Helper()
	return buildsWorldWith(t, func(*config.Config) {})
}

// buildsWorldWith is buildsWorld with a changed configuration.
func buildsWorldWith(t *testing.T, change func(*config.Config)) (*running, *fakeStore) {
	t.Helper()
	return latestWorld(t, false, func(c *config.Config) {
		c.Policy.Rules = append(c.Policy.Rules, config.Rule{Name: "week", Type: config.RuleMinAge, MinAge: config.Duration(7 * 24 * time.Hour), OnError: config.FailClosed})
		for _, name := range []string{"dev", "prod", "gated", "vault"} {
			h := config.DefaultHosted()
			repo := config.Repository{Name: name, Format: config.FormatNPM, Type: config.TypeHosted, Hosted: &h}
			if name == "gated" {
				repo.Policy = []string{"week"}
			}
			c.Repositories = append(c.Repositories, repo)
		}
		h := config.DefaultHosted()
		c.Repositories = append(c.Repositories, config.Repository{Name: "images", Format: config.FormatOCI, Type: config.TypeHosted, Hosted: &h},
			config.Repository{Name: "files-prod", Format: config.FormatGeneric, Type: config.TypeHosted, Hosted: &h})
		rw := []string{config.ScopeRead, config.ScopeWrite}
		c.Auth.Tokens = append(c.Auth.Tokens,
			config.Token{Name: "owner", SHA256: auth.Hash(tokenBuildOwner), Repositories: []string{"*"}, Scopes: append([]string{config.ScopeDelete}, rw...)},
			config.Token{Name: "team-a", SHA256: auth.Hash(tokenBuildA), Repositories: []string{"*"}, Scopes: rw, Paths: []string{"app-*"}},
			config.Token{Name: "team-b", SHA256: auth.Hash(tokenBuildB), Repositories: []string{"*"}, Scopes: rw, Paths: []string{"web-*"}},
			config.Token{Name: "only-a", SHA256: auth.Hash(tokenBuildOnlyA), Repositories: []string{"dev"}, Scopes: []string{config.ScopeRead}, Paths: []string{"app-*"}})
		change(c)
	})
}

func tgz(name, version string) string { return name + "/-/" + name + "-" + version + ".tgz" }

func buildPath(name, number string) string {
	return builds.Path + "/" + url.PathEscape(name) + "/" + number
}

func buildDoc(artifacts ...string) string {
	return `{"started_at":"2026-12-01T10:00:00Z","url":"https://ci.example/7","revision":"abc123","artifacts":[` + strings.Join(artifacts, ",") + `]}`
}

func npmRef(repo, name, version string) string {
	return fmt.Sprintf(`{"repository":%q,"package":%q,"version":%q}`, repo, name, version)
}

func (r *running) build(t *testing.T, method, path, token, body string) (int, string) {
	t.Helper()
	hdr := []string{"Content-Type", "application/json"}
	if token != "" {
		hdr = append(hdr, bearer(token)...)
	}
	return r.send(t, method, path, body, hdr...)
}

type buildArtifact struct {
	Repository, Format, Package, Version, Tag, Path, State string
	Files                                                  []struct {
		Path, SHA256 string
		Size         int64
	}
}

type buildBody struct {
	Name, Number, URL, Revision string
	StartedAt                   time.Time `json:"started_at"`
	RecordedBy                  string    `json:"recorded_by"`
	Artifacts                   []buildArtifact
	Hidden                      int `json:"hidden_artifacts"`
}

func jsonOf[T any](t *testing.T, body string) T {
	t.Helper()
	var v T
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		t.Fatalf("%v: %s", err, body)
	}
	return v
}

// mustRecord records a build of the artifacts with token.
func (r *running) mustRecord(t *testing.T, name, number, token string, artifacts ...string) buildBody {
	t.Helper()
	code, body := r.build(t, http.MethodPut, buildPath(name, number), token, buildDoc(artifacts...))
	if code != 201 {
		t.Fatalf("PUT build %s %s = %d %s", name, number, code, body)
	}
	return jsonOf[buildBody](t, body)
}

// buildEvents are the audit log's lines with action.
func (r *running) buildEvents(action string) []string {
	var out []string
	for l := range strings.Lines(r.audit.String()) {
		if strings.Contains(l, `"action":"`+action+`"`) {
			out = append(out, l)
		}
	}
	return out
}

// TestBuildOfEveryFormat records one build of a version of each format, by
// the name and version a client writes, and finds it by them.
func TestBuildOfEveryFormat(t *testing.T) {
	r, store := latestWorld(t, false, func(c *config.Config) {
		c.Auth.Tokens = append(c.Auth.Tokens, config.Token{Name: "owner", SHA256: auth.Hash(tokenBuildOwner), Repositories: []string{"*"}, Scopes: []string{"read", "write"}})
	})
	const revision = "1.0#0123456789abcdef0123456789abcdef"
	var docs []string
	type ref struct{ repo, stored, storedVersion, name, version string }
	refs := []ref{
		{"hosted-npm", "@acme/widget", "1.0.0", "@acme/widget", "1.0.0"},
		{"hosted-pypi", "acme-tool", "1", "Acme_Tool", "1.0.0"},
		{"hosted-go", "example.com/Acme/tool", "v1.0.0", "example.com/Acme/tool", "v1.0.0"},
		{"hosted-cargo", "ACME-tool", "1.0.0+a.b", "acme_tool", "1.0.0+a.b"},
		{"hosted-maven", "com.acme:tool", "1.0", "com.acme:tool", "1.0"},
		{"hosted-helm", "tool", "1.0.0+a", "tool", "1.0.0+a"},
		{"hosted-apt", "tool", "1:1.0~a-1", "tool", "1:1.0~a-1"},
		{"hosted-rpm", "tool", "1.0-1.x86_64", "tool", "0:1.0-1.x86_64"},
		{"hosted-apk", "tool", "1.0-r0.x86_64", "tool", "1.0-r0.x86_64"},
		{"hosted-conda", "tool", "1.0-h1_0.linux-64", "tool", "1.0-h1_0.linux-64"},
		{"hosted-rubygems", "tool", "1.0-java", "tool", "1.0-java"},
		{"hosted-terraform", "acme/tool", "1.0.0", "acme/tool", "1.0.0"},
		{"hosted-composer", "acme/tool", "v1.0.0", "acme/tool", "v1.0.0"},
		{"hosted-conan", "acme/stable/tool", revision, "acme/stable/tool", revision},
		{"hosted-nuget", "acme.tool", "1.0.0", "Acme.Tool", "1.0"},
		{"hosted-generic", "dir/x y.bin", "", "dir/x y.bin", ""},
	}
	for _, f := range refs {
		if f.version == "" {
			if _, err := store.PutHosted(t.Context(), meta.HostedPublish{Repo: f.repo, Name: f.stored, Actor: "ci", Time: time.Now(), Files: []meta.HostedFile{genericFile(t, r, f.stored)}}); err != nil {
				t.Fatal(err)
			}
			docs = append(docs, fmt.Sprintf(`{"repository":%q,"path":%q,"sha256":%q}`, f.repo, f.name, blob.Sum([]byte(f.stored)).Hex()))
			continue
		}
		file := "x/" + f.stored + ".bin"
		if f.repo == "hosted-cargo" {
			file = "acme-tool/1.0.0+a.b.crate"
		}
		putVersion(t, r, store, f.repo, f.stored, f.storedVersion, file)
		docs = append(docs, npmRef(f.repo, f.name, f.version))
	}
	putImage(t, r, store, "hosted-oci", "app", "v1", "image")
	docs = append(docs, npmRef("hosted-oci", "app", "v1"))
	refs = append(refs, ref{"hosted-oci", "app", meta.OCIDigestVersion(blob.Sum([]byte("image"))), "app", "v1"})

	b := r.mustRecord(t, "all", "1", tokenBuildOwner, docs...)
	if len(b.Artifacts) != len(refs) || b.RecordedBy != "owner" || b.URL != "https://ci.example/7" || b.Revision != "abc123" || b.StartedAt.IsZero() {
		t.Errorf("build = %+v", b)
	}
	for _, f := range refs {
		i := slices.IndexFunc(b.Artifacts, func(a buildArtifact) bool { return a.Repository == f.repo })
		if i < 0 {
			t.Errorf("%s: not in the build", f.repo)
			continue
		}
		if a := b.Artifacts[i]; a.Package+a.Path != f.stored || a.Version != f.storedVersion || a.State != "present" || a.Format != strings.TrimPrefix(f.repo, "hosted-") ||
			(len(a.Files) == 1) == (f.repo == "hosted-oci") || (a.Path != "") != (f.version == "") {
			t.Errorf("%s: %+v", f.repo, a)
		}
		q := url.Values{"repository": {f.repo}, "package": {f.name}, "version": {f.version}}
		if f.version == "" {
			q = url.Values{"repository": {f.repo}, "path": {f.name}}
		}
		code, body := r.get(t, builds.Path+"?"+q.Encode(), bearer(tokenReader)...)
		if code != 200 || !strings.Contains(body, `"name":"all","number":"1"`) {
			t.Errorf("%s: builds of the version = %d %s", f.repo, code, body)
		}
	}
	// The same document again, though in another order, changes nothing.
	slices.Reverse(docs)
	if code, body := r.build(t, http.MethodPut, buildPath("all", "1"), tokenBuildOwner, buildDoc(docs...)); code != 200 {
		t.Errorf("repeat = %d %s", code, body)
	}
	if n := len(r.buildEvents(meta.ActionBuildRecord)); n != len(refs) {
		t.Errorf("%d audit events for %d artifacts", n, len(refs))
	}
}

func putImage(t *testing.T, r *running, store *fakeStore, repo, name, tag, content string) {
	t.Helper()
	info, err := r.srv.blobs.Put(t.Context(), strings.NewReader(content), blob.Sum([]byte(content)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutOCIManifest(t.Context(), meta.OCIManifestPut{Manifest: meta.OCIManifest{Repo: repo, Name: name, Digest: info.Digest,
		MediaType: "application/vnd.oci.image.manifest.v1+json", Size: int64(len(content))}, Tag: tag, MoveTag: true, Actor: "ci", Time: time.Now(), Pin: info.Pin}); err != nil {
		t.Fatal(err)
	}
}

// TestBuildRecordRefused: what a document may say, and who may record what.
func TestBuildRecordRefused(t *testing.T) {
	r, store := buildsWorld(t)
	for _, name := range []string{"app-lib", "web-ui", "secret"} {
		putVersion(t, r, store, "dev", name, "1.0.0", tgz(name, "1.0.0"))
	}
	if _, err := store.PutHosted(t.Context(), meta.HostedPublish{Repo: "hosted-generic", Name: "a.bin", Actor: "ci", Time: time.Now(), Files: []meta.HostedFile{genericFile(t, r, "a.bin")}}); err != nil {
		t.Fatal(err)
	}
	app := npmRef("dev", "app-lib", "1.0.0")
	many := make([]string, meta.MaxBuildArtifacts+1)
	for i := range many {
		many[i] = npmRef("dev", "app-lib", fmt.Sprint(i))
	}
	file := func(extra string) string { return `{"repository":"hosted-generic","path":"a.bin"` + extra + `}` }
	const owner = tokenBuildOwner
	for _, tc := range []struct {
		what, name, number, token, body string
		code                            int
		says                            string
	}{
		{"anonymous", "b", "1", "", buildDoc(app), 401, "token"},
		{"an unknown token", "b", "1", "stw_nope", buildDoc(app), 401, "token"},
		{"a reader", "b", "1", tokenReader, buildDoc(app), 403, "artifacts[0]"},
		{"outside the paths", "b", "1", tokenBuildA, buildDoc(app, npmRef("dev", "secret", "1.0.0")), 403, "artifacts[1]"},
		{"outside the paths, not there", "b", "1", tokenBuildA, buildDoc(app, npmRef("dev", "never-was", "1.0.0")), 403, "artifacts[1]"},
		{"no such repository", "b", "1", owner, buildDoc(npmRef("nope", "app-lib", "1.0.0")), 404, "nope"},
		{"no such repository, limited", "b", "1", tokenBuildA, buildDoc(npmRef("nope", "x", "1.0.0")), 403, "or there is no such"},
		{"a proxy", "b", "1", owner, buildDoc(npmRef("npm", "app-lib", "1.0.0")), 404, "hosted"},
		{"no such version", "b", "1", owner, buildDoc(app, npmRef("dev", "app-lib", "2.0.0")), 404, "artifacts[1]"},
		{"no such crate", "b", "1", owner, buildDoc(npmRef("hosted-cargo", "nope", "2.0.0")), 404, "artifacts[0]"},
		{"no such image", "b", "1", owner, buildDoc(npmRef("images", "app", "v1")), 404, "artifacts[0]"},
		{"not a tag", "b", "1", owner, buildDoc(npmRef("images", "app", "a b")), 400, "tag"},
		{"a signature's tag", "b", "1", owner, buildDoc(npmRef("images", "app", "sha256-"+strings.Repeat("a", 64)+".sig")), 400, "signature"},
		{"other bytes", "b", "1", owner, buildDoc(file(`,"sha256":"` + strings.Repeat("1", 64) + `"`)), 409, "sha256"},
		{"not a digest", "b", "1", owner, buildDoc(file(`,"sha256":"XY"`)), 400, "hex"},
		{"sha256 of a version", "b", "1", owner, buildDoc(`{"repository":"dev","package":"app-lib","version":"1.0.0","sha256":"` + strings.Repeat("0", 64) + `"}`), 400, "path"},
		{"a path of npm", "b", "1", owner, buildDoc(`{"repository":"dev","path":"app-lib"}`), 400, "generic"},
		{"a version of generic", "b", "1", owner, buildDoc(npmRef("hosted-generic", "a.bin", "1")), 400, "path"},
		{"path and version", "b", "1", owner, buildDoc(`{"repository":"dev","package":"app-lib","version":"1.0.0","path":"x"}`), 400, "either"},
		{"no version", "b", "1", owner, buildDoc(`{"repository":"dev","package":"app-lib"}`), 400, "either"},
		{"twice", "b", "1", owner, buildDoc(app, app), 400, "artifacts[1]"},
		{"no artifacts", "b", "1", owner, buildDoc(), 400, "1 to 500"},
		{"too many", "b", "1", owner, buildDoc(many...), 400, "1 to 500"},
		{"a long name", "b", "1", owner, buildDoc(npmRef("dev", strings.Repeat("a", 2000), "1")), 400, "1024"},
		{"a script URL", "b", "1", owner, `{"url":"javascript:alert(1)","artifacts":[` + app + `]}`, 400, "http"},
		{"a URL with a password", "b", "1", owner, `{"url":"https://a:s3cret@ci.example/","artifacts":[` + app + `]}`, 400, "password"},
		{"a control character", "b", "1", owner, `{"revision":"a\u001b","artifacts":[` + app + `]}`, 400, "revision"},
		{"an unknown field", "b", "1", owner, `{"artefacts":[]}`, 400, "artefacts"},
		{"two objects", "b", "1", owner, buildDoc(app) + "{}", 400, "after"},
		{"not JSON", "b", "1", owner, "x", 400, "body"},
		{"a large body", "b", "1", owner, `{"revision":"` + strings.Repeat("a", builds.MaxDocumentBytes) + `"}`, 413, "large"},
		{"a bad build name", "a//b", "1", owner, buildDoc(app), 400, "build name"},
		{"a dotted build name", "a/..", "1", owner, buildDoc(app), 400, "build name"},
		{"a long build name", strings.Repeat("a", 129), "1", owner, buildDoc(app), 400, "build name"},
		{"a bad number", "b", "%20", owner, buildDoc(app), 400, "build number"},
	} {
		code, body := r.build(t, http.MethodPut, buildPath(tc.name, tc.number), tc.token, tc.body)
		if code != tc.code || !strings.Contains(body, tc.says) || !strings.Contains(body, `"code"`) || strings.Contains(body, "s3cret") {
			t.Errorf("%s = %d %.300s, want %d with %q", tc.what, code, body, tc.code, tc.says)
		}
	}
	if code, body := r.send(t, http.MethodPut, buildPath("b", "1"), buildDoc(app), append(bearer(owner), "Content-Type", "text/plain")...); code != 415 {
		t.Errorf("text/plain = %d %s", code, body)
	}
	// A package out of reach is not told from a missing one.
	_, a := r.build(t, http.MethodPut, buildPath("b", "1"), tokenBuildA, buildDoc(npmRef("dev", "secret", "1.0.0")))
	_, b := r.build(t, http.MethodPut, buildPath("b", "1"), tokenBuildA, buildDoc(npmRef("dev", "never-was", "1.0.0")))
	_, c := r.build(t, http.MethodPut, buildPath("b", "1"), tokenBuildA, buildDoc(npmRef("nope", "never-was", "1.0.0")))
	if a != b || a != c {
		t.Errorf("told apart: %s, %s and %s", a, b, c)
	}
	if l, err := store.ListBuilds(t.Context(), meta.BuildFilter{}); err != nil || len(l) != 0 || len(r.buildEvents(meta.ActionBuildRecord)) != 0 {
		t.Errorf("recorded by refused requests: %+v, %v", l, err)
	}

	// A name is its first package's: another team neither adds to it nor
	// learns whose it is, and a record does not change.
	r.mustRecord(t, "team/app", "1", tokenBuildA, app)
	web := npmRef("dev", "web-ui", "1.0.0")
	for _, number := range []string{"1", "2"} {
		if code, body := r.build(t, http.MethodPut, buildPath("team/app", number), tokenBuildB, buildDoc(web)); code != 403 || strings.Contains(body, "app-lib") || strings.Contains(body, "dev") {
			t.Errorf("another team's build %s = %d %s", number, code, body)
		}
	}
	if code, body := r.build(t, http.MethodPut, buildPath("team/app", "1"), tokenBuildA, buildDoc(app)); code != 200 {
		t.Errorf("repeat = %d %s", code, body)
	}
	putVersion(t, r, store, "dev", "app-lib", "1.1.0", tgz("app-lib", "1.1.0"))
	for what, doc := range map[string]string{
		"another artifact": buildDoc(npmRef("dev", "app-lib", "1.1.0")),
		"one more":         buildDoc(app, npmRef("dev", "app-lib", "1.1.0")),
		"another revision": strings.Replace(buildDoc(app), "abc123", "def456", 1),
		"no start":         `{"url":"https://ci.example/7","revision":"abc123","artifacts":[` + app + `]}`,
	} {
		if code, body := r.build(t, http.MethodPut, buildPath("team/app", "1"), tokenBuildA, doc); code != 409 {
			t.Errorf("%s = %d %s", what, code, body)
		}
	}
	// Whoever may publish the package has the name, whatever token began it.
	r.mustRecord(t, "team/app", "2", tokenPublish, web, app)
}

// TestBuildReaders: a build shows each reader what they may read, and that
// there is more; one they may read nothing of is not there.
func TestBuildReaders(t *testing.T) {
	r, store := buildsWorld(t)
	for _, name := range []string{"app-lib", "web-ui"} {
		for _, v := range []string{"1.0.0", "2.0.0"} {
			putVersion(t, r, store, "dev", name, v, tgz(name, v))
		}
		putVersion(t, r, store, "vault", name, "1.0.0", tgz(name, "1.0.0")) // Same content as dev's.
	}
	mixed := []string{npmRef("dev", "app-lib", "1.0.0"), npmRef("dev", "web-ui", "1.0.0"), npmRef("vault", "app-lib", "1.0.0")}
	if b := r.mustRecord(t, "both", "1", tokenPublish, mixed...); len(b.Artifacts) != 0 || b.Hidden != 3 || b.RecordedBy != "" {
		t.Errorf("a token that only writes is shown %+v", b)
	}
	r.mustRecord(t, "both", "2", tokenPublish, npmRef("dev", "app-lib", "2.0.0"), npmRef("dev", "web-ui", "2.0.0"))
	r.mustRecord(t, "web", "1", tokenBuildB, npmRef("dev", "web-ui", "1.0.0"))
	r.mustRecord(t, "vault", "1", tokenBuildOwner, npmRef("vault", "app-lib", "1.0.0"))

	for _, tc := range []struct {
		token           string
		visible, hidden int
	}{{tokenReader, 3, 0}, {tokenBuildA, 2, 1}, {tokenBuildOnlyA, 1, 2}, {tokenBuildB, 1, 2}} {
		code, body := r.get(t, buildPath("both", "1"), bearer(tc.token)...)
		b := jsonOf[buildBody](t, body)
		if code != 200 || len(b.Artifacts) != tc.visible || b.Hidden != tc.hidden || (b.RecordedBy != "") != (tc.hidden == 0) {
			t.Errorf("%s: %d %s", tc.token, code, body)
		}
		if tc.token == tokenBuildOnlyA && (strings.Contains(body, "web-ui") || strings.Contains(body, "vault")) {
			t.Errorf("a limited reader is told %s", body)
		}
	}
	_, none := r.get(t, buildPath("web", "1"), bearer(tokenBuildA)...)
	_, missing := r.get(t, buildPath("web", "9"), bearer(tokenBuildA)...)
	if strings.Replace(missing, "web 9", "web 1", 1) != none || !strings.Contains(none, "not_found") {
		t.Errorf("an unreadable build is told from a missing one: %s and %s", none, missing)
	}
	if code, _ := r.get(t, buildPath("both", "1")); code != 401 {
		t.Errorf("anonymous = %d", code)
	}

	list := func(token, query string) string {
		t.Helper()
		code, body := r.get(t, builds.Path+query, bearer(token)...)
		if code != 200 {
			return fmt.Sprint(code)
		}
		var out []string
		for _, b := range jsonOf[struct{ Builds []buildBody }](t, body).Builds {
			out = append(out, b.Name+b.Number)
			if len(b.Artifacts) == 0 {
				t.Errorf("a build without a readable artifact is listed: %s", body)
			}
		}
		return strings.Join(out, " ")
	}
	of := func(repo, name, version string) string {
		return "?" + url.Values{"repository": {repo}, "package": {name}, "version": {version}}.Encode()
	}
	for _, tc := range []struct{ token, query, want string }{
		{tokenReader, "", "vault1 web1 both2 both1"},
		{tokenReader, "?name=both&limit=1", "both2"},
		{tokenBuildB, "", "web1 both2 both1"},
		{tokenBuildOnlyA, "", "both2 both1"},
		{tokenBuildOnlyA, "?limit=1", "both2"},
		{tokenBuildOnlyA, "?name=web", ""},
		{tokenReader, of("vault", "app-lib", "1.0.0"), "vault1 both1"},
		// That vault holds a copy, and that a build made it, is not told.
		{tokenBuildOnlyA, of("dev", "app-lib", "1.0.0"), "both1"},
		{tokenBuildOnlyA, of("dev", "app-lib", "9.0.0"), ""},
		{tokenBuildOnlyA, of("dev", "web-ui", "1.0.0"), "403"},
		{tokenBuildOnlyA, of("vault", "app-lib", "1.0.0"), "403"},
		{tokenBuildOnlyA, of("nope", "app-lib", "1.0.0"), "403"},
		{tokenReader, of("nope", "app-lib", "1.0.0"), "404"},
		{tokenPublish, "", ""},
		{tokenReader, "?names=both", "400"},
		{tokenReader, "?name=a&name=b", "400"},
		{tokenReader, "?limit=51", "400"},
		{tokenReader, "?before=0", "400"},
		{tokenReader, "?package=app-lib", "400"},
		{tokenReader, "?repository=dev&path=app-lib", "400"},
	} {
		if got := list(tc.token, tc.query); got != tc.want {
			t.Errorf("%s %s = %q, want %q", tc.token, tc.query, got, tc.want)
		}
	}
	// The cursor walks past what a reader may not see.
	var walked []string
	for at := ""; ; {
		_, body := r.get(t, builds.Path+"?limit=1"+at, bearer(tokenBuildOnlyA)...)
		page := jsonOf[struct {
			Builds     []buildBody
			NextBefore int64 `json:"next_before"`
		}](t, body)
		for _, b := range page.Builds {
			walked = append(walked, b.Name+b.Number)
		}
		if page.NextBefore == 0 {
			break
		}
		at = fmt.Sprintf("&before=%d", page.NextBefore)
	}
	if !slices.Equal(walked, []string{"both2", "both1"}) {
		t.Errorf("walked %v", walked)
	}

	// The diff shows readable artifacts of both only.
	type diffBody struct {
		Added, Removed []buildArtifact
		Changed        []struct{ From, To buildArtifact }
		Unchanged      int
		From, To       struct {
			Number string
			Hidden int `json:"hidden_artifacts"`
		}
	}
	diff := func(token string) diffBody {
		t.Helper()
		code, body := r.get(t, buildPath("both", "2")+"/diff?from=1", bearer(token)...)
		if code != 200 || token == tokenBuildOnlyA && (strings.Contains(body, "web-ui") || strings.Contains(body, "vault")) {
			t.Errorf("diff = %d %s", code, body)
		}
		return jsonOf[diffBody](t, body)
	}
	if d := diff(tokenReader); len(d.Changed) != 2 || len(d.Removed) != 1 || d.Removed[0].Repository != "vault" || len(d.Added) != 0 || d.From.Number != "1" {
		t.Errorf("diff = %+v", d)
	}
	if d := diff(tokenBuildOnlyA); len(d.Changed) != 1 || d.Changed[0].From.Version != "1.0.0" || d.Changed[0].To.Version != "2.0.0" || len(d.Removed) != 0 || d.From.Hidden != 2 || d.To.Hidden != 1 {
		t.Errorf("limited diff = %+v", d)
	}
	for q, want := range map[string]int{"?from=9": 404, "": 400, "?from=2": 200} {
		if code, body := r.get(t, buildPath("both", "2")+"/diff"+q, bearer(tokenReader)...); code != want {
			t.Errorf("diff%s = %d %s", q, code, body)
		}
	}
	if code, _ := r.get(t, buildPath("web", "1")+"/diff?from=1", bearer(tokenBuildA)...); code != 404 {
		t.Errorf("diff of an unreadable build = %d", code)
	}
}

// TestBuildAfterDelete: the record outlives a version and says it is gone;
// deleting the record takes the right to delete all it lists, and leaves
// them.
func TestBuildAfterDelete(t *testing.T) {
	r, store := buildsWorld(t)
	putVersion(t, r, store, "dev", "app-lib", "1.0.0", tgz("app-lib", "1.0.0"))
	putVersion(t, r, store, "dev", "app-cli", "1.0.0", tgz("app-cli", "1.0.0"))
	r.mustRecord(t, "app", "1", tokenBuildA, npmRef("dev", "app-lib", "1.0.0"), npmRef("dev", "app-cli", "1.0.0"))
	if _, err := store.DeleteHostedVersion(t.Context(), "dev", "app-lib", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	_, body := r.get(t, buildPath("app", "1"), bearer(tokenReader)...)
	b := jsonOf[buildBody](t, body)
	if len(b.Artifacts) != 2 || b.Artifacts[0].State != "present" || b.Artifacts[1].State != "gone" || len(b.Artifacts[1].Files) != 1 {
		t.Errorf("build = %s", body)
	}
	q := builds.Path + "?" + url.Values{"repository": {"dev"}, "package": {"app-lib"}, "version": {"1.0.0"}}.Encode()
	if _, body := r.get(t, q, bearer(tokenReader)...); !strings.Contains(body, `"name":"app"`) {
		t.Errorf("builds of a deleted version = %s", body)
	}
	// It is not promoted.
	if code, body := r.build(t, http.MethodPost, buildPath("app", "1")+"/promotions", tokenBuildOwner, `{"promotions":[{"from":"dev","to":"prod"}]}`); code != 404 || !strings.Contains(body, "not_attempted") {
		t.Errorf("promotion = %d %s", code, body)
	}
	for token, want := range map[string]int{"": 401, tokenBuildA: 403, tokenReader: 403, tokenBuildB: 404, tokenPublish: 404} {
		if code, body := r.build(t, http.MethodDelete, buildPath("app", "1"), token, ""); code != want {
			t.Errorf("DELETE with %q = %d %s, want %d", token, code, body, want)
		}
	}
	if code, body := r.build(t, http.MethodDelete, buildPath("app", "1"), tokenBuildOwner, ""); code != 204 {
		t.Fatalf("DELETE = %d %s", code, body)
	}
	if n := len(r.buildEvents(meta.ActionBuildDelete)); n != 2 {
		t.Errorf("%d audit events", n)
	}
	if _, err := store.GetHostedVersion(t.Context(), "dev", "app-cli", "1.0.0"); err != nil {
		t.Errorf("the version went with the record: %v", err)
	}
	if code, _ := r.build(t, http.MethodDelete, buildPath("app", "1"), tokenBuildOwner, ""); code != 404 {
		t.Errorf("second DELETE = %d", code)
	}
}

type promotedBody struct {
	Error, Code string
	Versions    []struct {
		From, To, Package, Version, Status, Error, Code, Rule, Stage string
		PromotionID                                                  int64 `json:"promotion_id"`
	}
}

func (b promotedBody) statuses() string {
	var out []string
	for _, v := range b.Versions {
		out = append(out, v.Package+"@"+v.Version+":"+v.Status)
	}
	return strings.Join(out, " ")
}

// TestPromoteBuild: every version passes the checks of a promotion before
// any is promoted, and what the build recorded is what is promoted.
func TestPromoteBuild(t *testing.T) {
	r, store := buildsWorld(t)
	old := func(name string) {
		p := tgz(name, "1.0.0")
		info, err := r.srv.blobs.Put(t.Context(), strings.NewReader(p), blob.Sum([]byte(p)))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.PutHosted(t.Context(), meta.HostedPublish{Repo: "dev", Name: name, Actor: "ci", Time: time.Now().Add(-30 * 24 * time.Hour), Claim: true,
			Version: &meta.HostedVersion{Version: "1.0.0", Metadata: []byte(`{}`)}, Files: []meta.HostedFile{{Path: p, Digest: info.Digest, Size: info.Size, SHA1: make([]byte, 20), Pin: info.Pin}}}); err != nil {
			t.Fatal(err)
		}
	}
	old("app-a")
	old("app-c")
	putVersion(t, r, store, "dev", "app-b", "1.0.0", tgz("app-b", "1.0.0")) // Young.
	putVersion(t, r, store, "dev", "secret", "1.0.0", tgz("secret", "1.0.0"))
	if _, err := store.PutHosted(t.Context(), meta.HostedPublish{Repo: "hosted-generic", Name: "app-x.bin", Actor: "ci", Time: time.Now(), Files: []meta.HostedFile{genericFile(t, r, "app-x.bin")}}); err != nil {
		t.Fatal(err)
	}
	r.mustRecord(t, "app", "1", tokenBuildA, npmRef("dev", "app-a", "1.0.0"), npmRef("dev", "app-b", "1.0.0"), npmRef("dev", "app-c", "1.0.0"),
		`{"repository":"hosted-generic","path":"app-x.bin"}`)
	r.mustRecord(t, "mixed", "1", tokenBuildOwner, npmRef("dev", "app-a", "1.0.0"), npmRef("dev", "secret", "1.0.0"))
	promote := func(build, token, body string) (int, promotedBody, string) {
		t.Helper()
		code, out := r.build(t, http.MethodPost, buildPath(build, "1")+"/promotions", token, body)
		return code, jsonOf[promotedBody](t, out), out
	}
	to := func(repo string) string {
		return `{"promotions":[{"from":"dev","to":"` + repo + `"}],"skip":["hosted-generic"]}`
	}
	held := func(repo string) int {
		n := 0
		for _, name := range []string{"app-a", "app-b", "app-c", "secret"} {
			if _, err := store.GetHostedVersion(t.Context(), repo, name, "1.0.0"); err == nil {
				n++
			}
		}
		return n
	}
	for _, tc := range []struct {
		what, build, token, body string
		code                     int
		says                     string
	}{
		{"anonymous", "app", "", to("prod"), 401, "token"},
		{"a repository not named", "app", tokenBuildA, `{"promotions":[{"from":"dev","to":"prod"}]}`, 400, "hosted-generic"},
		{"generic files", "app", tokenBuildA, `{"promotions":[{"from":"dev","to":"prod"},{"from":"hosted-generic","to":"prod"}]}`, 400, "skip"},
		{"a repository twice", "app", tokenBuildA, `{"promotions":[{"from":"dev","to":"prod"},{"from":"dev","to":"vault"}],"skip":["hosted-generic"]}`, 400, "twice"},
		{"a repository not in the build", "app", tokenBuildA, `{"promotions":[{"from":"dev","to":"prod"}],"skip":["hosted-generic","vault"]}`, 400, "vault"},
		{"nothing", "app", tokenBuildA, `{"skip":["dev","hosted-generic"]}`, 400, "nothing"},
		{"no target", "app", tokenBuildA, `{"promotions":[{"from":"dev"}],"skip":["hosted-generic"]}`, 400, "to"},
		{"move", "app", tokenBuildA, `{"promotions":[{"from":"dev","to":"prod","move":true}],"skip":["hosted-generic"]}`, 400, "move"},
		{"a reader", "app", tokenReader, to("prod"), 403, "failed"},
		{"another team", "app", tokenBuildB, to("prod"), 404, "no build"},
		{"with hidden artifacts", "mixed", tokenBuildA, `{"promotions":[{"from":"dev","to":"prod"}]}`, 403, "may not read"},
		{"no such target", "app", tokenBuildOwner, to("nope"), 404, "nope"},
		{"another format", "app", tokenBuildOwner, to("hosted-pypi"), 400, "format"},
	} {
		code, _, body := promote(tc.build, tc.token, tc.body)
		if code != tc.code || !strings.Contains(body, tc.says) || strings.Contains(body, "secret") {
			t.Errorf("%s = %d %s, want %d with %q", tc.what, code, body, tc.code, tc.says)
		}
	}
	// One version is refused by the target's policy: none is promoted, and
	// the answer says which.
	code, b, body := promote("app", tokenBuildA, to("gated"))
	if code != 422 || b.Code != "refused" || b.statuses() != "app-a@1.0.0:not_attempted app-b@1.0.0:failed app-c@1.0.0:not_attempted" ||
		b.Versions[1].Rule != "week" || b.Versions[1].Code != "refused" || held("gated") != 0 {
		t.Errorf("refused build = %d %s, %d promoted", code, body, held("gated"))
	}
	if n := len(r.buildEvents(meta.ActionPromoteRefuse)); n == 0 {
		t.Error("the refusal is not in the audit log")
	}
	// A target that holds other bytes under a version.
	putVersion(t, r, store, "vault", "app-c", "1.0.0", "other/bytes.tgz")
	if code, b, body := promote("app", tokenBuildA, to("vault")); code != 409 || !strings.HasSuffix(b.statuses(), "app-c@1.0.0:failed") || held("vault") != 1 {
		t.Errorf("conflicting build = %d %s", code, body)
	}
	// All of it, and again.
	if code, b, body := promote("app", tokenBuildA, to("prod")); code != 200 || b.statuses() != "app-a@1.0.0:promoted app-b@1.0.0:promoted app-c@1.0.0:promoted" ||
		b.Versions[0].PromotionID == 0 || b.Error != "" || held("prod") != 3 {
		t.Errorf("build = %d %s", code, body)
	}
	if code, b, body := promote("app", tokenBuildA, to("prod")); code != 200 || b.statuses() != "app-a@1.0.0:unchanged app-b@1.0.0:unchanged app-c@1.0.0:unchanged" {
		t.Errorf("again = %d %s", code, body)
	}
	if ps, err := store.ListPromotions(t.Context(), meta.PromotionFilter{}); err != nil || len(ps) != 3 {
		t.Errorf("%d promotions, %v", len(ps), err)
	}
	// The copies are found to come from the build.
	q := builds.Path + "?" + url.Values{"repository": {"prod"}, "package": {"app-a"}, "version": {"1.0.0"}}.Encode()
	if _, body := r.get(t, q, bearer(tokenReader)...); !strings.Contains(body, `"name":"app"`) {
		t.Errorf("builds of a promoted copy = %s", body)
	}
	// Other bytes than the build recorded are not promoted for it.
	if _, err := store.DeleteHostedVersion(t.Context(), "dev", "app-a", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	putVersion(t, r, store, "dev", "app-a", "1.0.0", "swapped/app-a.tgz")
	putVersion(t, r, store, "hosted-npm", "x", "1.0.0", "x/-/x-1.0.0.tgz")
	if code, b, body := promote("app", tokenBuildA, to("hosted-npm")); code != 409 || !strings.HasPrefix(b.statuses(), "app-a@1.0.0:failed app-b@1.0.0:not_attempted") || held("hosted-npm") != 0 {
		t.Errorf("swapped bytes = %d %s", code, body)
	}
}

// TestPromoteBuildFiles: the generic files of a build go with its versions,
// to the same path, as what the build recorded.
func TestPromoteBuildFiles(t *testing.T) {
	r, store := buildsWorld(t)
	put := func(path, content string) {
		t.Helper()
		f := genericFile(t, r, content)
		f.Path = path
		if _, err := store.PutHosted(t.Context(), meta.HostedPublish{Repo: "hosted-generic", Name: path, Actor: "ci", Time: time.Now(), Redeploy: true, Files: []meta.HostedFile{f}}); err != nil {
			t.Fatal(err)
		}
	}
	put("app-x.bin", "one")
	putVersion(t, r, store, "dev", "app-a", "1.0.0", tgz("app-a", "1.0.0"))
	r.mustRecord(t, "app", "1", tokenBuildA, npmRef("dev", "app-a", "1.0.0"), `{"repository":"hosted-generic","path":"app-x.bin"}`)
	const all = `{"promotions":[{"from":"dev","to":"prod"},{"from":"hosted-generic","to":"files-prod"}]}`
	for i, want := range []string{"app-a@1.0.0:promoted app-x.bin@:promoted", "app-a@1.0.0:unchanged app-x.bin@:unchanged"} {
		code, out := r.build(t, http.MethodPost, buildPath("app", "1")+"/promotions", tokenBuildA, all)
		if got := jsonOf[promotedBody](t, out).statuses(); code != 200 || got != want {
			t.Errorf("promotion %d = %d %s", i, code, out)
		}
	}
	if _, err := store.GetHostedFile(t.Context(), "files-prod", "app-x.bin"); err != nil {
		t.Errorf("not in the target: %v", err)
	}
	// Other bytes than the build recorded are not promoted for it.
	put("app-x.bin", "two")
	if code, out := r.build(t, http.MethodPost, buildPath("app", "1")+"/promotions", tokenBuildA, all); code != 409 || !strings.Contains(out, "app-x.bin") {
		t.Errorf("replaced since = %d %s", code, out)
	}
}
