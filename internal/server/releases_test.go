package server

import (
	"crypto/ed25519"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/builds"
	"github.com/stowhouse/stowhouse/internal/bundle"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

func releasePath(name, version string) string {
	return builds.ReleasesPath + "/" + url.PathEscape(name) + "/" + version
}

func releaseDoc(entries ...string) string {
	return `{"entries":[` + strings.Join(entries, ",") + `]}`
}

type releaseBody struct {
	Name, Version string
	CreatedBy     string `json:"created_by"`
	Signed        *bool
	Entries       []buildArtifact
	Hidden        int `json:"hidden_entries"`
	Promotions    []struct {
		ID         int64
		PromotedBy string `json:"promoted_by"`
		Versions   []struct {
			From, To, Package, Version string
			PromotionID                int64 `json:"promotion_id"`
		}
		Hidden int `json:"hidden_versions"`
	}
}

func (r *running) mustRelease(t *testing.T, name, version, token string, entries ...string) releaseBody {
	t.Helper()
	code, body := r.build(t, http.MethodPut, releasePath(name, version), token, releaseDoc(entries...))
	if code != 201 {
		t.Fatalf("PUT release %s %s = %d %s", name, version, code, body)
	}
	return jsonOf[releaseBody](t, body)
}

func (r *running) promoteRelease(t *testing.T, name, token string, fromTo ...string) (int, promotedBody, string) {
	t.Helper()
	var routes []string
	for pair := range slices.Chunk(fromTo, 2) {
		routes = append(routes, fmt.Sprintf(`{"from":%q,"to":%q}`, pair[0], pair[1]))
	}
	code, out := r.build(t, http.MethodPost, releasePath(name, "1")+"/promotions", token, `{"promotions":[`+strings.Join(routes, ",")+`]}`)
	return code, jsonOf[promotedBody](t, out), out
}

// TestReleaseCreate: who may make a release of what, that it never changes,
// and that it is audited once in each repository.
func TestReleaseCreate(t *testing.T) {
	r, store := buildsWorld(t)
	putVersion(t, r, store, "dev", "app-a", "1.0.0", tgz("app-a", "1.0.0"))
	putVersion(t, r, store, "dev", "app-b", "1.0.0", tgz("app-b", "1.0.0"))
	putVersion(t, r, store, "dev", "web-a", "1.0.0", tgz("web-a", "1.0.0"))
	putVersion(t, r, store, "vault", "app-c", "1.0.0", tgz("app-c", "1.0.0"))
	putVersion(t, r, store, "hosted-maven", "com.acme:tool", "1.0-SNAPSHOT", "com/acme/tool/1.0-SNAPSHOT/tool-1.0.jar")
	a, b, c := npmRef("dev", "app-a", "1.0.0"), npmRef("dev", "app-b", "1.0.0"), npmRef("vault", "app-c", "1.0.0")
	got := r.mustRelease(t, "acme/app", "1.0", tokenBuildA, b, a, c)
	if len(got.Entries) != 3 || got.Entries[0].Package != "app-a" || got.Entries[0].State != "present" || len(got.Entries[0].Files) != 1 ||
		got.CreatedBy != "team-a" || got.Signed == nil || *got.Signed {
		t.Errorf("release = %+v", got)
	}
	if es := r.buildEvents(meta.ActionReleaseCreate); len(es) != 2 || !strings.Contains(strings.Join(es, ""), "with 2 versions") {
		t.Errorf("audited %q", es)
	}
	var many []string
	for i := range meta.MaxReleaseEntries + 1 {
		many = append(many, npmRef("dev", fmt.Sprintf("app-%d", i), "1.0.0"))
	}
	for _, tc := range []struct {
		what, name, version, token, body string
		code                             int
		says                             string
	}{
		{"again", "acme/app", "1.0", tokenBuildA, releaseDoc(a, c, b), 200, "present"},
		{"other entries", "acme/app", "1.0", tokenBuildA, releaseDoc(a, b), 409, "does not change"},
		{"no token", "acme/app", "1.1", "", releaseDoc(a), 401, "token"},
		{"a reader", "x", "1", tokenReader, releaseDoc(a), 403, "entries[0]"},
		{"another team's version", "x", "1", tokenBuildA, releaseDoc(a, npmRef("dev", "web-a", "1.0.0")), 403, "entries[1]"},
		{"another team's name", "acme/app", "1.1", tokenBuildB, releaseDoc(npmRef("dev", "web-a", "1.0.0")), 403, "use another name"},
		{"missing", "x", "1", tokenBuildA, releaseDoc(a, npmRef("dev", "app-a", "9.0.0")), 404, "entries[1]"},
		{"a proxy", "x", "1", tokenBuildOwner, releaseDoc(npmRef("npm", "app-a", "1.0.0")), 404, "no hosted repository"},
		{"twice", "x", "1", tokenBuildA, releaseDoc(a, a), 400, "twice"},
		{"nothing", "x", "1", tokenBuildA, releaseDoc(), 400, "0 entries"},
		{"too much", "x", "1", tokenBuildA, releaseDoc(many...), 400, "101 entries"},
		{"a snapshot", "x", "1", tokenBuildOwner, releaseDoc(npmRef("hosted-maven", "com.acme:tool", "1.0-SNAPSHOT")), 400, "SNAPSHOT"},
		{"a bad name", "-x", "1", tokenBuildA, releaseDoc(a), 400, "the release name"},
		{"a bad version", "x", "+1", tokenBuildA, releaseDoc(a), 400, "the release version"},
		{"an unknown field", "x", "1", tokenBuildA, `{"entries":[` + a + `],"notes":""}`, 400, "notes"},
	} {
		if code, body := r.build(t, http.MethodPut, releasePath(tc.name, tc.version), tc.token, tc.body); code != tc.code || !strings.Contains(body, tc.says) {
			t.Errorf("%s = %d %s, want %d with %q", tc.what, code, body, tc.code, tc.says)
		}
	}
	if code, body := r.get(t, releasePath("x", "1"), bearer(tokenBuildOwner)...); code != 404 {
		t.Errorf("a refused release = %d %s", code, body)
	}
	if n := len(r.buildEvents(meta.ActionReleaseCreate)); n != 2 {
		t.Errorf("%d events after refusals", n)
	}
}

// TestReleasePromote: whatever stops one version, by any check a promotion of
// its own makes, stops all of them; what the release pinned is what is
// promoted.
func TestReleasePromote(t *testing.T) {
	r, store := latestReleaseWorld(t)
	names := []string{"app-a", "app-b", "app-c"}
	var entries []string
	for _, n := range names {
		putVersion(t, r, store, "dev", n, "1.0.0", tgz(n, "1.0.0"))
		entries = append(entries, npmRef("dev", n, "1.0.0"))
	}
	r.mustRelease(t, "app", "1", tokenBuildA, entries...)
	held := func(repo string) (out []string) {
		for _, n := range names {
			if _, err := store.GetHostedVersion(t.Context(), repo, n, "1.0.0"); err == nil {
				out = append(out, n)
			}
		}
		return out
	}
	putVersion(t, r, store, "vault", "app-b", "1.0.0", "other/bytes.tgz")
	for _, tc := range []struct {
		what, token string
		to          []string
		code        int
		says        string
		statuses    string
		left        int
	}{
		{"no token", "", []string{"dev", "prod"}, 401, "token", "", 0},
		{"a reader", tokenReader, []string{"dev", "prod"}, 403, "failed", "app-a@1.0.0:failed app-b@1.0.0:failed app-c@1.0.0:failed", 0},
		{"another team", tokenBuildB, []string{"dev", "prod"}, 404, "no release", "", 0},
		{"no route", tokenBuildA, nil, 400, "repository dev", "", 0},
		{"a route too many", tokenBuildA, []string{"dev", "prod", "vault", "prod"}, 400, "vault", "", 0},
		{"into the source", tokenBuildA, []string{"dev", "dev"}, 400, "source and a target", "", 0},
		{"no such target", tokenBuildOwner, []string{"dev", "nope"}, 404, "nope", "app-a@1.0.0:failed app-b@1.0.0:failed app-c@1.0.0:failed", 0},
		{"a cache", tokenBuildOwner, []string{"dev", "npm"}, 400, "npm", "app-a@1.0.0:failed app-b@1.0.0:failed app-c@1.0.0:failed", 0},
		{"policy", tokenBuildA, []string{"dev", "gated"}, 422, "week", "app-a@1.0.0:failed app-b@1.0.0:failed app-c@1.0.0:failed", 0},
		{"other bytes in the target", tokenBuildA, []string{"dev", "vault"}, 409, "app-b", "app-a@1.0.0:not_attempted app-b@1.0.0:failed app-c@1.0.0:not_attempted", 1},
		{"quota of all together", tokenBuildA, []string{"dev", "small"}, 409, "quota", "app-a@1.0.0:not_attempted app-b@1.0.0:not_attempted app-c@1.0.0:not_attempted", 0},
	} {
		code, b, body := r.promoteRelease(t, "app", tc.token, tc.to...)
		if code != tc.code || !strings.Contains(body, tc.says) || b.statuses() != tc.statuses {
			t.Errorf("%s = %d %s, want %d with %q", tc.what, code, body, tc.code, tc.says)
		}
		if len(tc.to) == 2 && tc.to[0] != tc.to[1] && len(held(tc.to[1])) != tc.left {
			t.Errorf("%s left %v in %s", tc.what, held(tc.to[1]), tc.to[1])
		}
	}
	// Each of them alone is within the quota.
	if code, body := r.build(t, http.MethodPost, "/api/v1/promotions", tokenBuildA, `{"from":"dev","to":"small","package":"app-a","version":"1.0.0"}`); code != 201 {
		t.Errorf("one version = %d %s", code, body)
	}
	if es := strings.Join(r.buildEvents(meta.ActionPromoteRefuse), ""); !strings.Contains(es, `"week"`) || !strings.Contains(es, "small") {
		t.Errorf("refusals in the audit log: %s", es)
	}
	if n := len(r.buildEvents(meta.ActionReleasePromote)); n != 0 {
		t.Errorf("%d promotions audited before one", n)
	}

	// Two replicas, or one client twice: one does it, and the other is told
	// to retry or finds it done.
	var wg sync.WaitGroup
	codes := make([]int, 4)
	for i := range codes {
		wg.Go(func() { codes[i], _, _ = r.promoteRelease(t, "app", tokenBuildA, "dev", "prod") })
	}
	wg.Wait()
	if !slices.Contains(codes, 200) || slices.ContainsFunc(codes, func(c int) bool { return c != 200 && c != 409 }) || len(held("prod")) != 3 {
		t.Errorf("at once: %v, %v", codes, held("prod"))
	}
	if code, b, body := r.promoteRelease(t, "app", tokenBuildA, "dev", "prod"); code != 200 || b.statuses() != "app-a@1.0.0:unchanged app-b@1.0.0:unchanged app-c@1.0.0:unchanged" {
		t.Errorf("again = %d %s", code, body)
	}
	if ps, err := store.ListPromotions(t.Context(), meta.PromotionFilter{Repo: "prod"}); err != nil || len(ps) != 3 {
		t.Errorf("%d promotions, %v", len(ps), err)
	}
	if es := r.buildEvents(meta.ActionReleasePromote); len(es) != 1 || !strings.Contains(es[0], `"repo":"prod"`) || !strings.Contains(es[0], "3 were copied") {
		t.Errorf("audited %q", es)
	}
	if es := strings.Join(r.buildEvents(meta.ActionPromote), ""); strings.Count(es, `"release":"app 1"`) != 6 {
		t.Errorf("the versions' events: %s", es)
	}
	_, body := r.get(t, releasePath("app", "1"), bearer(tokenBuildOwner)...)
	if b := jsonOf[releaseBody](t, body); len(b.Promotions) != 1 || b.Promotions[0].PromotedBy != "team-a" || len(b.Promotions[0].Versions) != 3 || b.Promotions[0].Versions[1].PromotionID == 0 {
		t.Errorf("recorded %s", body)
	}

	// A version deleted since, and one published again with other bytes.
	if _, err := store.DeleteHostedVersion(t.Context(), "dev", "app-b", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		state string
		code  int
	}{{"gone", 404}, {"changed", 409}} {
		if step.state == "changed" {
			putVersion(t, r, store, "dev", "app-b", "1.0.0", "swapped/app-b.tgz")
		}
		if code, b, body := r.promoteRelease(t, "app", tokenBuildA, "dev", "hosted-npm"); code != step.code || b.statuses() != "app-a@1.0.0:not_attempted app-b@1.0.0:failed app-c@1.0.0:not_attempted" || len(held("hosted-npm")) != 0 {
			t.Errorf("%s = %d %s", step.state, code, body)
		}
		if _, body := r.get(t, releasePath("app", "1"), bearer(tokenReader)...); jsonOf[releaseBody](t, body).Entries[1].State != step.state {
			t.Errorf("shown %s, want %s", body, step.state)
		}
	}
}

// latestReleaseWorld is buildsWorld with the npm repository "small", which has
// room for two of three versions.
func latestReleaseWorld(t *testing.T) (*running, *fakeStore) {
	t.Helper()
	return buildsWorldWith(t, func(c *config.Config) {
		h := config.DefaultHosted()
		size := int64(len(tgz("app-a", "1.0.0")))
		c.Repositories = append(c.Repositories, config.Repository{Name: "small", Format: config.FormatNPM, Type: config.TypeHosted, Hosted: &h,
			Quota: &config.RepositoryQuota{MaxBytes: 2 * size}})
	})
}

// TestReleaseFormats promotes npm, an image by its tag and a generic file
// together, and refuses an image whose tag moved.
func TestReleaseFormats(t *testing.T) {
	r, store := buildsWorldWith(t, func(c *config.Config) {
		h := config.DefaultHosted()
		c.Repositories = append(c.Repositories, config.Repository{Name: "images-prod", Format: config.FormatOCI, Type: config.TypeHosted, Hosted: &h})
	})
	putVersion(t, r, store, "dev", "app-a", "1.0.0", tgz("app-a", "1.0.0"))
	if _, err := store.PutHosted(t.Context(), meta.HostedPublish{Repo: "hosted-generic", Name: "app-x.bin", Actor: "ci", Time: time.Now(), Files: []meta.HostedFile{genericFile(t, r, "app-x.bin")}}); err != nil {
		t.Fatal(err)
	}
	image := seedImage(t, r, store, "images", "app-img", "v1")
	r.mustRelease(t, "app", "1", tokenBuildA, npmRef("dev", "app-a", "1.0.0"), `{"repository":"hosted-generic","path":"app-x.bin"}`, npmRef("images", "app-img", "v1"))
	routes := []string{"dev", "prod", "hosted-generic", "files-prod", "images", "images-prod"}
	if code, _, body := r.promoteRelease(t, "app", tokenBuildA, "dev", "prod", "hosted-generic", "prod", "images", "images-prod"); code != 400 {
		t.Errorf("a file into npm = %d %s", code, body)
	}
	if code, b, body := r.promoteRelease(t, "app", tokenBuildA, routes...); code != 200 || strings.Count(b.statuses(), ":promoted") != 3 {
		t.Fatalf("promotion = %d %s", code, body)
	}
	if d, err := store.GetOCITag(t.Context(), "images-prod", "app-img", "v1"); err != nil || d != image {
		t.Errorf("tag in the target = %v, %v", d, err)
	}
	if _, err := store.GetHostedFile(t.Context(), "files-prod", "app-x.bin"); err != nil {
		t.Error(err)
	}
	if code, b, body := r.promoteRelease(t, "app", tokenBuildA, routes...); code != 200 || strings.Count(b.statuses(), ":unchanged") != 3 {
		t.Errorf("again = %d %s", code, body)
	}
	putImage(t, r, store, "images", "app-img", "v1", "two")
	if code, _, body := r.promoteRelease(t, "app", tokenBuildA, routes...); code != 409 || !strings.Contains(body, "the image the release recorded") {
		t.Errorf("a moved tag = %d %s", code, body)
	}
}

// TestReleaseReaders: a reader sees the entries and targets it may read, and
// how many others there are; the manifest names all, so it takes all.
func TestReleaseReaders(t *testing.T) {
	key, public := feedKey(t)
	t.Setenv("RELEASE_KEY", key)
	r, store := buildsWorldWith(t, func(c *config.Config) { c.Releases.SigningKeyEnvs = []string{"RELEASE_KEY"} })
	for _, n := range []string{"app-a", "web-a"} {
		putVersion(t, r, store, "dev", n, "1.0.0", tgz(n, "1.0.0"))
	}
	r.mustRelease(t, "both", "1", tokenBuildOwner, npmRef("dev", "app-a", "1.0.0"), npmRef("dev", "web-a", "1.0.0"))
	r.mustRelease(t, "web", "1", tokenBuildB, npmRef("dev", "web-a", "1.0.0"))
	if code, _, body := r.promoteRelease(t, "both", tokenBuildA, "dev", "prod"); code != 403 || strings.Contains(body, "web-a") {
		t.Errorf("a release in part unreadable = %d %s", code, body)
	}
	if code, _, body := r.promoteRelease(t, "both", tokenBuildOwner, "dev", "prod"); code != 200 {
		t.Fatalf("promotion = %d %s", code, body)
	}
	for _, tc := range []struct {
		token                    string
		visible, hidden, targets int
	}{{tokenReader, 2, 0, 2}, {tokenBuildA, 1, 1, 1}, {tokenBuildOnlyA, 1, 1, 0}} {
		_, body := r.get(t, releasePath("both", "1"), bearer(tc.token)...)
		b := jsonOf[releaseBody](t, body)
		targets := 0
		for _, p := range b.Promotions {
			targets += len(p.Versions)
		}
		if len(b.Entries) != tc.visible || b.Hidden != tc.hidden || (b.CreatedBy == "") != (tc.hidden > 0) || (b.Signed == nil) != (tc.hidden > 0) || targets != tc.targets {
			t.Errorf("%s is shown %s", tc.token, body)
		}
		if tc.hidden > 0 && (strings.Contains(body, "web-a") || strings.Contains(body, "owner")) || tc.token == tokenBuildOnlyA && strings.Contains(body, "prod") {
			t.Errorf("%s is told %s", tc.token, body)
		}
		for _, file := range []string{"/manifest", "/signature"} {
			if code, body := r.get(t, releasePath("both", "1")+file, bearer(tc.token)...); (code == 200) != (tc.hidden == 0) || code != 200 && code != 403 {
				t.Errorf("%s of %s = %d %s", file, tc.token, code, body)
			}
		}
	}
	_, none := r.get(t, releasePath("web", "1"), bearer(tokenBuildA)...)
	_, missing := r.get(t, releasePath("web", "9"), bearer(tokenBuildA)...)
	if strings.Replace(missing, "web 9", "web 1", 1) != none {
		t.Errorf("an unreadable release is told from a missing one: %s and %s", none, missing)
	}
	for _, tc := range []struct{ token, query, want string }{
		{tokenReader, "", "web both"}, {tokenBuildA, "", "both"}, {tokenBuildOnlyA, "?limit=1", "both"}, {tokenReader, "?name=web", "web"}, {tokenBuildA, "?name=web", ""},
	} {
		code, body := r.get(t, builds.ReleasesPath+tc.query, bearer(tc.token)...)
		var got []string
		for _, b := range jsonOf[struct{ Releases []releaseBody }](t, body).Releases {
			got = append(got, b.Name)
		}
		if code != 200 || strings.Join(got, " ") != tc.want {
			t.Errorf("list %s %s = %d %s", tc.token, tc.query, code, body)
		}
	}
	if code, _ := r.get(t, builds.ReleasesPath); code != 401 {
		t.Errorf("anonymous list = %d", code)
	}

	// Verified without the server.
	_, manifest := r.get(t, releasePath("both", "1")+"/manifest", bearer(tokenReader)...)
	_, sig := r.get(t, releasePath("both", "1")+"/signature", bearer(tokenReader)...)
	pem, err := os.ReadFile(public) //nolint:gosec // Written by the test.
	if err != nil {
		t.Fatal(err)
	}
	pub, err := bundle.ParsePublicKey(pem)
	if err != nil {
		t.Fatal(err)
	}
	m, id, err := builds.VerifyRelease([]byte(manifest), []byte(sig), []ed25519.PublicKey{pub})
	if err != nil || id != bundle.KeyID(pub) || m.Name != "both" || len(m.Entries) != 2 || m.Entries[0].Files[0].SHA256 != blob.Sum([]byte(tgz("app-a", "1.0.0"))).Hex() {
		t.Errorf("verified %+v by %s: %v", m, id, err)
	}
	if _, _, err := builds.VerifyRelease([]byte(strings.Replace(manifest, "app-a", "app-b", 1)), []byte(sig), []ed25519.PublicKey{pub}); err == nil {
		t.Error("a changed manifest verified")
	}
}
