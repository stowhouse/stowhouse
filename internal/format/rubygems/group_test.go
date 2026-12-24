package rubygems

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/inquiry"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

const groupRepos = `
  - {name: one, format: rubygems, type: proxy, upstream: {url: "%[1]s"}, policy: [deny-old]}
  - {name: two, format: rubygems, type: proxy, upstream: {url: "%[2]s"}}
  - {name: narrow, format: rubygems, type: proxy, upstream: {url: "%[1]s", exclude: [secret]}}
  - {name: int, format: rubygems, type: hosted}
  - {name: all, format: rubygems, type: group, group: {members: [one, two, int], writable_member: int, exclusive: ["corp-*"]}}
  - {name: patterned, format: rubygems, type: group, group: {members: [narrow, two]}}`

func TestGroup(t *testing.T) {
	e := newEnv(t, groupRepos)
	for _, g := range []fakeupstream.Gem{gem("web", "1.0"), gem("web", "2.0"), gem("banned", "1.0"), gem("lib", "1.0"), gem("secret", "1.0")} {
		e.up.Add(t, g)
	}
	for _, g := range []fakeupstream.Gem{gem("web", "9.0"), gem("banned", "9.0"), gem("extra", "1.0"), gem("app", "9.0"), gem("secret", "9.0"), gem("corp-x", "9.0")} {
		e.up2.Add(t, g)
	}
	e.want(http.StatusOK, "app (1.0)", http.MethodPost, "all", "api/v1/gems", tokWriter, fakeupstream.GemFile(t, gem("app", "1.0")))

	// Each gem comes from the first that has it, what it refuses included.
	e.wantVersions("all", tokReader, "app 1.0; web 2.0; lib 1.0; secret 1.0; extra 1.0", "web")
	e.get("all", "", tokReader)
	e.wantInfo("all", "web", "2.0")
	e.wantInfo("all", "banned", "")
	e.wantInfo("all", "extra", "1.0")
	e.wantInfo("all", "app", "1.0")
	if got := e.get("all", "names", tokReader).Body.String(); got != "---\napp\nextra\nlib\nsecret\nweb\n" {
		t.Errorf("names = %q", got)
	}
	for p, want := range map[string]int{
		"gems/web-2.0.gem": 200, "gems/web-1.0.gem": 403, "gems/web-9.0.gem": 404, "gems/extra-1.0.gem": 200, "gems/banned-9.0.gem": 404, "gems/app-1.0.gem": 200, "gems/app-9.0.gem": 404,
		"gems/corp-x-9.0.gem": 404, "info/corp-x": 404,
		quickDir + "web-2.0.gemspec.rz": 200, quickDir + "app-1.0.gemspec.rz": 200, quickDir + "app-9.0.gemspec.rz": 404, "info/none": 404,
	} {
		if got := e.do(http.MethodGet, "all", p, tokReader, nil).Code; got != want {
			t.Errorf("%s = %d, want %d", p, got, want)
		}
	}
	// The member serves it, and records so.
	if e.audited(meta.ActionServe, "rubygems:web@2.0", "") != 1 {
		t.Error("the download is not audited")
	}
	// What a member's patterns keep out comes from no other.
	e.wantVersions("patterned", tokReader, "web 1.0; web 2.0; banned 1.0; lib 1.0; extra 1.0; app 9.0; corp-x 9.0")
	e.wantInfo("patterned", "secret", "")
	e.want(http.StatusForbidden, "upstream patterns", http.MethodGet, "patterned", "gems/secret-9.0.gem", tokReader, nil)

	// A name that was published here stays internal.
	e.want(http.StatusOK, "", http.MethodDelete, "all", "api/v1/gems/yank", tokDeleter, []byte("gem_name=app&version=1.0"))
	e.wantVersions("all", tokReader, "web 2.0; lib 1.0; secret 1.0; extra 1.0", "web")
	e.want(http.StatusNotFound, "", http.MethodGet, "all", "info/app", tokReader, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "all", "gems/app-9.0.gem", tokReader, nil)

	// What the upstream adds comes behind what clients have.
	before := e.get("all", "versions", tokReader).Body.String()
	e.up2.Add(t, gem("extra", "1.1"))
	if after := e.get("all", "versions", tokReader).Body.String(); !strings.HasPrefix(after, before) || !strings.Contains(after, "extra 1.1") {
		t.Errorf("versions = %q, and before %q", after, before)
	}
	// A member that withholds another gem changes the merge, though its own
	// file is the same.
	e.up.Add(t, gem("web", "1.5"))
	e.up.Add(t, gem("banned", "1.1"))
	e.up2.Add(t, gem("newer", "1.0"))
	e.wantVersions("all", tokReader, "web 2.0; lib 1.0; secret 1.0; extra 1.0; extra 1.1; newer 1.0", "web")

	e.wantVersions("all", tokScoped, "")
	e.want(http.StatusForbidden, "", http.MethodGet, "all", "info/web", tokScoped, nil)
	e.want(http.StatusForbidden, "", http.MethodGet, "all", "gems/web-2.0.gem", tokScoped, nil)
	e.want(http.StatusUnauthorized, "", http.MethodGet, "all", "versions", "", nil)

	// An index without a member's gems would be taken for the whole.
	e.up2.SetFile("/versions", []byte("broken"))
	e.want(http.StatusBadGateway, "", http.MethodGet, "all", "versions", tokReader, nil)
	e.get("all", "gems/lib-1.0.gem", tokReader)
}

// TestGroupWithheld: a gem that a member begins to withhold is no longer
// taken from the next, though the member's own file does not change.
func TestGroupWithheld(t *testing.T) {
	e := newEnv(t, groupRepos)
	e.up.Add(t, gem("lib", "1.0"))
	e.up2.Add(t, gem("banned", "9.0"))
	e.wantVersions("all", tokReader, "lib 1.0; banned 9.0")
	e.up.Add(t, gem("banned", "1.0"))
	e.wantVersions("all", tokReader, "lib 1.0")
}

// inquire asks repo about a gem as the evaluation API does.
func (e *env) inquire(repo, p string, o inquiry.Options) (int, []inquiry.Event) {
	e.t.Helper()
	ctx, q := inquiry.With(e.t.Context(), o)
	req := httptest.NewRequestWithContext(ctx, http.MethodHead, format.MountPath(repo)+p, http.NoBody)
	req.SetBasicAuth("token", tokReader)
	rec := httptest.NewRecorder()
	e.h[repo].ServeHTTP(rec, req)
	return rec.Code, q.Events()
}

// TestInquiry: an inquiry is answered as a client would be, and clients
// are served, and refusals recorded, afterwards as without it.
func TestInquiry(t *testing.T) {
	e := newEnv(t, groupRepos)
	e.up.Add(t, gem("web", "1.0"))
	e.up.Add(t, gem("web", "2.0"))
	e.up2.Add(t, gem("web", "9.0"))
	e.up2.Add(t, gem("extra", "1.0"))
	e.push("int", gem("app", "1.0"))
	e.up2.Add(t, gem("app", "9.0"))
	if code, events := e.inquire("all", "gems/web-2.0.gem", inquiry.Options{}); code == http.StatusOK || len(events) == 0 || events[len(events)-1].Kind != inquiry.Missed {
		t.Errorf("with nothing cached = %d %+v, want a miss", code, events)
	}
	for full, want := range map[string]int{"web-2.0": 200, "web-1.0": 403, "web-9.0": 404, "extra-1.0": 200, "app-1.0": 200, "app-9.0": 404} {
		for _, o := range []inquiry.Options{{Fetch: true}, {Fetch: true, Listing: true}, {}} {
			if code, events := e.inquire("all", "gems/"+full+".gem", o); code != want {
				t.Errorf("%s, %+v = %d %+v, want %d", full, o, code, events, want)
			}
		}
	}
	if code, _ := e.inquire("one", "info/web", inquiry.Options{Fetch: true, Listing: true}); code != http.StatusOK {
		t.Errorf("an inquiry of the info file = %d", code)
	}
	if n := e.audited(meta.ActionDecision, "rubygems:web@1.0", ""); n != 0 {
		t.Errorf("inquiries were audited %d times", n)
	}
	// The first client to ask leaves the record an inquiry did not.
	e.wantInfo("one", "web", "2.0")
	if n := e.audited(meta.ActionDecision, "rubygems:web@1.0", "deny-old"); n != 1 {
		t.Errorf("%d refusals audited, want 1", n)
	}
	for _, repo := range []string{"one", "int", "all"} {
		if code, _ := e.inquire(repo, "versions", inquiry.Options{Fetch: true, Listing: true}); code != http.StatusInternalServerError {
			t.Errorf("an inquiry read the catalog of %s: %d", repo, code)
		}
	}
	e.wantVersions("all", tokReader, "app 1.0; web 2.0; extra 1.0", "web")
}
