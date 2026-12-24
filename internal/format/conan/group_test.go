package conan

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

// TestGroup: a name that is or was hosted, or is exclusive, never comes
// from a proxy, whatever its version.
func TestGroup(t *testing.T) {
	e := newEnv(t)
	first := e.up.Release(t, "zlib/1.3", "")
	e.up2.Release(t, "zlib/1.3", anHourAgo())
	e.up2.Release(t, "zlib/1.4", "")
	e.up.Release(t, "fmt/0.9", "")
	e.up2.Release(t, "fmt/0.9", "")
	e.up2.Release(t, "applib/9.0", "")
	e.up2.Release(t, "corplib/9.0", "")
	if got := e.latest("all", "v2/conans/zlib/1.3/_/_"); got != first {
		t.Errorf("latest = %s, want that of the first member", got)
	}
	if got := e.search("all", "zlib/*"); got != "zlib/1.3 zlib/1.4" {
		t.Errorf("search = %q", got)
	}
	// What the first proxy refuses does not come from the second.
	e.want(403, "too old", http.MethodGet, "all", "v2/conans/fmt/0.9/_/_/latest", tokReader, nil)
	if got := e.search("all", "fmt/*"); got != "" {
		t.Errorf("search = %q", got)
	}
	if got := e.search("all", "applib/*"); got != "applib/9.0" {
		t.Errorf("search = %q", got)
	}

	mine := e.recipe("mine")
	dir := e.pushRecipe("all", "applib/1.0", mine)
	asked := len(e.up2.Requests()) + len(e.up.Requests())
	for pattern, want := range map[string]string{"applib/*": "applib/1.0", "corplib/*": ""} {
		if got := e.search("all", pattern); got != want {
			t.Errorf("search %q = %q, want %q", pattern, got, want)
		}
	}
	for _, p := range []string{"v2/conans/applib/9.0/_/_/latest", "v2/conans/applib/9.0/_/_/revisions", "v2/conans/corplib/9.0/_/_/latest"} {
		e.want(404, "", http.MethodGet, "all", p, tokReader, nil)
	}
	if n := len(e.up2.Requests()) + len(e.up.Requests()); n != asked {
		t.Error("an upstream was asked for an internal name")
	}
	if got := e.search("all", "*lib*"); got != "applib/1.0 zlib/1.3 zlib/1.4" {
		t.Errorf("a wide search = %q", got)
	}
	e.want(200, "", http.MethodGet, "all", dir+"/files/conanfile.py", tokReader, nil)
	// Claimed: also when nothing of it is left.
	e.want(200, "", http.MethodDelete, "int", dir, tokDeleter, nil)
	e.want(404, "", http.MethodGet, "all", "v2/conans/applib/9.0/_/_/latest", tokReader, nil)
	if got := e.search("all", "applib/*"); got != "" {
		t.Errorf("search of a claimed name = %q", got)
	}
	e.want(403, "", http.MethodGet, "all", "v2/conans/zlib/1.3/_/_/latest", tokScoped, nil)
	e.want(403, "", http.MethodPut, "all", dir+"/files/conanfile.py", tokReader, nil)
}

// TestInquiry: the evaluation API learns what an install would be answered,
// and leaves no trace of having asked.
func TestInquiry(t *testing.T) {
	e := newEnv(t)
	rev := e.up.Release(t, "zlib/1.3", "")
	old := e.up.Release(t, "zlib/0.9", "")
	f := e.recipe("mine")
	e.pushRecipe("int", "corplib/1.0", f)
	ask := func(repo, name, vers string, o inquiry.Options) (int, []inquiry.Event) {
		p, ok := VersionPath(name, vers)
		if !ok {
			t.Fatalf("no path for %s %s", name, vers)
		}
		ctx, q := inquiry.With(t.Context(), o)
		req := httptest.NewRequestWithContext(ctx, http.MethodHead, format.MountPath(repo)+p, http.NoBody)
		req.Header.Set("Authorization", "Bearer "+tokReader)
		rec := httptest.NewRecorder()
		e.h[repo].ServeHTTP(rec, req)
		return rec.Code, q.Events()
	}
	before := len(e.audit.Lines(t))
	for _, repo := range []string{"one", "all"} {
		if code, events := ask(repo, "zlib", "1.3", inquiry.Options{}); code == http.StatusOK || len(events) == 0 || events[len(events)-1].Kind != inquiry.Missed {
			t.Errorf("%s with nothing cached = %d %+v, want a miss", repo, code, events)
		}
	}
	if n := len(e.up.Requests()); n != 0 {
		t.Errorf("an inquiry that may not fetch did: %q", e.up.Requests())
	}
	for _, c := range []struct {
		repo, name, vers string
		want             int
		judged           bool
	}{
		{"one", "zlib", "1.3", 200, true}, {"one", "zlib", "1.3#" + rev, 200, true}, {"all", "zlib", "1.3", 200, true},
		{"one", "zlib", "0.9", 403, true}, {"one", "zlib", "0.9#" + old, 403, true},
		{"one", "zlib", "2.0", 404, false}, {"one", "zlib", "1.3#" + old, 404, false},
		{"all", "corplib", "1.0", 200, true}, {"all", "corplib", "1.0#" + f.Revision, 200, true}, {"all", "corplib", "2.0", 404, false},
	} {
		code, events := ask(c.repo, c.name, c.vers, inquiry.Options{Fetch: true})
		judged := false
		for _, ev := range events {
			judged = judged || ev.Kind == inquiry.Judged
		}
		if code != c.want || judged != c.judged {
			t.Errorf("%s: %s %s = %d %+v, want %d", c.repo, c.name, c.vers, code, events, c.want)
		}
	}
	for _, p := range e.up.Requests() {
		if strings.Contains(p, "/files/") {
			t.Errorf("an inquiry fetched %s", p)
		}
	}
	if got := len(e.audit.Lines(t)); got != before {
		t.Errorf("inquiries were audited: %v", e.audit.Lines(t)[before:])
	}
	if arts, err := e.store.ListPackageArtifacts(t.Context(), "one", "zlib", 10); err != nil || len(arts) != 0 {
		t.Errorf("cached by an inquiry: %v %v", arts, err)
	}
	e.want(200, "", http.MethodGet, "all", fakeupstream.ConanDir("zlib/1.3")+"/revisions/"+rev+"/files/conanfile.py", tokReader, nil)
	if e.audited(meta.ActionServe, "conan:zlib@1.3#"+rev, "") != 1 {
		t.Error("the download after the inquiries was not audited")
	}
}
