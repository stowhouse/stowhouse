package conda

import (
	"bytes"
	"net/http"
	"testing"

	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

const groupRepos = `
  - {name: one, format: conda, type: proxy, upstream: {url: "%[1]s"}}
  - {name: two, format: conda, type: proxy, upstream: {url: "%[2]s"}}
  - {name: strict, format: conda, type: proxy, upstream: {url: "%[1]s"}, policy: [deny-old]}
  - {name: some, format: conda, type: proxy, upstream: {url: "%[1]s", exclude: ["api"]}}
  - {name: int, format: conda, type: hosted}
  - {name: all, format: conda, type: group, group: {members: [one, two, int], writable_member: int, exclusive: ["corp-*"]}}
  - {name: refusing, format: conda, type: group, group: {members: [strict, two]}}
  - {name: patterned, format: conda, type: group, group: {members: [some, two]}}`

// TestGroupMerge: a package comes from one member, the first that has it,
// with all its versions, and from a hosted member before any proxy.
func TestGroupMerge(t *testing.T) {
	e := newEnv(t, groupRepos)
	one := e.up.Add(t, pkg("web-1.0-0"))
	e.up.Add(t, pkgFor("shared-1.0-0", "noarch"))
	e.up.Remove("linux-64", "web-0.9-0.conda")
	e.up2.Add(t, pkg("web-9.0-0"))
	e.up2.Add(t, pkg("shared-9.0-0"))
	e.up2.Add(t, pkg("lib-2.0-0"))
	e.up2.Add(t, pkg("app-99.0-0"))
	e.up2.Add(t, pkg("corp-secret-9.0-0"))
	e.up2.Remove("linux-64", "web-8.0-0.conda")
	e.up2.Remove("linux-64", "lib-1.0-0.conda")
	e.up2.AddOld(nil)
	// shared is the first member's, though it has it for noarch only.
	e.wantFiles("all", "linux-64", tokReader, "app-99.0-0.conda lib-2.0-0.conda web-1.0-0.conda")
	e.wantFiles("all", "noarch", tokReader, "old-tool-1.0-0.tar.bz2 shared-1.0-0.conda")
	e.wantFiles("all", "win-64", tokReader, "")
	d := e.repodata("all", "linux-64", tokReader)
	if len(d.Removed) != 2 || d.Removed[0] != "web-0.9-0.conda" || d.Removed[1] != "lib-1.0-0.conda" {
		t.Errorf("removed = %q", d.Removed)
	}

	if rec := e.want(http.StatusOK, "", http.MethodGet, "all", "linux-64/web-1.0-0.conda", tokReader, nil); !bytes.Equal(rec.Body.Bytes(), one) {
		t.Error("the package is not the first member's")
	}
	if e.audited(meta.ActionServe, "conda:web@1.0-0.linux-64", "") != 1 {
		t.Error("the member did not audit the download")
	}
	for _, p := range []string{"web-9.0-0", "shared-9.0-0", "corp-secret-9.0-0", "nobody-1.0-0"} {
		e.want(http.StatusNotFound, "", http.MethodGet, "all", "linux-64/"+p+".conda", tokReader, nil)
	}
	e.want(http.StatusOK, "", http.MethodGet, "all", "linux-64/lib-2.0-0.conda", tokReader, nil)
	// A package that is new upstream is found, though the members were
	// asked a moment ago.
	e.up2.Add(t, pkg("fresh-1.0-0"))
	e.want(http.StatusOK, "", http.MethodGet, "all", "linux-64/fresh-1.0-0.conda", tokReader, nil)

	// A hosted package's name is never taken from a proxy, whatever the
	// version, the platform, and however late the member is in the list.
	app := fakeupstream.CondaFile(t, pkgFor("app-1.0-0", "win-64"))
	e.want(http.StatusCreated, "", http.MethodPut, "all", "win-64/app-1.0-0.conda", tokWriter, app)
	e.wantFiles("all", "linux-64", tokReader, "fresh-1.0-0.conda lib-2.0-0.conda web-1.0-0.conda")
	e.wantFiles("all", "win-64", tokReader, "app-1.0-0.conda")
	e.want(http.StatusNotFound, "", http.MethodGet, "all", "linux-64/app-99.0-0.conda", tokReader, nil)
	// The name stays claimed when its versions are gone.
	e.want(http.StatusNoContent, "", http.MethodDelete, "all", "win-64/app-1.0-0.conda", tokDeleter, nil)
	e.wantFiles("all", "win-64", tokReader, "")
	e.wantFiles("all", "linux-64", tokReader, "fresh-1.0-0.conda lib-2.0-0.conda web-1.0-0.conda")
	e.want(http.StatusNotFound, "", http.MethodGet, "all", "linux-64/app-99.0-0.conda", tokReader, nil)

	e.want(http.StatusUnauthorized, "", http.MethodGet, "all", "linux-64/repodata.json", "", nil)
	e.want(http.StatusForbidden, "", http.MethodPut, "all", "win-64/app-1.0-0.conda", tokReader, app)
	e.want(http.StatusNotFound, "", http.MethodGet, "all", "label/main/linux-64/repodata.json", tokReader, nil)
	rec := e.do(http.MethodGet, "all", "linux-64/repodata.json", tokReader, nil)
	for _, h := range []string{format.HeaderRefusedPackages, format.HeaderUpstreamPatterns} {
		if rec.Header().Get(h) != "" {
			t.Errorf("%s reaches a client", h)
		}
	}
	if again := e.do(http.MethodGet, "all", "linux-64/repodata.json", tokReader, nil, "If-None-Match", rec.Header().Get("ETag")); again.Code != http.StatusNotModified {
		t.Errorf("If-None-Match = %d", again.Code)
	}
}

// TestGroupRefusals: a package one member refuses, or its patterns keep
// out, does not come from a later member instead.
func TestGroupRefusals(t *testing.T) {
	e := newEnv(t, groupRepos)
	e.up.Add(t, pkg("web-1.0-0"))
	e.up2.Add(t, pkg("web-2.0-0"))
	for _, up := range []*fakeupstream.Conda{e.up, e.up2} {
		up.Add(t, pkg("api-1.0-0"))
	}
	// deny-old refuses all the first member has of web.
	e.wantFiles("refusing", "linux-64", tokReader, "api-1.0-0.conda")
	e.want(http.StatusForbidden, "deny-old", http.MethodGet, "refusing", "linux-64/web-1.0-0.conda", tokReader, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "refusing", "linux-64/web-2.0-0.conda", tokReader, nil)

	e.wantFiles("patterned", "linux-64", tokReader, "web-1.0-0.conda")
	e.want(http.StatusForbidden, "", http.MethodGet, "patterned", "linux-64/api-1.0-0.conda", tokReader, nil)
}

func TestGroupMemberFailure(t *testing.T) {
	e := newEnv(t, groupRepos)
	e.up.Add(t, pkg("web-1.0-0"))
	e.up2.SetRepodata("linux-64", []byte("<html>"))
	e.want(http.StatusBadGateway, "cannot be used", http.MethodGet, "all", "linux-64/repodata.json", tokReader, nil)
	// The first member answers without the failed one.
	e.want(http.StatusOK, "", http.MethodGet, "all", "linux-64/web-1.0-0.conda", tokReader, nil)
	e.want(http.StatusBadGateway, "", http.MethodGet, "all", "linux-64/lib-7.0-0.conda", tokReader, nil)
}

func TestGroupScopedReader(t *testing.T) {
	e := newEnv(t, groupRepos)
	e.up.Add(t, pkg("web-1.0-0"))
	e.up.Add(t, pkg("acme-x-1.0-0"))
	e.wantFiles("all", "linux-64", tokScoped, "acme-x-1.0-0.conda")
	e.want(http.StatusForbidden, "", http.MethodGet, "all", "linux-64/web-1.0-0.conda", tokScoped, nil)
	e.wantFiles("all", "linux-64", tokReader, "acme-x-1.0-0.conda web-1.0-0.conda")
}
