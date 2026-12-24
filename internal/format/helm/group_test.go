package helm

import (
	"bytes"
	"net/http"
	"testing"

	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

const groupRepos = `
  - {name: one, format: helm, type: proxy, upstream: {url: "%[1]s"}}
  - {name: two, format: helm, type: proxy, upstream: {url: "%[2]s"}}
  - {name: strict, format: helm, type: proxy, upstream: {url: "%[1]s"}, policy: [deny-old]}
  - {name: some, format: helm, type: proxy, upstream: {url: "%[1]s", exclude: ["api"]}}
  - {name: int, format: helm, type: hosted}
  - {name: all, format: helm, type: group, group: {members: [one, two, int], writable_member: int, exclusive: ["corp-*"]}}
  - {name: refusing, format: helm, type: group, group: {members: [strict, two]}}
  - {name: patterned, format: helm, type: group, group: {members: [some, two]}}`

func TestGroupMerge(t *testing.T) {
	e := newEnv(t, groupRepos)
	one := e.up.Add(t, fakeupstream.HelmEntry{Name: "web", Version: "1.0.0"})
	e.up.Add(t, fakeupstream.HelmEntry{Name: "web", Version: "1.2.0"})
	e.up2.Add(t, fakeupstream.HelmEntry{Name: "web", Version: "v1.0.0"}) // the same version to Helm
	e.up2.Add(t, fakeupstream.HelmEntry{Name: "web", Version: "1.1.0"})
	e.up2.Add(t, fakeupstream.HelmEntry{Name: "corp-secret", Version: "9.0.0"})
	e.up2.Add(t, fakeupstream.HelmEntry{Name: "app", Version: "99.0.0"})
	e.wantIndex("all", tokReader, "app@99.0.0 web@1.2.0 web@1.1.0 web@1.0.0")

	// A hosted chart's name is never taken from a proxy, whatever the
	// version and however late the member comes in the list.
	app := fakeupstream.HelmChart(t, "app", "1.0.0", "")
	e.want(http.StatusCreated, "", http.MethodPut, "all", "app-1.0.0.tgz", tokWriter, app)
	e.wantIndex("all", tokReader, "app@1.0.0 web@1.2.0 web@1.1.0 web@1.0.0")
	e.want(http.StatusNotFound, "", http.MethodGet, "all", "charts/app/app-99.0.0.tgz", tokReader, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "all", "charts/corp-secret/corp-secret-9.0.0.tgz", tokReader, nil)
	if rec := e.want(http.StatusOK, "", http.MethodGet, "all", "charts/app/app-1.0.0.tgz", tokReader, nil); !bytes.Equal(rec.Body.Bytes(), app) {
		t.Error("the hosted chart was not served")
	}
	if x := e.index("all", tokReader); x.ServerInfo.ContextPath != "/base/repository/all" {
		t.Errorf("contextPath = %q, want the group's own", x.ServerInfo.ContextPath)
	}
	// The name stays claimed when its versions are gone.
	e.want(http.StatusNoContent, "", http.MethodDelete, "all", "charts/app/app-1.0.0.tgz", tokDeleter, nil)
	e.wantIndex("all", tokReader, "web@1.2.0 web@1.1.0 web@1.0.0")
	e.want(http.StatusNotFound, "", http.MethodGet, "all", "charts/app/app-99.0.0.tgz", tokReader, nil)

	if rec := e.want(http.StatusOK, "", http.MethodGet, "all", "charts/web/web-1.0.0.tgz", tokReader, nil); !bytes.Equal(rec.Body.Bytes(), one) {
		t.Error("the chart is not the first member's")
	}
	e.want(http.StatusOK, "", http.MethodGet, "all", "charts/web/web-1.1.0.tgz", tokReader, nil)
	if e.audited(meta.ActionServe, "helm:web@1.1.0", "") != 1 {
		t.Error("the member did not audit the download")
	}
	e.want(http.StatusUnauthorized, "", http.MethodGet, "all", indexFile, "", nil)
	e.want(http.StatusForbidden, "", http.MethodPut, "all", "app-1.0.0.tgz", tokReader, app)
	rec := e.do(http.MethodGet, "all", indexFile, tokReader, nil)
	for _, h := range []string{format.HeaderRefusedVersions, format.HeaderUpstreamPatterns} {
		if rec.Header().Get(h) != "" {
			t.Errorf("%s reaches a client", h)
		}
	}
}

// TestGroupRefusals checks that a version one member refuses, or a chart
// its patterns keep out, does not come from a later member instead.
func TestGroupRefusals(t *testing.T) {
	e := newEnv(t, groupRepos)
	for _, up := range []*fakeupstream.Helm{e.up, e.up2} {
		up.Add(t, fakeupstream.HelmEntry{Name: "web", Version: "1.0.0"})
		up.Add(t, fakeupstream.HelmEntry{Name: "web", Version: "2.0.0"})
		up.Add(t, fakeupstream.HelmEntry{Name: "api", Version: "1.0.0"})
	}
	e.up2.Add(t, fakeupstream.HelmEntry{Name: "web", Version: "1.5.0"})
	e.wantIndex("refusing", tokReader, "api@1.0.0 web@2.0.0 web@1.5.0")
	e.want(http.StatusForbidden, "deny-old", http.MethodGet, "refusing", "charts/web/web-1.0.0.tgz", tokReader, nil)
	e.want(http.StatusOK, "", http.MethodGet, "refusing", "charts/web/web-1.5.0.tgz", tokReader, nil)

	e.wantIndex("patterned", tokReader, "web@2.0.0 web@1.5.0 web@1.0.0")
	e.want(http.StatusForbidden, "", http.MethodGet, "patterned", "charts/api/api-1.0.0.tgz", tokReader, nil)
}

func TestGroupMemberFailure(t *testing.T) {
	e := newEnv(t, groupRepos)
	e.up.Add(t, fakeupstream.HelmEntry{Name: "web", Version: "1.0.0"})
	e.up2.SetIndex([]byte("<html>"))
	e.want(http.StatusBadGateway, "not a YAML mapping", http.MethodGet, "all", indexFile, tokReader, nil)
	// The first member answers without the failed one.
	e.want(http.StatusOK, "", http.MethodGet, "all", "charts/web/web-1.0.0.tgz", tokReader, nil)
	e.want(http.StatusBadGateway, "", http.MethodGet, "all", "charts/web/web-7.0.0.tgz", tokReader, nil)
}

func TestGroupScopedReader(t *testing.T) {
	e := newEnv(t, groupRepos)
	e.up.Add(t, fakeupstream.HelmEntry{Name: "web", Version: "1.0.0"})
	e.up.Add(t, fakeupstream.HelmEntry{Name: "acme-x", Version: "1.0.0"})
	e.wantIndex("all", tokScoped, "acme-x@1.0.0")
	e.want(http.StatusForbidden, "", http.MethodGet, "all", "charts/web/web-1.0.0.tgz", tokScoped, nil)
	e.wantIndex("all", tokReader, "acme-x@1.0.0 web@1.0.0")
}
