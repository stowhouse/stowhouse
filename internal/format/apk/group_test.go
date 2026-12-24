package apk

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/inquiry"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

const groupRepos = `
  - {name: one, format: apk, type: proxy, upstream: {url: "%[1]s"}, apk: {keys: [%[K]], signing_key_env: APK_KEY}}
  - {name: two, format: apk, type: proxy, upstream: {url: "%[2]s"}, apk: {keys: [%[K]], filter_index: false}}
  - {name: strict, format: apk, type: proxy, upstream: {url: "%[1]s"}, policy: [deny-old], apk: {keys: [%[K]], filter_index: false}}
  - {name: some, format: apk, type: proxy, upstream: {url: "%[1]s", exclude: ["api"]}, apk: {keys: [%[K]], signing_key_env: APK_KEY}}
  - {name: int, format: apk, type: hosted, apk: {signing_key_env: APK_KEY}}
  - {name: all, format: apk, type: group, group: {members: [one, two, int], writable_member: int, exclusive: ["corp-*"]}, apk: {signing_key_env: APK_KEY_2}}
  - {name: refusing, format: apk, type: group, group: {members: [strict, two]}, apk: {signing_key_env: APK_KEY_2}}
  - {name: patterned, format: apk, type: group, group: {members: [some, two]}, apk: {signing_key_env: APK_KEY_2}}`

// TestGroupMerge: a package comes from one member, the first that has it,
// with all its versions, and from a hosted member before any proxy.
func TestGroupMerge(t *testing.T) {
	e := newEnv(t, groupRepos)
	one := e.up.Add(mainDir, pkg("web-1.0-r0"))
	e.up2.Add(mainDir, pkg("web-9.0-r0"))
	e.up2.Add(mainDir, pkg("lib-2.0-r0"))
	e.up2.Add(mainDir, pkg("app-99.0-r0"))
	e.up2.Add(mainDir, pkg("corp-secret-9.0-r0"))
	evil := pkg("evil-1.0-r0")
	evil.Provides = "corp-secret=99"
	e.up2.Add(mainDir, evil)
	e.up2.Add("v3.22/community/x86_64", pkg("extra-1.0-r0"))
	e.wantList("all", mainDir, tokReader, "web-1.0-r0 app-99.0-r0 lib-2.0-r0")
	e.wantList("all", "v3.22/community/x86_64", tokReader, "extra-1.0-r0")
	e.want(http.StatusNotFound, "", http.MethodGet, "all", "v3.22/testing/x86_64/APKINDEX.tar.gz", tokReader, nil)
	// A directory of hosted packages alone.
	e.wantList("all", "x86_64", tokReader, "")

	if !bytes.Equal(e.get("all", mainDir+"/web-1.0-r0.apk").Body.Bytes(), one) {
		t.Error("the package is not the first member's")
	}
	if e.audited(meta.ActionServe, "apk:web@1.0-r0.x86_64", "") != 1 {
		t.Error("the member did not audit the download")
	}
	for _, p := range []string{"web-9.0-r0", "corp-secret-9.0-r0", "nobody-1.0-r0"} {
		e.want(http.StatusNotFound, "", http.MethodGet, "all", mainDir+"/"+p+".apk", tokReader, nil)
	}
	e.get("all", mainDir+"/lib-2.0-r0.apk")
	// A package that is new upstream is found, though the members were
	// asked a moment ago.
	e.up2.Add(mainDir, pkg("fresh-1.0-r0"))
	e.get("all", mainDir+"/fresh-1.0-r0.apk")

	// A hosted package's name is never taken from a proxy, whatever the
	// version, the architecture, and however late the member is in the list.
	arm := pkg("app-1.0-r0")
	arm.Arch = "aarch64"
	e.want(http.StatusCreated, "", http.MethodPut, "all", "aarch64/app-1.0-r0.apk", tokWriter, fakeupstream.APKFile(t, arm))
	e.wantList("all", mainDir, tokReader, "web-1.0-r0 fresh-1.0-r0 lib-2.0-r0")
	e.up.Add("v3.22/main/aarch64", pkg("web-1.0-r0"))
	e.wantList("all", "v3.22/main/aarch64", tokReader, "app-1.0-r0 web-1.0-r0")
	e.get("all", "v3.22/main/aarch64/app-1.0-r0.apk")
	e.want(http.StatusNotFound, "", http.MethodGet, "all", mainDir+"/app-99.0-r0.apk", tokReader, nil)
	// The name stays claimed when its versions are gone, and cannot be
	// provided by another either.
	e.want(http.StatusNoContent, "", http.MethodDelete, "all", "aarch64/app-1.0-r0.apk", tokDeleter, nil)
	evil = pkg("evil-2.0-r0")
	evil.Provides = "app=99"
	e.up.Add(mainDir, evil)
	e.wantList("all", mainDir, tokReader, "web-1.0-r0 fresh-1.0-r0 lib-2.0-r0")

	e.want(http.StatusUnauthorized, "", http.MethodGet, "all", mainDir+"/APKINDEX.tar.gz", "", nil)
	e.want(http.StatusUnauthorized, "", http.MethodGet, "all", "keys/", "", nil)
	e.want(http.StatusForbidden, "", http.MethodPut, "all", "x86_64/web-1.0-r0.apk", tokReader, one)
	rec := e.get("all", mainDir+"/APKINDEX.tar.gz")
	for _, h := range []string{format.HeaderRefusedPackages, format.HeaderUpstreamPatterns} {
		if rec.Header().Get(h) != "" {
			t.Errorf("%s reaches a client", h)
		}
	}
	if again := e.do(http.MethodGet, "all", mainDir+"/APKINDEX.tar.gz", tokReader, nil, "If-None-Match", rec.Header().Get("ETag")); again.Code != http.StatusNotModified {
		t.Errorf("If-None-Match = %d", again.Code)
	}
}

// TestGroupRefusals: a package one member refuses, or its patterns keep
// out, does not come from a later member instead. The members do not filter
// their own indexes here, and the group's is filtered all the same.
func TestGroupRefusals(t *testing.T) {
	e := newEnv(t, groupRepos)
	e.up.Add(mainDir, pkg("web-1.0-r0"))
	e.up2.Add(mainDir, pkg("web-2.0-r0"))
	for _, up := range []*fakeupstream.APK{e.up, e.up2} {
		up.Add(mainDir, pkg("api-1.0-r0"))
	}
	e.wantList("refusing", mainDir, tokReader, "api-1.0-r0")
	e.want(http.StatusForbidden, "deny-old", http.MethodGet, "refusing", mainDir+"/web-1.0-r0.apk", tokReader, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "refusing", mainDir+"/web-2.0-r0.apk", tokReader, nil)

	e.wantList("patterned", mainDir, tokReader, "web-1.0-r0")
	e.want(http.StatusForbidden, "", http.MethodGet, "patterned", mainDir+"/api-1.0-r0.apk", tokReader, nil)
}

func TestGroupMemberFailure(t *testing.T) {
	e := newEnv(t, groupRepos)
	e.up.Add(mainDir, pkg("web-1.0-r0"))
	e.up2.SetFile("/"+mainDir+"/APKINDEX.tar.gz", []byte("<html>"))
	e.want(http.StatusBadGateway, "cannot be used", http.MethodGet, "all", mainDir+"/APKINDEX.tar.gz", tokReader, nil)
	// The first member answers without the failed one.
	e.get("all", mainDir+"/web-1.0-r0.apk")
	e.want(http.StatusBadGateway, "", http.MethodGet, "all", mainDir+"/lib-7.0-r0.apk", tokReader, nil)
}

func TestGroupScopedReader(t *testing.T) {
	e := newEnv(t, groupRepos)
	e.up.Add(mainDir, pkg("web-1.0-r0"))
	e.up.Add(mainDir, pkg("acme-x-1.0-r0"))
	e.up2.Add(mainDir, pkg("lib-1.0-r0"))
	e.wantList("all", mainDir, tokScoped, "acme-x-1.0-r0")
	e.want(http.StatusForbidden, "", http.MethodGet, "all", mainDir+"/web-1.0-r0.apk", tokScoped, nil)
	e.wantList("all", mainDir, tokReader, "acme-x-1.0-r0 web-1.0-r0 lib-1.0-r0")
}

// inquire asks repo about a package as the evaluation API does.
func (e *env) inquire(repo, p string, o inquiry.Options) (int, []inquiry.Event) {
	e.t.Helper()
	ctx, q := inquiry.With(e.t.Context(), o)
	req := httptest.NewRequestWithContext(ctx, http.MethodHead, format.MountPath(repo)+p, http.NoBody)
	req.SetBasicAuth("token", tokReader)
	rec := httptest.NewRecorder()
	e.h[repo].ServeHTTP(rec, req)
	return rec.Code, q.Events()
}

// TestInquiry: a group answers an inquiry by the member that has the
// package, also one that keeps it out, and clients are served afterwards
// what they would have been without it.
func TestInquiry(t *testing.T) {
	e := newEnv(t, groupRepos)
	e.up.Add(mainDir, pkg("web-1.0-r0"))
	e.up.Add(mainDir, pkg("web-2.0-r0"))
	e.up.Add(mainDir, pkg("api-1.0-r0"))
	e.up2.Add(mainDir, pkg("web-9.0-r0"))
	e.up2.Add(mainDir, pkg("api-9.0-r0"))
	e.up2.Add(mainDir, pkg("extra-1.0-r0"))
	e.push("int", "x86_64", pkg("app-1.0-r0"))
	e.up2.Add(mainDir, pkg("app-9.0-r0"))

	for _, repo := range []string{"refusing", "patterned", "all"} {
		code, events := e.inquire(repo, mainDir+"/web-2.0-r0.apk", inquiry.Options{})
		if code == http.StatusOK || len(events) == 0 || events[len(events)-1].Kind != inquiry.Missed {
			t.Errorf("%s with nothing cached = %d %+v, want a miss", repo, code, events)
		}
	}
	for _, tc := range []struct {
		repo, stem string
		want       int
	}{
		{"refusing", "web-2.0-r0", 200},
		{"refusing", "web-1.0-r0", 403}, // By the first member's policy.
		{"refusing", "web-9.0-r0", 404}, // The second is not asked.
		{"refusing", "extra-1.0-r0", 200},
		{"patterned", "api-1.0-r0", 403},
		{"patterned", "api-9.0-r0", 403},
		{"all", "app-1.0-r0", 200},
		{"all", "app-9.0-r0", 404}, // Claimed by the hosted member.
	} {
		for _, o := range []inquiry.Options{{Fetch: true}, {Fetch: true, Listing: true}, {}} {
			if code, events := e.inquire(tc.repo, mainDir+"/"+tc.stem+".apk", o); code != tc.want {
				t.Errorf("%s: %s, %+v = %d %+v, want %d", tc.repo, tc.stem, o, code, events, tc.want)
			}
		}
		if code := e.do(http.MethodGet, tc.repo, mainDir+"/"+tc.stem+".apk", tokReader, nil).Code; code != tc.want {
			t.Errorf("%s: download of %s = %d, want %d", tc.repo, tc.stem, code, tc.want)
		}
	}
	// No index was made of an inquiry.
	e.wantList("refusing", mainDir, tokReader, "api-1.0-r0 web-2.0-r0 app-9.0-r0 extra-1.0-r0")
	for _, repo := range []string{"one", "int", "refusing"} {
		p := mainDir
		if repo == "int" {
			p = "x86_64"
		}
		if code, _ := e.inquire(repo, p+"/APKINDEX.tar.gz", inquiry.Options{Fetch: true, Listing: true}); code != http.StatusInternalServerError {
			t.Errorf("an inquiry read the index of %s: %d", repo, code)
		}
	}
}
