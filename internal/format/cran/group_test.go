package cran

import (
	"bytes"
	"net/http"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

func TestGroup(t *testing.T) {
	e := newEnv(t)
	up := e.up.Add(t, src, "alpha", "1.0", nil)
	e.up.Add(t, src, "old", "0.5", nil)      // Refused by the first proxy.
	e.up.Add(t, src, "corptool", "9.9", nil) // An exclusive name on a proxy.
	e.up.Add(t, src, "shared", "5.0", nil)
	e.up2.Add(t, src, "alpha", "7.0", nil) // The same name on a later proxy.
	e.up2.Add(t, src, "old", "3.0", nil)   // What the first proxy withholds.
	e.up2.Add(t, src, "beta", "1.0", nil)
	e.up2.Add(t, src, "evilpkg", "1.0", nil)
	e.up2.Add(t, win, "beta", "1.0", nil) // A directory one member has.

	// A package comes from the first member that has it; one a member's
	// policy withholds comes from no later member.
	if got := e.available("all", src); got != "alpha 1.0, beta 1.0, shared 5.0" {
		t.Fatalf("index: %q", got)
	}
	if got := e.install("all", src, "alpha"); !bytes.Equal(got, up) {
		t.Fatal("alpha is not the first proxy's")
	}
	e.install("all", src, "beta")
	if got := e.available("all", win); got != "beta 1.0" {
		t.Fatalf("windows index: %q", got)
	}
	e.install("all", win, "beta")
	// A directory no proxy has is the hosted member's, which is empty.
	if got := e.available("all", "bin/windows/contrib/3.6"); got != "" {
		t.Fatalf("index of a directory no member has: %q", got)
	}
	e.want(http.StatusNotFound, "", http.MethodGet, "all", src+"/alpha_7.0.tar.gz", tokReader, nil)
	e.want(http.StatusForbidden, "too old", http.MethodGet, "all", src+"/old_0.5.tar.gz", tokReader, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "all", src+"/old_3.0.tar.gz", tokReader, nil) // The first proxy's answer.
	e.want(http.StatusNotFound, "", http.MethodGet, "all", src+"/corptool_9.9.tar.gz", tokReader, nil)
	e.want(http.StatusNotFound, "PACKAGES.gz", http.MethodGet, "all", src+"/PACKAGES.rds", tokReader, nil)
	e.want(http.StatusUnauthorized, "", http.MethodGet, "all", src+"/PACKAGES", "", nil)

	// A package the indexes no longer list has archived versions only.
	gone := e.up2.Archive(t, "gone", "1.0")
	e.up.Archive(t, "corpgone", "1.0")
	if got := e.get("all", src+"/Archive/gone/gone_1.0.tar.gz"); !bytes.Equal(got, gone) {
		t.Fatal("the archived package is not the second proxy's")
	}
	e.want(http.StatusNotFound, "", http.MethodGet, "all", src+"/Archive/corpgone/corpgone_1.0.tar.gz", tokReader, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "all", src+"/Archive/alpha/alpha_7.0.tar.gz", tokReader, nil)

	// An upload goes to the writable member, and its name is the hosted
	// member's from then on, whatever the proxies have.
	b := fakeupstream.CRANSource(t, "shared", "1.0", nil)
	e.put("all", src+"/shared_1.0.tar.gz", b)
	e.put("all", src+"/corptool_1.0.tar.gz", fakeupstream.CRANSource(t, "corptool", "1.0", nil))
	e.ahead.Store(int64(time.Minute))
	if got := e.available("all", src); got != "alpha 1.0, beta 1.0, corptool 1.0, shared 1.0" {
		t.Fatalf("index after the uploads: %q", got)
	}
	if got := e.install("all", src, "shared"); !bytes.Equal(got, b) {
		t.Fatal("shared is not the hosted member's")
	}
	if got := e.get("int", src+"/shared_1.0.tar.gz"); !bytes.Equal(got, b) {
		t.Fatal("the writable member does not have the upload")
	}
	e.want(http.StatusNotFound, "", http.MethodGet, "all", src+"/shared_5.0.tar.gz", tokReader, nil)
	// The claim outlives the version.
	e.want(http.StatusNoContent, "", http.MethodDelete, "int", src+"/shared_1.0.tar.gz", tokDeleter, nil)
	e.ahead.Store(int64(2 * time.Minute))
	if got := e.available("all", src); got != "alpha 1.0, beta 1.0, corptool 1.0" {
		t.Fatalf("index after the delete: %q", got)
	}
	e.want(http.StatusNotFound, "", http.MethodGet, "all", src+"/shared_5.0.tar.gz", tokReader, nil)

	// A member that fails fails the index, not a silent gap.
	e.up.SetDown(true)
	e.up.Add(t, mac, "alpha", "1.0", nil)
	if rec := e.do(http.MethodGet, "all", mac+"/PACKAGES", tokReader, nil); rec.Code < 500 {
		t.Fatalf("index with a member down: %d %s", rec.Code, rec.Body)
	}
}
