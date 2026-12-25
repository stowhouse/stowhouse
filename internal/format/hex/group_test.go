package hex

import (
	"bytes"
	"net/http"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// TestGroup: a package comes from one member, a hosted one first, under
// the group's name and signature.
func TestGroup(t *testing.T) {
	e := newEnv(t)
	up := e.up.Add(t, pkgOf("alpha", "1.0.0"))
	e.up.Add(t, pkgOf("old", "0.5.0"))       // Refused by the first proxy.
	e.up.Add(t, pkgOf("corp_tool", "9.9.0")) // An exclusive name on a proxy.
	e.up.Add(t, pkgOf("shared", "5.0.0"))
	e.up2.Add(t, pkgOf("alpha", "7.0.0")) // The same name on a later proxy.
	e.up2.Add(t, pkgOf("old", "3.0.0"))   // What the first proxy withholds.
	beta := e.up2.Add(t, pkgOf("beta", "1.0.0"))
	e.up2.Add(t, pkgOf("evil_pkg", "1.0.0"))

	if got := e.releases("all", "alpha"); got != "1.0.0" {
		t.Fatalf("alpha: %q", got)
	}
	if got := e.get("all", "tarballs/alpha-1.0.0.tar"); !bytes.Equal(got, up) {
		t.Fatal("alpha is not the first proxy's")
	}
	if got := e.get("all", "tarballs/beta-1.0.0.tar"); !bytes.Equal(got, beta) || e.releases("all", "beta") != "1.0.0" {
		t.Fatal("beta is not the second proxy's")
	}
	e.want(http.StatusNotFound, "", http.MethodGet, "all", "tarballs/alpha-7.0.0.tar", tokReader, nil)
	// A package whose releases the first proxy refuses comes from no
	// later member.
	if got := e.releases("all", "old"); got != "" {
		t.Fatalf("old: %q", got)
	}
	e.want(http.StatusForbidden, "too old", http.MethodGet, "all", "tarballs/old-0.5.0.tar", tokReader, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "all", "tarballs/old-3.0.0.tar", tokReader, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "all", "packages/corp_tool", tokReader, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "all", "tarballs/corp_tool-9.9.0.tar", tokReader, nil)
	e.want(http.StatusForbidden, "", http.MethodGet, "all", "packages/evil_pkg", tokReader, nil)
	e.want(http.StatusUnauthorized, "", http.MethodGet, "all", "names", "", nil)
	if got := e.listed("all", tokReader); got != "alpha: 1.0.0, beta: 1.0.0, old: 0.5.0, shared: 5.0.0" {
		t.Fatalf("indexes: %q", got)
	}
	if bytes.Equal(e.get("all", "public_key"), e.get("one", "public_key")) {
		t.Fatal("the group serves a member's key")
	}

	// A publish goes to the writable member, and its name is the hosted
	// member's from then on, whatever the proxies have.
	b, _, _ := fakeupstream.HexTarball(t, pkgOf("shared", "1.0.0"))
	if rec := e.publish("all", "shared", tokWriter, b); rec.Code != http.StatusCreated {
		t.Fatalf("publish through the group = %d %q", rec.Code, rec.Body)
	}
	e.mustPublish("all", pkgOf("corp_tool", "1.0.0"))
	e.ahead.Store(int64(time.Minute))
	if got := e.releases("all", "shared"); got != "1.0.0" {
		t.Fatalf("shared after the publish: %q", got)
	}
	if got := e.get("all", "tarballs/shared-1.0.0.tar"); !bytes.Equal(got, b) {
		t.Fatal("shared is not the hosted member's")
	}
	if got := e.get("int", "tarballs/shared-1.0.0.tar"); !bytes.Equal(got, b) {
		t.Fatal("the writable member does not have the publish")
	}
	e.want(http.StatusNotFound, "", http.MethodGet, "all", "tarballs/shared-5.0.0.tar", tokReader, nil)
	if got := e.listed("all", tokReader); got != "alpha: 1.0.0, beta: 1.0.0, corp_tool: 1.0.0, old: 0.5.0, shared: 1.0.0" {
		t.Fatalf("indexes after the publishes: %q", got)
	}
	if got := e.listed("all", tokScoped); got != "corp_tool: 1.0.0" {
		t.Fatalf("indexes of a token for corp*: %q", got)
	}
	e.want(http.StatusOK, `"name":"shared"`, http.MethodGet, "all", "api/packages/shared", tokReader, nil)
	// The claim outlives the release.
	e.want(http.StatusNoContent, "", http.MethodDelete, "all", "api/packages/shared/releases/1.0.0", tokDeleter, nil)
	e.ahead.Store(int64(2 * time.Minute))
	if got := e.releases("all", "shared"); got != "" {
		t.Fatalf("shared after the delete: %q", got)
	}
	e.want(http.StatusNotFound, "", http.MethodGet, "all", "tarballs/shared-5.0.0.tar", tokReader, nil)

	// A member that cannot say whether a package is its own is not
	// passed over.
	e.up.SetDown(true)
	e.want(http.StatusServiceUnavailable, "", http.MethodGet, "all", "packages/gamma", tokReader, nil)
}
