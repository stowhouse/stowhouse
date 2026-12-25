package ansible

import (
	"bytes"
	"net/http"
	"strings"
	"testing"
)

func TestGroup(t *testing.T) {
	e := newEnv(t)
	up := e.up.Add(t, "acme", "web", "1.0.0", nil)
	e.up.Add(t, "acme", "web", "0.5.0", nil)
	e.up.Add(t, "corp", "tools", "9.9.9", nil) // An exclusive name on a proxy.
	e.up2.Add(t, "acme", "web", "7.0.0", nil)  // The same name on a later proxy.
	e.up2.Add(t, "other", "db", "1.0.0", nil)
	e.up.Add(t, "shared", "lib", "5.0.0", nil)

	var d apiRoot
	e.get("all", "", &d)
	if d.AvailableVersions["v3"] != "api/v3/" {
		t.Fatalf("root: %+v", d)
	}
	// A collection comes from the first member that has it, with the
	// policy of that member, and with links in the group.
	if got := e.versions("all", "acme", "web"); got != "1.0.0" {
		t.Fatalf("acme.web: %q", got)
	}
	var c collectionDoc
	e.get("all", collectionPath("acme", "web"), &c)
	if c.HighestVersion.Version != "1.0.0" || !strings.HasPrefix(c.HighestVersion.Href, base+"all/") || !strings.HasPrefix(c.VersionsURL, base+"all/") {
		t.Fatalf("collection: %+v", c)
	}
	if got := e.install("all", "acme", "web", "1.0.0"); !bytes.Equal(got, up) {
		t.Fatal("the tarball is not the first proxy's")
	}
	e.want(http.StatusNotFound, "", http.MethodGet, "all", downloadPath("acme", "web", "7.0.0"), tokReader, nil)
	e.want(http.StatusForbidden, "too old", http.MethodGet, "all", downloadPath("acme", "web", "0.5.0"), tokReader, nil)
	if got := e.versions("all", "other", "db"); got != "1.0.0" {
		t.Fatalf("other.db: %q", got)
	}
	e.install("all", "other", "db", "1.0.0")
	// An exclusive name never comes from a proxy.
	e.want(http.StatusNotFound, "", http.MethodGet, "all", versionsPath("corp", "tools"), tokReader, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "all", downloadPath("corp", "tools", "9.9.9"), tokReader, nil)
	// A publish goes to the writable member and is then the group's.
	b := e.push("all", "corp", "tools", "1.0.0", nil)
	if got := e.versions("all", "corp", "tools"); got != "1.0.0" {
		t.Fatalf("corp.tools: %q", got)
	}
	if got := e.install("all", "corp", "tools", "1.0.0"); !bytes.Equal(got, b) {
		t.Fatal("the tarball is not what was published")
	}
	if got := e.install("int", "corp", "tools", "1.0.0"); !bytes.Equal(got, b) {
		t.Fatal("the writable member does not have it")
	}
	// A name published to a hosted member is not taken from a proxy,
	// also after the version was deleted (a claim).
	e.push("all", "shared", "lib", "1.0.0", nil)
	if got := e.versions("all", "shared", "lib"); got != "1.0.0" {
		t.Fatalf("shared.lib: %q", got)
	}
	e.want(http.StatusNotFound, "", http.MethodGet, "all", downloadPath("shared", "lib", "5.0.0"), tokReader, nil)
	e.want(http.StatusNoContent, "", http.MethodDelete, "int", versionPath("shared", "lib", "1.0.0"), tokDeleter, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "all", versionsPath("shared", "lib"), tokReader, nil)
	e.want(http.StatusNotFound, "", http.MethodGet, "all", downloadPath("shared", "lib", "5.0.0"), tokReader, nil)
	// A proxy that is down may have the name: no later one is asked.
	e.up.SetDown(true)
	e.want(http.StatusServiceUnavailable, "", http.MethodGet, "all", versionsPath("fresh", "name"), tokReader, nil)
}
