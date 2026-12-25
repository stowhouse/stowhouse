package pub

import (
	"bytes"
	"net/http"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// TestGroup: a package comes from one member, hosted ones first, and a name
// that is or was hosted, or is exclusive, never from a proxy.
func TestGroup(t *testing.T) {
	e := newEnv(t)
	one := e.up.Add(t, "web", "1.0.0", nil)
	e.up2.Add(t, "web", "2.0.0", nil)
	db := e.up2.Add(t, "db", "1.0.0", nil)
	if got := e.versions("all", "web"); got != "1.0.0; 1.0.0" {
		t.Errorf("versions %q, want those of the first proxy", got)
	}
	if !bytes.Equal(e.install("all", "web", "1.0.0"), one) || !bytes.Equal(e.install("all", "db", "1.0.0"), db) {
		t.Error("another archive")
	}
	e.want(404, "", "GET", "all", archivePath("web", "2.0.0"), tokReader, nil)
	var v versionDoc
	e.get("all", versionPath("db", "1.0.0"), &v)
	if v.ArchiveURL != base+"all/"+archivePath("db", "1.0.0") {
		t.Errorf("a version's archive is at %s", v.ArchiveURL)
	}
	var adv advisoriesDoc
	e.get("all", advisoriesPath("db"), &adv)
	// Why a package has nothing left comes through.
	e.up.Add(t, "old", "0.1.0", nil)
	e.want(403, "too old", "GET", "all", listingPath("old"), tokReader, nil)

	// Published through the group, to its writable member.
	mine, _ := fakeupstream.PubPackage(t, "db", "3.0.0", nil)
	if rec := e.publish("all", tokWriter, mine); rec.Code != 200 || !strings.Contains(rec.Body.String(), "Published db 3.0.0 to int") {
		t.Fatalf("publish through the group: %d %s", rec.Code, rec.Body)
	}
	if rec := e.publish("all", tokReader, mine); rec.Code != 403 {
		t.Errorf("publish through the group with a token that reads: %d %s", rec.Code, rec.Body)
	}
	if rec := e.publish("all", "", mine); rec.Code != 401 || !strings.HasPrefix(rec.Header().Get("WWW-Authenticate"), "Bearer ") {
		t.Errorf("publish through the group without a token: %d %s", rec.Code, rec.Body)
	}
	if got := e.versions("all", "db"); got != "3.0.0; 3.0.0" {
		t.Errorf("a hosted name's versions: %q", got)
	}
	if !bytes.Equal(e.install("all", "db", "3.0.0"), mine) {
		t.Error("another archive of a hosted name")
	}
	e.want(200, "", "GET", "two", archivePath("db", "1.0.0"), tokReader, nil)
	e.want(404, "", "GET", "all", archivePath("db", "1.0.0"), tokReader, nil)
	e.want(404, "", "GET", "all", versionPath("db", "1.0.0"), tokReader, nil)
	// Claimed: also when nothing of it is left.
	e.want(204, "", "DELETE", "int", archivePath("db", "3.0.0"), tokDeleter, nil)
	e.want(404, "", "GET", "all", listingPath("db"), tokReader, nil)
	e.want(404, "", "GET", "all", archivePath("db", "1.0.0"), tokReader, nil)
	// Exclusive.
	e.up.Add(t, "corp_x", "1.0.0", nil)
	e.want(200, "", "GET", "one", listingPath("corp_x"), tokReader, nil)
	e.want(404, "", "GET", "all", listingPath("corp_x"), tokReader, nil)
	e.want(404, "", "GET", "all", archivePath("corp_x", "1.0.0"), tokReader, nil)
	// A member's refusal is final.
	e.up.Add(t, "web", "0.5.0", nil)
	e.want(403, "too old", "GET", "all", archivePath("web", "0.5.0"), tokReader, nil)
	e.want(404, "", "GET", "all", "api/other", tokReader, nil)
	e.want(http.StatusMethodNotAllowed, "", "GET", "one", newPath, tokWriter, nil)
}

// TestGroupMove: a member's document that is not what the group expects.
func TestGroupMove(t *testing.T) {
	f := ref{kind: kindListing, name: "web"}
	for name, doc := range map[string]string{
		"another package":      `{"name":"other","versions":[]}`,
		"an archive elsewhere": `{"name":"web","versions":[{"version":"1.0.0","archive_url":"https://evil/x.tar.gz","pubspec":{}}]}`,
		"a latest elsewhere":   `{"name":"web","latest":{"version":"1.0.0","archive_url":"https://evil/x.tar.gz","pubspec":{}},"versions":[]}`,
		"not JSON":             `<html>`,
	} {
		if _, err := move([]byte(doc), f, "https://s/repository/m/", "https://s/repository/g/"); err == nil {
			t.Errorf("%s: moved", name)
		}
	}
	b, err := move([]byte(`{"name":"web","versions":[{"version":"1.0.0","archive_url":"https://s/repository/m/packages/web/versions/1.0.0.tar.gz","pubspec":{"name":"web"}}]}`),
		f, "https://s/repository/m/", "https://s/repository/g/")
	if err != nil || !strings.Contains(string(b), `"archive_url":"https://s/repository/g/packages/web/versions/1.0.0.tar.gz"`) {
		t.Errorf("%s, %v", b, err)
	}
}
