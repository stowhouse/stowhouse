package swift

import (
	"bytes"
	"net/url"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// TestGroup: a package comes from one member, hosted ones first, and one
// that is or was hosted, or is exclusive, never from a proxy.
func TestGroup(t *testing.T) {
	e := newEnv(t)
	src := "https://github.com/mona/db"
	md := map[string]any{"metadata": map[string]any{"repositoryURLs": []string{src}}}
	one := e.up.Add(t, "mona", "web", "1.0.0", nil)
	e.up2.Add(t, "mona", "web", "2.0.0", nil)
	db := e.up2.AddArchive("mona", "db", "1.0.0", library(t, "db", "1.0.0"), md)
	if got := e.versions("all", "mona/web"); got != "1.0.0; 1.0.0" {
		t.Errorf("releases %q, want those of the first proxy", got)
	}
	if !bytes.Equal(e.install("all", "mona/web", "1.0.0"), one) || !bytes.Equal(e.install("all", "mona/db", "1.0.0"), db) {
		t.Error("another archive")
	}
	e.want(404, "", "GET", "all", "mona/web/2.0.0.zip", tokReader, nil)
	var v versionDoc
	e.get("all", "mona/db/1.0.0", &v)
	// The links of a member lead to the group.
	rec := e.want(200, "// db 1.0.0", "GET", "all", "mona/db/1.0.0/Package.swift", tokReader, nil)
	at := base + "all/mona/db/1.0.0/Package.swift"
	if l := rec.Header().Get("Link"); !strings.Contains(l, `<`+at+`?swift-version=5.9>; rel="alternate"`) || strings.Contains(l, "/two/") {
		t.Errorf("Link %q", l)
	}
	if rec = e.do("GET", "all", "mona/db/1.0.0/Package.swift?swift-version=4", tokReader, nil); rec.Code != 303 || rec.Header().Get("Location") != at {
		t.Errorf("a manifest for a version of Swift there is none for: %d %v", rec.Code, rec.Header())
	}
	var ids identifiersDoc
	e.get("all", "identifiers?url="+url.QueryEscape(src), &ids)
	if strings.Join(ids.Identifiers, " ") != "mona.db" {
		t.Errorf("identifiers %v", ids.Identifiers)
	}
	e.want(404, "", "GET", "all", "identifiers?url=https://github.com/mona/none", tokReader, nil)
	// Why a package has nothing left comes through.
	e.up.Add(t, "mona", "old", "0.1.0", nil)
	e.want(403, "too old", "GET", "all", "mona/old", tokReader, nil)

	// Published through the group, to its writable member.
	mine := fakeupstream.SwiftPackage(t, "db", "3.0.0")
	rec = e.publish("all", tokWriter, "mona/db", "3.0.0", mine, []byte(`{"repositoryURLs":["https://git.corp.example/db.git"]}`))
	if rec.Code != 201 || rec.Header().Get("Location") != base+"all/mona/db/3.0.0" {
		t.Fatalf("publish through the group: %d %s %v", rec.Code, rec.Body, rec.Header())
	}
	if rec := e.publish("all", tokReader, "mona/db", "4.0.0", mine, nil); rec.Code != 403 {
		t.Errorf("publish through the group with a token that reads: %d %s", rec.Code, rec.Body)
	}
	if rec := e.publish("all", "", "mona/db", "4.0.0", mine, nil); rec.Code != 401 {
		t.Errorf("publish through the group without a token: %d %s", rec.Code, rec.Body)
	}
	if got := e.versions("all", "mona/db"); got != "3.0.0; 3.0.0" {
		t.Errorf("a hosted package's releases: %q", got)
	}
	rec = e.get("all", "mona/db/3.0.0", &v)
	if l := rec.Header().Get("Link"); !strings.Contains(l, `<`+base+`all/mona/db/3.0.0>; rel="latest-version"`) || !strings.Contains(l, `<https://git.corp.example/db.git>; rel="canonical"`) {
		t.Errorf("Link %q", l)
	}
	if !bytes.Equal(e.install("all", "mona/db", "3.0.0"), mine) {
		t.Error("another archive of a hosted package")
	}
	e.want(200, "", "GET", "two", "mona/db/1.0.0.zip", tokReader, nil)
	e.want(404, "", "GET", "all", "mona/db/1.0.0.zip", tokReader, nil)
	e.want(404, "", "GET", "all", "mona/db/1.0.0", tokReader, nil)
	e.want(404, "", "GET", "all", "mona/db/1.0.0/Package.swift", tokReader, nil)
	// Both members name a package for a URL each; the group names both.
	e.get("all", "identifiers?url=https://git.corp.example/db", &ids)
	if strings.Join(ids.Identifiers, " ") != "mona.db" {
		t.Errorf("identifiers %v", ids.Identifiers)
	}
	// Claimed: also when nothing of it is left.
	e.want(204, "", "DELETE", "int", "mona/db/3.0.0.zip", tokDeleter, nil)
	e.want(404, "", "GET", "all", "mona/db", tokReader, nil)
	e.want(404, "", "GET", "all", "mona/db/1.0.0.zip", tokReader, nil)
	// Exclusive.
	e.up.Add(t, "corp", "x", "1.0.0", nil)
	e.want(200, "", "GET", "one", "corp/x", tokReader, nil)
	e.want(404, "", "GET", "all", "corp/x", tokReader, nil)
	e.want(404, "", "GET", "all", "Corp/X/1.0.0.zip", tokReader, nil)
	// A member's refusal is final.
	e.up.Add(t, "mona", "web", "0.5.0", nil)
	e.want(403, "too old", "GET", "all", "mona/web/0.5.0.zip", tokReader, nil)
	e.want(404, "", "GET", "all", "other", tokReader, nil)
	e.want(405, "", "GET", "all", "login", tokReader, nil)
}

// TestGroupMove: a member's document that is not what the group expects.
func TestGroupMove(t *testing.T) {
	for name, doc := range map[string]string{
		"a release elsewhere": `{"releases":{"1.0.0":{"url":"https://evil/x"}}}`,
		"no releases":         `{}`,
		"not JSON":            `<html>`,
	} {
		if _, err := move([]byte(doc), "https://s/repository/m/", "https://s/repository/g/"); err == nil {
			t.Errorf("%s: moved", name)
		}
	}
	b, err := move([]byte(`{"releases":{"1.0.0":{"url":"https://s/repository/m/a/b/1.0.0"}}}`), "https://s/repository/m/", "https://s/repository/g/")
	if err != nil || !strings.Contains(string(b), `"url":"https://s/repository/g/a/b/1.0.0"`) {
		t.Errorf("%s, %v", b, err)
	}
	m := &movedWriter{from: []string{"https://s/repository/m/", "https://s/repository/m2/"}, to: "https://s/repository/g/"}
	if got := m.move(`<https://s/repository/m2/a>; rel="x", <https://other/repository/m/a>; rel="canonical"`); got != `<https://s/repository/g/a>; rel="x", <https://other/repository/m/a>; rel="canonical"` {
		t.Errorf("moved links %s", got)
	}
}
