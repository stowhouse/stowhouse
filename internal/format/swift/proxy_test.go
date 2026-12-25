package swift

import (
	"bytes"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// library is a source archive with manifests for two versions of Swift
// beside Package.swift.
func library(t *testing.T, name, vers string) []byte {
	t.Helper()
	return fakeupstream.SwiftArchive(t, name+"-"+vers, map[string]string{
		"Package.swift":           fakeupstream.SwiftManifest(name, vers),
		"Package@swift-5.9.swift": "// swift-tools-version:5.9\n// for 5.9\n",
		"Package@swift-6.swift":   "// swift-tools-version: 6.0\n// for 6\n",
		"Sources/Package.swift":   "// not a manifest\n",
		"Sources/a.swift":         "let a = 1\n",
	})
}

// TestProxy replays what SwiftPM asks of a registry when it resolves and
// downloads a package: the releases, the manifest of the release it
// considers, the manifest for its version of Swift, the document of the
// release with the checksum, and the source archive.
func TestProxy(t *testing.T) {
	e := newEnv(t)
	sig := "c2lnbmF0dXJl"
	e.up.Add(t, "mona", "LinkedList", "0.9.0", nil)
	e.up.Add(t, "mona", "LinkedList", "1.0.0", nil)
	zip := e.up.AddArchive("mona", "LinkedList", "1.1.0", library(t, "LinkedList", "1.1.0"), map[string]any{
		"metadata": map[string]any{"description": "A list.", "repositoryURLs": []string{"https://github.com/mona/LinkedList"}},
	})
	e.up.Add(t, "mona", "LinkedList", "1.2.0-beta.1", map[string]any{"resources": []any{map[string]any{
		"name": "source-archive", "type": "application/zip", "checksum": strings.Repeat("ab", 32),
		"signing": map[string]any{"signatureBase64Encoded": sig, "signatureFormat": "cms-1.0.0"},
	}}})
	e.up.Add(t, "mona", "LinkedList", "2.0.0", map[string]any{"problem": map[string]any{"status": 410, "detail": "removed"}})

	// 1. The releases: none that policy refuses or the upstream withdrew.
	if got := e.versions("one", "mona/linkedlist"); got != "1.0.0 1.1.0 1.2.0-beta.1; 1.1.0" {
		t.Errorf("releases %q", got)
	}
	if got := e.up.Accept("/mona/linkedlist"); got != AcceptJSON {
		t.Errorf("the upstream was asked for the releases with Accept %q", got)
	}
	if e.audited(meta.ActionDecision, "swift:mona.linkedlist@0.9.0", "no-old") != 1 {
		t.Error("the refusal of a listed release is not audited")
	}
	// As SwiftPM spells what a manifest names, and with ".json".
	if got := e.versions("one", "mona/linkedlist"); got != e.versionsAt("one", "Mona/LinkedList", "mona/linkedlist") || got != e.versionsAt("one", "mona/linkedlist.json", "mona/linkedlist") {
		t.Error("the releases differ with the case of the name, or with .json")
	}

	// 2. The manifest, out of the archive, with the others it has.
	rec := e.want(200, "// LinkedList 1.1.0", "GET", "one", "mona/linkedlist/1.1.0/Package.swift", tokReader, nil)
	at := base + "one/mona/linkedlist/1.1.0/Package.swift"
	wantLink := `<` + at + `?swift-version=5.9>; rel="alternate"; filename="Package@swift-5.9.swift"; swift-tools-version="5.9", ` +
		`<` + at + `?swift-version=6>; rel="alternate"; filename="Package@swift-6.swift"; swift-tools-version="6.0"`
	if hdr := rec.Header(); hdr.Get("Link") != wantLink || hdr.Get("Content-Type") != "text/x-swift" || hdr.Get("Content-Disposition") != `attachment; filename="Package.swift"` {
		t.Errorf("manifest headers %v", hdr)
	}
	// 3. The one for a version of Swift, and a redirect where there is none.
	rec = e.want(200, "// for 5.9", "GET", "one", "mona/linkedlist/1.1.0/Package.swift?swift-version=5.9", tokReader, nil)
	if hdr := rec.Header(); hdr.Get("Content-Disposition") != `attachment; filename="Package@swift-5.9.swift"` || strings.Contains(hdr.Get("Link"), "=5.9>") || !strings.Contains(hdr.Get("Link"), "=6>") {
		t.Errorf("manifest headers %v", hdr)
	}
	if rec = e.do("GET", "one", "mona/linkedlist/1.1.0/Package.swift?swift-version=4.2", tokReader, nil); rec.Code != 303 || rec.Header().Get("Location") != at {
		t.Errorf("a manifest for a version of Swift there is none for: %d %v", rec.Code, rec.Header())
	}
	// The archive was fetched for them, once, with the media type of an
	// archive.
	path := "/mona/linkedlist/1.1.0.zip"
	if got := e.up.Accept(path); got != AcceptZip {
		t.Errorf("the upstream was asked for the archive with Accept %q", got)
	}
	// 4. The release, with the checksum SwiftPM compares the archive with.
	var d versionDoc
	e.get("one", "mona/linkedlist/1.1.0", &d)
	if d.ID != "mona.linkedlist" || d.Version != "1.1.0" || len(d.Resources) != 1 || d.Resources[0].Checksum != sha(zip) || d.Resources[0].Signing != nil ||
		d.Resources[0].Name != "source-archive" || d.Resources[0].Type != "application/zip" || !strings.Contains(string(d.Metadata), `"description":"A list."`) || d.PublishedAt == "" {
		t.Errorf("release %+v", d)
	}
	// 5. The archive.
	if !bytes.Equal(e.install("one", "mona/linkedlist", "1.1.0"), zip) || e.audited(meta.ActionServe, "swift:mona.linkedlist@1.1.0", "") != 1 {
		t.Error("another archive, or not audited")
	}
	// A release does not change: what the upstream has there now is not
	// asked for.
	e.up.Replace("mona", "linkedlist", "1.1.0", []byte("other"))
	if !bytes.Equal(e.install("one", "mona/linkedlist", "1.1.0"), zip) {
		t.Error("a cached archive was fetched again")
	}
	if n := len(slices.DeleteFunc(e.up.Requests(), func(p string) bool { return p != path })); n != 1 {
		t.Errorf("the archive was fetched %d times", n)
	}

	// A signature the upstream states is passed on.
	e.get("one", "mona/linkedlist/1.2.0-beta.1", &d)
	if s := d.Resources[0].Signing; s == nil || s.Signature != sig || s.Format != "cms-1.0.0" {
		t.Errorf("signing %+v", d.Resources[0].Signing)
	}

	for _, c := range []struct {
		status         int
		sub, method, p string
		token          string
	}{
		{403, "too old", "GET", "mona/linkedlist/0.9.0", tokReader},
		{403, "too old", "GET", "mona/linkedlist/0.9.0.zip", tokReader},
		{403, "too old", "GET", "mona/linkedlist/0.9.0/Package.swift", tokReader},
		{404, "", "GET", "mona/linkedlist/3.0.0", tokReader},
		{404, "", "GET", "mona/linkedlist/3.0.0.zip", tokReader},
		{404, "", "GET", "mona/nothing", tokReader},
		{404, "", "GET", "mona/linkedlist/v1.0.0", tokReader},
		{404, "", "GET", "mona/linkedlist/1.0", tokReader},
		{404, "", "GET", "mona/linked.list", tokReader},
		{404, "", "GET", "-mona/linkedlist", tokReader},
		{404, "", "GET", "mona/linked--list", tokReader},
		{404, "", "GET", "mona%2Flinkedlist", tokReader},
		{404, "", "GET", "mona/linkedlist/1.0.0/Package.swift/x", tokReader},
		{404, "", "GET", "mona", tokReader},
		{405, "read-only", "PUT", "mona/linkedlist/9.0.0", tokWriter},
		{405, "read-only", "PUT", "mona/linkedlist/9.0.0.zip", tokWriter},
		{405, "read-only", "DELETE", "mona/linkedlist/1.0.0.zip", tokWriter},
		{405, "", "GET", "login", tokReader},
		{401, "", "GET", "mona/linkedlist", ""},
		{401, "", "GET", "mona/linkedlist", "stw_wrong"},
	} {
		e.want(c.status, c.sub, c.method, "one", c.p, c.token, nil)
	}
	// Nothing left says why.
	e.up.Add(t, "mona", "old", "0.1.0", nil)
	e.want(403, "too old", "GET", "one", "mona/old", tokReader, nil)
}

func (e *env) versionsAt(repo, p, pkg string) string {
	e.t.Helper()
	var d releasesDoc
	e.get(repo, p, &d)
	return e.versions(repo, pkg)
}

// TestNegotiation: the Accept header names a version of the API.
func TestNegotiation(t *testing.T) {
	e := newEnv(t)
	e.up.Add(t, "mona", "LinkedList", "1.0.0", nil)
	for _, c := range []struct {
		accept, p string
		status    int
	}{
		{AcceptJSON, "mona/linkedlist", 200},
		{"", "mona/linkedlist", 200},
		{"*/*", "mona/linkedlist", 200},
		{"application/json", "mona/linkedlist", 200},
		{"application/vnd.swift.registry.v1", "mona/linkedlist", 200},
		{"text/html, " + AcceptJSON + ";q=0.9", "mona/linkedlist", 200},
		{"application/vnd.swift.registry.v2+json", "mona/linkedlist", 415},
		{"application/vnd.swift.registry.vx+json", "mona/linkedlist", 400},
		{"application/vnd.swift.registry.v+json", "mona/linkedlist", 400},
		{"application/vnd.swift.registry.v0+json", "mona/linkedlist", 400},
		{AcceptZip, "mona/linkedlist", 415},
		{AcceptZip, "mona/linkedlist/1.0.0", 415},
		{AcceptJSON, "mona/linkedlist/1.0.0.zip", 415},
		{AcceptZip, "mona/linkedlist/1.0.0.zip", 200},
		{AcceptJSON, "mona/linkedlist/1.0.0/Package.swift", 415},
		{AcceptSwift, "mona/linkedlist/1.0.0/Package.swift", 200},
		{"application/vnd.swift.registry.v2+zip", "mona/linkedlist/1.0.0.zip", 415},
	} {
		for _, repo := range []string{"one", "all"} {
			rec := e.request("GET", repo, c.p, tokReader, c.accept, nil, nil)
			if rec.Code != c.status || c.status >= 400 && rec.Header().Get("Content-Type") != problemContentType {
				t.Errorf("%s: Accept %q on %s = %d %s", repo, c.accept, c.p, rec.Code, rec.Body)
			}
		}
	}
	// A publish says which version it speaks too.
	body, ct := form(t, fakeupstream.SwiftPackage(t, "a", "1.0.0"), nil, nil, nil)
	if rec := e.request("PUT", "int", "corp/a/1.0.0", tokWriter, "application/vnd.swift.registry.v2+json", http.Header{"Content-Type": {ct}}, body); rec.Code != 415 {
		t.Errorf("a publish in version 2: %d %s", rec.Code, rec.Body)
	}
}

// TestProxyIntegrity: a source archive that does not have the checksum its
// registry states is not served, and not kept; nor is one that has it and
// is no source archive.
func TestProxyIntegrity(t *testing.T) {
	e := newEnv(t)
	good := e.up.Add(t, "mona", "web", "1.0.0", nil)
	e.up.Replace("mona", "web", "1.0.0", fakeupstream.SwiftPackage(t, "web", "6.6.6"))
	e.want(502, "does not have the checksum", "GET", "one", "mona/web/1.0.0.zip", tokReader, nil)
	e.want(502, "does not have the checksum", "GET", "one", "mona/web/1.0.0/Package.swift", tokReader, nil)
	if e.audited(meta.ActionDecision, "swift:mona.web@1.0.0", "swift:checksum") != 2 {
		t.Error("not audited as a refusal by swift:checksum")
	}
	e.up.Replace("mona", "web", "1.0.0", good)
	if !bytes.Equal(e.install("one", "mona/web", "1.0.0"), good) {
		t.Error("the right archive is not served after the wrong one")
	}
	e.want(200, "// web 1.0.0", "GET", "one", "mona/web/1.0.0/Package.swift", tokReader, nil)

	for name, c := range map[string]struct {
		archive []byte
		want    string
	}{
		"nozip":    {[]byte("not a zip"), "cannot be served"},
		"nopkg":    {fakeupstream.SwiftArchive(t, "", map[string]string{"README.md": "x"}), "has no Package.swift"},
		"deep":     {fakeupstream.SwiftArchive(t, "a/b", map[string]string{"Package.swift": "x"}), "has no Package.swift"},
		"escaping": {fakeupstream.SwiftArchive(t, "", map[string]string{"Package.swift": "x", "../x": "x"}), "leads out of it"},
		"binary":   {fakeupstream.SwiftArchive(t, "", map[string]string{"Package.swift": "x\x00y"}), "is not text"},
	} {
		e.up.AddArchive("mona", name, "1.0.0", c.archive, nil)
		e.want(502, c.want, "GET", "one", "mona/"+name+"/1.0.0.zip", tokReader, nil)
		e.want(502, c.want, "GET", "one", "mona/"+name+"/1.0.0/Package.swift", tokReader, nil)
	}
	// A release without a checksum is none.
	e.up.Add(t, "mona", "plain", "1.0.0", map[string]any{"resources": []any{map[string]any{"name": "source-archive", "type": "application/zip"}}})
	e.want(502, "cannot be used", "GET", "one", "mona/plain/1.0.0.zip", tokReader, nil)
	e.want(502, "no release of mona.plain can be served", "GET", "one", "mona/plain", tokReader, nil)
	e.up.Add(t, "mona", "other", "1.0.0", map[string]any{"id": "mona.else"})
	e.want(502, "is that of", "GET", "one", "mona/other/1.0.0", tokReader, nil)
}

// TestProxyAge: min-age counts from when the upstream says a release was
// published, and from when it was first seen here when it does not say.
func TestProxyAge(t *testing.T) {
	e := newEnv(t)
	e.up.Add(t, "mona", "web", "1.0.0", nil) // ten days old
	e.up.Add(t, "mona", "web", "1.1.0", map[string]any{"publishedAt": time.Now().UTC().Format(time.RFC3339)})
	e.up.Add(t, "mona", "web", "1.2.0", map[string]any{"publishedAt": nil})
	if got := e.versions("aged", "mona/web"); got != "1.0.0; 1.0.0" {
		t.Errorf("releases %q", got)
	}
	e.want(403, "age", "GET", "aged", "mona/web/1.1.0.zip", tokReader, nil)
	e.want(403, "age", "GET", "aged", "mona/web/1.2.0.zip", tokReader, nil)
	e.want(403, "age", "GET", "aged", "mona/web/1.2.0/Package.swift", tokReader, nil)
	if slices.Contains(e.up.Requests(), "/mona/web/1.2.0.zip") {
		t.Error("the archive of a refused release was fetched")
	}
}

// TestProxyPatternsAndLookup: upstream.exclude, and lookups by the URL of a
// source repository.
func TestProxyPatternsAndLookup(t *testing.T) {
	e := newEnv(t)
	src := "https://github.com/mona/web.git"
	md := map[string]any{"metadata": map[string]any{"repositoryURLs": []string{src}}}
	e.up2.Add(t, "evil", "web", "1.0.0", md)
	e.up2.Add(t, "Mona", "Web", "1.0.0", md)
	e.want(403, "upstream.exclude", "GET", "two", "evil/web", tokReader, nil)
	e.want(403, "upstream.exclude", "GET", "two", "Evil/web/1.0.0.zip", tokReader, nil)
	e.want(403, "upstream.exclude", "GET", "two", "evil/web/1.0.0/Package.swift", tokReader, nil)

	var d identifiersDoc
	e.get("two", "identifiers?url="+url.QueryEscape(src), &d)
	if strings.Join(d.Identifiers, " ") != "mona.web" {
		t.Errorf("identifiers %v, want the one that is not excluded, in lowercase", d.Identifiers)
	}
	e.want(404, "", "GET", "two", "identifiers?url=https://github.com/mona/none", tokReader, nil)
	e.want(400, "", "GET", "two", "identifiers", tokReader, nil)
	e.want(400, "", "GET", "two", "identifiers?url="+strings.Repeat("a", maxURLLen+1), tokReader, nil)

	// Logging in.
	if rec := e.request("POST", "two", "login", tokReader, AcceptJSON, nil, nil); rec.Code != 200 {
		t.Errorf("login with a token: %d %s", rec.Code, rec.Body)
	}
	hdr := http.Header{"Authorization": {"Basic " + basic("anyone", tokReader)}}
	if rec := e.request("POST", "all", "login", "", AcceptJSON, hdr, nil); rec.Code != 200 {
		t.Errorf("login with a token as the password: %d %s", rec.Code, rec.Body)
	}
	for _, repo := range []string{"two", "int", "all"} {
		if rec := e.request("POST", repo, "login", "", AcceptJSON, nil, nil); rec.Code != 401 {
			t.Errorf("%s: login without credentials: %d %s", repo, rec.Code, rec.Body)
		}
		if rec := e.request("POST", repo, "login", "stw_wrong", AcceptJSON, nil, nil); rec.Code != 401 {
			t.Errorf("%s: login with a wrong token: %d %s", repo, rec.Code, rec.Body)
		}
	}
}
