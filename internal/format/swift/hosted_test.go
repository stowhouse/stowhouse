package swift

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// TestHosted replays `swift package-registry publish` with a signed
// release, and what SwiftPM then asks to install it.
func TestHosted(t *testing.T) {
	e := newEnv(t)
	src := "https://github.com/corp/Net.git"
	archive := library(t, "Net", "1.2.0")
	metadata := []byte(`{"description":"Networking.","repositoryURLs":["` + src + `","git@github.com:corp/mirror.git"],"author":{"name":"Corp"}}`)
	sig, mdSig := []byte("\x30\x82cms"), []byte("\x30\x82meta")
	body, ct := form(t, archive, metadata, sig, mdSig)
	signed := http.Header{"Content-Type": {ct}, "X-Swift-Package-Signature-Format": {"cms-1.0.0"}, "Expect": {"100-continue"}, "Prefer": {"respond-async"}}
	rec := e.request("PUT", "free", "corp/net/1.2.0", tokWriter, AcceptJSON, signed, body)
	if rec.Code != 201 || rec.Header().Get("Location") != base+"free/corp/net/1.2.0" {
		t.Fatalf("publish: %d %s %v", rec.Code, rec.Body, rec.Header())
	}
	e.push("free", "corp/net", "1.10.0")
	e.push("free", "corp/net", "2.0.0-beta.1")
	if e.audited(meta.ActionHostedPublish, "swift:corp.net@1.2.0", "") != 1 {
		t.Error("the publish is not audited")
	}

	if got := e.versions("free", "corp/net"); got != "1.2.0 1.10.0 2.0.0-beta.1; 1.10.0" {
		t.Errorf("releases %q", got)
	}
	var d versionDoc
	rec = e.get("free", "Corp/Net/1.2.0", &d)
	res := d.Resources[0]
	if d.ID != "corp.net" || d.Version != "1.2.0" || res.Checksum != sha(archive) || res.Signing == nil || res.Signing.Format != "cms-1.0.0" ||
		res.Signing.Signature != base64.StdEncoding.EncodeToString(sig) || !strings.Contains(string(d.Metadata), `"author":{"name":"Corp"}`) || d.PublishedAt == "" {
		t.Errorf("release %+v", d)
	}
	at := base + "free/corp/net/"
	for _, want := range []string{`<` + at + `1.10.0>; rel="latest-version"`, `<` + at + `1.10.0>; rel="successor-version"`, `<` + src + `>; rel="canonical"`} {
		if !strings.Contains(rec.Header().Get("Link"), want) {
			t.Errorf("Link %q lacks %s", rec.Header().Get("Link"), want)
		}
	}
	if l := rec.Header().Get("Link"); strings.Contains(l, "predecessor") || strings.Contains(l, "git@") {
		t.Errorf("Link %q", l)
	}
	d = versionDoc{}
	e.get("free", "corp/net/1.10.0.json", &d)
	if d.Resources[0].Signing != nil || string(d.Metadata) != `{"description":"The net package."}` {
		t.Errorf("release %+v", d)
	}

	rec = e.want(200, "// Net 1.2.0", "GET", "free", "corp/net/1.2.0/Package.swift", tokReader, nil)
	if l := rec.Header().Get("Link"); !strings.Contains(l, `<`+at+`1.2.0/Package.swift?swift-version=6>; rel="alternate"; filename="Package@swift-6.swift"; swift-tools-version="6.0"`) {
		t.Errorf("Link %q", l)
	}
	e.want(200, "// for 6", "GET", "free", "corp/net/1.2.0/Package.swift?swift-version=6", tokReader, nil)
	if rec = e.do("GET", "free", "corp/net/1.2.0/Package.swift?swift-version=3", tokReader, nil); rec.Code != 303 || rec.Header().Get("Location") != at+"1.2.0/Package.swift" {
		t.Errorf("a manifest for a version of Swift there is none for: %d %v", rec.Code, rec.Header())
	}
	if !bytes.Equal(e.install("free", "corp/net", "1.2.0"), archive) || e.audited(meta.ActionServe, "swift:corp.net@1.2.0", "") != 1 {
		t.Error("another archive, or not audited")
	}
	rec = e.do("GET", "free", "corp/net/1.2.0.zip", tokReader, nil)
	if hdr := rec.Header(); hdr.Get("X-Swift-Package-Signature-Format") != "cms-1.0.0" || hdr.Get("X-Swift-Package-Signature") != base64.StdEncoding.EncodeToString(sig) {
		t.Errorf("the archive's signature headers: %v", hdr)
	}
	if rec = e.do("GET", "free", "corp/net/1.10.0.zip", tokReader, nil); rec.Header().Get("X-Swift-Package-Signature") != "" {
		t.Error("a signature of a release that has none")
	}
	if rec = e.request("GET", "free", "corp/net/1.2.0", tokReader, AcceptJSON, http.Header{"If-None-Match": {e.do("GET", "free", "corp/net/1.2.0", tokReader, nil).Header().Get("ETag")}}, nil); rec.Code != 304 {
		t.Errorf("a release that has not changed: %d", rec.Code)
	}

	// By the URL of the source repository, in any spelling of it.
	for _, u := range []string{src, "https://github.com/corp/net", "HTTPS://GitHub.com/corp/Net/", "git@github.com:corp/net.git", "ssh://git@github.com/corp/mirror"} {
		var ids identifiersDoc
		e.get("free", "identifiers?url="+url.QueryEscape(u), &ids)
		if strings.Join(ids.Identifiers, " ") != "corp.net" {
			t.Errorf("identifiers of %s: %v", u, ids.Identifiers)
		}
	}
	e.want(404, "", "GET", "free", "identifiers?url=https://github.com/corp", tokReader, nil)
	e.want(404, "", "GET", "free", "identifiers?url=https://github.com/corp/net", tokScopedOther(e), nil)

	for _, v := range []string{"1.2.0", "1.10.0", "2.0.0-beta.1"} {
		e.want(403, "", "DELETE", "free", "corp/net/"+v+".zip", tokWriter, nil)
		e.want(204, "", "DELETE", "free", "corp/net/"+v+".zip", tokDeleter, nil)
	}
	e.want(404, "", "GET", "free", "corp/net/1.2.0.zip", tokReader, nil)
	e.want(404, "", "DELETE", "free", "corp/net/1.2.0.zip", tokDeleter, nil)
	e.want(404, "", "GET", "free", "corp/net", tokReader, nil)
	e.want(404, "", "GET", "free", "identifiers?url="+url.QueryEscape(src), tokReader, nil)
}

// tokScopedOther is a token that reads other packages than corp.net.
func tokScopedOther(*env) string { return tokOther }

// zipOf is a zip of the entries, each a regular file unless its mode says
// otherwise.
func zipOf(t *testing.T, entries ...zip.FileHeader) []byte {
	t.Helper()
	var out bytes.Buffer
	zw := zip.NewWriter(&out)
	for _, hdr := range entries {
		body := hdr.Comment
		hdr.Comment = ""
		w, err := zw.CreateHeader(&hdr)
		if err == nil {
			_, err = w.Write([]byte(body))
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	_ = zw.Close()
	return out.Bytes()
}

// file is a regular file of a zip: its content travels in Comment.
func file(name, body string) zip.FileHeader { return zip.FileHeader{Name: name, Comment: body} }

func symlink(name, target string) zip.FileHeader {
	h := zip.FileHeader{Name: name, Comment: target}
	h.SetMode(os.ModeSymlink | 0o777)
	return h
}

func special(name string) zip.FileHeader {
	h := zip.FileHeader{Name: name}
	h.SetMode(os.ModeNamedPipe | 0o644)
	return h
}

// TestHostedPublish: what a publish is answered.
func TestHostedPublish(t *testing.T) {
	e := newEnv(t)
	pkg := func(name, vers string) []byte { return fakeupstream.SwiftPackage(t, name, vers) }
	manifest := file("Package.swift", "// swift-tools-version:5.7\n")
	web := pkg("web", "1.0.0")
	many := []zip.FileHeader{manifest}
	for i := range maxManifests {
		many = append(many, file("Package@swift-5."+string(rune('0'+i/10))+string(rune('0'+i%10))+".swift", "//\n"))
	}
	for _, c := range []struct {
		name   string
		status int
		sub    string
		token  string
		p      string
		body   []byte
	}{
		{"a token for these names", 201, "", tokScoped, "corp/web/1.0.0", web},
		{"twice", 409, "", tokWriter, "corp/web/1.0.0", web},
		{"only the build differs", 409, "only in what follows", tokWriter, "corp/web/1.0.0+2", web},
		{"a token for other names", 403, "", tokScoped, "other/web/1.0.0", web},
		{"a token that reads", 403, "", tokReader, "corp/web/2.0.0", web},
		{"no token", 401, "", "", "corp/web/2.0.0", web},
		{"refused by policy", 403, "too old", tokWriter, "corp/web/0.1.0", web},
		{"capitals", 400, "is published at", tokWriter, "Corp/Web/2.0.0", web},
		{"not a zip", 400, "not a usable source archive", tokWriter, "corp/web/2.0.0", []byte("not an archive")},
		{"no manifest", 400, "has no Package.swift", tokWriter, "corp/web/2.0.0", zipOf(t, file("Sources/a.swift", "x"))},
		{"a manifest two directories down", 400, "has no Package.swift", tokWriter, "corp/web/2.0.0", zipOf(t, file("a/b/Package.swift", "x"))},
		{"two top directories", 400, "has no Package.swift", tokWriter, "corp/web/2.0.0", zipOf(t, file("a/Package.swift", "x"), file("b/x", "x"))},
		{"a path outside", 400, "leads out of it", tokWriter, "corp/web/2.0.0", zipOf(t, manifest, file("../x", "x"))},
		{"an absolute path", 400, "leads out of it", tokWriter, "corp/web/2.0.0", zipOf(t, manifest, file("/etc/x", "x"))},
		{"a backslash", 400, "leads out of it", tokWriter, "corp/web/2.0.0", zipOf(t, manifest, file(`a\..\..\x`, "x"))},
		{"a link outside", 400, "leads out of it", tokWriter, "corp/web/2.0.0", zipOf(t, manifest, symlink("Sources/x", "../../etc/passwd"))},
		{"an absolute link", 400, "leads out of it", tokWriter, "corp/web/2.0.0", zipOf(t, manifest, symlink("x", "/etc/passwd"))},
		{"a special file", 400, "neither a file", tokWriter, "corp/web/2.0.0", zipOf(t, manifest, special("pipe"))},
		{"a file twice", 400, "twice", tokWriter, "corp/web/2.0.0", zipOf(t, manifest, manifest)},
		{"a manifest that is no text", 400, "is not text", tokWriter, "corp/web/2.0.0", zipOf(t, file("Package.swift", "\xff\xfe"))},
		{"large manifests", 400, "larger than", tokWriter, "corp/web/2.0.0", zipOf(t, file("Package.swift", strings.Repeat("/", maxManifestBytes/2+1)), file("Package@swift-5.swift", strings.Repeat("/", maxManifestBytes/2+1)))},
		{"many manifests", 400, "more than", tokWriter, "corp/web/2.0.0", zipOf(t, many...)},
		{"a truncated archive", 400, "", tokWriter, "corp/web/2.0.0", web[:len(web)-20]},
		{"a link inside", 201, "", tokWriter, "corp/web/3.0.0", zipOf(t, file("web/Package.swift", "//\n"), symlink("web/Sources/x", "../Package.swift"))},
	} {
		if rec := e.publish("int", c.token, c.p, "", c.body, nil); rec.Code != c.status || !strings.Contains(rec.Body.String(), c.sub) {
			t.Errorf("%s: %d %.300q, want %d containing %q", c.name, rec.Code, rec.Body, c.status, c.sub)
		}
	}
	if got := e.versions("int", "corp/web"); got != "1.0.0 3.0.0; 3.0.0" {
		t.Errorf("releases %q", got)
	}

	// The form's other shapes.
	send := func(name string, status int, sub string, hdr http.Header, archive, metadata, sig, mdSig []byte) {
		t.Helper()
		body, ct := form(t, archive, metadata, sig, mdSig)
		if hdr == nil {
			hdr = http.Header{}
		}
		if hdr.Get("Content-Type") == "" {
			hdr.Set("Content-Type", ct)
		}
		if rec := e.request("PUT", "int", "corp/web/4.0.0", tokWriter, AcceptJSON, hdr, body); rec.Code != status || !strings.Contains(rec.Body.String(), sub) {
			t.Errorf("%s: %d %.300q, want %d containing %q", name, rec.Code, rec.Body, status, sub)
		}
	}
	v4 := pkg("web", "4.0.0")
	send("no archive", 400, "no part named source-archive", nil, nil, []byte(`{}`), nil, nil)
	send("no form", 400, "multipart", http.Header{"Content-Type": {"application/zip"}}, v4, nil, nil, nil)
	send("metadata that is no object", 400, "not a JSON object", nil, v4, []byte(`[1]`), nil, nil)
	send("metadata that is no JSON", 400, "not a JSON object", nil, v4, []byte(`{`), nil, nil)
	send("large metadata", 400, "larger than", nil, v4, []byte(`{"a":"`+strings.Repeat("x", maxMetadataBytes)+`"}`), nil, nil)
	send("a large signature", 400, "larger than", http.Header{"X-Swift-Package-Signature-Format": {"cms-1.0.0"}}, v4, nil, make([]byte, maxSignatureBytes+1), nil)
	send("a signature of no format", 400, "cms-1.0.0", nil, v4, nil, []byte("sig"), nil)
	send("a signature of another format", 400, "cms-1.0.0", http.Header{"X-Swift-Package-Signature-Format": {"pgp"}}, v4, nil, []byte("sig"), nil)
	send("a metadata signature of no format", 400, "cms-1.0.0", nil, v4, []byte(`{}`), nil, []byte("sig"))
	e.want(404, "", "GET", "int", "corp/web/4.0.0", tokReader, nil)
	send("empty metadata", 201, "", nil, v4, []byte(" "), nil, nil)

	// Without the client.
	e.want(201, `"version":"5.0.0"`, "PUT", "int", "corp/web/5.0.0.zip", tokWriter, pkg("web", "5.0.0"))
	e.want(409, "", "PUT", "int", "corp/web/5.0.0.zip", tokWriter, pkg("web", "5.0.0"))
	e.want(405, "", "POST", "int", "corp/web/6.0.0", tokWriter, pkg("web", "6.0.0"))
	e.want(405, "", "PUT", "int", "corp/web", tokWriter, nil)
	e.want(404, "", "PUT", "int", "corp/web/1.0.0-a.zip.zip", tokWriter, v4)
	e.want(400, "is published at", "PUT", "int", "corp/web/1.0.0-a.json", tokWriter, v4)
	// allow_redeploy.
	e.push("free", "corp/web", "1.0.0")
	e.want(200, "", "PUT", "free", "corp/web/1.0.0.zip", tokWriter, pkg("web", "1.0.0"))
	if rec := e.publish("free", tokWriter, "corp/web", "1.0.0", web, nil); rec.Code != 201 {
		t.Errorf("a publish again under allow_redeploy: %d %s", rec.Code, rec.Body)
	}
}

// TestParsePath: the paths of the API.
func TestParsePath(t *testing.T) {
	for p, want := range map[string]ref{
		"mona/LinkedList":                       {kindListing, "mona", "linkedlist", ""},
		"mona/LinkedList.json":                  {kindListing, "mona", "linkedlist", ""},
		"Mona/linked_list-2":                    {kindListing, "mona", "linked_list-2", ""},
		"mona/LinkedList/1.1.1":                 {kindVersion, "mona", "linkedlist", "1.1.1"},
		"mona/LinkedList/1.1.1.json":            {kindVersion, "mona", "linkedlist", "1.1.1"},
		"mona/LinkedList/1.1.1-rc.1+b.5":        {kindVersion, "mona", "linkedlist", "1.1.1-rc.1+b.5"},
		"mona/LinkedList/1.1.1.zip":             {kindArchive, "mona", "linkedlist", "1.1.1"},
		"mona/LinkedList/1.1.1/Package.swift":   {kindManifest, "mona", "linkedlist", "1.1.1"},
		"identifiers":                           {kind: kindIdentifiers},
		"login":                                 {kind: kindLogin},
		"":                                      {},
		"mona":                                  {},
		"mona/":                                 {},
		"/LinkedList":                           {},
		"mona/LinkedList/":                      {},
		"mona/LinkedList/1.1":                   {},
		"mona/LinkedList/v1.1.1":                {},
		"mona/LinkedList/1.1.1/package.swift":   {},
		"mona/LinkedList/1.1.1/Package.swift/x": {},
		"mo_na/LinkedList":                      {},
		"mona-/LinkedList":                      {},
		"mona/Linked..List":                     {},
		"mona/_LinkedList":                      {},
		"../LinkedList":                         {},
		"mona/../1.0.0":                         {},
		strings.Repeat("a", 40) + "/x":          {},
		"a/" + strings.Repeat("a", 101):         {},
	} {
		if got := parsePath(p); got != want {
			t.Errorf("parsePath(%q) = %+v, want %+v", p, got, want)
		}
	}
	for u, want := range map[string]string{
		"https://github.com/Mona/LinkedList.git": "github.com/mona/linkedlist",
		"git@github.com:mona/LinkedList.git":     "github.com/mona/linkedlist",
		"ssh://git@github.com/mona/LinkedList/":  "github.com/mona/linkedlist",
		"https://user:pw@host/a/b?x=1#y":         "host/a/b",
		"\thttp://host/a.git/\n":                 "host/a",
		"":                                       "",
	} {
		if got := normalURL(u); got != want {
			t.Errorf("normalURL(%q) = %q, want %q", u, got, want)
		}
	}
	for _, u := range []string{"", "ftp://host/x", "https://host/a b", "https://host/a>; rel=\"x\"", "https://host/\r\nX: y", "git@host:a/b", "https://host/\u00e9"} {
		if linkable(u) {
			t.Errorf("linkable(%q)", u)
		}
	}
	if toolsVersion("\ufeff// swift-tools-version: 5.9.1;x\n") != "5.9.1" || toolsVersion("import X\n// swift-tools-version:5.9") != "" {
		t.Error("toolsVersion")
	}
}
