package pub

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// TestHosted: a published archive is listed with its pubspec and served as
// it was, until it is deleted.
func TestHosted(t *testing.T) {
	e := newEnv(t)
	b := e.push("free", "corp_web", "1.2.0")
	e.push("free", "corp_web", "1.10.0")
	e.push("free", "corp_web", "2.0.0-dev.1")
	if got := e.versions("free", "corp_web"); got != "1.2.0 1.10.0 2.0.0-dev.1; 1.10.0" {
		t.Errorf("versions %q", got)
	}
	d := e.listed("free", "corp_web")
	v := d.Versions[0]
	if len(v.ArchiveSHA256) != 64 || v.Published == "" || !strings.Contains(string(v.Pubspec), `"description":"The corp_web package."`) ||
		!strings.Contains(string(v.Pubspec), `"sdk":"\u003e=3.0.0 \u003c4.0.0"`) && !strings.Contains(string(v.Pubspec), `"sdk":">=3.0.0 <4.0.0"`) {
		t.Errorf("version %+v, pubspec %s", v, v.Pubspec)
	}
	var one versionDoc
	e.get("free", versionPath("corp_web", "1.2.0"), &one)
	if one.ArchiveURL != v.ArchiveURL || one.ArchiveSHA256 != v.ArchiveSHA256 {
		t.Errorf("version %+v", one)
	}
	if !bytes.Equal(e.install("free", "corp_web", "1.2.0"), b) || e.audited(meta.ActionServe, "pub:corp_web@1.2.0", "") != 1 {
		t.Error("another archive, or not audited")
	}
	if got := e.want(200, "", "GET", "free", "api/archives/corp_web-1.2.0.tar.gz", tokReader, nil); !bytes.Equal(got.Body.Bytes(), b) {
		t.Error("another archive at the other path")
	}
	var adv advisoriesDoc
	e.get("free", advisoriesPath("corp_web"), &adv)
	if adv.Advisories == nil || len(adv.Advisories) != 0 {
		t.Errorf("advisories %+v", adv)
	}
	e.want(404, "", "GET", "free", advisoriesPath("nothing"), tokReader, nil)

	for _, v := range []string{"1.2.0", "1.10.0", "2.0.0-dev.1"} {
		e.want(403, "", "DELETE", "free", archivePath("corp_web", v), tokWriter, nil)
		e.want(204, "", "DELETE", "free", archivePath("corp_web", v), tokDeleter, nil)
	}
	e.want(404, "", "GET", "free", archivePath("corp_web", "1.2.0"), tokReader, nil)
	e.want(404, "", "DELETE", "free", archivePath("corp_web", "1.2.0"), tokDeleter, nil)
	e.want(404, "", "GET", "free", listingPath("corp_web"), tokReader, nil)
}

// tarball is an archive of the entries, each a regular file unless its
// header says otherwise.
func tarball(t *testing.T, entries ...tar.Header) []byte {
	t.Helper()
	var out bytes.Buffer
	zw := gzip.NewWriter(&out)
	tw := tar.NewWriter(zw)
	for _, hdr := range entries {
		body := hdr.Linkname
		if hdr.Typeflag == 0 {
			hdr.Typeflag, hdr.Linkname, hdr.Size = tar.TypeReg, "", int64(len(body))
		}
		hdr.Mode = 0o644
		if err := tw.WriteHeader(&hdr); err != nil {
			t.Fatal(err)
		}
		if hdr.Typeflag == tar.TypeReg {
			if _, err := tw.Write([]byte(body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	_ = tw.Close()
	_ = zw.Close()
	return out.Bytes()
}

// file is a regular file of a tarball: its content travels in Linkname.
func file(name, body string) tar.Header { return tar.Header{Name: name, Linkname: body} }

const goodSpec = "name: corp_web\nversion: 1.0.0\n"

// TestHostedPublish: what each step of a publish is answered.
func TestHostedPublish(t *testing.T) {
	e := newEnv(t)
	pkg := func(name, vers string) []byte { b, _ := fakeupstream.PubPackage(t, name, vers, nil); return b }
	web := pkg("corp_web", "1.0.0")
	for _, c := range []struct {
		name   string
		status int
		sub    string
		token  string
		body   []byte
	}{
		{"a token for these names", 200, "Published corp_web 1.0.0 to int", tokScoped, web},
		{"twice", 409, "<Code>conflict</Code>", tokWriter, web},
		{"only the build differs", 409, "only in what follows", tokWriter, pkg("corp_web", "1.0.0+2")},
		{"a token for other names", 403, "<Error>", tokScoped, pkg("other", "1.0.0")},
		{"a token that reads", 403, "", tokReader, pkg("corp_web", "2.0.0")},
		{"no token", 401, "", "", pkg("corp_web", "2.0.0")},
		{"refused by policy", 403, "too old", tokWriter, pkg("corp_web", "0.1.0")},
		{"not gzip", 400, "not gzip", tokWriter, []byte("not an archive")},
		{"no pubspec", 400, "has no pubspec.yaml", tokWriter, tarball(t, file("lib/a.dart", "x"))},
		{"a pubspec elsewhere", 400, "has no pubspec.yaml", tokWriter, tarball(t, file("pkg/pubspec.yaml", goodSpec))},
		{"two pubspecs", 400, "two pubspec.yaml", tokWriter, tarball(t, file("pubspec.yaml", goodSpec), file("./pubspec.yaml", goodSpec))},
		{"a link", 400, "a link or a special file", tokWriter, tarball(t, file("pubspec.yaml", goodSpec), tar.Header{Name: "lib/x", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"})},
		{"a hard link", 400, "a link or a special file", tokWriter, tarball(t, file("pubspec.yaml", goodSpec), tar.Header{Name: "lib/x", Typeflag: tar.TypeLink, Linkname: "pubspec.yaml"})},
		{"a path outside", 400, "not a path inside", tokWriter, tarball(t, file("pubspec.yaml", goodSpec), file("../x", "x"))},
		{"an absolute path", 400, "not a path inside", tokWriter, tarball(t, file("pubspec.yaml", goodSpec), file("/etc/x", "x"))},
		{"a backslash", 400, "not a path inside", tokWriter, tarball(t, file("pubspec.yaml", goodSpec), file(`lib\..\..\x`, "x"))},
		{"aliases", 400, "aliases", tokWriter, tarball(t, file("pubspec.yaml", "name: &a corp_web\nversion: 2.0.0\ndescription: *a\n"))},
		{"no name", 400, "has no name", tokWriter, tarball(t, file("pubspec.yaml", "version: 2.0.0\n"))},
		{"a name that is none", 400, "not a package name", tokWriter, tarball(t, file("pubspec.yaml", "name: ../x\nversion: 2.0.0\n"))},
		{"a version that is none", 400, "not a semantic version", tokWriter, tarball(t, file("pubspec.yaml", "name: corp_web\nversion: v2\n"))},
		{"a version that is a number", 400, "has no version", tokWriter, tarball(t, file("pubspec.yaml", "name: corp_web\nversion: 2.0\n"))},
		{"not a mapping", 400, "pubspec.yaml", tokWriter, tarball(t, file("pubspec.yaml", "- a\n- b\n"))},
		{"a large pubspec", 400, "larger than", tokWriter, tarball(t, file("pubspec.yaml", goodSpec+"description: "+strings.Repeat("x", maxPubspecBytes)+"\n"))},
		{"a truncated archive", 400, "", tokWriter, web[:len(web)-20]},
	} {
		if rec := e.publish("int", c.token, c.body); rec.Code != c.status || !strings.Contains(rec.Body.String(), c.sub) {
			t.Errorf("%s: %d %.300q, want %d containing %q", c.name, rec.Code, rec.Body, c.status, c.sub)
		}
	}
	if got := e.versions("int", "corp_web"); got != "1.0.0; 1.0.0" {
		t.Errorf("versions %q", got)
	}
	if e.audited(meta.ActionHostedPublish, "pub:corp_web@1.0.0", "") != 1 {
		t.Error("the publish is not audited")
	}
	// The form's other shapes.
	body, ct := form(t, "other", web)
	if rec := e.send("POST", "int", uploadPath, tokWriter, ct, body); rec.Code != 400 || !strings.Contains(rec.Body.String(), "no part named file") {
		t.Errorf("a form without the file: %d %s", rec.Code, rec.Body)
	}
	if rec := e.send("POST", "int", uploadPath, tokWriter, "application/octet-stream", web); rec.Code != 400 || !strings.Contains(rec.Body.String(), "multipart") {
		t.Errorf("no form: %d %s", rec.Code, rec.Body)
	}
	// The last step alone publishes nothing.
	e.want(400, "was not published", "GET", "int", finishPath+"?name=corp_web&version=9.0.0", tokWriter, nil)
	e.want(400, "last step", "GET", "int", finishPath, tokWriter, nil)

	// Without the client.
	e.want(201, `"version":"3.0.0"`, "PUT", "int", archivePath("corp_web", "3.0.0"), tokWriter, pkg("corp_web", "3.0.0"))
	e.want(409, "", "PUT", "int", archivePath("corp_web", "3.0.0"), tokWriter, pkg("corp_web", "3.0.0"))
	e.want(400, "says it is corp_web 3.0.0", "PUT", "int", archivePath("corp_web", "4.0.0"), tokWriter, pkg("corp_web", "3.0.0"))
	e.want(400, "is published with", "PUT", "int", "api/archives/corp_web-4.0.0.tar.gz", tokWriter, pkg("corp_web", "4.0.0"))
	e.want(400, "is published with", "POST", "int", archivePath("corp_web", "4.0.0"), tokWriter, pkg("corp_web", "4.0.0"))
	// allow_redeploy.
	e.push("free", "corp_web", "1.0.0")
	again := pkg("corp_web", "1.0.0")
	e.want(200, "", "PUT", "free", archivePath("corp_web", "1.0.0"), tokWriter, again)
}

// TestReadArchive: the bounds of an archive.
func TestReadArchive(t *testing.T) {
	many := make([]tar.Header, 0, maxArchiveFiles+1)
	many = append(many, file("pubspec.yaml", goodSpec))
	for range maxArchiveFiles {
		many = append(many, file("lib/a.dart", ""))
	}
	if _, err := readArchive(bytes.NewReader(tarball(t, many...))); !errors.Is(err, errArchive) || !strings.Contains(err.Error(), "more than") {
		t.Errorf("too many files: %v", err)
	}
	// A small archive that unpacks to more than the bound.
	var out bytes.Buffer
	zw := gzip.NewWriter(&out)
	tw := tar.NewWriter(zw)
	_ = tw.WriteHeader(&tar.Header{Name: "big", Typeflag: tar.TypeReg, Size: maxArchiveBytes + 1, Mode: 0o644})
	zeros := make([]byte, 1<<20)
	for range maxArchiveBytes>>20 + 1 {
		_, _ = tw.Write(zeros)
	}
	_ = tw.Close()
	_ = zw.Close()
	if _, err := readArchive(&out); !errors.Is(err, errArchive) || !strings.Contains(err.Error(), "unpacked") {
		t.Errorf("a bomb: %v", err)
	}
	spec, err := readArchive(bytes.NewReader(tarball(t, tar.Header{Name: "lib/", Typeflag: tar.TypeDir}, file("./pubspec.yaml",
		"name: a\nversion: 1.0.0+1\ndependencies:\n  b: ^1.0.0\n  c:\n    hosted: https://x\n    version: 1.0.0\n1: x\npublished: 2020-01-01\n"))))
	if err != nil || spec.str("name") != "a" || string(spec["dependencies"]) != `{"b":"^1.0.0","c":{"hosted":"https://x","version":"1.0.0"}}` || spec["1"] == nil {
		t.Errorf("pubspec %s, %v", spec, err)
	}
}

// TestParsePath: the paths of the API.
func TestParsePath(t *testing.T) {
	for p, want := range map[string]ref{
		"api/packages/web":                        {kindListing, "web", ""},
		"api/packages/versions":                   {kindListing, "versions", ""},
		"api/packages/web/versions/1.0.0":         {kindVersion, "web", "1.0.0"},
		"api/packages/web/versions/1.0.0+b.1":     {kindVersion, "web", "1.0.0+b.1"},
		"api/packages/web/advisories":             {kindAdvisories, "web", ""},
		"api/archives/web_x-1.0.0-dev.1.tar.gz":   {kindArchive, "web_x", "1.0.0-dev.1"},
		"packages/web/versions/1.0.0.tar.gz":      {kindArchive, "web", "1.0.0"},
		"api/packages/versions/new":               {kindNew, "", ""},
		"api/packages/versions/newUpload":         {kindUpload, "", ""},
		"api/packages/versions/newUploadFinish":   {kindFinish, "", ""},
		"":                                        {},
		"api/packages/":                           {},
		"api/packages/web/versions/":              {},
		"api/packages/web/versions/1":             {},
		"api/packages/web/versions/ 1.0.0":        {},
		"api/packages/we.b":                       {},
		"api/packages/" + strings.Repeat("a", 65): {},
		"api/archives/web.tar.gz":                 {},
		"api/archives/web-1.0.0.zip":              {},
		"packages/web/versions/1.0.0":             {},
		"packages/../versions/1.0.0.tar.gz":       {},
		"api/packages/web/versions/01.0.0":        {},
	} {
		if got := parsePath(p); got != want {
			t.Errorf("parsePath(%q) = %+v, want %+v", p, got, want)
		}
	}
}
