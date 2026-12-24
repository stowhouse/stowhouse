package composer

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// TestHosted: an uploaded zip is listed with what its composer.json says and
// served as it was, until it is deleted.
func TestHosted(t *testing.T) {
	e := newEnv(t)
	b := e.push("free", "corp/web", "v1.2.0", map[string]any{
		"require": map[string]any{"php": ">=8.1"}, "license": "proprietary", "autoload": map[string]any{"files": []any{"src/value.php"}}, "scripts": map[string]any{"post-install-cmd": "x"}})
	e.push("free", "corp/web", "1.10.0", map[string]any{"version": "1.10.0", "description": "A package"})
	e.push("free", "corp/web", "dev-main", nil)

	if got := e.versions("free", "corp/web", false); got != "1.10.0 v1.2.0" {
		t.Errorf("versions %q", got)
	}
	vs, _ := e.listed("free", "corp/web", false)
	m := vs[1]
	if m.str("version_normalized") != "1.2.0.0" || m.str("type") != "library" || m.str("license") != "proprietary" || m["autoload"] == nil || m["scripts"] != nil || m.str("time") == "" {
		t.Errorf("metadata %s", m)
	}
	p, d := e.dist("free", "corp/web", "v1.2.0")
	if p != "dists/corp/web/v1.2.0.zip" || len(d.SHASum) != 40 || len(d.Reference) != 64 {
		t.Errorf("dist %+v", d)
	}
	if !bytes.Equal(e.install("free", "corp/web", "v1.2.0"), b) || e.audited(meta.ActionServe, "composer:corp/web@v1.2.0", "") != 1 {
		t.Error("another zip, or not audited")
	}
	var idx root
	e.get("free", rootPath, &idx)
	if strings.Join(idx.Available, " ") != "corp/web" || idx.Advisories != nil {
		t.Errorf("packages.json = %+v", idx)
	}

	for _, v := range []string{"v1.2.0", "1.10.0"} {
		e.want(204, "", "DELETE", "free", distPath("corp/web", v, ""), tokDeleter, nil)
	}
	e.want(404, "", "GET", "free", p, tokReader, nil)
	e.want(404, "", "DELETE", "free", p, tokDeleter, nil)
	// It still has a branch, so its releases are none, not unknown.
	if got := e.versions("free", "corp/web", false); got != "" {
		t.Errorf("after the deletion: %q", got)
	}
	e.want(204, "", "DELETE", "free", distPath("corp/web", "dev-main", ""), tokDeleter, nil)
	e.want(404, "", "GET", "free", "p2/corp/web.json", tokReader, nil)
}

// TestHostedUpload: what an upload is answered.
func TestHostedUpload(t *testing.T) {
	e := newEnv(t)
	pkg := func(m map[string]any) []byte { return fakeupstream.ComposerZip(t, "", m) }
	web := pkg(map[string]any{"name": "Corp/Web"})
	for _, c := range []struct {
		status      int
		sub, method string
		p, token    string
		body        []byte
	}{
		{201, `"version":"1.0.0"`, "PUT", "dists/corp/web/1.0.0.zip", tokScoped, web},
		{409, "", "PUT", "dists/corp/web/1.0.0.zip", tokWriter, web},
		{409, "the same to Composer", "PUT", "dists/corp/web/v1.0.zip", tokWriter, web},
		{201, `"version":"2.0.0"`, "PUT", "dists/corp/web.zip", tokWriter, pkg(map[string]any{"name": "corp/web", "version": "2.0.0"})},
		{400, "has no version", "PUT", "dists/corp/web.zip", tokWriter, web},
		{400, "says it is version", "PUT", "dists/corp/web/4.0.0.zip", tokWriter, pkg(map[string]any{"name": "corp/web", "version": "3.0.0"})},
		{400, "says it is corp/web", "PUT", "dists/corp/db/1.0.0.zip", tokWriter, web},
		{400, "zip", "PUT", "dists/corp/web/5.0.0.zip", tokWriter, []byte("not a zip")},
		{400, "a package is stored at", "PUT", "corp/web/5.0.0.zip", tokWriter, web},
		{400, "a package is stored at", "PUT", "dists/corp/web/dev-a/b.zip", tokWriter, web},
		{400, "a package is stored at", "PUT", "p2/corp/web.json", tokWriter, web},
		{403, "too old", "PUT", "dists/corp/web/0.1.0.zip", tokWriter, web},
		{403, "", "PUT", "dists/corp/web/6.0.0.zip", tokReader, web},
		{403, "", "PUT", "dists/acme/web/6.0.0.zip", tokScoped, web},
		{403, "", "DELETE", "dists/corp/web/1.0.0.zip", tokWriter, nil},
		{405, "", "POST", "dists/corp/web/1.0.0.zip", tokWriter, nil},
		{405, "", "POST", "x", tokWriter, nil},
	} {
		e.want(c.status, c.sub, c.method, "int", c.p, c.token, c.body)
	}
	if got := e.versions("int", "corp/web", false); got != "2.0.0 1.0.0" {
		t.Errorf("versions %q", got)
	}
	// Redeployed, the version has another reference, by which a client that
	// has it knows.
	e.push("free", "corp/web", "dev-main", nil)
	_, before := e.dist("free", "corp/web", "dev-main")
	again := pkg(map[string]any{"name": "corp/web", "description": "again"})
	e.want(200, "", "PUT", "free", "dists/corp/web/dev-main.zip", tokWriter, again)
	if _, d := e.dist("free", "corp/web", "dev-main"); d.Reference == before.Reference || !bytes.Equal(e.install("free", "corp/web", "dev-main"), again) {
		t.Error("the version was not replaced")
	}
}

// TestHostedNames: a client sees only the names it may read.
func TestHostedNames(t *testing.T) {
	e := newEnv(t)
	e.push("int", "corp/web", "1.0.0", nil)
	e.push("int", "other/web", "1.0.0", nil)
	for token, want := range map[string]string{tokReader: "corp/web other/web", tokScoped: "corp/web"} {
		var d root
		if err := json.Unmarshal(e.want(200, "", "GET", "int", rootPath, token, nil).Body.Bytes(), &d); err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(d.Available, " "); got != want {
			t.Errorf("available-packages %q, want %q", got, want)
		}
	}
	e.want(403, "", "GET", "int", "p2/other/web.json", tokScoped, nil)
	e.want(403, "", "GET", "int", "dists/other/web/1.0.0.zip", tokScoped, nil)
}

// TestPaths: the paths other packages ask for are those uploads have.
func TestPaths(t *testing.T) {
	if p, ok := UploadPath("Corp/Web", "1.0.0"); !ok || p != "dists/corp/web/1.0.0.zip" {
		t.Errorf("UploadPath = %q %v", p, ok)
	}
	for _, c := range [][2]string{{"corp/web", "dev-a/b"}, {"corp/web", "x y"}, {"web", "1.0"}, {"corp/web", ""}} {
		if p, ok := UploadPath(c[0], c[1]); ok {
			t.Errorf("UploadPath(%q) = %q", c, p)
		}
	}
	if HostedFilePath("corp/web", "1.0.0", "dists/corp/web/1.0.1.zip") || HostedFilePath("corp/web", "1.0.0", "dists/Corp/web/1.0.0.zip") {
		t.Error("another path is taken for the version's")
	}
	for _, c := range []struct {
		name, vers string
		want       []string
	}{{"corp/web", "1.0", nil}, {"web", "", []string{PartName, PartVersion}}, {"Corp/Web", "dev-a/b", []string{PartVersion}}, {"", "1", []string{PartName}}} {
		var got []string
		for k := range CheckNames(c.name, c.vers) {
			got = append(got, k)
		}
		if slices.Sort(got); !slices.Equal(got, c.want) {
			t.Errorf("CheckNames(%q, %q) = %v, want %v", c.name, c.vers, got, c.want)
		}
	}
}
