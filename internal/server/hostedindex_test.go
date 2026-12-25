package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/mod/module"
	modzip "golang.org/x/mod/zip"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/promote"
	"github.com/stowhouse/stowhouse/internal/searchindex"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

type indexUpload struct {
	method, path, body string
	hdr                []string
}

// indexCase publishes a package of a format to a hosted repository, as its
// client does, with a description that names the version where the format
// has one.
type indexCase struct {
	format, name string
	// extra is added to the repository's configuration.
	extra string
	// described is a word the description of version 1.0.0 has, or "".
	described string
	publish   func(t *testing.T, v string) []indexUpload
}

func put(path string, body []byte) []indexUpload {
	return []indexUpload{{http.MethodPut, path, string(body), nil}}
}

func multipartBody(t *testing.T, file, fileName string, content []byte, fields ...string) (body, contentType string) {
	t.Helper()
	var b bytes.Buffer
	mw := multipart.NewWriter(&b)
	for i := 0; i+1 < len(fields); i += 2 {
		if err := mw.WriteField(fields[i], fields[i+1]); err != nil {
			t.Fatal(err)
		}
	}
	w, err := mw.CreateFormFile(file, fileName)
	if err == nil {
		_, err = w.Write(content)
	}
	if err == nil {
		err = mw.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	return b.String(), mw.FormDataContentType()
}

func indexCases() []indexCase {
	return []indexCase{
		{format: "npm", name: "web", described: "one.0.0", publish: func(t *testing.T, v string) []indexUpload {
			tgz := []byte("tarball " + v)
			b, err := json.Marshal(map[string]any{
				"_id": "web", "name": "web", "dist-tags": map[string]string{"latest": v},
				"versions": map[string]any{v: map[string]any{"name": "web", "version": v, "description": "Web " + words(v), "keywords": []string{"kw", "k" + v},
					"dist": map[string]string{"tarball": "http://localhost/web/-/web-" + v + ".tgz"}}},
				"_attachments": map[string]any{"web-" + v + ".tgz": map[string]any{"content_type": "application/octet-stream", "data": base64.StdEncoding.EncodeToString(tgz), "length": len(tgz)}},
			})
			if err != nil {
				t.Fatal(err)
			}
			return []indexUpload{{http.MethodPut, "web", string(b), []string{"Content-Type", "application/json"}}}
		}},
		{format: "pypi", name: "web", described: "one.0.0", publish: func(t *testing.T, v string) []indexUpload {
			content := []byte("sdist " + v)
			sum := sha256.Sum256(content)
			body, ct := multipartBody(t, "content", "web-"+v+".tar.gz", content, ":action", "file_upload", "protocol_version", "1", "name", "web", "version", v,
				"filetype", "sdist", "pyversion", "source", "metadata_version", "2.1", "sha256_digest", hex.EncodeToString(sum[:]), "summary", "Web "+words(v), "keywords", "kw,k"+v)
			return []indexUpload{{http.MethodPost, "legacy/", body, []string{"Content-Type", ct}}}
		}},
		{format: "maven", name: "org.example:web", publish: func(_ *testing.T, v string) []indexUpload {
			return put("org/example/web/"+v+"/web-"+v+".pom", []byte("<project><modelVersion>4.0.0</modelVersion><groupId>org.example</groupId><artifactId>web</artifactId><version>"+v+"</version><description>Web "+words(v)+"</description></project>"))
		}},
		{format: "go", name: "example.com/web", publish: func(t *testing.T, v string) []indexUpload {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/web\n\ngo 1.22\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			var b bytes.Buffer
			if err := modzip.CreateFromDir(&b, module.Version{Path: "example.com/web", Version: "v" + v}, dir); err != nil {
				t.Fatal(err)
			}
			return put("example.com/web/@v/v"+v+".zip", b.Bytes())
		}},
		{format: "cargo", name: "web", described: "one.0.0", publish: func(t *testing.T, v string) []indexUpload {
			md := fmt.Sprintf(`{"name":"web","vers":%q,"deps":[],"features":{},"authors":[],"description":"Web %s","license":"MIT","links":null}`, v, words(v))
			file := fakeupstream.ConanArchive(t, map[string]string{"web-" + v + "/Cargo.toml": fmt.Sprintf("[package]\nname = \"web\"\nversion = %q\nlicense = \"MIT\"\ndescription = \"Web %s\"\n", v, words(v))})
			var b bytes.Buffer
			for _, part := range [][]byte{[]byte(md), file} {
				_ = binary.Write(&b, binary.LittleEndian, uint32(len(part))) //nolint:gosec // Test data.
				b.Write(part)
			}
			return put("api/v1/crates/new", b.Bytes())
		}},
		{format: "apt", name: "web", extra: "apt: {signing_key_env: INDEX_TEST_PGP, distributions: [stable]}", described: "test", publish: func(t *testing.T, v string) []indexUpload {
			return put("upload/web_"+v+"_amd64.deb", fakeupstream.MinimalDeb(t, "web", v, "amd64"))
		}},
		{format: "rpm", name: "web", extra: "rpm: {signing_key_env: INDEX_TEST_PGP}", described: "one.0.0", publish: func(t *testing.T, v string) []indexUpload {
			return put("web-"+v+"-1.noarch.rpm", fakeupstream.BuildRPM(t, fakeupstream.RPMSpec{Name: "web", Version: v, Release: "1", Arch: "noarch", Epoch: -1, Summary: "Web " + words(v)}))
		}},
		{format: "apk", name: "web", extra: "apk: {signing_key_env: INDEX_TEST_APK}", described: "package", publish: func(t *testing.T, v string) []indexUpload {
			p := fakeupstream.APKPackage{Name: "web", Version: v + "-r0", Arch: "x86_64"}
			return put("x86_64/"+p.File(), fakeupstream.APKFile(t, p))
		}},
		{format: "helm", name: "web", described: "chart", publish: func(t *testing.T, v string) []indexUpload {
			return put("web-"+v+".tgz", fakeupstream.HelmChart(t, "web", v, "keywords: [kw, k"+v+"]\n"))
		}},
		{format: "nuget", name: "web", publish: func(t *testing.T, v string) []indexUpload {
			body, ct := multipartBody(t, "package", "package.nupkg", fakeupstream.NuGetPackage{ID: "Web", Version: v}.Nupkg(t))
			return []indexUpload{{http.MethodPut, "api/v2/package/", body, []string{"Content-Type", ct}}}
		}},
		{format: "conda", name: "web", described: "package", publish: func(t *testing.T, v string) []indexUpload {
			p := fakeupstream.CondaPackage{Name: "web", Version: v, Build: "0", Subdir: "linux-64"}
			return put("linux-64/"+p.Stem()+".conda", fakeupstream.CondaFile(t, p))
		}},
		{format: "rubygems", name: "web", described: "gem", publish: func(t *testing.T, v string) []indexUpload {
			return []indexUpload{{http.MethodPost, "api/v1/gems", string(fakeupstream.GemFile(t, fakeupstream.Gem{Name: "web", Version: v})), []string{"Content-Type", "application/octet-stream"}}}
		}},
		{format: "terraform", name: "acme/web", publish: func(t *testing.T, v string) []indexUpload {
			return put("v1/providers/acme/web/"+v+"/terraform-provider-web_"+v+"_linux_amd64.zip", fakeupstream.TerraformZip(t, "web", v, v))
		}},
		{format: "huggingface", name: "acme/web", publish: func(_ *testing.T, v string) []indexUpload {
			return append(put("acme/web/resolve/"+v+"/README.md", []byte("---\nlicense: mit\n---\n# Web "+v+"\n")), put("acme/web/resolve/"+v+"/config.json", []byte(`{"v":"`+v+`"}`))...)
		}},
		{format: "gitlfs", name: "acme/web", publish: func(_ *testing.T, v string) []indexUpload {
			// An object is a version of its own, named by its OID.
			object := []byte("object of " + v)
			return put("acme/web/objects/"+gitlfsOID(object), object)
		}},
		{format: "composer", name: "acme/web", described: "one.0.0", publish: func(t *testing.T, v string) []indexUpload {
			return put("dists/acme/web/"+v+".zip", fakeupstream.ComposerZip(t, "", map[string]any{"name": "acme/web", "description": "Web " + words(v), "keywords": []string{"kw", "k" + v}}))
		}},
		{format: "ansible", name: "acme.web", described: "one.0.0", publish: func(t *testing.T, v string) []indexUpload {
			return put("download/acme-web-"+v+".tar.gz", fakeupstream.AnsibleCollection(t, "acme", "web", v, map[string]any{"description": "Web " + words(v), "tags": []any{"kw"}}))
		}},
		{format: "cran", name: "web", described: "one.0.0", publish: func(t *testing.T, v string) []indexUpload {
			return put("src/contrib/web_"+v+".tar.gz", fakeupstream.CRANSource(t, "web", v, map[string]string{"Title": "Web " + words(v)}))
		}},
		{format: "hex", name: "web", extra: "hex: {signing_key_env: INDEX_TEST_APK}", described: "one.0.0", publish: func(t *testing.T, v string) []indexUpload {
			b, _, _ := fakeupstream.HexTarball(t, fakeupstream.HexPackage{Name: "web", Version: v, Licences: []string{"MIT"}, Description: "Web " + words(v)})
			return put("tarballs/web-"+v+".tar", b)
		}},
		{format: "swift", name: "acme.web", described: "one.0.0", publish: func(t *testing.T, v string) []indexUpload {
			body, ct := multipartBody(t, "source-archive", "web.zip", fakeupstream.SwiftPackage(t, "web", v), "metadata", `{"description":"Web `+words(v)+`"}`)
			return []indexUpload{{http.MethodPut, "acme/web/" + v, body, []string{"Content-Type", ct, "Accept", "application/vnd.swift.registry.v1+json"}}}
		}},
		{format: "pub", name: "web", described: "one.0.0", publish: func(t *testing.T, v string) []indexUpload {
			return put("packages/web/versions/"+v+".tar.gz", fakeupstream.PubArchive(t, "name: web\nversion: "+v+"\ndescription: Web "+words(v)+"\ntopics: [kw]\n", nil))
		}},
		{format: "conan", name: "web", described: "one.0.0", publish: func(t *testing.T, v string) []indexUpload {
			f := fakeupstream.ConanRecipe(t, "from conan import ConanFile\n\nclass Pkg(ConanFile):\n    license = \"MIT\"\n    description = \"Web "+words(v)+"\"\n    topics = (\"kw\", \"cpp\")\n", nil, nil)
			dir := fakeupstream.ConanDir("web/"+v) + "/revisions/" + f.Revision + "/files/"
			return append(put(dir+"conanfile.py", f.Files["conanfile.py"]), put(dir+"conanmanifest.txt", f.Files["conanmanifest.txt"])...)
		}},
	}
}

// words spells the first digit of v, a 1.x, so that a description names its
// version by a word.
func words(v string) string {
	return "one" + strings.TrimPrefix(v, "1")
}

// TestHostedIndexAfterPromotion publishes versions 1.0.0 and 1.2.0 (here 1
// and 2) of a package of every format, promotes version 1 and compares the target's search entry
// with that of a repository version 1 was published to: the same words,
// and not those the source's entry has of version 2. It then promotes
// version 2 too, moves version 1 on out of the target and then version 2,
// and lets the backfill make the entries again.
func TestHostedIndexAfterPromotion(t *testing.T) {
	cases := indexCases()
	t.Setenv("INDEX_TEST_PGP", string(testutil.NewPGPKey(t).SecretKey(t)))
	t.Setenv("INDEX_TEST_APK", fakeupstream.NewAPKKey(t, 1).PrivateKey(t))
	covered := []string{config.FormatGeneric} // Its files are promoted by path (internal/promote).
	var repos strings.Builder
	for _, c := range cases {
		covered = append(covered, c.format)
		for _, kind := range []string{"src", "dst", "direct", "last"} {
			extra := c.extra
			if extra != "" {
				extra = ", " + extra
			}
			fmt.Fprintf(&repos, "  - {name: %s-%s, format: %s, type: hosted%s}\n", c.format, kind, c.format, extra)
		}
	}
	for f := range formats {
		if indexed := f != config.FormatOCI; searchindex.Indexes(f) != indexed || slices.Contains(covered, f) != indexed {
			t.Errorf("format %s: indexed %v, tested here %v", f, searchindex.Indexes(f), slices.Contains(covered, f))
		}
	}
	const token = "index-everything-token"
	cfg, err := config.Parse(strings.NewReader(fmt.Sprintf(`version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
auth:
  tokens:
    - {name: all, sha256: %s, repositories: ["*"], scopes: [read, write, delete]}
storage:
  blob: {type: fs, fs: {path: %q}}
osv: {enabled: false}
repositories:
%s`, auth.Hash(token), filepath.Join(t.TempDir(), "blobs"), repos.String())))
	if err != nil {
		t.Fatal(err)
	}
	store := newFakeStore()
	r := start(t, fakeOptions(cfg, store))
	r.waitReady(t)
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("ci:"+token))
	publish := func(t *testing.T, c indexCase, kind, v string) {
		t.Helper()
		for _, u := range c.publish(t, v) {
			hdr := append([]string{"Authorization", basic, "X-NuGet-ApiKey", token}, u.hdr...)
			if code, out := r.send(t, u.method, "/repository/"+c.format+"-"+kind+"/"+u.path, u.body, hdr...); code/100 != 2 {
				t.Fatalf("publish %s to %s: %s = %d %s", v, kind, u.path, code, out)
			}
		}
	}
	entry := func(t *testing.T, c indexCase, kind string) string {
		t.Helper()
		got, err := store.SearchPackages(t.Context(), meta.SearchQuery{Repos: []string{c.format + "-" + kind}})
		if err != nil {
			t.Fatal(err)
		}
		if len(got) == 0 {
			return "none"
		}
		e := got[0]
		return fmt.Sprintf("%s %s@%s: %q %q", e.Ecosystem, e.Name, e.Version, e.Description, e.Keywords)
	}
	for _, c := range cases {
		t.Run(c.format, func(t *testing.T) {
			promoteVersion := func(v, from, to string, move bool) {
				t.Helper()
				b, _ := json.Marshal(map[string]any{"from": c.format + "-" + from, "to": c.format + "-" + to, "package": c.name, "version": v, "move": move})
				if code, out := r.send(t, http.MethodPost, promote.Path, string(b), "Authorization", "Bearer "+token, "Content-Type", "application/json"); code != http.StatusCreated {
					t.Fatalf("promote %s = %d %s", v, code, out)
				}
			}
			publish(t, c, "src", "1.0.0")
			publish(t, c, "direct", "1.0.0")
			publish(t, c, "src", "1.2.0")
			vs, err := store.ListHostedVersionSummaries(t.Context(), c.format+"-src", c.name)
			if err != nil || len(vs) != 2 {
				t.Fatal(vs, err)
			}
			first, second := vs[0].Version, vs[1].Version

			want := entry(t, c, "direct")
			if want == "none" || !strings.Contains(want, c.described) {
				t.Fatalf("entry after the publish = %s", want)
			}
			promoteVersion(first, "src", "dst", false)
			if got := entry(t, c, "dst"); got != want {
				t.Errorf("entry after the promotion = %s\nafter a publish = %s", got, want)
			}

			publish(t, c, "direct", "1.2.0")
			want2 := entry(t, c, "direct")
			promoteVersion(second, "src", "dst", false)
			if got := entry(t, c, "dst"); got != want2 {
				t.Errorf("entry after the second promotion = %s\nafter a publish = %s", got, want2)
			}

			// As if a release that did not index them had promoted them.
			if err := store.DeleteSearchEntries(t.Context(), c.format+"-dst"); err != nil {
				t.Fatal(err)
			}
			if n, err := r.srv.backfillSearch(t.Context()); n != 1 || err != nil {
				t.Errorf("backfill = %d, %v; want 1", n, err)
			}
			if got := entry(t, c, "dst"); got != want2 {
				t.Errorf("entry after the backfill = %s\nafter a publish = %s", got, want2)
			}
			if n, err := r.srv.backfillSearch(t.Context()); n != 0 || err != nil {
				t.Errorf("a second backfill = %d, %v; want nothing to do", n, err)
			}

			promoteVersion(second, "dst", "last", true)
			if got := entry(t, c, "dst"); got != want {
				t.Errorf("entry after version 2 moved away = %s\nwant version 1's: %s", got, want)
			}
			promoteVersion(first, "dst", "last", true)
			if got := entry(t, c, "dst"); got != "none" {
				t.Errorf("entry after both moved away = %s", got)
			}
			if got := entry(t, c, "last"); got != want2 {
				t.Errorf("entry where version 1 arrived last = %s\nwant version 2's: %s", got, want2)
			}
		})
	}
	if strings.Contains(r.logs.String(), "search index") {
		t.Errorf("indexing failed: %s", r.logs.String())
	}
}

// TestSearchBackfillHosted: the backfill leaves packages that search knows
// as they are, describes one a later version arrived for again, finds a
// generic file, and stops when it is told to.
func TestSearchBackfillHosted(t *testing.T) {
	w := newWorld(t)
	cfg := w.configWith(t, "public", writerAuth())
	h := config.DefaultHosted()
	cfg.Repositories = append(cfg.Repositories, filesRepo("files"),
		config.Repository{Name: "live", Format: config.FormatNPM, Type: config.TypeHosted, Hosted: &h})
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	store := newFakeStore()
	r := start(t, fakeOptions(cfg, store))
	r.waitReady(t)
	at := time.Now().Add(-time.Hour)
	arrive := func(repo, name, version string, at time.Time) {
		t.Helper()
		info, err := r.srv.blobs.Put(t.Context(), strings.NewReader(version), blob.Sum([]byte(version)))
		if err != nil {
			t.Fatal(err)
		}
		p := meta.HostedPublish{Repo: repo, Name: name, Actor: "ci", Time: at,
			Files: []meta.HostedFile{{Path: name + version, Digest: info.Digest, Size: int64(len(version)), SHA1: make([]byte, 20), Pin: info.Pin}}}
		if version != "" {
			p.Version = &meta.HostedVersion{Version: version, Metadata: fmt.Appendf(nil, `{"description":"about %s"}`, version)}
		}
		if _, err := store.PutHosted(t.Context(), p); err != nil {
			t.Fatal(err)
		}
	}
	arrive("live", "lib", "1.0.0", at)
	arrive("files", "dir/a.txt", "", at)
	stopped, cancel := context.WithCancel(t.Context())
	cancel()
	if n, err := r.srv.backfillSearch(stopped); n != 0 || err == nil {
		t.Errorf("a stopped backfill = %d, %v", n, err)
	}
	check := func(want int, entries string) {
		t.Helper()
		if n, err := r.srv.backfillSearch(t.Context()); n != want || err != nil {
			t.Errorf("backfill = %d, %v; want %d", n, err, want)
		}
		es, err := store.SearchPackages(t.Context(), meta.SearchQuery{Repos: []string{"files", "live"}, Sort: meta.SortName})
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, e := range es {
			got = append(got, e.Name+"@"+e.Version+" "+e.Description)
		}
		if s := strings.Join(got, ", "); s != entries {
			t.Errorf("index = %s, want %s", s, entries)
		}
	}
	check(2, "dir/a.txt@ , lib@1.0.0 about 1.0.0")
	check(0, "dir/a.txt@ , lib@1.0.0 about 1.0.0")
	arrive("live", "lib", "2.0.0", at.Add(time.Minute))
	check(1, "dir/a.txt@ , lib@2.0.0 about 2.0.0")
	arrive("live", "lib", "1.5.0", at.Add(time.Second)) // Published before what the entry describes.
	check(0, "dir/a.txt@ , lib@2.0.0 about 2.0.0")
}
