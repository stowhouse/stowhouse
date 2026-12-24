package terraform

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

func TestParsePath(t *testing.T) {
	for p, want := range map[string]ref{
		"v1/providers/Acme/web/versions":                   {kind: kindProviderVersions, name: "acme/web"},
		"v1/providers/acme/web/1.0.0/download/linux/amd64": {kind: kindProviderDownload, name: "acme/web", version: "1.0.0", platform: platform{"linux", "amd64"}},
		"v1/providers/acme/my_web/1.0.0-rc.1+b/terraform-provider-my_web_1.0.0-rc.1+b_linux_amd64_SHA256SUMS.sig": {
			kind: kindProviderFile, name: "acme/my_web", version: "1.0.0-rc.1+b", platform: platform{"linux", "amd64"}, part: partSig},
		"v1/modules/acme/net/aws/versions":         {kind: kindModuleVersions, name: "acme/net/aws"},
		"v1/modules/acme/versions/aws/versions":    {kind: kindModuleVersions, name: "acme/versions/aws"},
		"v1/modules/acme/net/aws/1.0.0/module.zip": {kind: kindModuleFile, name: "acme/net/aws", version: "1.0.0", archive: "module.zip"},
		"localhost:80/acme/web/index.json":         {kind: kindMirrorIndex, host: "localhost:80", name: "acme/web"},
		"a.example/acme/web/1.0.0.json":            {kind: kindMirrorVersion, host: "a.example", name: "acme/web", version: "1.0.0"},
	} {
		if got := parsePath(p); got != want {
			t.Errorf("%s: %+v, want %+v", p, got, want)
		}
	}
	for _, p := range []string{
		"", "/", "v1", "v1/providers", "v1/providers/acme/web", "v1/providers/acme/web/1.0/download/linux/amd64", "v1/providers/acme/web/1.0.0/download/linux/amd64/",
		"v1/providers/../web/versions", "v1/providers/acme/-web/versions", "v1/providers/acme/web/1.0.0/terraform-provider-web_1.0.1_linux_amd64.zip",
		"v1/providers/acme/web/1.0.0/terraform-provider-web_1.0.0_linux.zip", "v1/providers/acme/web/=1.0.0/download/linux/amd64", "v1/modules/acme/net/aws/1.0.0/other.zip",
		"acme/acme/web/index.json", "a..example/acme/web/index.json", "a.example:0/acme/web/index.json", "a.example/acme/web/1.0.0/terraform-provider-web_1.0.0_linux_amd64_SHA256SUMS",
		"v1/providers/acme/web/1.0.0 /download/linux/amd64", "v1/other/a/b/c",
	} {
		if got := parsePath(p); got.kind != kindNone {
			t.Errorf("%q: %+v", p, got)
		}
	}
}

func FuzzParsePath(f *testing.F) {
	for _, s := range []string{"v1/providers/acme/web/1.0.0/terraform-provider-web_1.0.0_linux_amd64.zip", "v1/modules/a/b/c/1.0.0/module.tar.gz", "a.example/acme/web/1.0.0.json"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, p string) {
		got := parsePath(p)
		if got.kind == kindProviderFile && got.host == "" || got.kind == kindModuleFile {
			// What is served is found, and stored, at this one path.
			if again := parsePath(got.path()); again != got {
				t.Fatalf("%q: %+v, and at %q %+v", p, got, got.path(), again)
			}
			if !strings.EqualFold(p, got.path()) {
				t.Fatalf("%q is served as %q", p, got.path())
			}
		}
		if c := got.coords(); got.kind != kindNone && got.kind != kindDiscovery && got.version != "" && c.Validate() != nil {
			t.Fatalf("%q: coordinates %v", p, c)
		}
	})
}

func FuzzUpstream(f *testing.F) {
	const docURL = "https://registry.example/v1/providers/acme/web/1.0.0/download/linux/amd64"
	sum := strings.Repeat("ab", 32)
	f.Add([]byte(`{"providers.v1":"/v1/providers/"}`))
	f.Add([]byte(`{"versions":[{"version":"1.0.0","platforms":[{"os":"linux","arch":"amd64"}]},{"version":"x"}]}`))
	f.Add([]byte(`{"os":"linux","arch":"amd64","filename":"terraform-provider-web_1.0.0_linux_amd64.zip","download_url":"x.zip","shasum":"` + sum + `","shasums_url":"https://files.example/s"}`))
	f.Add([]byte(sum + "  a.zip\n" + sum + " *b.zip\r\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if u, err := parseServices(bytes.NewReader(b), docURL); err == nil && (!strings.HasPrefix(u, "http") || !strings.HasSuffix(u, "/") || strings.Contains(u, "@") && strings.Contains(strings.SplitN(u, "/", 4)[2], "@")) {
			t.Fatalf("services at %q", u)
		}
		vs, _, err := parseVersions(bytes.NewReader(b))
		for _, v := range vs {
			if err != nil || !validVersion(v.Version) || len(v.Platforms) == 0 {
				t.Fatalf("version %+v, %v", v, err)
			}
		}
		_ = newest(vs)
		if d, err := parseDownload(bytes.NewReader(b), docURL, "acme/web", "1.0.0", platform{"linux", "amd64"}); err == nil {
			for _, u := range []string{d.URL, d.SumsURL} {
				if !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://") {
					t.Fatalf("link %q", u)
				}
			}
		}
		sums, err := parseSums(b)
		for n, s := range sums {
			if err != nil || n == "" || !validSHA256(s) {
				t.Fatalf("checksum %q of %q, %v", s, n, err)
			}
		}
	})
}

func zipEntry(t testing.TB, h zip.FileHeader) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for _, h := range []zip.FileHeader{{Name: "main.tf"}, h} {
		if _, err := zw.CreateHeader(&h); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestArchives(t *testing.T) {
	main := tar.Header{Name: "./main.tf"}
	for name, tc := range map[string]struct {
		hs  []tar.Header
		sub string
	}{
		"plain":          {[]tar.Header{{Name: "./", Typeflag: tar.TypeDir}, main, {Name: "a/b.tf"}}, ""},
		"of git archive": {[]tar.Header{{Typeflag: tar.TypeXGlobalHeader, PAXRecords: map[string]string{"comment": "x"}}, main}, ""},
		"tofu":           {[]tar.Header{{Name: "main.tofu.json"}}, ""},
		"link inside":    {[]tar.Header{main, {Name: "a/l", Typeflag: tar.TypeSymlink, Linkname: "../main.tf"}}, ""},
		"link out":       {[]tar.Header{main, {Name: "a/l", Typeflag: tar.TypeSymlink, Linkname: "../../x"}}, "leads out"},
		"absolute link":  {[]tar.Header{main, {Name: "l", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"}}, "leads out"},
		"hard link":      {[]tar.Header{main, {Name: "l", Typeflag: tar.TypeLink, Linkname: "main.tf"}}, "neither"},
		"device":         {[]tar.Header{main, {Name: "l", Typeflag: tar.TypeChar}}, "neither"},
		"parent":         {[]tar.Header{main, {Name: "../x"}}, "leads out"},
		"absolute":       {[]tar.Header{main, {Name: "/x"}}, "leads out"},
		"backslash":      {[]tar.Header{main, {Name: `..\x`}}, "leads out"},
		"twice":          {[]tar.Header{main, {Name: "main.tf"}}, "twice"},
		"empty":          {nil, "no .tf file"},
		"in a directory": {[]tar.Header{{Name: "m/main.tf"}}, "no .tf file"},
		"link for a .tf": {[]tar.Header{{Name: "main.tf", Typeflag: tar.TypeSymlink, Linkname: "a"}}, "no .tf file"},
	} {
		err := checkModuleTar(bytes.NewReader(tarOf(t, tc.hs...)))
		if tc.sub == "" && err != nil || tc.sub != "" && (!errors.Is(err, errArchive) || !strings.Contains(err.Error(), tc.sub)) {
			t.Errorf("%s: %v, want %q", name, err, tc.sub)
		}
	}
	link := zip.FileHeader{Name: "l"}
	link.SetMode(0o777 | 1<<27) // fs.ModeSymlink
	for name, tc := range map[string]struct {
		h   zip.FileHeader
		sub string
	}{
		"plain": {zip.FileHeader{Name: "a/"}, ""}, "link": {link, "neither"}, "parent": {zip.FileHeader{Name: "a/../../x"}, "leads out"}, "twice": {zip.FileHeader{Name: "./main.tf"}, "twice"},
	} {
		b := zipEntry(t, tc.h)
		err := checkModuleZip(bytes.NewReader(b), int64(len(b)))
		if tc.sub == "" && err != nil || tc.sub != "" && (!errors.Is(err, errArchive) || !strings.Contains(err.Error(), tc.sub)) {
			t.Errorf("zip, %s: %v, want %q", name, err, tc.sub)
		}
	}
	// A tar file that unpacks to more than a module may.
	big := tarOf(t, main)
	if err := checkModuleTar(io.MultiReader(bytes.NewReader(big[:20]))); !errors.Is(err, errArchive) {
		t.Errorf("cut short: %v", err)
	}
}

func FuzzArchives(f *testing.F) {
	f.Add(fakeupstream.TerraformModule(f, ".tar.gz", "x"))
	f.Add(fakeupstream.TerraformModule(f, ".zip", "x"))
	f.Add(fakeupstream.TerraformZip(f, "web", "1.0.0", "x"))
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, err := range []error{
			checkModuleTar(bytes.NewReader(b)), checkModuleZip(bytes.NewReader(b), int64(len(b))), checkProviderZip(bytes.NewReader(b), int64(len(b)), "web"),
		} {
			if err != nil && !errors.Is(err, errArchive) {
				t.Fatal(err)
			}
		}
	})
}

func TestCached(t *testing.T) {
	names, fixed := Format{}.CachedPackage(config.Repository{}, downloadKey("acme/web", "1.0.0", platform{"linux", "amd64"}))
	if len(names) != 1 || names[0] != "acme/web" || fixed {
		t.Errorf("%q, %t", names, fixed)
	}
	if names, _ := (Format{}).CachedPackage(config.Repository{}, DiscoveryPath); names != nil {
		t.Errorf("discovery is of %q", names)
	}
	doc := `{"versions":[`
	for _, v := range []string{"1.9.0", "2.0.0-rc.1", "1.10.0", "x"} {
		doc += `{"version":"` + v + `","platforms":[{"os":"linux","arch":"amd64"}]},`
	}
	d, ok, err := Format{}.Describe(versionsKey("acme/web"), func() (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(strings.TrimSuffix(doc, ",") + "]}")), nil
	})
	if err != nil || !ok || d.Name != "acme/web" || d.Version != "1.10.0" {
		t.Errorf("%+v, %t, %v", d, ok, err)
	}
	if p, ok := CachedZip("acme/web", "1.0.0", "terraform-provider-web_1.0.0_linux_amd64_SHA256SUMS#ab"); ok {
		t.Errorf("a list of checksums is a zip at %q", p)
	}
	p := ProviderZip("acme/web", "1.0.0", "linux_amd64")
	if !HostedFilePath("acme/web", "1.0.0", p) || HostedFilePath("acme/web", "1.0.1", p) || HostedFilePath("acme/db", "1.0.0", p) {
		t.Error(p)
	}
	if !HostedFilePath("a/b/c", "1.0.0", ModuleArchives("a/b/c", "1.0.0")[1]) || !IsModule("a/b/c") || IsModule("a/b") {
		t.Error("a module's archive is not at its path")
	}
}
