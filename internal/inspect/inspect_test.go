package inspect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestImageDistributionPackages(t *testing.T) {
	base := gz(t, tarOf(t,
		file{name: "etc/os-release", data: debianRelease},
		file{name: "var/lib/dpkg/status", data: dpkgStatus},
		file{name: "usr/lib/python3/dist-packages/requests-2.31.0.dist-info/METADATA", data: "Metadata-Version: 2.1\nName: Requests\nVersion: 2.31.0\nLicense: Apache 2.0\n\nbody\nName: not-this\n"},
		file{name: "opt/old/node_modules/left-pad/package.json", data: `{"name":"left-pad","version":"1.3.0","license":"WTFPL"}`},
		file{name: "opt/keep/node_modules/@scope/pkg/package.json", data: `{"name":"@scope/pkg","version":"2.0.0","license":{"type":"MIT"}}`},
		file{name: "opt/keep/node_modules/@scope/pkg/test/package.json", data: `{"name":"fixture","version":"9.9.9"}`},
	))
	// The upper layer replaces the dpkg database (one package fewer, one
	// upgraded), removes opt/old with a whiteout and adds a status.d file.
	upper := zst(t, tarOf(t,
		file{name: "var/lib/dpkg/status", data: "Package: libssl3\nStatus: install ok installed\nArchitecture: amd64\nSource: openssl\nVersion: 3.0.13-1~deb12u1\n"},
		file{name: "opt/.wh.old"},
		file{name: "var/lib/dpkg/status.d/tzdata", data: "Package: tzdata\nVersion: 2024a-0+deb12u1\nArchitecture: all\n"},
		file{name: "var/lib/dpkg/status.d/tzdata.md5sums", data: "Package: not-a-package\nVersion: 1\n"},
	))
	inv, err := Image(context.Background(), testOptions(), []Layer{layerOf("sha256:base", base), layerOf("sha256:upper", upper)})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"pkg:deb/debian/libssl3@3.0.13-1~deb12u1?arch=amd64&distro=debian-12&upstream=openssl",
		"pkg:deb/debian/tzdata@2024a-0%2Bdeb12u1?arch=all&distro=debian-12",
		"pkg:npm/%40scope/pkg@2.0.0",
		"pkg:pypi/requests@2.31.0",
	}
	if got := purls(inv.Components); !slices.Equal(got, want) {
		t.Errorf("components:\n got %q\nwant %q", got, want)
	}
	if inv.OS == nil || inv.OS.ID != "debian" || inv.OS.VersionID != "12" {
		t.Errorf("os = %+v", inv.OS)
	}
	for _, c := range inv.Components {
		switch c.Name {
		case "libssl3", "tzdata":
			if c.Layer != "sha256:upper" {
				t.Errorf("%s is of layer %q, want the upper one", c.Name, c.Layer)
			}
		case "Requests":
			if c.Layer != "sha256:base" || c.Path != "usr/lib/python3/dist-packages/requests-2.31.0.dist-info/METADATA" || !slices.Equal(c.Licences, []string{"Apache 2.0"}) {
				t.Errorf("requests = %+v", c)
			}
		}
	}
}

func TestImageSourceVersionAndAlpine(t *testing.T) {
	inv, err := Image(context.Background(), testOptions(), []Layer{layerOf("sha256:a", tarOf(t,
		file{name: "./etc/os-release", data: debianRelease}, file{name: "./var/lib/dpkg/status", data: dpkgStatus}))})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"pkg:deb/debian/libc6@2.36-9%2Bdeb12u4?arch=amd64&distro=debian-12&upstream=glibc%402.36-9",
		"pkg:deb/debian/libssl3@3.0.11-1~deb12u2?arch=amd64&distro=debian-12&upstream=openssl",
	}
	if got := purls(inv.Components); !slices.Equal(got, want) {
		t.Errorf("debian:\n got %q\nwant %q", got, want)
	}

	inv, err = Image(context.Background(), testOptions(), []Layer{layerOf("sha256:a", gz(t, tarOf(t,
		file{name: "etc/os-release", link: "../usr/lib/os-release"},
		file{name: "usr/lib/os-release", data: alpineRelease}, file{name: "lib/apk/db/installed", data: apkInstalled})))})
	if err != nil {
		t.Fatal(err)
	}
	want = []string{
		"pkg:apk/alpine/libcrypto3@3.1.4-r5?arch=x86_64&distro=alpine-3.19.1&upstream=openssl",
		"pkg:apk/alpine/musl@1.2.4_git20230717-r4?arch=x86_64&distro=alpine-3.19.1",
	}
	if got := purls(inv.Components); !slices.Equal(got, want) {
		t.Errorf("alpine:\n got %q\nwant %q", got, want)
	}
	if !slices.Equal(inv.Components[0].Licences, []string{"Apache-2.0"}) {
		t.Errorf("licences = %q", inv.Components[0].Licences)
	}
}

// TestImageWhiteouts holds the layers to the image specification's
// whiteouts: an opaque directory hides what is below and keeps the layer's
// own files, a file replaced by one without packages takes them with it, and
// a whiteout is none outside an image.
func TestImageWhiteouts(t *testing.T) {
	pkg := func(name string) string { return fmt.Sprintf(`{"name":%q,"version":"1.0.0"}`, name) }
	l1 := tarOf(t,
		file{name: "app/node_modules/a/package.json", data: pkg("a")},
		file{name: "app/node_modules/b/package.json", data: pkg("b")},
		file{name: "srv/node_modules/c/package.json", data: pkg("c")},
		file{name: "srv/node_modules/d/package.json", data: pkg("d")},
		file{name: "x/node_modules/e/package.json", data: pkg("e")},
	)
	l2 := tarOf(t,
		file{name: "app/node_modules/z/package.json", data: pkg("z")},
		file{name: "app/node_modules/.wh..wh..opq"},
		file{name: "srv/node_modules/.wh.c"},
		file{name: "srv/node_modules/d/package.json", data: `{"private":true}`},
		file{name: "x/node_modules/e/package.json", link: "elsewhere"},
	)
	inv, err := Image(context.Background(), testOptions(), []Layer{layerOf("sha256:1", l1), layerOf("sha256:2", l2)})
	if err != nil {
		t.Fatal(err)
	}
	// e stays: a link in its place is not read, and the file below it is
	// then still reported, which errs on the side of a package.
	if got, want := purls(inv.Components), []string{"pkg:npm/e@1.0.0", "pkg:npm/z@1.0.0"}; !slices.Equal(got, want) {
		t.Errorf("components = %q, want %q", got, want)
	}

	inv, err = Archive(context.Background(), testOptions(), "x.tar", bytes.NewReader(tarOf(t,
		file{name: "node_modules/a/package.json", data: pkg("a")}, file{name: "node_modules/.wh.a"})), -1)
	if err != nil {
		t.Fatal(err)
	}
	if got := purls(inv.Components); !slices.Equal(got, []string{"pkg:npm/a@1.0.0"}) {
		t.Errorf("archive components = %q", got)
	}
}

// TestArchiveJar: a jar published by itself is known for one by its name,
// which no path inside it says; the same bytes under another name are a
// zip of files.
func TestArchiveJar(t *testing.T) {
	jar := zipOf(t,
		file{name: "META-INF/MANIFEST.MF", data: "Manifest-Version: 1.0\r\n\r\n"},
		file{name: "META-INF/maven/com.acme/lib/pom.properties", data: "groupId=com.acme\nartifactId=lib\nversion=1.0.0\n"})
	for name, want := range map[string][]string{"com/acme/lib/1.0.0/lib-1.0.0.jar": {"pkg:maven/com.acme/lib@1.0.0"}, "lib.WAR": {"pkg:maven/com.acme/lib@1.0.0"}, "lib.zip": nil} {
		inv, err := Archive(t.Context(), Options{Limits: DefaultLimits()}, name, bytes.NewReader(jar), int64(len(jar)))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := purls(inv.Components); !slices.Equal(got, want) {
			t.Errorf("%s: components = %q, want %q", name, got, want)
		}
		for _, c := range inv.Components {
			if c.Path != name[strings.LastIndexByte(name, '/')+1:] {
				t.Errorf("%s: path = %q", name, c.Path)
			}
		}
	}
}

func TestArchiveLanguages(t *testing.T) {
	inner := zipOf(t,
		file{name: "META-INF/MANIFEST.MF", data: "Manifest-Version: 1.0\r\nImplementation-Title: ignored\r\n"},
		file{name: "META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties", data: "#Generated\ngroupId=org.apache.logging.log4j\nartifactId=log4j-core\nversion=2.14.1\n"},
	)
	bare := zipOf(t, file{name: "META-INF/MANIFEST.MF", data: "Manifest-Version: 1.0\r\nBundle-SymbolicName: com.example.bare;singleton:=true\r\nBundle-Version: 3.\r\n 2.1\r\n\r\nName: section\r\n"})
	war := zipOf(t,
		file{name: "META-INF/maven/com.example/app/pom.properties", data: "groupId=com.example\nartifactId=app\nversion=1.0.0\n"},
		file{name: "WEB-INF/lib/log4j-core-2.14.1.jar", data: string(inner)},
		file{name: "WEB-INF/lib/bare.jar", data: string(bare)},
		file{name: "WEB-INF/lib/broken.jar", data: "PK\x03\x04 not a zip"},
	)
	self, err := os.ReadFile(os.Args[0]) //nolint:gosec // G703: the test binary itself.
	if err != nil {
		t.Fatal(err)
	}
	archive := gz(t, tarOf(t,
		file{name: "app.war", data: string(war)},
		file{name: "bin/tool", data: string(self)},
		file{name: "site-packages/flask-3.0.0.dist-info/METADATA", data: "Name: Flask\nVersion: 3.0.0\nLicense-Expression: BSD-3-Clause\n"},
		file{name: "site-packages/old_pkg.egg-info/PKG-INFO", data: "Name: Old_Pkg\nVersion: 0.1\n"},
		file{name: "gems/specifications/rack-2.2.3.gemspec", data: "Gem::Specification.new do |s|\n  s.name = \"rack\".freeze\n  s.version = \"2.2.3\"\n  s.licenses = [\"MIT\".freeze]\nend\n"},
		file{name: "app/App.deps.json", data: `{"libraries":{"Newtonsoft.Json/12.0.1":{"type":"package"},"App/1.0.0":{"type":"project"}}}`},
		file{name: "php/vendor/composer/installed.json", data: `{"packages":[{"name":"symfony/http-kernel","version":"v5.4.0","license":["MIT"]},{"name":"bad","version":"1"}]}`},
		file{name: "../escape/node_modules/x/package.json", data: `{"name":"x","version":"1.0.0"}`},
	))
	inv, err := Archive(context.Background(), testOptions(), "bundle.tar.gz", bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		t.Fatal(err)
	}
	got := purls(inv.Components)
	for _, want := range []string{
		"pkg:maven/com.example/app@1.0.0",
		"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
		"pkg:pypi/flask@3.0.0", "pkg:pypi/old-pkg@0.1",
		"pkg:gem/rack@2.2.3", "pkg:nuget/Newtonsoft.Json@12.0.1", "pkg:composer/symfony/http-kernel@5.4.0",
	} {
		if !slices.Contains(got, want) {
			t.Errorf("no component %s in %q", want, got)
		}
	}
	if slices.Contains(got, "pkg:npm/x@1.0.0") {
		t.Error("an entry that leaves the archive with .. was read")
	}
	var stdlib, bareJar, log4j bool
	for _, c := range inv.Components {
		switch {
		case c.Type == typeGo && c.Name == "stdlib":
			stdlib = c.Path == "bin/tool" && strings.HasPrefix(c.PURL, "pkg:golang/stdlib@1.")
		case c.Name == "com.example.bare":
			bareJar = c.PURL == "" && c.Version == "3.2.1" && c.Path == "app.war!/WEB-INF/lib/bare.jar"
		case c.Name == "org.apache.logging.log4j:log4j-core":
			log4j = c.Path == "app.war!/WEB-INF/lib/log4j-core-2.14.1.jar"
		}
	}
	if !stdlib || !bareJar || !log4j {
		t.Errorf("stdlib %v, manifest jar %v, nested jar %v in %+v", stdlib, bareJar, log4j, inv.Components)
	}
	if !slices.ContainsFunc(inv.Skipped, func(s string) bool { return strings.Contains(s, "broken.jar") }) {
		t.Errorf("the broken jar is not among the skipped: %q", inv.Skipped)
	}
}

func TestArchiveZipAndPlainFile(t *testing.T) {
	wheel := zipOf(t,
		file{name: "demo-1.0.dist-info/METADATA", data: "Name: demo\nVersion: 1.0\n"},
		file{name: "demo/_vendor/idna-3.4.dist-info/METADATA", data: "Name: idna\nVersion: 3.4\n"},
		file{name: "demo/data.bin", data: "\x00\x01"},
	)
	inv, err := Archive(context.Background(), testOptions(), "demo-1.0-py3-none-any.whl", bytes.NewReader(wheel), int64(len(wheel)))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := purls(inv.Components), []string{"pkg:pypi/demo@1.0", "pkg:pypi/idna@3.4"}; !slices.Equal(got, want) {
		t.Errorf("wheel = %q, want %q", got, want)
	}
	inv, err = Archive(context.Background(), testOptions(), "dir/notes.txt", strings.NewReader("token ghp_"+checksummed("a1B2")+"\n"), -1)
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.Components) != 0 || len(inv.Secrets) != 1 || inv.Secrets[0].Path != "notes.txt" {
		t.Errorf("plain file = %+v", inv)
	}
}

func TestLimits(t *testing.T) {
	ctx := context.Background()
	big := strings.Repeat("a", 4<<20)
	opt := func(f func(*Limits)) Options {
		o := testOptions()
		f(&o.Limits)
		return o
	}
	expectLimit := func(name string, o Options, data []byte) {
		t.Helper()
		if _, err := Archive(ctx, o, "a.tar.gz", bytes.NewReader(data), int64(len(data))); !errors.Is(err, ErrLimit) {
			t.Errorf("%s: %v, want ErrLimit", name, err)
		}
	}
	expectLimit("unpacked bytes", opt(func(l *Limits) { l.MaxUnpackedBytes = 1 << 20 }), gz(t, tarOf(t, file{name: "a", data: big})))
	many := make([]file, 50)
	for i := range many {
		many[i] = file{name: fmt.Sprintf("f%d", i)}
	}
	expectLimit("entries", opt(func(l *Limits) { l.MaxEntries = 10 }), tarOf(t, many...))
	expectLimit("zip entries", opt(func(l *Limits) { l.MaxEntries = 10 }), zipOf(t, many...))
	// 80 MiB of zeros compress to about 80 kB: over a ratio of 500.
	expectLimit("ratio", testOptions(), gz(t, tarOf(t, file{name: "zeros", data: strings.Repeat("\x00", 80<<20)})))
	comps := make([]file, 30)
	for i := range comps {
		comps[i] = file{name: fmt.Sprintf("node_modules/p%d/package.json", i), data: fmt.Sprintf(`{"name":"p%d","version":"1.0.0"}`, i)}
	}
	expectLimit("components", opt(func(l *Limits) { l.MaxComponents = 10 }), tarOf(t, comps...))
	if _, err := Image(ctx, opt(func(l *Limits) { l.MaxComponents = 10 }), []Layer{layerOf("sha256:a", tarOf(t, comps...))}); !errors.Is(err, ErrLimit) {
		t.Errorf("image components: %v, want ErrLimit", err)
	}

	// Depth: the archive inside is not opened beyond MaxDepth, and that is
	// said; it is no failure.
	nested := tarOf(t, file{name: "node_modules/deep/package.json", data: `{"name":"deep","version":"1.0.0"}`})
	for range 3 {
		nested = tarOf(t, file{name: "in.tar", data: string(nested)})
	}
	inv, err := Archive(ctx, opt(func(l *Limits) { l.MaxDepth = 2 }), "a.tar", bytes.NewReader(nested), -1)
	if err != nil || len(inv.Components) != 0 || len(inv.Skipped) != 1 || !strings.Contains(inv.Skipped[0], "nest deeper") {
		t.Errorf("depth 2: %+v, %v", inv, err)
	}
	inv, err = Archive(ctx, testOptions(), "a.tar", bytes.NewReader(nested), -1)
	if err != nil || len(inv.Components) != 1 || inv.Components[0].Path != "in.tar!/in.tar!/in.tar!/node_modules/deep/package.json" {
		t.Errorf("depth 4: %+v, %v", inv, err)
	}

	// A file larger than MaxFileBytes is left out, not parsed in part.
	inv, err = Archive(ctx, opt(func(l *Limits) { l.MaxFileBytes = 1 << 10 }), "a.tar", bytes.NewReader(tarOf(t,
		file{name: "node_modules/a/package.json", data: `{"name":"a","version":"1.0.0","x":"` + strings.Repeat("y", 2<<10) + `"}`})), -1)
	if err != nil || len(inv.Components) != 0 || len(inv.Skipped) != 1 {
		t.Errorf("file bytes: %+v, %v", inv, err)
	}

	// Compressions wrapped around each other end.
	wrapped := []byte("payload")
	for range 6 {
		wrapped = gz(t, wrapped)
	}
	if inv, err := Archive(ctx, testOptions(), "x.gz", bytes.NewReader(wrapped), -1); err != nil || len(inv.Skipped) != 1 {
		t.Errorf("wrapped: %+v, %v", inv, err)
	}
}

func TestMalformedAndCancelled(t *testing.T) {
	ctx := context.Background()
	good := gz(t, tarOf(t, file{name: "a", data: strings.Repeat("x", 4096)}))
	for name, data := range map[string][]byte{
		"truncated gzip": good[:len(good)/2],
		"bad gzip":       append([]byte{0x1f, 0x8b, 0xff, 0xff}, bytes.Repeat([]byte{0xff}, 64)...),
		"truncated tar":  tarOf(t, file{name: "a", data: strings.Repeat("x", 4096)})[:1024],
		"bad zstd":       {0x28, 0xb5, 0x2f, 0xfd, 0xff, 0xff, 0xff},
		"bad zip":        []byte("PK\x03\x04garbage"),
	} {
		if _, err := Archive(ctx, testOptions(), "a", bytes.NewReader(data), -1); !errors.Is(err, ErrFormat) {
			t.Errorf("%s: %v, want ErrFormat", name, err)
		}
	}
	if inv, err := Archive(ctx, testOptions(), "a", bytes.NewReader(nil), 0); err != nil || len(inv.Components) != 0 {
		t.Errorf("empty: %+v, %v", inv, err)
	}
	boom := errors.New("store is down")
	if _, err := Archive(ctx, testOptions(), "a", io.MultiReader(bytes.NewReader(good[:10]), errReader{boom}), -1); !errors.Is(err, boom) || errors.Is(err, ErrFormat) {
		t.Errorf("source error: %v, want it as it is", err)
	}
	if _, err := Image(ctx, testOptions(), []Layer{{Digest: "sha256:a", Open: func(context.Context) (io.ReadCloser, error) { return nil, boom }}}); !errors.Is(err, boom) {
		t.Errorf("layer open: %v", err)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := Archive(cctx, testOptions(), "a", bytes.NewReader(good), -1); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

func TestCycloneDX(t *testing.T) {
	inv, err := Image(context.Background(), testOptions(), []Layer{layerOf("sha256:a", tarOf(t,
		file{name: "etc/os-release", data: debianRelease}, file{name: "var/lib/dpkg/status", data: dpkgStatus}))})
	if err != nil {
		t.Fatal(err)
	}
	doc, err := CycloneDX(inv, Subject{Name: "team/app", Version: "sha256:abc", Image: true}, "1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	again, _ := CycloneDX(inv, Subject{Name: "team/app", Version: "sha256:abc", Image: true}, "1.2.3")
	if !bytes.Equal(doc, again) {
		t.Error("the same inventory wrote two documents")
	}
	var d struct {
		BOMFormat, SpecVersion string
		Metadata               struct {
			Component struct{ Type, Name, Version string }
			Tools     struct {
				Components []struct{ Name, Version string }
			}
		}
		Components []struct {
			Type, Name, Version, PURL string
			Properties                []struct{ Name, Value string }
		}
	}
	if err := json.Unmarshal(doc, &d); err != nil {
		t.Fatal(err)
	}
	if d.BOMFormat != "CycloneDX" || d.SpecVersion != "1.5" || d.Metadata.Component.Type != "container" || d.Metadata.Component.Name != "team/app" ||
		d.Metadata.Tools.Components[0].Name != "stowhouse" || d.Metadata.Tools.Components[0].Version != "1.2.3" {
		t.Errorf("document head = %+v", d)
	}
	if len(d.Components) != 3 || d.Components[0].Type != "operating-system" || d.Components[0].Version != "12" ||
		d.Components[1].Type != "library" || d.Components[1].Name != "libc6" {
		t.Fatalf("components = %+v", d.Components)
	}
	if p := d.Components[1].Properties; len(p) != 2 || p[0].Name != PropertyPath || p[0].Value != "var/lib/dpkg/status" || p[1].Value != "sha256:a" {
		t.Errorf("properties = %+v", p)
	}
}
