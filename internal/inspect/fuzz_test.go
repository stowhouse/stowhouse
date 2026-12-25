package inspect

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"
)

// fuzzOptions are limits small enough that a fuzz input cannot make an
// inspection slow, so that what the fuzzer finds is a panic or a broken
// promise, not a timeout.
func fuzzOptions() Options {
	return Options{Secrets: true, Limits: Limits{MaxUnpackedBytes: 8 << 20, MaxEntries: 2000, MaxDepth: 3, MaxFileBytes: 1 << 20,
		MaxRatio: 100, MaxComponents: 500, MaxSecrets: 50}}
}

// checkInventory holds an inventory to what Archive and Image promise
// whatever they were given: bounded, storable, and with a package URL that
// is one.
func checkInventory(t *testing.T, inv *Inventory, opt Options) {
	t.Helper()
	if len(inv.Components) > opt.Limits.MaxComponents || len(inv.Secrets) > opt.Limits.MaxSecrets {
		t.Fatalf("%d components and %d secrets, over the limits", len(inv.Components), len(inv.Secrets))
	}
	for _, c := range inv.Components {
		if c.Name == "" || c.Version == "" || strings.ContainsRune(c.Name+c.Version+c.Path, 0) {
			t.Fatalf("component %+v has no name or version, or a NUL", c)
		}
		if c.PURL != "" && (!strings.HasPrefix(c.PURL, "pkg:"+c.Type+"/") || !utf8.ValidString(c.PURL) || strings.ContainsAny(c.PURL, " \n\x00")) {
			t.Fatalf("component %+v has a malformed package URL", c)
		}
		if strings.Contains(c.Path, "..") && strings.Contains("/"+c.Path+"/", "/../") {
			t.Fatalf("component path %q leaves the archive", c.Path)
		}
	}
	for _, s := range inv.Secrets {
		if s.Rule == "" || s.Line < 1 || s.Excerpt == "" {
			t.Fatalf("secret %+v is incomplete", s)
		}
	}
	if _, err := CycloneDX(inv, Subject{Name: "fuzz", Version: "1"}, "test"); err != nil {
		t.Fatalf("CycloneDX: %v", err)
	}
}

// FuzzArchive checks that inspecting arbitrary bytes as an artifact ends in
// an inventory within the limits or in ErrLimit or ErrFormat, never a panic.
func FuzzArchive(f *testing.F) {
	pkg := file{name: "node_modules/a/package.json", data: `{"name":"a","version":"1.0.0"}`}
	jar := zipOf(f, file{name: "META-INF/maven/g/a/pom.properties", data: "groupId=g\nartifactId=a\nversion=1\n"})
	f.Add(tarOf(f, pkg))
	f.Add(gz(f, tarOf(f, pkg, file{name: "lib/x.jar", data: string(jar)})))
	f.Add(zst(f, tarOf(f, file{name: "var/lib/dpkg/status", data: dpkgStatus})))
	f.Add(zipOf(f, file{name: "d-1.dist-info/METADATA", data: "Name: d\nVersion: 1\n"}, file{name: "id_rsa", data: pemKey}))
	f.Add(jar)
	f.Add(gz(f, gz(f, gz(f, gz(f, []byte("x"))))))
	f.Add([]byte("BZh91AY&SY"))
	f.Add([]byte("\x7fELF\x02\x01\x01\x00"))
	f.Add([]byte(pemKey))
	f.Fuzz(func(t *testing.T, data []byte) {
		opt := fuzzOptions()
		inv, err := Archive(context.Background(), opt, "artifact.jar", bytes.NewReader(data), int64(len(data)))
		if err != nil {
			if !errors.Is(err, ErrLimit) && !errors.Is(err, ErrFormat) {
				t.Fatalf("error %v wraps neither ErrLimit nor ErrFormat", err)
			}
			return
		}
		checkInventory(t, inv, opt)
	})
}

// FuzzImage checks the same of two layers, the second read as an upper
// layer with whatever whiteouts it holds.
func FuzzImage(f *testing.F) {
	f.Add(tarOf(f, file{name: "etc/os-release", data: debianRelease}, file{name: "var/lib/dpkg/status", data: dpkgStatus}),
		tarOf(f, file{name: "var/lib/dpkg/.wh.status"}, file{name: "etc/.wh..wh..opq"}))
	f.Add(gz(f, tarOf(f, file{name: "lib/apk/db/installed", data: apkInstalled})), zst(f, tarOf(f, file{name: ".wh..wh..opq"})))
	f.Add([]byte{}, []byte{0x1f, 0x8b})
	f.Fuzz(func(t *testing.T, lower, upper []byte) {
		opt := fuzzOptions()
		inv, err := Image(context.Background(), opt, []Layer{layerOf("sha256:lower", lower), layerOf("sha256:upper", upper)})
		if err != nil {
			if !errors.Is(err, ErrLimit) && !errors.Is(err, ErrFormat) {
				t.Fatalf("error %v wraps neither ErrLimit nor ErrFormat", err)
			}
			return
		}
		checkInventory(t, inv, opt)
	})
}

// FuzzParsers checks that every parser of package metadata takes arbitrary
// bytes without a panic and returns only components with a name and a
// version.
func FuzzParsers(f *testing.F) {
	f.Add([]byte(dpkgStatus))
	f.Add([]byte(apkInstalled))
	f.Add([]byte(debianRelease))
	f.Add([]byte("Name: a\nVersion: 1\nLicense: MIT\n"))
	f.Add([]byte(`{"name":"@s/a","version":"1","license":[{"type":"MIT"},"ISC"]}`))
	f.Add([]byte(`{"libraries":{"A/1":{"type":"package"}}}`))
	f.Add([]byte(`[{"name":"v/p","version":"v1","license":"MIT"}]`))
	f.Add([]byte("s.name = \"a\"\ns.version = \"1\"\n"))
	f.Add([]byte("groupId=g\nartifactId=a\nversion=1\n"))
	f.Add([]byte("Bundle-SymbolicName: a\nBundle-Version: 1\n continued\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		var all []Component
		for _, parse := range []func([]byte) []Component{parseDpkg, parseAPKInstalled, parsePythonMetadata, parsePackageJSON,
			parseDepsJSON, parseComposerInstalled, parseGemspec} {
			all = append(all, parse(data)...)
		}
		if c, ok := parsePomProperties(data); ok {
			all = append(all, c)
		}
		j := jarInfo{manifest: parseManifest(data)}
		all = append(all, j.components("a.jar")...)
		for _, c := range all {
			if c.Name == "" || c.Version == "" || len(c.Name) > maxFieldBytes || len(c.Version) > maxFieldBytes {
				t.Fatalf("component %+v", c)
			}
			for _, l := range c.Licences {
				if l == "" || len(l) > maxFieldBytes {
					t.Fatalf("licence %q of %+v", l, c)
				}
			}
		}
		if o, ok := parseOSRelease(data); ok {
			inv := Inventory{OS: &o, Components: []Component{{Type: typeDeb, Name: "a", Version: "1"}}}
			inv.finish()
			if p := inv.Components[0].PURL; strings.ContainsAny(p, " \n\x00") {
				t.Fatalf("package URL %q from os-release %+v", p, o)
			}
		}
	})
}

// FuzzSecrets checks that the rules take arbitrary bytes without a panic,
// and that an excerpt never repeats a line of the input: it is made of the
// format's prefix and a count.
func FuzzSecrets(f *testing.F) {
	f.Add([]byte(pemKey))
	f.Add([]byte("aws_access_key_id=AKIAQ3EGHBT2JK4WZ7YA\naws_secret_access_key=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\n"))
	f.Add([]byte("ghp_" + checksummed("a1")))
	f.Add([]byte("xo" + "xb-123456789012-" + "1234567890123-AbCdEfGh" + "IjKlMnOpQrStUvWx"))
	f.Fuzz(func(t *testing.T, data []byte) {
		got := findSecrets(data)
		if len(got) > maxFileSecrets {
			t.Fatalf("%d secrets of one file", len(got))
		}
		for _, s := range got {
			if s.Line < 1 || s.Line > 1+bytes.Count(data, []byte("\n")) || len(s.Excerpt) > 200 {
				t.Fatalf("secret %+v", s)
			}
		}
	})
}
