package lockfile

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/coord"
)

func read(t *testing.T, f Format, doc string, hosts ...string) (pkgs, skipped []string) {
	t.Helper()
	l, err := Read(f, strings.NewReader(doc), hosts...)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range l.Packages {
		pkgs = append(pkgs, c.String())
	}
	for _, s := range l.Skipped {
		skipped = append(skipped, s.Name+": "+s.Reason)
	}
	return pkgs, skipped
}

// TestReadGenerated reads lockfiles the tools themselves wrote (npm 10.9,
// pnpm 10.28, uv 0.11, Poetry 2.4, cargo,
// Bundler 4.0, Composer 2.8, Conan 2.35), each but Conan's with a git dependency.
func TestReadGenerated(t *testing.T) {
	for name, want := range map[string]struct{ packages, skipped []string }{
		"package-lock.json": {
			[]string{"npm:@types/node@22.0.0", "npm:is-number@6.0.0", "npm:left-pad@1.3.0", "npm:left-pad@1.2.0", "npm:undici-types@6.11.1"},
			[]string{"is-odd: from git at github.com"},
		},
		"pnpm-lock.yaml": {
			[]string{"npm:@types/node@22.0.0", "npm:is-number@6.0.0", "npm:left-pad@1.2.0", "npm:left-pad@1.3.0", "npm:undici-types@6.11.1"},
			[]string{"is-odd: from git"},
		},
		"uv.lock": {
			[]string{"pypi:idna@3.20", "pypi:idna@3.22", "pypi:six@1.16.0"},
			[]string{"app: " + local, "colorama: from git"},
		},
		"poetry.lock": {[]string{"pypi:six@1.16.0"}, []string{"colorama: from git"}},
		"requirements.txt": {
			[]string{"pypi:idna@3.20", "pypi:idna@3.22", "pypi:six@1.16.0"},
			[]string{"colorama: from a URL"},
		},
		"go.sum": {[]string{"go:github.com/BurntSushi/toml@v0.3.1", "go:golang.org/x/mod@v0.43.0", "go:gopkg.in/yaml.v2@v2.4.0+incompatible"}, nil},
		"composer.lock": {
			[]string{"composer:psr/container@dev-master#707984727bd5b2b670e59559d3ed2500240cf875", "composer:psr/log@3.0.2", "composer:psr/clock@1.0.0"},
			[]string{"acme/local: " + local, "acme/meta: without files: a metapackage", "acme/src-only: from a source repository"},
		},
		"conan.lock": {[]string{"conan:acme/stable/acmelib2@1.2#2fa9cfac3aa3c2a6a2e20eddc1cf4d93", "conan:acmelib@1.0#2fa9cfac3aa3c2a6a2e20eddc1cf4d93",
			"conan:acmetool@2.1#2fa9cfac3aa3c2a6a2e20eddc1cf4d93"}, nil},
		"Cargo.lock": {[]string{"cargo:itoa@1.0.19"}, []string{"app: " + local, "cfg-if: from git"}},
		"Gemfile.lock": {
			[]string{"rubygems:bigdecimal@4.1.4", "rubygems:nokogiri@1.18.0-aarch64-linux-gnu", "rubygems:nokogiri@1.18.0-aarch64-linux-musl", "rubygems:nokogiri@1.18.0-arm-linux-gnu",
				"rubygems:nokogiri@1.18.0-arm-linux-musl", "rubygems:nokogiri@1.18.0-arm64-darwin", "rubygems:nokogiri@1.18.0-x86_64-darwin", "rubygems:nokogiri@1.18.0-x86_64-linux-gnu",
				"rubygems:nokogiri@1.18.0-x86_64-linux-musl", "rubygems:racc@1.8.1", "rubygems:rack@3.0.18"},
			[]string{"ox: from git", "mine: " + local},
		},
	} {
		t.Run(name, func(t *testing.T) {
			f, ok := Detect("some/dir/" + name)
			if !ok {
				t.Fatal("not detected")
			}
			b, err := os.ReadFile(filepath.Join("testdata", name))
			if err != nil {
				t.Fatal(err)
			}
			pkgs, skipped := read(t, f, string(b))
			if !slices.Equal(pkgs, want.packages) {
				t.Errorf("packages = %q\nwant %q", pkgs, want.packages)
			}
			if !slices.Equal(skipped, want.skipped) {
				t.Errorf("skipped = %q\nwant %q", skipped, want.skipped)
			}
		})
	}
}

func TestDetect(t *testing.T) {
	for name, want := range map[string]Format{
		"npm-shrinkwrap.json": NPM, `C:\app\package-lock.json`: NPM, "requirements-dev.txt": Requirements, "gems.locked": Gemfile,
		"yarn.lock": "", "package.json": "", "go.mod": "", "notes.txt": "",
	} {
		if got, ok := Detect(name); got != want || ok != (want != "") {
			t.Errorf("Detect(%q) = %q, %v; want %q", name, got, ok, want)
		}
	}
	if n := len(Formats()); n != 10 {
		t.Errorf("%d formats", n)
	}
}

// TestReadSources: a package of another registry is skipped unless the
// caller names it, and no reason repeats a URL, which may hold a password.
func TestReadSources(t *testing.T) {
	const secret = "s3cret"
	for _, tc := range []struct {
		name     string
		f        Format
		doc      string
		packages []string
		skipped  []string
	}{
		{"composer", Composer, `{"packages":[
			{"name":"a/a","version":"1.0.0","dist":{"type":"zip","url":"https://u:` + secret + `@php.example.com/a.zip"}},
			{"name":"a/b","version":"v1.0.0","dist":{"type":"zip","url":"https://mine.example.com:8443/repository/php/dists/a/b/v1.0.0.zip","reference":"abc"}},
			{"name":"a/c","version":"dev-x","dist":{"type":"zip","url":"https://api.github.com/x","reference":"abc"},"notification-url":"https://packagist.org/downloads/"}],"packages-dev":null}`,
			[]string{"composer:a/b@v1.0.0", "composer:a/c@dev-x"},
			[]string{"a/a: from another registry or a URL at php.example.com"}},
		{"conan", Conan, `{"version":"0.5","requires":["a/1.0","b/1.0@acme","b/1.0@_/_",["c/1.0#ab%1.5",{"id":null}]],"build_requires":["a/1.0"],"python_requires":["d/2.0"]}`,
			[]string{"conan:a@1.0", "conan:acme/_/b@1.0", "conan:b@1.0", "conan:c@1.0#ab", "conan:d@2.0"}, nil},
		{"npm", NPM, `{"lockfileVersion":3,"packages":{
			"node_modules/a":{"version":"1.0.0","resolved":"https://u:` + secret + `@npm.example.com/a/-/a-1.0.0.tgz"},
			"node_modules/b":{"version":"1.0.0","resolved":"https://mine.example.com:8443/repository/npm/b/-/b-1.0.0.tgz"},
			"node_modules/c":{"version":"1.0.0"},
			"node_modules/d":{"version":"1.0.0","resolved":"file:../d-1.0.0.tgz"},
			"node_modules/e":{"resolved":"packages/e","link":true},
			"node_modules/a/node_modules/@s/f":{"version":"2.0.0","inBundle":true},
			"node_modules/g":{},
			"packages/e":{"version":"0.0.1"}}}`,
			[]string{"npm:b@1.0.0", "npm:c@1.0.0"},
			[]string{"a: from another registry or a URL at npm.example.com", "@s/f: bundled in the archive of another package", "d: from a local file",
				"node_modules/e: " + local, "g: without a version", "packages/e: " + local}},
		{"npm, archives of other packages", NPM, `{"lockfileVersion":3,"packages":{
			"node_modules/a":{"version":"1.0.0","resolved":"https://registry.npmjs.org/evil/-/evil-1.0.0.tgz"},
			"node_modules/b":{"version":"1.0.0","resolved":"https://registry.npmjs.org/b/-/b-1.0.1.tgz"},
			"node_modules/c":{"version":"1.0.0","resolved":"https://registry.npmjs.org/evil/-/c-1.0.0.tgz"},
			"node_modules/@s/d":{"version":"1.0.0","resolved":"https://registry.npmjs.org/@s%2fd/-/d-1.0.0.tgz"},
			"node_modules/@s/e":{"version":"1.0.0","resolved":"https://mine.example.com:8443/npm/@s/e/-/@s/e-1.0.0.tgz"},
			"node_modules/@s/f":{"version":"1.0.0","resolved":"https://mine.example.com:8443/download/@s/f/1.0.0/0123abcd"},
			"node_modules/alias":{"name":"g","version":"1.0.0","resolved":"https://registry.npmjs.org/g/-/g-1.0.0.tgz"}}}`,
			[]string{"npm:@s/d@1.0.0", "npm:@s/e@1.0.0", "npm:@s/f@1.0.0", "npm:g@1.0.0"},
			[]string{"a: from a URL at registry.npmjs.org that is not the archive of a@1.0.0", "b: from a URL at registry.npmjs.org that is not the archive of b@1.0.0",
				"c: from a URL at registry.npmjs.org that is not the archive of c@1.0.0"}},
		{"pnpm, the archive of another package", PNPM, "lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {integrity: x, tarball: 'https://registry.npmjs.org/evil/-/evil-1.0.0.tgz'}\n",
			nil, []string{"a: from a URL at registry.npmjs.org that is not the archive of a@1.0.0"}},
		{"pnpm 6", PNPM, "lockfileVersion: '6.0'\npackages:\n  /@s/a@1.0.0(peer@2.0.0):\n    resolution: {integrity: x}\n" +
			"  /b@1.0.0:\n    resolution: {integrity: x, tarball: 'https://npm.example.com/b.tgz'}\n" +
			"  file:c:\n    resolution: {directory: c, type: directory}\n    name: c\n" +
			"  d@https://x.example.com/d.tgz:\n    resolution: {tarball: 'https://u:" + secret + "@x.example.com/d.tgz'}\n",
			[]string{"npm:@s/a@1.0.0"},
			[]string{"b: from another registry or a URL at npm.example.com", "d: from a URL", "file:c: " + local}},
		{"uv", UV, `
[[package]]
name = "a"
version = "1"
source = { registry = "https://mine.example.com:8443/repository/pypi/simple/" }
[[package]]
name = "b"
version = "1"
source = { registry = "https://u:` + secret + `@pypi.example.com/simple" }
[[package]]
name = "c"
version = "1"
source = { registry = "../wheels" }
[[package]]
name = "d"
version = "1"
source = { url = "https://x.example.com/d.whl" }
[[package]]
name = "e"
source = { editable = "libs/e" }
`, []string{"pypi:a@1"}, []string{"b: from another registry or a URL at pypi.example.com", "c: from a local directory of packages", "d: from a URL", "e: " + local}},
		{"poetry", Poetry, `
[[package]]
name = "a"
version = "1"
[package.source]
type = "legacy"
url = "https://pypi.example.com/simple"
reference = "x"
[[package]]
name = "b"
version = "1"
[package.source]
type = "directory"
url = "libs/b"
[[package]]
name = "c"
version = "1"
[package.dependencies]
source = "not this table's"
version = ">=2"
`, []string{"pypi:c@1"}, []string{"a: from another registry or a URL at pypi.example.com", "b: " + local}},
		{"cargo", Cargo, `
[[package]]
name = "a"
version = "1.0.0"
source = "sparse+https://index.crates.io/"
[[package]]
name = "b"
version = "1.0.0"
source = "sparse+https://crates.example.com/index/"
[[package]]
name = "c"
version = "1.0.0"
source = "registry+https://mine.example.com:8443/index"
`, []string{"cargo:a@1.0.0", "cargo:c@1.0.0"}, []string{"b: from another registry or a URL at crates.example.com"}},
		{"gemfile", Gemfile, "GEM\r\n  remote: https://u:" + secret + "@mine.example.com:8443/gems/\r\n  specs:\r\n    a (1.0-java)\r\n      c (>= 1)\r\n" + `
GEM
  remote: https://gems.example.com/
  specs:
    b (1.0)

GEM
  specs:
    c (2.0.0.rc1)

GEM
  remote: https://rubygems.org/
  remote: https://gems.example.com/
  specs:
    d (1.0)

PLUGIN SOURCE
  remote: x
  type: y
  specs:
    e (1.0)

PLATFORMS
  ruby

BUNDLED WITH
   2.5.22
`, []string{"rubygems:a@1.0-java", "rubygems:c@2.0.0.rc1"},
			[]string{"b: from another registry or a URL at gems.example.com", "d: from one of several sources", "e: from a plugin's source"}},
		{"requirements", Requirements, "--index-url https://u:" + secret + "@pypi.example.com/simple\r\n--require-hashes\r\n-r more.txt\n-e ./here\n" +
			"A.b[extra,x] == 1.0 ; python_version < '3.9' \\\n  --hash=sha256:aa \\\n  --hash=sha256:bb\n# note\nb===2 # why\nc (==3)\nd>=1\ne==1.*\nf\n./g.whl\nhttps://x.example.com/h.whl\n",
			[]string{"pypi:A.b@1.0", "pypi:b@2", "pypi:c@3"},
			[]string{"line 1: --index-url: an index option; the packages are asked about as if they came from the repository", "line 3: -r: another file, which is not followed",
				"line 4: -e: " + local, "d: not pinned to one version", "e: not pinned to one version", "f: not pinned to one version",
				"line 14: not a requirement by name", "line 15: not a requirement by name"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pkgs, skipped := read(t, tc.f, tc.doc, "Mine.example.com:8443")
			if !slices.Equal(pkgs, tc.packages) {
				t.Errorf("packages = %q\nwant %q", pkgs, tc.packages)
			}
			if !slices.Equal(skipped, tc.skipped) {
				t.Errorf("skipped = %q\nwant %q", skipped, tc.skipped)
			}
			if strings.Contains(strings.Join(skipped, " "), secret) {
				t.Error("a reason shows a password")
			}
		})
	}
}

func TestReadRefuses(t *testing.T) {
	const pkg = "[[package]]\nname = \"a\"\nversion = \"1\"\n"
	for _, tc := range []struct {
		name string
		f    Format
		doc  string
		msg  string
	}{
		{"not JSON", NPM, "{", "unexpected end"},
		{"npm 6", NPM, `{"lockfileVersion":1,"dependencies":{}}`, "npm 7"},
		{"another case of the key", NPM, `{"LockfileVersion":3,"packages":{}}`, "npm 7"},
		{"no packages", NPM, `{"lockfileVersion":3}`, "packages"},
		{"a version that is a number", NPM, `{"lockfileVersion":3,"packages":{"node_modules/a":{"version":1}}}`, "not a string"},
		{"a version with a space", NPM, `{"lockfileVersion":3,"packages":{"node_modules/a":{"version":"1 2"}}}`, "invalid coordinates"},
		{"a file in a version", NPM, `{"lockfileVersion":3,"packages":{"node_modules/a":{"version":"1#x"}}}`, "no valid version"},
		{"nested JSON", NPM, `{"lockfileVersion":3,"packages":` + strings.Repeat("[", 20000), "max depth"},
		{"pnpm 5", PNPM, "lockfileVersion: 5.4\n", "pnpm 8"},
		{"an alias", PNPM, "lockfileVersion: '9.0'\nx: &x {a: 1}\npackages: *x\n", "alias"},
		{"a key twice", PNPM, "lockfileVersion: '9.0'\npackages:\n  a@1: {resolution: {}}\n  a@1: {resolution: {}}\n", "twice"},
		{"not a mapping", PNPM, "- 1\n", "not a mapping"},
		{"no document", PNPM, "", "not one YAML"},
		{"no resolution", PNPM, "lockfileVersion: '9.0'\npackages:\n  a@1: {}\n", "no resolution"},
		{"an empty file", UV, "\n", "empty"},
		{"no source", UV, pkg, "unknown kind"},
		{"a name twice", Poetry, pkg + "name = \"b\"\n", "twice"},
		{"no name", Poetry, "[[package]]\nversion = \"1\"\n", "without a name"},
		{"no array", Poetry, "[package]\nname = \"a\"\n", "array of tables"},
		{"no version", Poetry, "[[package]]\nname = \"a\"\n", "no valid version"},
		{"not UTF-8", Poetry, "\xff", "UTF-8"},
		{"a source of another kind", Cargo, pkg + "source = \"odd+https://x\"\n", "unknown kind"},
		{"nested TOML", Cargo, "x = " + strings.Repeat("[", 1000), "nested deeper"},
		{"a long key", Cargo, strings.Repeat("a.", 1000) + "a = 1", "parts"},
		{"not a go.sum", GoSum, "example.com/a v1.0.0\n", "line 1"},
		{"no gems", Gemfile, "PLATFORMS\n  ruby\n", "no GEM"},
		{"no Gemfile.lock", Gemfile, "  a (1)\n", "line 1"},
		{"a gem without a version", Gemfile, "GEM\n  specs:\n    a\n", "line 3"},
		{"a merge conflict", Gemfile, "GEM\n<<<<<<< HEAD\n", "merge conflict"},
		{"an unknown format", "yarn", "", "no format"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Read(tc.f, strings.NewReader(tc.doc))
			if err == nil || !strings.Contains(err.Error(), tc.msg) || tc.f != "yarn" && !errors.Is(err, ErrInvalid) {
				t.Errorf("err = %v, want one with %q", err, tc.msg)
			}
		})
	}
}

func TestReadLimits(t *testing.T) {
	if _, err := Read(GoSum, bytes.NewReader(make([]byte, MaxBytes+1))); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "larger") {
		t.Errorf("a large file: %v", err)
	}
	if _, err := Read(PNPM, strings.NewReader("#"+strings.Repeat(" ", maxYAMLBytes))); err == nil || !strings.Contains(err.Error(), "larger") {
		t.Errorf("a large YAML file: %v", err)
	}
	var b strings.Builder
	for i := range MaxPackages + 1 {
		b.WriteString("example.com/m v1.0." + strconv.Itoa(i) + " h1:x\n")
	}
	if _, err := Read(GoSum, strings.NewReader(b.String())); err == nil || !strings.Contains(err.Error(), "more than") {
		t.Errorf("many packages: %v", err)
	}
	b.Reset()
	for range MaxPackages + 1 {
		b.WriteString("-e x\n")
	}
	if _, err := Read(Requirements, strings.NewReader(b.String())); err == nil || !strings.Contains(err.Error(), "more than") {
		t.Errorf("many skipped: %v", err)
	}
}

var branchCommit = regexp.MustCompile(`#[0-9a-f]{40,64}$`)

// FuzzRead checks that no reader panics, that every package is one the API
// takes back as written, once, and that a skipped one has a reason.
func FuzzRead(f *testing.F) {
	files, err := os.ReadDir("testdata")
	if err != nil {
		f.Fatal(err)
	}
	for _, e := range files {
		if e.IsDir() {
			continue // The fuzzer's own corpus.
		}
		b, err := os.ReadFile(filepath.Join("testdata", e.Name()))
		if err != nil {
			f.Fatal(err)
		}
		format, _ := Detect(e.Name())
		f.Add(uint8(slices.Index(Formats(), format)), b) //nolint:gosec // Few formats.
	}
	f.Add(uint8(0), []byte("a==1 \\\n --hash=x\n-e .\nb @ https://x"))
	f.Fuzz(func(t *testing.T, n uint8, b []byte) {
		format := Formats()[int(n)%len(Formats())]
		l, err := Read(format, bytes.NewReader(b), "registry.example.com")
		if err != nil {
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("%s: %v does not wrap ErrInvalid", format, err)
			}
			return
		}
		seen := map[coord.Coordinates]bool{}
		for _, c := range l.Packages {
			back, err := coord.Parse(c.String())
			plain := c.String()
			if format == Composer { // A branch's commit, once.
				plain = branchCommit.ReplaceAllString(plain, "")
			}
			if format == Conan { // A recipe revision, once.
				plain = strings.Replace(plain, "#", "", 1)
			}
			if err != nil || back != c || c.Version == "" || strings.Contains(plain, "#") {
				t.Fatalf("%s: package %q reads back as %q, %v", format, c, back, err)
			}
			if seen[c] {
				t.Fatalf("%s: %s twice", format, c)
			}
			seen[c] = true
		}
		for _, s := range l.Skipped {
			if s.Reason == "" || s.Name == "" {
				t.Fatalf("%s: skipped %+v", format, s)
			}
		}
	})
}
