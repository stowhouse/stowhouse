package rubygems

import (
	"archive/tar"
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// rubyScript returns what script prints, or skips the test without a ruby.
func rubyScript(t *testing.T, script string, args ...string) string {
	t.Helper()
	bin, err := exec.LookPath("ruby")
	if err != nil {
		t.Skip("no ruby on PATH")
	}
	dir := t.TempDir()
	file := filepath.Join(dir, "script.rb")
	if err := os.WriteFile(file, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), bin, append([]string{"--disable=did_you_mean", file}, args...)...) //nolint:gosec // The test's own script.
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("ruby: %v\n%s", err, out)
	}
	return string(out)
}

func fullSpec() *gemspec {
	return &gemspec{
		Name: "native", Version: "1.2.0", Platform: "x86_64-linux-gnu", Date: "2026-02-28", Summary: "Größe", Description: strings.Repeat("long ", 100),
		Homepage: "https://example.com", Authors: []string{"A", "B"}, Email: []string{"a@example.com", "b@example.com"}, Licences: []string{"MIT", "BSD-3-Clause"},
		Metadata:     map[string]string{"z": "1", "a": "2"},
		Dependencies: []dependency{{Name: "rack", Requirement: []constraint{{">=", "2"}, {"<", "4"}}}, {Name: "rake", Requirement: []constraint{{"~>", "13.0"}}, Development: true}},
		RequiredRuby: []constraint{{">=", "3.0"}}, RequiredRubygems: []constraint{{">=", "0"}}, RubygemsVersion: "3.5.22", SpecificationVersion: 4,
	}
}

// TestParseGemspecKeys: of a key that is there twice the last value counts,
// as for gem, and a key that gem reads as another one is refused. Otherwise a
// gem would be judged by one licence and installed with another.
func TestParseGemspecKeys(t *testing.T) {
	const head = "--- !ruby/object:Gem::Specification\nname: a\nversion: !ruby/object:Gem::Version\n  version: 1.0.0\nplatform: ruby\nlicenses:\n- MIT\n"
	for name, c := range map[string]struct{ more, name, licence, refused string }{
		"twice":            {more: "name: b\nlicenses:\n- GPL-3.0\n", name: "b", licence: "GPL-3.0"},
		"an alias":         {more: "summary: &s name\n*s : b\n", name: "b", licence: "MIT"},
		"an anchor's name": {more: "summary: &name other\n*name : b\n", name: "a", licence: "MIT"},
		"merged":           {more: "<<:\n  name: b\n", refused: "<<"},
		"binary":           {more: "!binary bmFtZQ==: b\n", refused: "bmFtZQ=="},
		"a list":           {more: "? [name]\n: b\n", refused: "key"},
	} {
		t.Run(name, func(t *testing.T) {
			g, err := parseGemspec([]byte(head + c.more))
			if c.refused != "" {
				if !errors.Is(err, errGem) || !strings.Contains(err.Error(), c.refused) {
					t.Fatalf("parseGemspec = %+v, %v; want it refused with %q", g, err, c.refused)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if g.Name != c.name || !slices.Equal(g.Licences, []string{c.licence}) {
				t.Errorf("name %q and licences %q, want %q and %q", g.Name, g.Licences, c.name, c.licence)
			}
			file := filepath.Join(t.TempDir(), "gemspec")
			if err := os.WriteFile(file, []byte(head+c.more), 0o600); err != nil {
				t.Fatal(err)
			}
			got := rubyScript(t, "require 'rubygems'\nGem.load_yaml\ns = Gem::Specification.from_yaml(File.read(ARGV[0]))\nputs s.name, s.licenses", file)
			if want := c.name + "\n" + c.licence + "\n"; got != want {
				t.Errorf("gem reads %q, want %q", got, want)
			}
		})
	}
}

// TestMarshalGemspecReadByRuby: gem reads what is written of a gemspec as
// it reads an index's.
func TestMarshalGemspecReadByRuby(t *testing.T) {
	file := filepath.Join(t.TempDir(), "spec.rz")
	if err := os.WriteFile(file, quickGemspec(fullSpec()), 0o600); err != nil {
		t.Fatal(err)
	}
	got := rubyScript(t, `
require "rubygems"; require "zlib"; require "json"
Gem.load_safe_marshal rescue nil
raw = Zlib::Inflate.inflate(File.binread(ARGV[0]))
s = defined?(Gem::SafeMarshal) ? Gem::SafeMarshal.safe_load(raw) : Marshal.load(raw)
puts JSON.generate([s.full_name, s.version.to_s, s.platform.to_s, s.platform.class.to_s, s.date.to_s, s.summary, s.description.size, s.homepage, s.authors, s.email,
  s.licenses.flatten, s.metadata, s.required_ruby_version.to_s, s.required_rubygems_version.to_s, s.specification_version,
  s.dependencies.map { |d| [d.name, d.requirement.to_s, d.type] }])
`, file)
	want := `["native-1.2.0-x86_64-linux-gnu","1.2.0","x86_64-linux-gnu","Gem::Platform","2026-02-28 00:00:00 UTC","Größe",500,"https://example.com",["A","B"],["a@example.com","b@example.com"],` +
		`["MIT","BSD-3-Clause"],{"a":"2","z":"1"},">= 3.0",">= 0",4,[["rack",">= 2, < 4","runtime"],["rake","~> 13.0","development"]]]`
	if strings.TrimSpace(got) != want {
		t.Errorf("ruby read\n%s\nwant\n%s", got, want)
	}
}

// TestSpecsReadByRuby: the same for the marshalled indexes, whose links
// must point at what they mean.
func TestSpecsReadByRuby(t *testing.T) {
	specs := map[string][]spec{"rack": {{"1.0", "ruby"}, {"1.0", "java"}, {"2.0", "ruby"}}, "a": {{"0.1", "java"}}, "none": nil}
	for i := range 200 {
		specs[fmt.Sprintf("many%03d", i)] = []spec{{"1.0", "ruby"}, {"1.1", "x86_64-linux"}}
	}
	var out bytes.Buffer
	if err := writeSpecs(&out, specs); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "specs.gz")
	if err := os.WriteFile(file, out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	got := rubyScript(t, `
require "rubygems"; require "zlib"
Gem.load_safe_marshal rescue nil
raw = Zlib::GzipReader.wrap(File.open(ARGV[0], "rb"), &:read)
a = defined?(Gem::SafeMarshal) ? Gem::SafeMarshal.safe_load(raw) : Marshal.load(raw)
abort "other" unless a == Marshal.load(raw)
puts a.map { |n, v, p| "#{n} #{v.version} #{p}" }
`, file)
	var want []string
	for name, s := range specs {
		for _, x := range s {
			want = append(want, name+" "+x.version+" "+x.platform)
		}
	}
	have := strings.Split(strings.TrimSpace(got), "\n")
	slices.Sort(want)
	slices.Sort(have)
	if !slices.Equal(have, want) {
		t.Errorf("ruby read %d entries, want %d: %.300q", len(have), len(want), have)
	}
}

// TestReadGemspecOfRuby: what Ruby writes is read, with its links.
func TestReadGemspecOfRuby(t *testing.T) {
	got := rubyScript(t, `
require "rubygems"; require "base64"
[["native", "1.2.0", "x86_64-linux-gnu"], ["plain", "2.0.0.rc1", "ruby"], ["old", "1", "x86-mswin32-60"]].each do |n, v, p|
  s = Gem::Specification.new { |x| x.name = n; x.version = v; x.platform = p; x.summary = "s"; x.authors = ["me"]; x.licenses = ["MIT"]
    x.add_dependency "rack", ">= 2", "< 4"; x.metadata = {"a" => "b"} }
  puts Base64.strict_encode64(Marshal.dump(s))
end
`)
	lines := strings.Fields(got)
	want := []gemRef{{"native", "1.2.0-x86_64-linux-gnu"}, {"plain", "2.0.0.rc1"}, {"old", "1-x86-mswin32-60"}}
	for i, l := range lines {
		b, err := base64.StdEncoding.DecodeString(l)
		if err != nil {
			t.Fatal(err)
		}
		if err := checkQuick(deflate(b), want[i]); err != nil {
			t.Errorf("%s: %v", want[i].full(), err)
		}
	}
}

func deflate(b []byte) []byte {
	var out bytes.Buffer
	zw := zlib.NewWriter(&out)
	_, _ = zw.Write(b)
	_ = zw.Close()
	return out.Bytes()
}

// TestCheckQuick: a gemspec is passed on only if it is of the gem asked
// for and holds nothing but what gemspecs do.
func TestCheckQuick(t *testing.T) {
	open := func(b []byte) []byte {
		zr, err := zlib.NewReader(bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		b, err = io.ReadAll(zr)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	g := fakeupstream.Gem{Name: "web", Version: "1.0", Requires: []string{"lib >= 1"}}
	good := open(fakeupstream.QuickGemspec(g))
	ref := gemRef{"web", "1.0"}
	if err := checkQuick(deflate(good), ref); err != nil {
		t.Fatal(err)
	}
	if err := checkQuick(quickGemspec(fullSpec()), fullSpec().ref()); err != nil {
		t.Error(err)
	}
	inner := func(s string) []byte {
		w := newMarshalWriter()
		w.b = append(w.b, 'u')
		w.symbol("Gem::Specification")
		w.raw("\x04\x08" + s)
		return w.b
	}
	deep := strings.Repeat("[\x06", maxMarshalDepth+2) + "0"
	for name, b := range map[string][]byte{
		"another gem":         open(fakeupstream.QuickGemspec(fakeupstream.Gem{Name: "evil", Version: "1.0"})),
		"another version":     open(fakeupstream.QuickGemspec(fakeupstream.Gem{Name: "web", Version: "1.1"})),
		"another platform":    open(fakeupstream.QuickGemspec(fakeupstream.Gem{Name: "web", Version: "1.0", Platform: "java"})),
		"another class":       bytes.Replace(good, []byte("Gem::Requirement"), []byte("Gem::Installer!!"), 1),
		"no gemspec":          []byte("\x04\x08[\x00"),
		"a gemspec in it":     inner("[\x06u:\x17Gem::Specification\x00"),
		"cut short":           good[:len(good)-20],
		"something behind it": append(slices.Clone(good), "[\x00"...),
		"too deep":            inner(deep),
		"a class":             inner("c\x0bKernel"),
		"a regexp":            inner("/\x06a\x00"),
		"a struct":            inner("S:\x06A\x00"),
		"extended":            inner("e:\x06Ao:\x06B\x00"),
		"a wild link":         inner("[\x06@\x0f"),
		"a huge array":        inner("[\x04\xff\xff\xff\x7f"),
		"a negative length":   inner("[\xfa"),
		"empty":               {},
		"nested encodings":    []byte("\x04\bo" + strings.Repeat("I", maxQuickOpen-3)),
		"a link encoded":      inner("[\x07:\x06aI;\x00\x00"),
		"symbols too deep":    []byte("\x04\bo" + strings.Repeat("I:\x06a\x06", 1<<20)),
		"objects in symbols":  []byte("\x04\bo" + strings.Repeat("I:\x06a\x06:\x06Eo", 1<<19)),
	} {
		if err := checkQuick(deflate(b), ref); !errors.Is(err, errMarshal) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := checkQuick([]byte("nothing compressed"), ref); !errors.Is(err, errMarshal) {
		t.Errorf("not compressed: %v", err)
	}
	if err := checkQuick(deflate(make([]byte, maxQuickOpen+1)), ref); !errors.Is(err, errMarshal) || !strings.Contains(err.Error(), "more than") {
		t.Errorf("a bomb: %v", err)
	}
}

func TestReadGem(t *testing.T) {
	g := fakeupstream.Gem{Name: "native", Version: "1.2.0.rc1", Platform: "arm64-darwin", Requires: []string{"rack >= 2.0", "lib ~> 1"}, Licences: []string{"MIT", "Apache-2.0"}}
	b := fakeupstream.GemFile(t, g)
	want := &gemspec{
		Name: "native", Version: "1.2.0.rc1", Platform: "arm64-darwin", Date: "2020-02-03", Summary: "The native gem", Description: "The native gem, at length",
		Homepage: "https://example.com/native", Authors: []string{"Somebody"}, Email: []string{"somebody@example.com"}, Licences: []string{"MIT", "Apache-2.0"},
		Metadata:     map[string]string{},
		Dependencies: []dependency{{Name: "rack", Requirement: []constraint{{">=", "2.0"}}}, {Name: "lib", Requirement: []constraint{{"~>", "1"}}}},
		RequiredRuby: []constraint{{">=", "0"}}, RequiredRubygems: []constraint{{">=", "0"}}, RubygemsVersion: "3.5.22", SpecificationVersion: 4,
	}
	got, err := readGem(bytes.NewReader(b))
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("readGem = %+v, %v\nwant %+v", got, err, want)
	}
	peeked, head, err := peekGem(bytes.NewReader(b))
	if err != nil || !reflect.DeepEqual(peeked, want) || !bytes.HasPrefix(b, head) || len(head) == len(b) {
		t.Errorf("peekGem = %+v of %d bytes, %v", peeked, len(head), err)
	}
	stored, err := got.marshal()
	if err != nil {
		t.Fatal(err)
	}
	if again, err := storedGemspec(stored); err != nil || again.ref() != got.ref() || !slices.Equal(StoredLicences(stored), want.Licences) {
		t.Errorf("stored as %s", stored)
	}

	yaml := string(g.Gemspec())
	data := []byte("x")
	edit := func(old, repl string) []byte {
		if !strings.Contains(yaml, old) {
			t.Fatalf("no %q in the gemspec", old)
		}
		return fakeupstream.GemArchive(t, []byte(strings.Replace(yaml, old, repl, 1)), data)
	}
	bomb := "a: &a [x]\nb: &b [*a, *a]\n" + strings.Repeat("c: [*b, *b]\n", 1)
	for name, tc := range map[string]struct {
		gem  []byte
		want string
	}{
		"an unknown class":    {edit("metadata: {}", "metadata: !ruby/object:Kernel {}"), "class"},
		"a class not read":    {edit("cert_chain: []", "cert_chain: !ruby/hash:Evil {}"), "class"},
		"no specification":    {fakeupstream.GemArchive(t, []byte(bomb), data), "not a Gem::Specification"},
		"no YAML":             {fakeupstream.GemArchive(t, []byte("\t\"{"), data), "not YAML"},
		"a name of a list":    {edit("name: native", "name: [native]"), "not a string"},
		"a version of words":  {edit("version: \"1.2.0.rc1\"", "version: \"1.2 or so\""), "no version"},
		"an unknown operator": {edit(`- - ">="`, `- - "=>"`), "operator"},
		"a dependency on ../": {edit("name: rack", "name: ../rack"), "dependency"},
		"no tar file":         {[]byte(strings.Repeat("no", 600)), "tar"},
		"no gemspec":          {fakeupstream.GemTar(t, "data.tar.gz", data), "no metadata.gz"},
		"no content":          {fakeupstream.GemTar(t, "metadata.gz", gzipOf(t, yaml)), "no data.tar.gz"},
		"two gemspecs":        {fakeupstream.GemTar(t, "metadata.gz", gzipOf(t, yaml), "metadata.gz", gzipOf(t, yaml), "data.tar.gz", data), "twice"},
		"another checksum": {fakeupstream.GemTar(t, "metadata.gz", gzipOf(t, yaml), "data.tar.gz", data, "checksums.yaml.gz",
			gzipOf(t, "---\nSHA512:\n  data.tar.gz: "+strings.Repeat("ab", 64)+"\n")), "SHA512"},
		"a gemspec too large": {fakeupstream.GemArchive(t, bytes.Repeat([]byte("# x\n"), maxGemspecYAML/4+1), data), "more than"},
		"a sparse file":       {append(sparseHeader("data.tar.gz", 1<<62), fakeupstream.GemArchive(t, []byte(yaml), data)...), "not a regular file"},
		"a sparse PAX file":   {append(sparsePAX("data.tar.gz", 1<<62), fakeupstream.GemArchive(t, []byte(yaml), data)...), "sparse"},
		"a link":              {append(tarHeader("data.tar.gz", tar.TypeSymlink, 0), fakeupstream.GemArchive(t, []byte(yaml), data)...), "not a regular file"},
		"too many values":     {fakeupstream.GemArchive(t, []byte(yaml+"x: ["+strings.Repeat("1,", maxGemspecNodes)+"]\n"), data), "values"},
	} {
		if _, err := readGem(bytes.NewReader(tc.gem)); !errors.Is(err, errGem) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want an error about %q", name, err, tc.want)
		}
	}
	// A failing store is not the gem's fault.
	boom := errors.New("boom")
	if _, err := readGem(io.MultiReader(bytes.NewReader(b[:2000]), errReader{boom})); !errors.Is(err, boom) || errors.Is(err, errGem) {
		t.Errorf("a failing store: %v", err)
	}
}

// tarHeader is the header of an empty entry in GNU's format, with what edit
// changes of it.
func tarHeader(name string, typeflag byte, physical int, edit ...func(h []byte)) []byte {
	h := make([]byte, 512)
	copy(h, name)
	copy(h[100:], "0000644\x000000000\x000000000\x00")
	copy(h[124:], fmt.Sprintf("%011o\x00%011o\x00", physical, 0))
	h[156] = typeflag
	copy(h[257:], "ustar  \x00")
	for _, f := range edit {
		f(h)
	}
	copy(h[148:], "        ")
	sum := 0
	for _, b := range h {
		sum += int(b)
	}
	copy(h[148:], fmt.Sprintf("%06o\x00 ", sum))
	return h
}

// sparseHeader is a sparse file of size bytes that has none but holes.
func sparseHeader(name string, size uint64) []byte {
	return tarHeader(name, tar.TypeGNUSparse, 0, func(h []byte) {
		// offset and length of the only fragment, and the real size.
		for _, f := range []struct {
			at int
			v  uint64
		}{{386, size}, {398, 0}, {483, size}} {
			h[f.at] = 0x80
			binary.BigEndian.PutUint64(h[f.at+4:], f.v)
		}
	})
}

// sparsePAX is the same as a regular file with the records of PAX.
func sparsePAX(name string, size uint64) []byte {
	var records string
	for _, kv := range [][2]string{{"GNU.sparse.major", "0"}, {"GNU.sparse.minor", "1"}, {"GNU.sparse.numblocks", "1"},
		{"GNU.sparse.map", fmt.Sprintf("%d,0", size)}, {"GNU.sparse.size", fmt.Sprint(size)}} {
		n := len(kv[0]) + len(kv[1]) + 3
		for len(fmt.Sprint(n))+len(kv[0])+len(kv[1])+3 != n {
			n = len(fmt.Sprint(n)) + len(kv[0]) + len(kv[1]) + 3
		}
		records += fmt.Sprintf("%d %s=%s\n", n, kv[0], kv[1])
	}
	body := make([]byte, 512)
	copy(body, records)
	posix := func(h []byte) { copy(h[257:], "ustar\x0000") }
	return slices.Concat(tarHeader("pax", tar.TypeXHeader, len(records), posix), body, tarHeader(name, tar.TypeReg, 0, posix))
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

func gzipOf(t *testing.T, s string) []byte {
	t.Helper()
	b := fakeupstream.GemArchive(t, []byte(s), nil)
	// The first member of the archive is what is wanted.
	var size int
	if _, err := fmt.Sscanf(string(b[124:135]), "%o", &size); err != nil {
		t.Fatal(err)
	}
	return b[512 : 512+size]
}

// TestOldGemspec: forms that gems of long ago have.
func TestOldGemspec(t *testing.T) {
	g, err := parseGemspec([]byte(`--- !ruby/object:Gem::Specification
name: !binary |-
  b2xk
version: &v !ruby/object:Gem::Version
  hash: 7
  version: "0.4"
platform: !ruby/object:Gem::Platform
  cpu: x86
  os: mswin32
  version: "60"
date: 2008-01-02 00:00:00 +01:00
dependencies:
- !ruby/object:Gem::Dependency
  name: rack
  type: :runtime
  version_requirement:
  version_requirements: !ruby/object:Gem::Requirement
    requirements:
    - - ">="
      - *v
email:
- a@example.com
homepage:
licenses: []
required_ruby_version: !ruby/object:Gem::Requirement
  requirements:
  - - ">"
    - !ruby/object:Gem::Version
      version: 0.0.0
`))
	if err != nil {
		t.Fatal(err)
	}
	if g.ref() != (gemRef{"old", "0.4-x86-mswin32-60"}) || len(g.Dependencies) != 1 || g.Dependencies[0].Requirement[0].Version != "0.4" || g.Homepage != "" || g.Licences != nil || g.Date != "2008-01-02" {
		b, _ := json.Marshal(g)
		t.Errorf("read as %s", b)
	}
}

func TestCheckStorable(t *testing.T) {
	for _, g := range []gemspec{
		{Name: "", Version: "1"}, {Name: "-a", Version: "1"}, {Name: ".a", Version: "1"}, {Name: "1", Version: "1"}, {Name: "a b", Version: "1"},
		{Name: "a", Version: "1-2"}, {Name: "a", Version: "x"}, {Name: "a", Version: "1."}, {Name: "a", Version: "1", Platform: "a/b"}, {Name: "a", Version: "1", Platform: "-x"},
	} {
		if err := g.checkStorable(); !errors.Is(err, errGem) {
			t.Errorf("%+v can be stored: %v", g, err)
		}
	}
	for _, g := range []gemspec{{Name: "a", Version: "1"}, {Name: "A_b.c-2", Version: "1.0.0.rc1", Platform: "x86_64-linux-musl"}} {
		if err := g.checkStorable(); err != nil {
			t.Error(err)
		}
	}
}

func TestSplitPlatform(t *testing.T) {
	platforms := []string{
		"java", "jruby", "java1.8", "x86-linux", "i686-linux", "x86_64-linux", "x86_64-linux-gnu", "x86_64-linux-musl", "arm-linux-gnueabihf", "aarch64-linux",
		"x86_64-darwin", "x86_64-darwin-19", "arm64-darwin", "universal-darwin-9", "universal-darwin", "x64-mingw32", "x86-mingw32", "x64-mingw-ucrt", "mswin32", "mswin",
		"x86-mswin32-60", "x86-mswin32", "x64-mswin64-140", "x86-freebsd-7", "x86-solaris-2.11", "sparc-solaris2.8", "amd64-openbsd5.6", "wasm32-wasi", "dalvik", "dotnet4", "powerpc-aix-7",
		"x86-cygwin", "macruby", "nonsense", "x86_64-something",
	}
	var got strings.Builder
	for _, p := range platforms {
		cpu, system, vers := splitPlatform(p)
		fmt.Fprintf(&got, "%s: %q %q %q\n", p, cpu, system, vers)
	}
	want := rubyScript(t, `
require "rubygems"
ARGV.each { |p| x = Gem::Platform.new(p); puts "#{p}: #{x.cpu.to_s.inspect} #{x.os.to_s.inspect} #{x.version.to_s.inspect}" }
`, platforms...)
	if got.String() != want {
		g, w := strings.Split(got.String(), "\n"), strings.Split(want, "\n")
		for i := range g {
			if g[i] != w[i] {
				t.Errorf("split as %s, gem says %s", g[i], w[i])
			}
		}
	}
}

func FuzzReadGemspec(f *testing.F) {
	f.Add(marshalGemspec(fullSpec()))
	f.Add([]byte("\x04\x08u:\x17Gem::Specification\x0a\x04\x08[\x06}\x0600"))
	f.Add([]byte("\x04\x08oI:\x06a\x06I:\x06b\x00T"))
	f.Fuzz(func(_ *testing.T, b []byte) { _, _ = readGemspec(b) })
}

func FuzzParseGemspec(f *testing.F) {
	f.Add(fakeupstream.Gem{Name: "a", Version: "1.0", Requires: []string{"b >= 1"}}.Gemspec())
	f.Add([]byte("--- !ruby/object:Gem::Specification\nname: &a [*a]\nversion: *a\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		g, err := parseGemspec(b)
		if err != nil || g.checkStorable() != nil {
			return
		}
		// What is stored can be read again, and its line judged.
		stored, err := g.marshal()
		if err != nil {
			return
		}
		again, err := storedGemspec(stored)
		if err != nil || again.ref() != g.ref() {
			t.Fatalf("stored %s: %v", stored, err)
		}
		line := strings.TrimSuffix(string(renderInfoLine(nil, again, sumA, time.Unix(0, 0))), "\n")
		if l, ok := parseInfoLine(line); !ok || l.token != g.ref().token {
			t.Fatalf("line %q", line)
		}
		if err := checkQuick(quickGemspec(again), g.ref()); err != nil {
			t.Fatal(err)
		}
	})
}
