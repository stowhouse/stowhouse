package fakeupstream

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"crypto/md5" //nolint:gosec // The compact index states it.
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// RubyGems is a fake gem repository: the compact index, the gems and their
// quick gemspecs. It answers a request for the end of an index file as
// rubygems.org does.
type RubyGems struct {
	requestLog
	// URL is the repository's URL, without a trailing slash.
	URL string

	mu    sync.Mutex
	log   strings.Builder     // the versions file after its head
	lines map[string][]string // the info lines, by gem
	files map[string][]byte   // by path below URL
	// ranges are the Range headers of the requests for the versions file.
	ranges []string
}

// Gem is a version of a gem.
type Gem struct {
	Name, Version string
	// Platform is "" for ruby.
	Platform string
	// Requires are runtime dependencies, such as "rack >= 1.0".
	Requires []string
	// Licences are the ones it declares, MIT by default.
	Licences []string
	// Created is when it was published: long ago by default, and not said
	// with NoCreated.
	Created   time.Time
	NoCreated bool
}

// Token is the version with its platform, as the index writes it.
func (g Gem) Token() string {
	if g.Platform == "" {
		return g.Version
	}
	return g.Version + "-" + g.Platform
}

// Full is what the gem's files are named by.
func (g Gem) Full() string { return g.Name + "-" + g.Token() }

func (g Gem) requires(fn func(name, op, version string)) {
	for _, r := range g.Requires {
		f := strings.Fields(r)
		fn(f[0], f[1], f[2])
	}
}

// Gemspec is the YAML of the gem's specification.
func (g Gem) Gemspec() []byte {
	var b strings.Builder
	platform := g.Platform
	if platform == "" {
		platform = "ruby"
	}
	fmt.Fprintf(&b, "--- !ruby/object:Gem::Specification\nname: %s\nversion: !ruby/object:Gem::Version\n  version: %q\nplatform: %s\nauthors:\n- Somebody\nautorequire:\nbindir: bin\ncert_chain: []\ndate: 2020-02-03 00:00:00.000000000 Z\n", g.Name, g.Version, platform)
	b.WriteString("dependencies:")
	if len(g.Requires) == 0 {
		b.WriteString(" []")
	}
	b.WriteString("\n")
	g.requires(func(name, op, version string) {
		req := fmt.Sprintf("!ruby/object:Gem::Requirement\n    requirements:\n    - - %q\n      - !ruby/object:Gem::Version\n        version: %q\n", op, version)
		fmt.Fprintf(&b, "- !ruby/object:Gem::Dependency\n  name: %s\n  requirement: %s  type: :runtime\n  prerelease: false\n  version_requirements: %s", name, req, req)
	})
	fmt.Fprintf(&b, "description: The %s gem, at length\nemail: somebody@example.com\nexecutables: []\nextensions: []\nextra_rdoc_files: []\nfiles:\n- lib/%s.rb\nhomepage: https://example.com/%s\nlicenses:", g.Name, g.Name, g.Name)
	switch licences := g.Licences; {
	case licences == nil:
		b.WriteString("\n- MIT\n")
	case len(licences) == 0:
		b.WriteString(" []\n")
	default:
		fmt.Fprintf(&b, "\n- %s\n", strings.Join(licences, "\n- "))
	}
	any0 := "!ruby/object:Gem::Requirement\n  requirements:\n  - - \">=\"\n    - !ruby/object:Gem::Version\n      version: '0'\n"
	fmt.Fprintf(&b, "metadata: {}\npost_install_message:\nrdoc_options: []\nrequire_paths:\n- lib\nrequired_ruby_version: %srequired_rubygems_version: %srequirements: []\nrubygems_version: 3.5.22\nsigning_key:\nspecification_version: 4\nsummary: The %s gem\ntest_files: []\n", any0, any0, g.Name)
	return []byte(b.String())
}

// GemFile returns the .gem file of g. Its lib/<name>.rb prints
// "<name> <version>".
func GemFile(t testing.TB, g Gem) []byte {
	t.Helper()
	var data bytes.Buffer
	if err := writeTar(&data, map[string][]byte{"lib/" + g.Name + ".rb": fmt.Appendf(nil, "puts %q\n", g.Name+" "+g.Token())}); err != nil {
		t.Fatal(err)
	}
	return GemArchive(t, g.Gemspec(), data.Bytes())
}

// GemArchive returns a .gem file of a gemspec and a tar file.
func GemArchive(t testing.TB, gemspec, data []byte) []byte {
	t.Helper()
	metadata, content := gz(t, gemspec), gz(t, data)
	var sums strings.Builder
	sums.WriteString("---\nSHA256:\n")
	for _, f := range []struct {
		name string
		b    []byte
	}{{"metadata.gz", metadata}, {"data.tar.gz", content}} {
		sum := sha256.Sum256(f.b)
		fmt.Fprintf(&sums, "  %s: %s\n", f.name, hex.EncodeToString(sum[:]))
	}
	return GemTar(t, "metadata.gz", metadata, "data.tar.gz", content, "checksums.yaml.gz", gz(t, []byte(sums.String())))
}

// GemTar returns a tar file of the files given by name and content, in
// their order.
func GemTar(t testing.TB, files ...any) []byte {
	t.Helper()
	var out bytes.Buffer
	tw := tar.NewWriter(&out)
	for i := 0; i < len(files); i += 2 {
		name, b := files[i].(string), files[i+1].([]byte) //nolint:forcetypeassert,gosec // The caller's mistake.
		err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o444, Size: int64(len(b)), ModTime: time.Unix(1600000000, 0), Typeflag: tar.TypeReg})
		if err == nil {
			_, err = tw.Write(b)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func gz(t testing.TB, b []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	zw := gzip.NewWriter(&out)
	if _, err := zw.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// QuickGemspec returns the .gemspec.rz file of g: what Marshal.dump makes
// of its specification, compressed.
func QuickGemspec(g Gem) []byte {
	var in bytes.Buffer
	num := func(b *bytes.Buffer, n int) {
		switch {
		case n == 0:
			b.WriteByte(0)
		case n < 123:
			b.WriteByte(byte(n + 5)) //nolint:gosec // Below 128.
		case n < 256:
			b.Write([]byte{1, byte(n)})
		default:
			b.Write([]byte{2, byte(n), byte(n >> 8)}) //nolint:gosec // The bytes are meant.
		}
	}
	raw := func(s string) { num(&in, len(s)); in.WriteString(s) }
	str := func(s string) { in.WriteString(`I"`); raw(s); in.WriteString("\x06:\x06ET") }
	sym := func(s string) { in.WriteByte(':'); raw(s) }
	version := func(v string) { in.WriteByte('U'); sym("Gem::Version"); in.WriteString("[\x06"); str(v) }
	requirement := func(op, v string) {
		in.WriteByte('U')
		sym("Gem::Requirement")
		in.WriteString("[\x06[\x06[\x07")
		str(op)
		version(v)
	}
	platform := g.Platform
	if platform == "" {
		platform = "ruby"
	}
	in.WriteString("\x04\x08[\x18")
	str("3.5.22")
	in.WriteString("i\x09")
	str(g.Name)
	version(g.Version)
	in.WriteString("Iu:\x09Time\x0d\x20\x80\x1b\xc0\x00\x00\x00\x00\x06:\x09zoneI\"\x08UTC\x06:\x06EF")
	str("The " + g.Name + " gem")
	requirement(">=", "0")
	requirement(">=", "0")
	str(platform)
	in.WriteByte('[')
	num(&in, len(g.Requires))
	g.requires(func(name, op, v string) {
		in.WriteString("o")
		sym("Gem::Dependency")
		num(&in, 5)
		sym("@name")
		str(name)
		sym("@requirement")
		requirement(op, v)
		sym("@type")
		sym("runtime")
		sym("@prerelease")
		in.WriteByte('F')
		sym("@version_requirements")
		requirement(op, v)
	})
	str("")
	str("somebody@example.com")
	in.WriteString("[\x06")
	str("Somebody")
	str("The " + g.Name + " gem, at length")
	str("https://example.com/" + g.Name)
	in.WriteString("T")
	str(platform)
	in.WriteString("[\x06")
	str("MIT")
	in.WriteString("{\x00")
	var out, z bytes.Buffer
	out.WriteString("\x04\x08u:")
	num(&out, len("Gem::Specification"))
	out.WriteString("Gem::Specification")
	num(&out, in.Len())
	out.Write(in.Bytes())
	zw := zlib.NewWriter(&z)
	_, _ = zw.Write(out.Bytes()) // a bytes.Buffer: nothing here can fail
	_ = zw.Close()
	return z.Bytes()
}

// NewRubyGems starts a fake gem repository.
func NewRubyGems(t testing.TB) *RubyGems {
	t.Helper()
	u := &RubyGems{lines: map[string][]string{}, files: map[string][]byte{}}
	srv := httptest.NewServer(u)
	t.Cleanup(srv.Close)
	u.URL = srv.URL
	return u
}

// Add publishes g and returns its .gem file.
func (u *RubyGems) Add(t testing.TB, g Gem) []byte {
	t.Helper()
	b := GemFile(t, g)
	u.AddFile(g, b, sha256.Sum256(b))
	return b
}

// AddFile publishes b as the .gem file of g, which the index says has the
// checksum sum.
func (u *RubyGems) AddFile(g Gem, b []byte, sum [sha256.Size]byte) {
	var deps []string
	g.requires(func(name, op, version string) { deps = append(deps, name+":"+op+" "+version) })
	line := g.Token() + " " + strings.Join(deps, ",") + "|checksum:" + hex.EncodeToString(sum[:])
	if created := g.Created; !g.NoCreated {
		if created.IsZero() {
			created = time.Date(2020, 2, 3, 4, 5, 6, 0, time.UTC)
		}
		line += ",created_at:" + created.UTC().Format(time.RFC3339)
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	u.lines[g.Name] = append(u.lines[g.Name], line)
	u.files["/gems/"+g.Full()+".gem"] = b
	u.files["/quick/Marshal.4.8/"+g.Full()+".gemspec.rz"] = QuickGemspec(g)
	u.append(g.Name, g.Token())
}

func (u *RubyGems) append(name, token string) {
	fmt.Fprintf(&u.log, "%s %s %s\n", name, token, md5hex(u.info(name)))
}

// Yank takes a version out of the index. Its file stays.
func (u *RubyGems) Yank(name, token string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.lines[name] = slices.DeleteFunc(u.lines[name], func(l string) bool { return strings.HasPrefix(l, token+" ") })
	u.append(name, "-"+token)
}

// SetFile serves b at path, which starts with '/'.
func (u *RubyGems) SetFile(path string, b []byte) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.files[path] = b
}

// Ranges are the Range headers of the requests for the versions file.
func (u *RubyGems) Ranges() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return slices.Clone(u.ranges)
}

func (u *RubyGems) info(name string) []byte {
	var b bytes.Buffer
	b.WriteString("---\n")
	for _, l := range u.lines[name] {
		b.WriteString(l + "\n")
	}
	return b.Bytes()
}

// Versions returns the versions file.
func (u *RubyGems) Versions() string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return "created_at: 2020-02-01T00:00:00Z\n---\n" + u.log.String()
}

// Info returns the info file of a gem.
func (u *RubyGems) Info(name string) string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return string(u.info(name))
}

// ServeHTTP implements http.Handler.
func (u *RubyGems) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	u.add(r.URL.Path)
	u.mu.Lock()
	b, ok := u.files[r.URL.Path]
	name, isInfo := strings.CutPrefix(r.URL.Path, "/info/")
	if !ok && isInfo && u.lines[name] != nil {
		b, ok = u.info(name), true
	}
	if r.URL.Path == "/versions" {
		u.ranges = append(u.ranges, r.Header.Get("Range"))
	}
	u.mu.Unlock()
	if !ok && r.URL.Path == "/versions" {
		b, ok = []byte(u.Versions()), true
	}
	if !ok {
		http.NotFound(w, r)
		return
	}
	sum := sha256.Sum256(b)
	w.Header().Set("ETag", `"`+md5hex(b)+`"`)
	w.Header().Set("Repr-Digest", `sha-256="`+base64.StdEncoding.EncodeToString(sum[:])+`"`)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(b))
}

func md5hex(b []byte) string {
	sum := md5.Sum(b) //nolint:gosec // As above.
	return hex.EncodeToString(sum[:])
}
