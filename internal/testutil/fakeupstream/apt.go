package fakeupstream

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"

	"github.com/stowhouse/stowhouse/internal/testutil"
)

// Apt is a fake Debian-style archive: dists/<dist>/ with a signed
// InRelease (and Release plus Release.gpg), Packages indexes and pool/
// files, signed by a key of its own (Key).
//
// Tests add packages with Add, then Publish writes the indexes and signs
// the releases; Tamper replaces what one path serves afterwards. By-hash
// paths serve every index file ever published, as a real archive keeps
// old by-hash files for a while.
type Apt struct {
	requestLog
	// URL is the archive's base URL, without a trailing slash.
	URL string
	// Key signs the releases.
	Key *testutil.PGPKey

	mu       sync.Mutex
	opts     AptOptions
	pkgs     map[string][]aptPackage // by distribution
	files    map[string][]byte       // served path -> content
	byHash   map[string][]byte       // "dists/<dist>/<dir>/<sha256 hex>" -> content
	tampered map[string][]byte
	missing  map[string]bool // published paths answered 404
	// srcs are the source packages by distribution or flat directory.
	srcs map[string][]aptSource
	// flat marks the keys of pkgs and srcs that are flat directories.
	flat map[string]bool
	// modified is the Last-Modified of a served path; the time of the
	// request when it has none.
	modified map[string]time.Time
}

// aptSource is one source package: its files by base name.
type aptSource struct {
	component, name, version string
	files                    map[string][]byte
}

// AptOptions shape the archive's releases.
type AptOptions struct {
	// NoInRelease serves no InRelease, only Release and Release.gpg.
	NoInRelease bool
	// NoReleaseGPG serves no Release.gpg.
	NoReleaseGPG bool
	// NoByHash leaves out Acquire-By-Hash and the by-hash files.
	NoByHash bool
	// ValidFor sets Valid-Until that long after Publish; zero leaves it
	// out. A negative value publishes an expired release.
	ValidFor time.Duration
	// AllIndex lists architecture-independent packages only in
	// binary-all, as Debian does; otherwise they are listed in every
	// architecture's index, as Ubuntu does.
	AllIndex bool
	// Only, when set, lists and serves each Packages file only in that
	// compression: "xz", "zst" or "lz4" (bytes that are not really lz4,
	// which stowhouse does not read).
	Only string
	// SHA512 adds a SHA512 file list, so apt asks by-hash by SHA512.
	SHA512 bool
}

type aptPackage struct {
	component, name, version, arch string
	deb                            []byte
}

// AptArchitectures are the architectures every fake distribution has.
var AptArchitectures = []string{"amd64", "arm64"}

// NewApt starts a fake archive.
func NewApt(t testing.TB, o AptOptions) *Apt {
	t.Helper()
	a := &Apt{
		Key:      testutil.NewPGPKey(t),
		opts:     o,
		pkgs:     map[string][]aptPackage{},
		files:    map[string][]byte{},
		byHash:   map[string][]byte{},
		tampered: map[string][]byte{},
		missing:  map[string]bool{},
		srcs:     map[string][]aptSource{},
		flat:     map[string]bool{},
		modified: map[string]time.Time{},
	}
	srv := httptest.NewServer(http.HandlerFunc(a.serve))
	t.Cleanup(srv.Close)
	a.URL = srv.URL
	return a
}

// Add adds package name at version for arch ("all" for an
// architecture-independent one) to component of dist. Its .deb is a
// minimal valid package unless deb is given. Publish makes it visible.
func (a *Apt) Add(t testing.TB, dist, component, name, version, arch string, deb []byte) {
	t.Helper()
	if deb == nil {
		deb = MinimalDeb(t, name, version, arch)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pkgs[dist] = append(a.pkgs[dist], aptPackage{component: component, name: name, version: version, arch: arch, deb: deb})
}

// AddSource adds the source package name at version to component of dist:
// files are its .dsc and tarballs by base name, served below
// pool/<component>/<initial>/<name>/ and listed in the component's
// source/Sources index. Publish makes it visible.
func (a *Apt) AddSource(dist, component, name, version string, files map[string][]byte) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.srcs[dist] = append(a.srcs[dist], aptSource{component: component, name: name, version: version, files: files})
}

// SourceDir returns the pool directory of a source package AddSource
// added.
func SourceDir(component, name string) string {
	return fmt.Sprintf("pool/%s/%s/%s", component, name[:1], name)
}

// AddFlat adds a package to the flat repository directory dir ("." for
// the archive root): its .deb is served at FlatDebPath, and listed in the
// directory's one Packages file with a Filename relative to the archive
// root ("./<file>" in the root, as dpkg-scanpackages writes it). Publish
// makes it visible.
func (a *Apt) AddFlat(t testing.TB, dir, name, version, arch string, deb []byte) {
	t.Helper()
	if deb == nil {
		deb = MinimalDeb(t, name, version, arch)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.flat[dir] = true
	a.pkgs[dir] = append(a.pkgs[dir], aptPackage{name: name, version: version, arch: arch, deb: deb})
}

// AddFlatSource adds a source package to the flat directory dir: its
// files are served beside the directory's indexes and listed in its
// Sources file.
func (a *Apt) AddFlatSource(dir, name, version string, files map[string][]byte) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.flat[dir] = true
	a.srcs[dir] = append(a.srcs[dir], aptSource{name: name, version: version, files: files})
}

// FlatDebPath returns the path, below the archive root, of a package
// AddFlat added to dir.
func FlatDebPath(dir, name, version, arch string) string {
	v := version
	if _, after, ok := strings.Cut(v, ":"); ok {
		v = after
	}
	return flatBase(dir) + fmt.Sprintf("%s_%s_%s.deb", name, v, arch)
}

// flatBase is the path prefix of the flat directory dir: "" for the
// archive root, else "<dir>/".
func flatBase(dir string) string {
	if dir == "." {
		return ""
	}
	return dir + "/"
}

// SetModified makes the archive send t as the Last-Modified of p from now
// on (the time of the request otherwise); the zero time sends none.
func (a *Apt) SetModified(p string, t time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.modified[p] = t
}

// sourcesStanza is the Sources stanza of s, whose files are in dir
// ("" for no Directory field).
func sourcesStanza(s aptSource, dir string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Package: %s\nBinary: %s\nVersion: %s\nMaintainer: Test <test@example.invalid>\nArchitecture: any\nFormat: 3.0 (quilt)\n", s.name, s.name, s.version)
	if dir != "" {
		fmt.Fprintf(&b, "Directory: %s\n", dir)
	}
	names := make([]string, 0, len(s.files))
	for n := range s.files {
		names = append(names, n)
	}
	slices.Sort(names)
	b.WriteString("Checksums-Sha256:\n")
	for _, n := range names {
		sum := sha256.Sum256(s.files[n])
		fmt.Fprintf(&b, " %s %d %s\n", hex.EncodeToString(sum[:]), len(s.files[n]), n)
	}
	b.WriteString("\n")
	return b.String()
}

// Reset forgets the packages and source packages added to dist (or to
// the flat directory dist), so a test can add other ones and Publish the
// distribution again: an archive that replaced what a path holds. Files
// already published stay served until a later Publish overwrites them.
func (a *Apt) Reset(dist string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pkgs[dist], a.srcs[dist] = nil, nil
}

// DebPath returns the pool path of a package Add added.
func DebPath(component, name, version, arch string) string {
	v := version
	if _, after, ok := strings.Cut(v, ":"); ok {
		v = after // the epoch is not in the file name
	}
	return fmt.Sprintf("pool/%s/%s/%s/%s_%s_%s.deb", component, name[:1], name, name, v, arch)
}

// Publish writes every distribution's Packages indexes and signs its
// Release, InRelease and Release.gpg as the options say.
func (a *Apt) Publish(t testing.TB) {
	t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	dists := make([]string, 0, len(a.pkgs))
	for d := range a.pkgs {
		dists = append(dists, d)
	}
	for d := range a.srcs {
		if _, ok := a.pkgs[d]; !ok {
			dists = append(dists, d)
		}
	}
	slices.Sort(dists)
	for _, dist := range dists {
		a.publish(t, dist)
	}
}

func (a *Apt) publish(t testing.TB, dist string) {
	if a.flat[dist] {
		a.publishFlat(t, dist)
		return
	}
	type indexKey struct{ component, arch string }
	stanzas := map[indexKey]*strings.Builder{}
	components := map[string]bool{}
	archs := slices.Clone(AptArchitectures)
	if a.opts.AllIndex {
		archs = append(archs, "all")
	}
	for _, p := range a.pkgs[dist] {
		components[p.component] = true
		file := DebPath(p.component, p.name, p.version, p.arch)
		a.files[file] = p.deb
		sum := sha256.Sum256(p.deb)
		stanza := fmt.Sprintf("Package: %s\nVersion: %s\nArchitecture: %s\nMaintainer: Test <test@example.invalid>\nInstalled-Size: 1\n"+
			"Filename: %s\nSize: %d\nSHA256: %s\nSection: misc\nPriority: optional\nDescription: test package %s\n a test package\n\n",
			p.name, p.version, p.arch, file, len(p.deb), hex.EncodeToString(sum[:]), p.name)
		targets := []string{p.arch}
		if p.arch == "all" && !a.opts.AllIndex {
			targets = AptArchitectures
		}
		for _, arch := range targets {
			k := indexKey{p.component, arch}
			if stanzas[k] == nil {
				stanzas[k] = &strings.Builder{}
			}
			_, _ = stanzas[k].WriteString(stanza)
		}
	}
	sources := map[string]*strings.Builder{}
	for _, src := range a.srcs[dist] {
		components[src.component] = true
		dir := SourceDir(src.component, src.name)
		for n, body := range src.files {
			a.files[dir+"/"+n] = body
		}
		if sources[src.component] == nil {
			sources[src.component] = &strings.Builder{}
		}
		_, _ = sources[src.component].WriteString(sourcesStanza(src, dir))
	}
	comps := make([]string, 0, len(components))
	for c := range components {
		comps = append(comps, c)
	}
	slices.Sort(comps)

	listed := map[string][]byte{}
	for _, c := range comps {
		for _, arch := range archs {
			var body []byte
			if b := stanzas[indexKey{c, arch}]; b != nil {
				body = []byte(b.String())
			}
			dir := c + "/binary-" + arch
			if a.opts.Only != "" {
				listed[dir+"/Packages."+a.opts.Only] = compress(t, a.opts.Only, body)
				continue
			}
			listed[dir+"/Packages"] = body
			gz, err := gzipBytes(body)
			if err != nil {
				t.Fatal(err)
			}
			listed[dir+"/Packages.gz"] = gz
		}
	}
	for c, b := range sources {
		gz, err := gzipBytes([]byte(b.String()))
		if err != nil {
			t.Fatal(err)
		}
		listed[c+"/source/Sources"] = []byte(b.String())
		listed[c+"/source/Sources.gz"] = gz
	}
	var rel strings.Builder
	fmt.Fprintf(&rel, "Origin: Fake\nLabel: Fake\nSuite: %s\nCodename: %s\nDate: %s\n", dist, dist, time.Now().UTC().Format(time.RFC1123))
	if a.opts.ValidFor != 0 {
		fmt.Fprintf(&rel, "Valid-Until: %s\n", time.Now().Add(a.opts.ValidFor).UTC().Format(time.RFC1123))
	}
	if !a.opts.NoByHash {
		rel.WriteString("Acquire-By-Hash: yes\n")
	}
	if a.opts.AllIndex {
		rel.WriteString("No-Support-for-Architecture-all: Packages\n")
	}
	fmt.Fprintf(&rel, "Architectures: %s\nComponents: %s\nDescription: fake archive\n", strings.Join(archs, " "), strings.Join(comps, " "))
	a.sign(t, "dists/"+dist+"/", &rel, listed)
}

// publishFlat writes the flat directory dir: one Packages and one Sources
// file beside a Release that names no Codename, and a Suite only for a
// directory below the archive root.
func (a *Apt) publishFlat(t testing.TB, dir string) {
	base := flatBase(dir)
	var pkgs, srcs strings.Builder
	for _, p := range a.pkgs[dir] {
		file := FlatDebPath(dir, p.name, p.version, p.arch)
		a.files[file] = p.deb
		sum := sha256.Sum256(p.deb)
		if dir == "." {
			file = "./" + file
		}
		fmt.Fprintf(&pkgs, "Package: %s\nVersion: %s\nArchitecture: %s\nMaintainer: Test <test@example.invalid>\nInstalled-Size: 1\n"+
			"Filename: %s\nSize: %d\nSHA256: %s\nSection: misc\nPriority: optional\nDescription: test package %s\n a test package\n\n",
			p.name, p.version, p.arch, file, len(p.deb), hex.EncodeToString(sum[:]), p.name)
	}
	for _, src := range a.srcs[dir] {
		for n, body := range src.files {
			a.files[base+n] = body
		}
		_, _ = srcs.WriteString(sourcesStanza(src, strings.TrimSuffix(base, "/")))
	}
	listed := map[string][]byte{}
	for name, body := range map[string]string{"Packages": pkgs.String(), "Sources": srcs.String()} {
		if a.opts.Only != "" {
			listed[name+"."+a.opts.Only] = compress(t, a.opts.Only, []byte(body))
			continue
		}
		gz, err := gzipBytes([]byte(body))
		if err != nil {
			t.Fatal(err)
		}
		listed[name], listed[name+".gz"] = []byte(body), gz
	}
	var rel strings.Builder
	rel.WriteString("Origin: Fake\nLabel: Fake flat\n")
	if dir != "." {
		// apt expects the Release of "deb <url> stable/" to name stable.
		fmt.Fprintf(&rel, "Suite: %s\n", dir)
	}
	fmt.Fprintf(&rel, "Date: %s\n", time.Now().UTC().Format(time.RFC1123))
	if a.opts.ValidFor != 0 {
		fmt.Fprintf(&rel, "Valid-Until: %s\n", time.Now().Add(a.opts.ValidFor).UTC().Format(time.RFC1123))
	}
	if !a.opts.NoByHash {
		rel.WriteString("Acquire-By-Hash: yes\n")
	}
	a.sign(t, base, &rel, listed)
}

// sign finishes the Release rel with the checksum lists of listed, the
// index files by their path below base, stores those files, and signs the
// Release as the options say.
func (a *Apt) sign(t testing.TB, base string, rel *strings.Builder, listed map[string][]byte) {
	paths := make([]string, 0, len(listed))
	for p := range listed {
		paths = append(paths, p)
	}
	slices.Sort(paths)
	rel.WriteString("SHA256:\n")
	for _, p := range paths {
		sum := sha256.Sum256(listed[p])
		fmt.Fprintf(rel, " %s %16d %s\n", hex.EncodeToString(sum[:]), len(listed[p]), p)
	}
	if a.opts.SHA512 {
		rel.WriteString("SHA512:\n")
		for _, p := range paths {
			fmt.Fprintf(rel, " %s %16d %s\n", sha512Hex(listed[p]), len(listed[p]), p)
		}
	}
	for p, body := range listed {
		a.files[base+p] = body
		if strings.HasSuffix(p, "/Packages") || strings.HasSuffix(p, "/Sources") {
			// Listed but absent, as in Debian's archive, by path and by
			// hash.
			a.missing[base+p] = true
			continue
		}
		if !a.opts.NoByHash {
			sum := sha256.Sum256(body)
			dir := base + path.Dir(p)
			if path.Dir(p) == "." {
				dir = strings.TrimSuffix(base, "/")
			}
			a.byHash[dir+"/SHA256/"+hex.EncodeToString(sum[:])] = body
			if a.opts.SHA512 {
				a.byHash[dir+"/SHA512/"+sha512Hex(body)] = body
			}
		}
	}
	release := []byte(rel.String())
	a.files[base+"Release"] = release
	if !a.opts.NoReleaseGPG {
		a.files[base+"Release.gpg"] = a.Key.DetachSign(t, release, true)
	}
	if !a.opts.NoInRelease {
		a.files[base+"InRelease"] = a.Key.Clearsign(t, release)
	}
}

// Tamper makes the archive serve body for p (a path below the archive
// root, such as a pool file or dists/<dist>/InRelease) from now on.
func (a *Apt) Tamper(p string, body []byte) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.tampered[p] = body
}

// Remove makes the archive answer 404 for p from now on.
func (a *Apt) Remove(p string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.tampered, p)
	a.missing[p] = true
}

// File returns what the archive serves at p, or nil.
func (a *Apt) File(p string) []byte {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.files[p]
}

func (a *Apt) serve(w http.ResponseWriter, r *http.Request) {
	a.add(r.URL.Path)
	p := strings.TrimPrefix(r.URL.Path, "/")
	a.mu.Lock()
	body, ok := a.tampered[p]
	if !ok && !a.missing[p] {
		body, ok = a.files[p]
		if dir, sum, found := strings.Cut(p, "/by-hash/"); found && !ok {
			body, ok = a.byHash[dir+"/"+sum]
		} else if sum, found := strings.CutPrefix(p, "by-hash/"); found && !ok {
			body, ok = a.byHash["/"+sum]
		}
	}
	mod, dated := a.modified[p]
	a.mu.Unlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	if !dated {
		mod = time.Now()
	}
	if !mod.IsZero() {
		w.Header().Set("Last-Modified", mod.UTC().Format(http.TimeFormat))
	}
	_, _ = w.Write(body)
}

func sha512Hex(b []byte) string {
	sum := sha512.Sum512(b)
	return hex.EncodeToString(sum[:])
}

// MinimalDeb returns a valid binary package with no files: the ar archive
// dpkg reads (debian-binary, control.tar.gz with a control file, an empty
// data.tar.gz).
func MinimalDeb(t testing.TB, name, version, arch string) []byte {
	t.Helper()
	control := fmt.Sprintf("Package: %s\nVersion: %s\nArchitecture: %s\nMaintainer: Test <test@example.invalid>\nDescription: test package\n", name, version, arch)
	var out bytes.Buffer
	out.WriteString("!<arch>\n")
	for _, m := range []struct {
		name string
		body []byte
	}{
		{"debian-binary", []byte("2.0\n")},
		{"control.tar.gz", mustTarGz(t, map[string][]byte{"./control": []byte(control)})},
		{"data.tar.gz", mustTarGz(t, nil)},
	} {
		fmt.Fprintf(&out, "%-16s%-12d%-6d%-6d%-8s%-10d`\n", m.name, 0, 0, 0, "100644", len(m.body))
		out.Write(m.body)
		if len(m.body)%2 == 1 {
			out.WriteByte('\n')
		}
	}
	return out.Bytes()
}

func mustTarGz(t testing.TB, files map[string][]byte) []byte {
	t.Helper()
	b, err := tarGz(files)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// compress returns b in the compression c: "xz", "zst" or anything else
// (prefixed with a marker, not compressed).
func compress(t testing.TB, c string, b []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	var w io.WriteCloser
	var err error
	switch c {
	case "xz":
		w, err = xz.NewWriter(&out)
	case "zst":
		w, err = zstd.NewWriter(&out)
	default:
		return append([]byte("not really "+c+"\n"), b...)
	}
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(b); err != nil || w.Close() != nil {
		t.Fatal(c + " failed")
	}
	return out.Bytes()
}
