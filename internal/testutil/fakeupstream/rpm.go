package fakeupstream

import (
	"bytes"
	"compress/gzip"
	"crypto/sha1" //nolint:gosec // What an EL5-era repository lists.
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"html"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"

	"github.com/stowhouse/stowhouse/internal/testutil"
)

// RPM is a fake rpm (yum/dnf) repository: repodata/repomd.xml signed by a
// key of its own (Key) in repomd.xml.asc, primary, filelists and other
// metadata, and the .rpm files under Packages/.
//
// Tests add packages with Add, then Publish writes the metadata and signs
// repomd.xml, its data timestamps one second newer than the last
// publish's; Tamper replaces what one path serves afterwards. Metadata
// files of earlier publishes stay served, as createrepo's are named by
// their checksum.
type RPM struct {
	requestLog
	// URL is the repository's base URL, without a trailing slash.
	URL string
	// Key signs repomd.xml.
	Key *testutil.PGPKey

	mu       sync.Mutex
	opts     RPMOptions
	pkgs     []RPMPackage
	deltas   []RPMDelta
	files    map[string][]byte
	tampered map[string][]byte
	missing  map[string]bool
	stamp    int64
}

// RPMOptions shape the repository's metadata.
type RPMOptions struct {
	// Unsigned publishes no repomd.xml.asc.
	Unsigned bool
	// Compression is the primary's: "gz" (the default), "xz", "zst" or
	// "xml" (uncompressed).
	Compression string
	// XZDictProp, when set, patches the LZMA2 dictionary property byte of
	// an xz primary (40 declares 4 GiB), leaving its header CRC stale.
	XZDictProp byte
	// Variants adds primary_db and primary_zck entries, which a filtering
	// proxy must leave out.
	Variants bool
	// SHA1 lists every checksum (of metadata files, packages and delta
	// rpms) as a SHA-1 of type "sha", as createrepo did for EL5.
	SHA1 bool
	// Extra are further metadata files repomd.xml lists (updateinfo,
	// group), by data type, each gzip-compressed.
	Extra map[string][]byte
}

// RPMPackage is one package of the repository.
type RPMPackage struct {
	Name, Epoch, Version, Release, Arch string
	// Published is the primary's file time.
	Published time.Time
	License   string
	// Body is the .rpm's content.
	Body []byte
}

// RPMDelta is one delta rpm: it rebuilds the package version it names
// from OldVersion-OldRelease.
type RPMDelta struct {
	Name, Epoch, Version, Release, Arch string
	OldVersion, OldRelease              string
	// Body is the .drpm's content.
	Body []byte
}

// Path is the delta's location below the repository root.
func (d RPMDelta) Path() string {
	return fmt.Sprintf("drpms/%s-%s-%s_%s-%s.%s.drpm", d.Name, d.OldVersion, d.OldRelease, d.Version, d.Release, d.Arch)
}

// AddDelta adds a delta rpm, listed in prestodelta metadata from the next
// Publish; a nil Body gets a body naming the delta.
func (f *RPM) AddDelta(d RPMDelta) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if d.Body == nil {
		d.Body = []byte("fake drpm " + d.Path() + "\n")
	}
	f.deltas = append(f.deltas, d)
	f.files[d.Path()] = d.Body
}

// sum is the checksum type and hex checksum the repository lists for b.
func (f *RPM) sum(b []byte) (typ, sum string) {
	if f.opts.SHA1 {
		s := sha1.Sum(b) //nolint:gosec // What an EL5-era repository lists.
		return "sha", hex.EncodeToString(s[:])
	}
	s := sha256.Sum256(b)
	return "sha256", hex.EncodeToString(s[:])
}

// Path is the package's location below the repository root.
func (p RPMPackage) Path() string {
	return RPMPath(p.Name, p.Version, p.Release, p.Arch)
}

// RPMPath is a package's location: Packages/<first letter>/<NVRA>.rpm.
func RPMPath(name, version, release, arch string) string {
	return fmt.Sprintf("Packages/%s/%s-%s-%s.%s.rpm", name[:1], name, version, release, arch)
}

// NewRPM starts a fake repository.
func NewRPM(t testing.TB, o RPMOptions) *RPM {
	t.Helper()
	f := &RPM{Key: testutil.NewPGPKey(t), opts: o, files: map[string][]byte{}, tampered: map[string][]byte{},
		missing: map[string]bool{}, stamp: 1_700_000_000}
	srv := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)
	f.URL = srv.URL
	return f
}

// Add adds a package; a nil Body gets a body naming the package, a zero
// Published a time thirty days ago.
func (f *RPM) Add(p RPMPackage) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if p.Body == nil {
		p.Body = []byte("fake rpm " + p.Name + "-" + p.Version + "-" + p.Release + "." + p.Arch + "\n")
	}
	if p.Published.IsZero() {
		p.Published = time.Now().Add(-30 * 24 * time.Hour)
	}
	f.pkgs = append(f.pkgs, p)
	f.files[p.Path()] = p.Body
}

// Publish writes the metadata and signs repomd.xml.
func (f *RPM) Publish(t testing.TB) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stamp++
	var primary, filelists, other bytes.Buffer
	const head = `<?xml version="1.0" encoding="UTF-8"?>` + "\n"
	fmt.Fprintf(&primary, head+`<metadata xmlns="http://linux.duke.edu/metadata/common" xmlns:rpm="http://linux.duke.edu/metadata/rpm" packages="%d">`+"\n", len(f.pkgs))
	fmt.Fprintf(&filelists, head+`<filelists xmlns="http://linux.duke.edu/metadata/filelists" packages="%d">`+"\n", len(f.pkgs))
	fmt.Fprintf(&other, head+`<otherdata xmlns="http://linux.duke.edu/metadata/other" packages="%d">`+"\n", len(f.pkgs))
	for _, p := range f.pkgs {
		sumType, id := f.sum(p.Body)
		e := html.EscapeString
		epoch := p.Epoch
		if epoch == "" {
			epoch = "0"
		}
		ver := fmt.Sprintf(`<version epoch="%s" ver="%s" rel="%s"/>`, e(epoch), e(p.Version), e(p.Release))
		fmt.Fprintf(&primary, `<package type="rpm">
  <name>%s</name>
  <arch>%s</arch>
  %s
  <checksum type="%s" pkgid="YES">%s</checksum>
  <summary>%s</summary>
  <description>A test package.</description>
  <packager>stowhouse tests</packager>
  <url>https://example.invalid/</url>
  <time file="%d" build="%d"/>
  <size package="%d" installed="%d" archive="%d"/>
  <location href="%s"/>
  <format>
    <rpm:license>%s</rpm:license>
    <rpm:group>Unspecified</rpm:group>
    <rpm:buildhost>localhost</rpm:buildhost>
    <rpm:sourcerpm>%s-%s-%s.src.rpm</rpm:sourcerpm>
    <rpm:header-range start="0" end="0"/>
    <rpm:provides>
      <rpm:entry name="%s" flags="EQ" epoch="%s" ver="%s" rel="%s"/>
    </rpm:provides>
  </format>
</package>
`, e(p.Name), e(p.Arch), ver, sumType, id, e(p.Name), p.Published.Unix(), p.Published.Unix(), len(p.Body), len(p.Body), len(p.Body),
			e(p.Path()), e(p.License), e(p.Name), e(p.Version), e(p.Release), e(p.Name), e(epoch), e(p.Version), e(p.Release))
		fmt.Fprintf(&filelists, `<package pkgid="%s" name="%s" arch="%s">%s<file>/usr/share/doc/%s/README</file></package>`+"\n", id, e(p.Name), e(p.Arch), ver, e(p.Name))
		fmt.Fprintf(&other, `<package pkgid="%s" name="%s" arch="%s">%s</package>`+"\n", id, e(p.Name), e(p.Arch), ver)
	}
	primary.WriteString("</metadata>\n")
	filelists.WriteString("</filelists>\n")
	other.WriteString("</otherdata>\n")

	var data strings.Builder
	f.addData(t, &data, "primary", primary.Bytes(), f.opts.Compression)
	f.addData(t, &data, "filelists", filelists.Bytes(), "gz")
	f.addData(t, &data, "other", other.Bytes(), "gz")
	if len(f.deltas) > 0 {
		var presto bytes.Buffer
		presto.WriteString(head + "<prestodelta>\n")
		for _, d := range f.deltas {
			epoch := d.Epoch
			if epoch == "" {
				epoch = "0"
			}
			sumType, sum := f.sum(d.Body)
			fmt.Fprintf(&presto, `<newpackage name="%s" epoch="%s" version="%s" release="%s" arch="%s">
  <delta oldepoch="%s" oldversion="%s" oldrelease="%s">
    <filename>%s</filename>
    <sequence>%s-%s-%s-0123456789abcdef</sequence>
    <size>%d</size>
    <checksum type="%s">%s</checksum>
  </delta>
</newpackage>
`, d.Name, epoch, d.Version, d.Release, d.Arch, epoch, d.OldVersion, d.OldRelease, d.Path(), d.Name, d.OldVersion, d.OldRelease, len(d.Body), sumType, sum)
		}
		presto.WriteString("</prestodelta>\n")
		f.addData(t, &data, "prestodelta", presto.Bytes(), "gz")
	}
	for _, typ := range slices.Sorted(maps.Keys(f.opts.Extra)) {
		f.addData(t, &data, typ, f.opts.Extra[typ], "gz")
	}
	if f.opts.Variants {
		f.addData(t, &data, "primary_db", []byte("not really sqlite"), "xml")
		f.addData(t, &data, "primary_zck", []byte("not really zchunk"), "xml")
	}
	repomd := []byte(fmt.Sprintf(head+`<repomd xmlns="http://linux.duke.edu/metadata/repo" xmlns:rpm="http://linux.duke.edu/metadata/rpm">
  <revision>%d</revision>
%s</repomd>
`, f.stamp, data.String()))
	f.files["repodata/repomd.xml"] = repomd
	if !f.opts.Unsigned {
		f.files["repodata/repomd.xml.asc"] = f.Key.DetachSign(t, repomd, true)
	}
}

// addData compresses content, stores it under its checksum-named path
// and appends its <data> entry to b.
func (f *RPM) addData(t testing.TB, b *strings.Builder, typ string, content []byte, compression string) {
	t.Helper()
	var file []byte
	switch compression {
	case "", "gz":
		compression = "gz"
		var z bytes.Buffer
		w := gzip.NewWriter(&z)
		if _, err := w.Write(content); err != nil || w.Close() != nil {
			t.Fatal("gzip failed")
		}
		file = z.Bytes()
	case "xz":
		var z bytes.Buffer
		w, err := xz.NewWriter(&z)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(content); err != nil || w.Close() != nil {
			t.Fatal("xz failed")
		}
		file = z.Bytes()
		if i := bytes.Index(file[12:], []byte{0x21, 0x01}); typ == "primary" && f.opts.XZDictProp != 0 && i >= 0 {
			file[12+i+2] = f.opts.XZDictProp
		}
	case "zst":
		var z bytes.Buffer
		w, err := zstd.NewWriter(&z)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(content); err != nil || w.Close() != nil {
			t.Fatal("zstd failed")
		}
		file = z.Bytes()
	default:
		file = content
	}
	sumType, sum := f.sum(file)
	_, open := f.sum(content)
	name := "repodata/" + sum + "-" + typ + ".xml"
	if compression != "xml" {
		name += "." + compression
	}
	f.files[name] = file
	fmt.Fprintf(b, `  <data type="%s">
    <checksum type="%[2]s">%[3]s</checksum>
    <open-checksum type="%[2]s">%[4]s</open-checksum>
    <location href="%[5]s"/>
    <timestamp>%[6]d</timestamp>
    <size>%[7]d</size>
    <open-size>%[8]d</open-size>
  </data>
`, typ, sumType, sum, open, name, f.stamp, len(file), len(content))
}

// Tamper makes the repository serve body for p from now on.
func (f *RPM) Tamper(p string, body []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tampered[p] = body
}

// Remove makes the repository answer 404 for p from now on.
func (f *RPM) Remove(p string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.tampered, p)
	f.missing[p] = true
}

// File returns what the repository publishes at p, or nil.
func (f *RPM) File(p string) []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.files[p]
}

// DataHref returns the location of the latest published metadata file of
// type typ.
func (f *RPM) DataHref(typ string) string {
	repomd := string(f.File("repodata/repomd.xml"))
	_, rest, _ := strings.Cut(repomd, `<data type="`+typ+`">`)
	_, rest, _ = strings.Cut(rest, `<location href="`)
	href, _, _ := strings.Cut(rest, `"`)
	return href
}

// ServeHTTP serves the repository, so a test can mount several below
// one server (with http.StripPrefix).
func (f *RPM) ServeHTTP(w http.ResponseWriter, r *http.Request) { f.serve(w, r) }

func (f *RPM) serve(w http.ResponseWriter, r *http.Request) {
	f.add(r.URL.Path)
	p := strings.TrimPrefix(r.URL.Path, "/")
	f.mu.Lock()
	body, ok := f.tampered[p]
	if !ok && !f.missing[p] {
		body, ok = f.files[p]
	}
	f.mu.Unlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write(body)
}
