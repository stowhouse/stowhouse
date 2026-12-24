package rpm

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// helloSpec is a package with every part the metadata lists.
func helloSpec() fakeupstream.RPMSpec {
	return fakeupstream.RPMSpec{
		Name: "hello", Epoch: 2, Version: "2.10", Release: "3.el9", Arch: "x86_64",
		Files:     []string{"/etc/hello.conf", "/usr/bin/hello", "/usr/share/doc/hello/", "/usr/share/doc/hello/README"},
		Requires:  []string{"glibc", "rpmlib(CompressedFileNames)", "glibc", "bash"},
		Changelog: true,
	}
}

func TestReadRPM(t *testing.T) {
	b := fakeupstream.BuildRPM(t, helloSpec())
	p, err := readRPM(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	if p.name != "hello" || p.epoch != "2" || p.ver != "2.10" || p.rel != "3.el9" || p.arch != "x86_64" ||
		p.license != "MIT" || p.srcRPM != "hello-2.10-3.el9.src.rpm" || p.summary != "test package" || p.buildTime != 1700000000 {
		t.Errorf("package = %+v", p)
	}
	if !bytes.Equal(b[p.headerStart:p.headerStart+4], headerMagic) || p.headerEnd <= p.headerStart || p.headerEnd >= int64(len(b)) {
		t.Errorf("header range %d..%d of %d bytes", p.headerStart, p.headerEnd, len(b))
	}
	if zr, err := gzip.NewReader(bytes.NewReader(b[p.headerEnd:])); err != nil {
		t.Errorf("the payload does not start at the header's end: %v", err)
	} else if n, _ := io.Copy(io.Discard, io.LimitReader(zr, 1<<20)); n != p.archiveSize {
		t.Errorf("archive size %d, payload %d", p.archiveSize, n)
	}
	if want := []dep{{name: "glibc"}, {name: "bash"}}; !slices.Equal(p.requires, want) {
		t.Errorf("requires = %+v, want %+v (rpmlib and duplicates left out)", p.requires, want)
	}
	if len(p.provides) != 2 || p.provides[0] != (dep{name: "hello", flags: "EQ", epoch: "2", ver: "2.10", rel: "3.el9"}) {
		t.Errorf("provides = %+v", p.provides)
	}
	wantFiles := []rpmFile{{path: "/etc/hello.conf"}, {path: "/usr/bin/hello"}, {path: "/usr/share/doc/hello", dir: true}, {path: "/usr/share/doc/hello/README"}}
	if !slices.Equal(p.files, wantFiles) {
		t.Errorf("files = %+v", p.files)
	}
	if len(p.changelogs) != 1 || p.changelogs[0].date != 1700000000 || !strings.Contains(p.changelogs[0].text, "<tests>") {
		t.Errorf("changelogs = %+v", p.changelogs)
	}
	// Without an epoch, none is reported (the coordinates leave it out).
	s := helloSpec()
	s.Epoch = -1
	if p, err := readRPM(bytes.NewReader(fakeupstream.BuildRPM(t, s))); err != nil || p.epoch != "" {
		t.Errorf("no epoch: %q, %v", p.epoch, err)
	}
}

// replace returns an edit of a header's entries that drops tag and, when
// with is set, adds it.
func replace(tag uint32, with *fakeupstream.RPMEntry) func([]fakeupstream.RPMEntry) []fakeupstream.RPMEntry {
	return func(es []fakeupstream.RPMEntry) []fakeupstream.RPMEntry {
		es = slices.DeleteFunc(es, func(e fakeupstream.RPMEntry) bool { return e.Tag == tag })
		if with != nil {
			es = append(es, *with)
		}
		return es
	}
}

func entryOf(e fakeupstream.RPMEntry) *fakeupstream.RPMEntry { return &e }

func TestReadRPMMalformed(t *testing.T) {
	good := fakeupstream.BuildRPM(t, helloSpec())
	set := func(off int, v uint32) []byte {
		b := slices.Clone(good)
		binary.BigEndian.PutUint32(b[off:], v)
		return b
	}
	spec := func(edit func([]fakeupstream.RPMEntry) []fakeupstream.RPMEntry) []byte {
		s := helloSpec()
		s.Header = edit
		return fakeupstream.BuildRPM(t, s)
	}
	// The signature header's intro is at 96: magic, reserved, entries,
	// data size; its first index entry at 112.
	for name, tc := range map[string]struct {
		in   []byte
		want string
	}{
		"empty":                 {nil, "lead"},
		"short lead":            {good[:50], "lead"},
		"not an rpm":            {append([]byte("PK\x03\x04"), good[4:]...), "no rpm lead"},
		"format version":        {append(append([]byte{}, good[:4]...), append([]byte{2}, good[5:]...)...), "rpm format version 2"},
		"unknown rpm type":      {set(4, 0x03000002), "rpm type 2"},
		"source with SOURCERPM": {set(4, 0x03000001), "disagrees"},
		"signature type":        {set(76, 0x00010004), "signature type 4"},
		"bad header magic":      {set(96, 0), "bad header magic"},
		"no entries":            {set(104, 0), "0 index entries"},
		"too many entries":      {set(104, maxHeaderEntries+1), "index entries"},
		"oversize signature":    {set(108, maxSignatureData+1), "more than"},
		"truncated index":       {set(104, 4000), "signature header"},
		"bad entry type":        {set(116, 99), "out of range"},
		"entry past the data":   {set(120, 1<<20), "out of range"},
		"zero count":            {set(124, 0), "out of range"},
		"truncated header":      {good[:len(good)-len(good)/3], "header"},
		"no name":               {spec(replace(tagName, nil)), "lacks a name"},
		"no source rpm":         {spec(replace(tagSourceRPM, nil)), "disagrees"},
		"name not a string":     {spec(replace(tagName, entryOf(fakeupstream.RPMInt32s(tagName, 1)))), "want strings"},
		"epoch not a number":    {spec(replace(tagEpoch, entryOf(fakeupstream.RPMString(tagEpoch, "1")))), "want integers"},
		"too many strings":      {spec(replace(tagName, &fakeupstream.RPMEntry{Tag: tagName, Type: typeStringArray, Count: 1 << 20, Data: []byte("x\x00")})), "overrun"},
		"too many integers":     {spec(replace(tagBuildTime, &fakeupstream.RPMEntry{Tag: tagBuildTime, Type: typeInt32, Count: 1 << 20, Data: make([]byte, 4)})), "overrun"},
		"requires mismatch":     {spec(replace(tagRequireFlags, entryOf(fakeupstream.RPMInt32s(tagRequireFlags, 0)))), "names with"},
		"directory index":       {spec(replace(tagDirIndexes, entryOf(fakeupstream.RPMInt32s(tagDirIndexes, 0, 0, 9, 0)))), "directory index 9"},
		"empty file name":       {spec(replace(tagBaseNames, entryOf(fakeupstream.RPMStrings(tagBaseNames, "a", "", "b", "c")))), "empty name"},
		"too many files":        {spec(replace(tagBaseNames, entryOf(fakeupstream.RPMStrings(tagBaseNames, make([]string, maxFiles+1)...)))), "more than 100000"},
		"oversize name":         {spec(replace(tagLicense, entryOf(fakeupstream.RPMString(tagLicense, strings.Repeat("x", maxNameBytes+1))))), "more than 4096 bytes"},
		"oversize text":         {spec(replace(tagDescription, entryOf(fakeupstream.RPMString(tagDescription, strings.Repeat("x", maxTextBytes+1))))), "more than 65536 bytes"},
		"too many values":       {spec(replace(tagProvideName, entryOf(fakeupstream.RPMStrings(tagProvideName, make([]string, maxPackageValues/16+1)...)))), "exceed"},
		"file list mismatch":    {spec(replace(tagDirIndexes, entryOf(fakeupstream.RPMInt32s(tagDirIndexes, 0)))), "file names with"},
		"changelog mismatch":    {spec(replace(tagChangelogText, nil)), "changelog times"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := readRPM(bytes.NewReader(tc.in))
			if !errors.Is(err, errRPM) || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %v, want errRPM mentioning %q", err, tc.want)
			}
		})
	}
}

func TestHeaderAccessors(t *testing.T) {
	h := &header{index: map[uint32]indexEntry{1: {typ: typeString, count: 1}, 2: {typ: typeInt64, count: 1}}, data: []byte("abcdefgh")}
	h.budget = maxPackageValues
	if _, err := h.strs(1, maxNameBytes); err == nil || !strings.Contains(err.Error(), "unterminated") {
		t.Errorf("unterminated string: %v", err)
	}
	if v, err := h.ints(2); err != nil || v[0] != 0x6162636465666768 {
		t.Errorf("int64 = %x, %v", v, err)
	}
	if s, err := h.str(3, maxNameBytes); s != "" || err != nil {
		t.Errorf("missing tag = %q, %v", s, err)
	}
}

// Tags pointing at the same data are each charged to the header's
// budget, so overlapping offsets cannot multiply what a parse copies.
func TestHeaderBudget(t *testing.T) {
	text := append(bytes.Repeat([]byte("a"), maxTextBytes), 0)
	h := &header{index: map[uint32]indexEntry{1: {typ: typeString, count: 1}, 2: {typ: typeInt32, count: 1 << 14}},
		data: append(text, make([]byte, 1<<16)...), budget: maxPackageValues}
	var err error
	reads := 0
	for ; reads < 1000 && err == nil; reads++ {
		_, err = h.str(1, maxTextBytes)
	}
	if err == nil || !strings.Contains(err.Error(), "exceed") || reads > maxPackageValues/maxTextBytes+1 {
		t.Errorf("after %d reads of one 64 KiB string: %v", reads, err)
	}
	h.budget = 8
	if _, err := h.ints(2); err == nil || !strings.Contains(err.Error(), "exceed") {
		t.Errorf("integers past the budget: %v", err)
	}
	// A short input claiming a large data store fails without the store
	// being allocated whole.
	short := append([]byte{0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0x10, 0, 0}, make([]byte, 16)...)
	if _, _, err := readHeader(bytes.NewReader(short), maxHeaderData); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("short data store: %v", err)
	}
}

// allFiles lists the files a test entry's package holds.
func allFiles(e hostedEntry) ([]rpmFile, error) { return e.pkg.files, nil }

// Generation fails past its size bound, or when a file list cannot be
// read; a cached package keeps only primary's files.
func TestGenerateLimits(t *testing.T) {
	entries := testEntries(t, helloSpec())
	old := maxMetadataBytes
	maxMetadataBytes = 100
	_, err := generate(entries, 1, nil, allFiles)
	maxMetadataBytes = old
	if err == nil || !strings.Contains(err.Error(), "larger than 100 bytes") {
		t.Errorf("oversize metadata: %v", err)
	}
	if _, err := generate(entries, 1, nil, func(hostedEntry) ([]rpmFile, error) { return nil, errors.New("blob gone") }); err == nil {
		t.Error("a file list read failure was ignored")
	}
	c := entries[0].pkg.cached()
	if c.files != nil || len(c.primaryFiles) != 2 || entries[0].pkg.files == nil {
		t.Errorf("cached package: files %v, primary %v", c.files, c.primaryFiles)
	}
}

// The data store is bounded before it is allocated, and the payload is
// never read.
func TestReadRPMReadsOnlyTheHeaders(t *testing.T) {
	b := fakeupstream.BuildRPM(t, helloSpec())
	p, err := readRPM(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	r := bytes.NewReader(append(b[:p.headerEnd:p.headerEnd], 0xff))
	if _, err := readRPM(r); err != nil || r.Len() != 1 {
		t.Errorf("readRPM read %d bytes past the header: %v", 1-r.Len(), err)
	}
}

func TestSenseAndEVR(t *testing.T) {
	for f, want := range map[int64]string{0: "", 2: "LT", 4: "GT", 8: "EQ", 10: "LE", 12: "GE", 6: ""} {
		if got := senseName(f); got != want {
			t.Errorf("senseName(%d) = %q, want %q", f, got, want)
		}
	}
	for in, want := range map[string][3]string{"1.0": {"0", "1.0", ""}, "2:1.0-3": {"2", "1.0", "3"}, "1.0-3.fc40": {"0", "1.0", "3.fc40"}} {
		if e, v, r := splitEVR(in); [3]string{e, v, r} != want {
			t.Errorf("splitEVR(%q) = %q %q %q", in, e, v, r)
		}
	}
}

func TestParseRPMFileName(t *testing.T) {
	for in, want := range map[string][4]string{
		"hello-2.10-3.el9.x86_64.rpm":           {"hello", "2.10", "3.el9", "x86_64"},
		"python3-foo-bar-1.0-1.fc40.noarch.rpm": {"python3-foo-bar", "1.0", "1.fc40", "noarch"},
		"hello-2.10-3.el9.src.rpm":              {"hello", "2.10", "3.el9", "src"},
		"hello-2.10-3.el9.nosrc.rpm":            {"hello", "2.10", "3.el9", "nosrc"},
	} {
		n, v, r, a, ok := parseRPMFileName(in)
		if !ok || [4]string{n, v, r, a} != want {
			t.Errorf("parseRPMFileName(%q) = %q %q %q %q %v", in, n, v, r, a, ok)
		}
	}
	for _, in := range []string{"hello.rpm", "hello-1.0.x86_64.rpm", "hello-1.0-1.x86_64.deb", "-1.0-1.x86_64.rpm", "hello-1.0-1.rpm", ".hello-1.0-1.x86_64.rpm", "hello-1.0-1.x86_64.rpm/", "h€llo-1-1.x.rpm", "hello--1.x86_64.rpm"} {
		if _, _, _, _, ok := parseRPMFileName(in); ok {
			t.Errorf("parseRPMFileName(%q) ok", in)
		}
	}
	if _, ok := packageOfPath("Packages/H/hello-1-1.x86_64.rpm"); ok {
		t.Error("an upper-case letter directory is a package path")
	}
	if name, ok := packageOfPath("Packages/h/hello-1-1.x86_64.rpm"); !ok || name != "hello" {
		t.Errorf("packageOfPath = %q, %v", name, ok)
	}
}

func testEntries(t *testing.T, specs ...fakeupstream.RPMSpec) []hostedEntry {
	t.Helper()
	var out []hostedEntry
	for i, s := range specs {
		b := fakeupstream.BuildRPM(t, s)
		p, err := readRPM(bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		file := s.Name + "-" + s.Version + "-" + s.Release + "." + s.Arch + ".rpm"
		out = append(out, hostedEntry{pkg: p, file: meta.HostedFile{
			Path: packagePath(s.Name, file), Digest: blob.Sum(b), Size: int64(len(b)), CreatedAt: time.Unix(int64(1000+i), 0),
		}})
	}
	return out
}

// The generated metadata is what the rpm proxy reads: repomd.xml parses
// and lists every file with its checksum and sizes, and primary lists
// the packages with the coordinates the proxy derives from it.
func TestGenerateReadByProxy(t *testing.T) {
	tools := helloSpec()
	tools.Name, tools.Epoch, tools.Summary = "a-tools", -1, "a & b <tools>\x01"
	entries := testEntries(t, helloSpec(), tools)
	g, err := generate(entries, 1234, nil, allFiles)
	if err != nil {
		t.Fatal(err)
	}
	rev := slices.Clone(entries)
	slices.Reverse(rev)
	if g2, _ := generate(rev, 1234, nil, allFiles); !bytes.Equal(g.repomd, g2.repomd) {
		t.Error("metadata depends on the entries' order")
	}
	m, err := parseRepomd(g.repomd)
	if err != nil {
		t.Fatal(err)
	}
	if m.newest != 1234 || len(m.data) != 3 {
		t.Fatalf("repomd = %+v", m)
	}
	for _, d := range m.data {
		gz := g.files[d.href]
		if gz == nil || blob.Sum(gz) != d.digest || int64(len(gz)) != d.size || !d.usable {
			t.Errorf("%s entry %+v does not match the file", d.typ, d)
		}
		zr, err := gzip.NewReader(bytes.NewReader(gz))
		if err != nil {
			t.Fatal(err)
		}
		open, _ := io.ReadAll(zr)
		if blob.Sum(open) != d.openDigest || int64(len(open)) != d.openSize {
			t.Errorf("%s open-checksum or open-size is wrong", d.typ)
		}
		switch d.typ {
		case "primary":
			var got []string
			if _, err := walkPrimary(bytes.NewReader(open), nil, nil, 0, func(_ int, e entry) {
				if !e.valid() {
					t.Errorf("primary entry %+v is not valid for the proxy", e)
				}
				got = append(got, e.coords().String()+" "+e.href)
			}); err != nil {
				t.Fatal(err)
			}
			want := []string{"rpm:a-tools@2.10-3.el9.x86_64 Packages/a/a-tools-2.10-3.el9.x86_64.rpm", "rpm:hello@2:2.10-3.el9.x86_64 Packages/h/hello-2.10-3.el9.x86_64.rpm"}
			if !slices.Equal(got, want) {
				t.Errorf("primary lists %q, want %q", got, want)
			}
			for _, sub := range []string{"<file>/usr/bin/hello</file>", "<file>/etc/hello.conf</file>", `<rpm:entry name="glibc"/>`,
				`<rpm:entry name="hello" flags="EQ" epoch="2" ver="2.10" rel="3.el9"/>`, "a &amp; b &lt;tools&gt;�", `<version epoch="0" ver="2.10"`} {
				if !strings.Contains(string(open), sub) {
					t.Errorf("primary lacks %s", sub)
				}
			}
			if strings.Contains(string(open), "README") {
				t.Error("primary lists a documentation file")
			}
		case "filelists":
			if !strings.Contains(string(open), `<file type="dir">/usr/share/doc/hello</file>`) || !strings.Contains(string(open), "README") {
				t.Errorf("filelists = %s", open)
			}
		case "other":
			if !strings.Contains(string(open), "- Initial package &amp; &lt;tests&gt;</changelog>") {
				t.Errorf("other = %s", open)
			}
		}
	}
}

func TestXMLEscape(t *testing.T) {
	var x xmlWriter
	x.attr("a\"b\n\t<&>\x00")
	x.raw("|")
	x.text("a\"b\n\t\x7f￿")
	if got, want := x.String(), "a&quot;b&#10;&#9;&lt;&amp;&gt;�|a\"b\n\t\x7f�"; got != want {
		t.Errorf("escaped %q, want %q", got, want)
	}
}

// FuzzReadRPM checks that the header parser either reads a package whose
// header range lies inside the input and whose file paths and
// dependencies are consistent, or fails with errRPM, without panicking
// or allocating past its bounds.
func FuzzReadRPM(f *testing.F) {
	f.Add(fakeupstream.BuildRPM(f, helloSpec()))
	f.Add(fakeupstream.BuildRPM(f, fakeupstream.RPMSpec{Name: "x", Version: "1", Release: "1", Arch: "noarch", Epoch: -1}))
	f.Add([]byte{0xed, 0xab, 0xee, 0xdb})
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := readRPM(bytes.NewReader(b))
		if err != nil {
			if !errors.Is(err, errRPM) {
				t.Fatalf("error %v does not wrap errRPM", err)
			}
			return
		}
		if p.name == "" || p.ver == "" || p.headerStart < leadBytes || p.headerEnd > int64(len(b)) || p.headerStart >= p.headerEnd {
			t.Fatalf("package %+v from %d bytes", p, len(b))
		}
		if len(p.changelogs) > maxChangelogs {
			t.Fatalf("%d changelogs", len(p.changelogs))
		}
		// Whatever was read generates metadata the proxy parses.
		g, err := generate([]hostedEntry{{pkg: p, file: meta.HostedFile{Path: "Packages/x/x-1-1.x.rpm", Digest: blob.Sum(b)}}}, 1, nil, allFiles)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parseRepomd(g.repomd); err != nil {
			t.Fatal(err)
		}
		for path, gz := range g.files {
			if !strings.HasSuffix(path, "-primary.xml.gz") {
				continue
			}
			zr, _ := gzip.NewReader(bytes.NewReader(gz))
			if _, err := walkPrimary(zr, nil, nil, 0, nil); err != nil {
				t.Fatalf("generated primary does not parse: %v", err)
			}
		}
	})
}
