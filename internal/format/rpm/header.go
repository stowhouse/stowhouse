package rpm

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

// errRPM is wrapped by every error readRPM returns for input that is not
// an rpm package stowhouse can host.
var errRPM = errors.New("rpm: not a usable rpm")

// Bounds of RPM header parsing (ADR 0050). rpm itself refuses a header
// with more than 65535 entries or 256 MiB of data; the data store is read
// whole and what is parsed from it is kept, so these are tighter.
const (
	leadBytes = 96
	// maxHeaderEntries bounds a header's index.
	maxHeaderEntries = 65535
	// maxSignatureData bounds the signature header's data store: digests
	// and signatures, plus per-file IMA or fs-verity signatures.
	maxSignatureData = 16 << 20
	// maxHeaderData bounds the main header's data store, which holds the
	// file list and changelog.
	maxHeaderData = 64 << 20
	// maxChangelogs is the number of newest changelog entries other.xml
	// lists, as createrepo_c's default --changelog-limit.
	maxChangelogs = 10
	// maxPackageValues bounds what one package's parse materializes from
	// its headers: the bytes of every string read plus 16 per string and
	// 8 per integer. Tags may point at the same data, so this, not the
	// data store's size, bounds what the metadata copies of it.
	maxPackageValues = 16 << 20
	// maxNameBytes bounds one name-like string: name, version, license,
	// URL, a dependency, one path component.
	maxNameBytes = 4096
	// maxTextBytes bounds one text: the summary, description, one
	// changelog entry.
	maxTextBytes = 64 << 10
	// maxFiles bounds a package's file list.
	maxFiles = 100000
)

// Header entry types.
const (
	typeInt16       = 3
	typeInt32       = 4
	typeInt64       = 5
	typeString      = 6
	typeStringArray = 8
	typeI18NString  = 9
	typeMax         = 9
)

// Tags read from the main header (rpmtag.h), and from the signature
// header (sigPayloadSize, sigLongArchiveSize).
const (
	tagName            = 1000
	tagVersion         = 1001
	tagRelease         = 1002
	tagEpoch           = 1003
	tagSummary         = 1004
	tagDescription     = 1005
	tagBuildTime       = 1006
	tagBuildHost       = 1007
	tagSize            = 1009
	tagVendor          = 1011
	tagLicense         = 1014
	tagPackager        = 1015
	tagGroup           = 1016
	tagURL             = 1020
	tagArch            = 1022
	tagFileModes       = 1030
	tagFileFlags       = 1037
	tagSourceRPM       = 1044
	tagNoSource        = 1051
	tagNoPatch         = 1052
	tagProvideName     = 1047
	tagRequireFlags    = 1048
	tagRequireName     = 1049
	tagRequireVersion  = 1050
	tagConflictFlags   = 1053
	tagConflictName    = 1054
	tagConflictVersion = 1055
	tagChangelogTime   = 1080
	tagChangelogName   = 1081
	tagChangelogText   = 1082
	tagObsoleteName    = 1090
	tagProvideFlags    = 1112
	tagProvideVersion  = 1113
	tagObsoleteFlags   = 1114
	tagObsoleteVersion = 1115
	tagDirIndexes      = 1116
	tagBaseNames       = 1117
	tagDirNames        = 1118
	tagLongSize        = 5009

	sigPayloadSize     = 1007
	sigLongArchiveSize = 271
)

// Dependency flags (rpmds.h) and file flags.
const (
	senseLess       = 1 << 1
	senseGreater    = 1 << 2
	senseEqual      = 1 << 3
	sensePrereq     = 1 << 6
	senseScriptPre  = 1 << 9
	senseScriptPost = 1 << 10
	fileGhost       = 1 << 6
	modeTypeMask    = 0o170000
	modeDir         = 0o040000
)

var (
	leadMagic   = []byte{0xed, 0xab, 0xee, 0xdb}
	headerMagic = []byte{0x8e, 0xad, 0xe8, 0x01}
)

// header is one parsed header structure: its index by tag and its data
// store.
type header struct {
	index map[uint32]indexEntry
	data  []byte
	// budget is what is left of maxPackageValues for this header.
	budget int
}

type indexEntry struct{ typ, off, count uint32 }

// dep is one provides, requires, conflicts or obsoletes entry.
type dep struct {
	name, flags, epoch, ver, rel string
	pre                          bool
}

// rpmFile is one entry of a package's file list.
type rpmFile struct {
	path       string
	dir, ghost bool
}

// changelog is one changelog entry.
type changelog struct {
	author, text string
	date         int64
}

// rpmPackage is what the repository metadata lists of a binary rpm.
type rpmPackage struct {
	name, epoch, ver, rel, arch                string
	summary, description, license, url         string
	vendor, group, buildHost, packager, srcRPM string
	// source is set for a source package (lead type 1), whose arch is
	// "src", or "nosrc" when it carries no sources or patches.
	source                                   bool
	buildTime, installedSize, archiveSize    int64
	headerStart, headerEnd                   int64
	provides, requires, conflicts, obsoletes []dep
	// files is the whole file list, set by readRPM; primaryFiles are the
	// ones primary lists (primaryFile), all that a cached package keeps.
	files, primaryFiles []rpmFile
	changelogs          []changelog
}

// cached returns p without its full file list, as a metadata snapshot
// keeps it: filelists are reread from the blob at each build.
func (p *rpmPackage) cached() *rpmPackage {
	c := *p
	c.files = nil
	return &c
}

// readRPM reads the lead, the signature header and the main header of a
// binary or source rpm from r, and never more: the payload is not read.
// Every length is checked against the bounds above before anything is
// allocated. Input that is not an rpm, or whose header is inconsistent,
// wraps errRPM.
func readRPM(r io.Reader) (*rpmPackage, error) {
	lead := make([]byte, leadBytes)
	if _, err := io.ReadFull(r, lead); err != nil {
		return nil, malformedRPM("lead: %v", err)
	}
	switch {
	case !bytes.Equal(lead[:4], leadMagic):
		return nil, malformedRPM("no rpm lead")
	case lead[4] != 3 && lead[4] != 4:
		return nil, malformedRPM("rpm format version %d", lead[4])
	case binary.BigEndian.Uint16(lead[6:]) > 1:
		return nil, malformedRPM("rpm type %d, want binary (0) or source (1)", binary.BigEndian.Uint16(lead[6:]))
	case binary.BigEndian.Uint16(lead[78:]) != 5:
		return nil, malformedRPM("signature type %d, want a header signature (5)", binary.BigEndian.Uint16(lead[78:]))
	}
	sig, n, err := readHeader(r, maxSignatureData)
	if err != nil {
		return nil, malformedRPM("signature header: %v", err)
	}
	pad := (8 - n%8) % 8
	if _, err := io.CopyN(io.Discard, r, pad); err != nil {
		return nil, malformedRPM("signature header padding: %v", err)
	}
	start := leadBytes + n + pad
	h, m, err := readHeader(r, maxHeaderData)
	if err != nil {
		return nil, malformedRPM("header: %v", err)
	}
	p := &rpmPackage{headerStart: start, headerEnd: start + m}
	p.source = binary.BigEndian.Uint16(lead[6:]) == 1
	if err := p.fill(sig, h); err != nil {
		return nil, malformedRPM("%v", err)
	}
	return p, nil
}

func malformedRPM(format string, a ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{errRPM}, a...)...)
}

// readHeader reads one header structure from r: its 16-byte intro, index
// and a data store of at most maxData bytes. It returns the header and
// the number of bytes read.
func readHeader(r io.Reader, maxData uint32) (*header, int64, error) {
	var intro [16]byte
	if _, err := io.ReadFull(r, intro[:]); err != nil {
		return nil, 0, err
	}
	if !bytes.Equal(intro[:4], headerMagic) {
		return nil, 0, errors.New("bad header magic")
	}
	nindex, hsize := binary.BigEndian.Uint32(intro[8:]), binary.BigEndian.Uint32(intro[12:])
	switch {
	case nindex == 0 || nindex > maxHeaderEntries:
		return nil, 0, fmt.Errorf("%d index entries, want 1 to %d", nindex, maxHeaderEntries)
	case hsize > maxData:
		return nil, 0, fmt.Errorf("%d bytes of data, more than %d", hsize, maxData)
	}
	idx := make([]byte, 16*int(nindex))
	if _, err := io.ReadFull(r, idx); err != nil {
		return nil, 0, err
	}
	// Read, rather than allocated up front, so that a short input claiming
	// a large data store costs only what it sends.
	data, err := io.ReadAll(io.LimitReader(r, int64(hsize)))
	if err != nil {
		return nil, 0, err
	}
	if len(data) != int(hsize) {
		return nil, 0, io.ErrUnexpectedEOF
	}
	h := &header{index: make(map[uint32]indexEntry, nindex), data: data, budget: maxPackageValues}
	for i := 0; i < len(idx); i += 16 {
		e := indexEntry{typ: binary.BigEndian.Uint32(idx[i+4:]), off: binary.BigEndian.Uint32(idx[i+8:]), count: binary.BigEndian.Uint32(idx[i+12:])}
		if e.typ > typeMax || e.count == 0 || e.off > hsize {
			return nil, 0, fmt.Errorf("index entry %d is out of range", i/16)
		}
		h.index[binary.BigEndian.Uint32(idx[i:])] = e
	}
	return h, 16 + int64(len(idx)) + int64(hsize), nil
}

// strs returns tag's strings: one for a STRING, the first (the C
// locale's) for an I18NSTRING, every one for a STRING_ARRAY. A missing
// tag is nil. A string longer than maxLen, or strings past the header's
// budget, are refused.
func (h *header) strs(tag uint32, maxLen int) ([]string, error) {
	e, ok := h.index[tag]
	if !ok {
		return nil, nil
	}
	n := e.count
	switch e.typ {
	case typeString, typeI18NString:
		n = 1
	case typeStringArray:
	default:
		return nil, fmt.Errorf("tag %d has type %d, want strings", tag, e.typ)
	}
	if int(n) > len(h.data)-int(e.off) {
		return nil, fmt.Errorf("tag %d: %d strings overrun the data store", tag, n)
	}
	out := make([]string, 0, min(n, 64))
	b := h.data[e.off:]
	for range n {
		i := bytes.IndexByte(b, 0)
		switch {
		case i < 0:
			return nil, fmt.Errorf("tag %d: unterminated string", tag)
		case i > maxLen:
			return nil, fmt.Errorf("tag %d: a string of more than %d bytes", tag, maxLen)
		}
		if h.budget -= i + 16; h.budget < 0 {
			return nil, fmt.Errorf("tag %d: the header's values exceed %d bytes", tag, maxPackageValues)
		}
		out = append(out, strings.ToValidUTF8(string(b[:i]), string(utf8.RuneError)))
		b = b[i+1:]
	}
	return out, nil
}

// str returns tag's first string, "" when missing.
func (h *header) str(tag uint32, maxLen int) (string, error) {
	s, err := h.strs(tag, maxLen)
	if err != nil || len(s) == 0 {
		return "", err
	}
	return s[0], nil
}

// ints returns tag's integers (INT16, INT32 or INT64, unsigned), nil
// when missing.
func (h *header) ints(tag uint32) ([]int64, error) {
	e, ok := h.index[tag]
	if !ok {
		return nil, nil
	}
	var size uint32
	switch e.typ {
	case typeInt16:
		size = 2
	case typeInt32:
		size = 4
	case typeInt64:
		size = 8
	default:
		return nil, fmt.Errorf("tag %d has type %d, want integers", tag, e.typ)
	}
	if int(e.count) > (len(h.data)-int(e.off))/int(size) {
		return nil, fmt.Errorf("tag %d: %d integers overrun the data store", tag, e.count)
	}
	if h.budget -= 8 * int(e.count); h.budget < 0 {
		return nil, fmt.Errorf("tag %d: the header's values exceed %d bytes", tag, maxPackageValues)
	}
	out := make([]int64, e.count)
	b := h.data[e.off:]
	for i := range out {
		switch size {
		case 2:
			out[i] = int64(binary.BigEndian.Uint16(b[2*i:]))
		case 4:
			out[i] = int64(binary.BigEndian.Uint32(b[4*i:]))
		default:
			out[i] = int64(binary.BigEndian.Uint64(b[8*i:]) & (1<<63 - 1))
		}
	}
	return out, nil
}

// num returns tag's first integer, def when missing.
func (h *header) num(tag uint32, def int64) (int64, error) {
	v, err := h.ints(tag)
	if err != nil || len(v) == 0 {
		return def, err
	}
	return v[0], nil
}

// fill reads p's fields from the signature header sig and the main
// header h.
func (p *rpmPackage) fill(sig, h *header) error {
	var err error
	for _, f := range []struct {
		tag    uint32
		dst    *string
		maxLen int
	}{
		{tagName, &p.name, maxNameBytes}, {tagVersion, &p.ver, maxNameBytes}, {tagRelease, &p.rel, maxNameBytes},
		{tagArch, &p.arch, maxNameBytes}, {tagSummary, &p.summary, maxTextBytes}, {tagDescription, &p.description, maxTextBytes},
		{tagLicense, &p.license, maxNameBytes}, {tagURL, &p.url, maxNameBytes}, {tagVendor, &p.vendor, maxNameBytes},
		{tagGroup, &p.group, maxNameBytes}, {tagBuildHost, &p.buildHost, maxNameBytes}, {tagPackager, &p.packager, maxNameBytes},
		{tagSourceRPM, &p.srcRPM, maxNameBytes},
	} {
		if *f.dst, err = h.str(f.tag, f.maxLen); err != nil {
			return err
		}
	}
	if err != nil {
		return err
	}
	if p.source {
		// A source package's own ARCH tag is its build architecture; what
		// createrepo lists, and its file name spells, is src or nosrc.
		p.arch = "src"
		for _, t := range []uint32{tagNoSource, tagNoPatch} {
			if _, ok := h.index[t]; ok {
				p.arch = "nosrc"
			}
		}
	}
	if p.name == "" || p.ver == "" || p.rel == "" || p.arch == "" {
		return errors.New("the header lacks a name, version, release or architecture")
	}
	if p.source != (p.srcRPM == "") {
		return errors.New("the lead's type (source or binary) disagrees with the header's SOURCERPM tag, which only a binary package has")
	}
	if _, ok := h.index[tagEpoch]; ok {
		e, err := h.num(tagEpoch, 0)
		if err != nil {
			return err
		}
		p.epoch = strconv.FormatInt(e, 10)
	}
	if p.buildTime, err = h.num(tagBuildTime, 0); err != nil {
		return err
	}
	if p.installedSize, err = h.num(tagLongSize, -1); err != nil {
		return err
	}
	if p.installedSize < 0 {
		if p.installedSize, err = h.num(tagSize, 0); err != nil {
			return err
		}
	}
	if p.archiveSize, err = sig.num(sigLongArchiveSize, -1); err != nil {
		return err
	}
	if p.archiveSize < 0 {
		if p.archiveSize, err = sig.num(sigPayloadSize, 0); err != nil {
			return err
		}
	}
	for _, d := range []struct {
		dst              *[]dep
		name, flags, ver uint32
		requires         bool
	}{
		{&p.provides, tagProvideName, tagProvideFlags, tagProvideVersion, false},
		{&p.requires, tagRequireName, tagRequireFlags, tagRequireVersion, true},
		{&p.conflicts, tagConflictName, tagConflictFlags, tagConflictVersion, false},
		{&p.obsoletes, tagObsoleteName, tagObsoleteFlags, tagObsoleteVersion, false},
	} {
		if *d.dst, err = h.deps(d.name, d.flags, d.ver, d.requires); err != nil {
			return err
		}
	}
	if p.files, err = h.files(); err != nil {
		return err
	}
	for _, f := range p.files {
		if primaryFile(f.path) {
			p.primaryFiles = append(p.primaryFiles, f)
		}
	}
	p.changelogs, err = h.changelogs()
	return err
}

// deps reads one dependency list: names, with flags and versions of the
// same length when present. A requires list leaves out rpmlib()
// dependencies and duplicates, as createrepo does.
func (h *header) deps(nameTag, flagTag, verTag uint32, requires bool) ([]dep, error) {
	names, err := h.strs(nameTag, maxNameBytes)
	if err != nil || len(names) == 0 {
		return nil, err
	}
	flags, err := h.ints(flagTag)
	if err != nil {
		return nil, err
	}
	vers, err := h.strs(verTag, maxNameBytes)
	if err != nil {
		return nil, err
	}
	if flags != nil && len(flags) != len(names) || vers != nil && len(vers) != len(names) {
		return nil, fmt.Errorf("tag %d: %d names with %d flags and %d versions", nameTag, len(names), len(flags), len(vers))
	}
	out := make([]dep, 0, len(names))
	seen := map[dep]bool{}
	for i, n := range names {
		if requires && strings.HasPrefix(n, "rpmlib(") {
			continue
		}
		d := dep{name: n}
		var f int64
		if flags != nil {
			f = flags[i]
		}
		if vers != nil && vers[i] != "" {
			d.flags = senseName(f)
			d.epoch, d.ver, d.rel = splitEVR(vers[i])
		}
		d.pre = requires && f&(sensePrereq|senseScriptPre|senseScriptPost) != 0
		if seen[d] {
			continue
		}
		seen[d] = true
		out = append(out, d)
	}
	return out, nil
}

// senseName is a dependency's comparison as repository metadata spells
// it, "" for none.
func senseName(f int64) string {
	switch f & (senseLess | senseGreater | senseEqual) {
	case senseLess:
		return "LT"
	case senseGreater:
		return "GT"
	case senseEqual:
		return "EQ"
	case senseLess | senseEqual:
		return "LE"
	case senseGreater | senseEqual:
		return "GE"
	}
	return ""
}

// splitEVR splits a dependency version "[epoch:]version[-release]"; the
// epoch is "0" when absent, as createrepo writes it.
func splitEVR(s string) (epoch, ver, rel string) {
	epoch = "0"
	if i := strings.IndexByte(s, ':'); i >= 0 {
		epoch, s = s[:i], s[i+1:]
	}
	ver, rel, _ = strings.Cut(s, "-")
	return epoch, ver, rel
}

// files reads the file list: base names, directory indexes and directory
// names, with modes and flags of the same length when present.
func (h *header) files() ([]rpmFile, error) {
	if e, ok := h.index[tagBaseNames]; ok && e.count > maxFiles {
		return nil, fmt.Errorf("%d files, more than %d", e.count, maxFiles)
	}
	base, err := h.strs(tagBaseNames, maxNameBytes)
	if err != nil || len(base) == 0 {
		return nil, err
	}
	dirs, err := h.strs(tagDirNames, maxNameBytes)
	if err != nil {
		return nil, err
	}
	idx, err := h.ints(tagDirIndexes)
	if err != nil {
		return nil, err
	}
	modes, err := h.ints(tagFileModes)
	if err != nil {
		return nil, err
	}
	flags, err := h.ints(tagFileFlags)
	if err != nil {
		return nil, err
	}
	if len(idx) != len(base) || modes != nil && len(modes) != len(base) || flags != nil && len(flags) != len(base) {
		return nil, fmt.Errorf("%d file names with %d directory indexes, %d modes and %d flags", len(base), len(idx), len(modes), len(flags))
	}
	out := make([]rpmFile, len(base))
	for i, b := range base {
		switch {
		case idx[i] >= int64(len(dirs)):
			return nil, fmt.Errorf("file %d: directory index %d of %d", i, idx[i], len(dirs))
		case b == "":
			return nil, fmt.Errorf("file %d has an empty name", i)
		}
		out[i] = rpmFile{path: dirs[idx[i]] + b}
		if modes != nil {
			out[i].dir = modes[i]&modeTypeMask == modeDir
		}
		if flags != nil {
			out[i].ghost = flags[i]&fileGhost != 0
		}
	}
	return out, nil
}

// changelogs reads the newest maxChangelogs changelog entries.
func (h *header) changelogs() ([]changelog, error) {
	times, err := h.ints(tagChangelogTime)
	if err != nil || len(times) == 0 {
		return nil, err
	}
	names, err := h.strs(tagChangelogName, maxNameBytes)
	if err != nil {
		return nil, err
	}
	texts, err := h.strs(tagChangelogText, maxTextBytes)
	if err != nil {
		return nil, err
	}
	if len(names) != len(times) || len(texts) != len(times) {
		return nil, fmt.Errorf("%d changelog times with %d names and %d texts", len(times), len(names), len(texts))
	}
	n := min(len(times), maxChangelogs)
	out := make([]changelog, n)
	for i := range n {
		out[i] = changelog{author: names[i], text: texts[i], date: times[i]}
	}
	return out, nil
}
