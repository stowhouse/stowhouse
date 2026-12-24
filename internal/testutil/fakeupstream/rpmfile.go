package fakeupstream

import (
	"bytes"
	"compress/gzip"
	"crypto/md5" //nolint:gosec // rpm's signature header carries an MD5 of header and payload.
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// RPMSpec describes a binary rpm BuildRPM writes.
type RPMSpec struct {
	Name, Version, Release, Arch string
	// Epoch is the package's epoch; negative for none.
	Epoch int
	// Summary defaults to "test package".
	Summary string
	// Files are the paths the header lists (a path ending in "/" is a
	// directory); the payload holds none of them, so a package with files
	// does not install.
	Files []string
	// Requires are dependency names, each with no version; Provides gets
	// the package's own name and EVR.
	Requires []string
	// Changelog adds one changelog entry.
	Changelog bool
	// Header, when set, edits the main header's entries before they are
	// encoded.
	Header func([]RPMEntry) []RPMEntry
}

// Header entry types and tags BuildRPM writes (rpmtag.h).
const (
	rpmInt16, rpmInt32, rpmString, rpmBin, rpmStringArray, rpmI18N = 3, 4, 6, 7, 8, 9
)

// RPMEntry is one rpm header entry with its encoded data.
type RPMEntry struct {
	Tag, Type, Count uint32
	Data             []byte
}

// RPMString is a STRING entry.
func RPMString(tag uint32, s string) RPMEntry {
	return RPMEntry{tag, rpmString, 1, append([]byte(s), 0)}
}

func rpmI18NStr(tag uint32, s string) RPMEntry {
	return RPMEntry{tag, rpmI18N, 1, append([]byte(s), 0)}
}

// RPMStrings is a STRING_ARRAY entry.
func RPMStrings(tag uint32, ss ...string) RPMEntry {
	var b []byte
	for _, s := range ss {
		b = append(append(b, s...), 0)
	}
	return RPMEntry{tag, rpmStringArray, u32(len(ss)), b}
}

// RPMInt32s is an INT32 entry.
func RPMInt32s(tag uint32, vs ...uint32) RPMEntry {
	b := make([]byte, 4*len(vs))
	for i, v := range vs {
		binary.BigEndian.PutUint32(b[4*i:], v)
	}
	return RPMEntry{tag, rpmInt32, u32(len(vs)), b}
}

func rpmInt16s(tag uint32, vs ...uint16) RPMEntry {
	b := make([]byte, 2*len(vs))
	for i, v := range vs {
		binary.BigEndian.PutUint16(b[2*i:], v)
	}
	return RPMEntry{tag, rpmInt16, u32(len(vs)), b}
}

// u32 converts a test's small count.
func u32(n int) uint32 { return uint32(n) } //nolint:gosec // counts of a test package's few entries.

// rpmHeaderBytes encodes a header structure: an immutable region entry
// (regionTag) first, the entries sorted by tag, data aligned by type, and
// the region trailer at the end of the data store.
func rpmHeaderBytes(regionTag uint32, entries []RPMEntry) []byte {
	slices.SortFunc(entries, func(a, b RPMEntry) int { return int(a.Tag) - int(b.Tag) })
	var data []byte
	type placed struct {
		e   RPMEntry
		off int
	}
	var index []placed
	for _, e := range entries {
		align := map[uint32]int{rpmInt16: 2, rpmInt32: 4}[e.Type]
		for align > 0 && len(data)%align != 0 {
			data = append(data, 0)
		}
		index = append(index, placed{e, len(data)})
		data = append(data, e.Data...)
	}
	n := len(index) + 1
	trailer := make([]byte, 16)
	binary.BigEndian.PutUint32(trailer, regionTag)
	binary.BigEndian.PutUint32(trailer[4:], rpmBin)
	binary.BigEndian.PutUint32(trailer[8:], uint32(-int32(16*n))) //nolint:gosec // rpm stores the region's negative size.
	binary.BigEndian.PutUint32(trailer[12:], 16)
	index = append([]placed{{RPMEntry{regionTag, rpmBin, 16, nil}, len(data)}}, index...)
	data = append(data, trailer...)
	var out bytes.Buffer
	out.Write([]byte{0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0})
	_ = binary.Write(&out, binary.BigEndian, u32(n))
	_ = binary.Write(&out, binary.BigEndian, u32(len(data)))
	for _, p := range index {
		_ = binary.Write(&out, binary.BigEndian, [4]uint32{p.e.Tag, p.e.Type, u32(p.off), p.e.Count})
	}
	out.Write(data)
	return out.Bytes()
}

// BuildRPM returns a binary rpm of s: a lead, a signature header holding
// the header's SHA-256 and the MD5 and size of header and payload, a
// header with s's tags, and a gzip-compressed cpio payload holding no
// files.
func BuildRPM(t testing.TB, s RPMSpec) []byte {
	t.Helper()
	evr := s.Version + "-" + s.Release
	if s.Epoch >= 0 {
		evr = fmt.Sprint(s.Epoch) + ":" + evr
	}
	summary := s.Summary
	if summary == "" {
		summary = "test package"
	}
	h := []RPMEntry{
		RPMStrings(100, "C"),
		RPMString(1000, s.Name), RPMString(1001, s.Version), RPMString(1002, s.Release),
		rpmI18NStr(1004, summary), rpmI18NStr(1005, "A package built by a test."),
		RPMInt32s(1006, 1700000000), RPMString(1007, "build.example.invalid"), RPMInt32s(1009, 0),
		RPMString(1014, "MIT"), rpmI18NStr(1016, "Unspecified"), RPMString(1020, "https://example.invalid/"+s.Name),
		RPMString(1021, "linux"), RPMString(1022, s.Arch),
		RPMString(1044, s.Name+"-"+s.Version+"-"+s.Release+".src.rpm"),
		RPMStrings(1047, s.Name, s.Name+"("+s.Arch+")"), RPMInt32s(1112, 8, 8), RPMStrings(1113, evr, evr),
		RPMString(1124, "cpio"), RPMString(1125, "gzip"), RPMString(1126, "9"),
	}
	if s.Epoch >= 0 {
		h = append(h, RPMInt32s(1003, uint32(s.Epoch))) //nolint:gosec // a test's small epoch.
	}
	if len(s.Requires) > 0 {
		flags := make([]uint32, len(s.Requires))
		vers := make([]string, len(s.Requires))
		h = append(h, RPMStrings(1049, s.Requires...), RPMInt32s(1048, flags...), RPMStrings(1050, vers...))
	}
	if len(s.Files) > 0 {
		var dirs, bases []string
		var idx []uint32
		var modes []uint16
		for _, f := range s.Files {
			p := strings.TrimSuffix(f, "/")
			i := strings.LastIndexByte(p, '/')
			dir, base := p[:i+1], p[i+1:]
			j := slices.Index(dirs, dir)
			if j < 0 {
				j = len(dirs)
				dirs = append(dirs, dir)
			}
			bases, idx = append(bases, base), append(idx, uint32(j)) //nolint:gosec // a test's few directories.
			mode := uint16(0o100644)
			if strings.HasSuffix(f, "/") {
				mode = 0o040755
			}
			modes = append(modes, mode)
		}
		h = append(h, RPMStrings(1117, bases...), RPMStrings(1118, dirs...), RPMInt32s(1116, idx...), rpmInt16s(1030, modes...),
			RPMInt32s(1037, make([]uint32, len(bases))...))
	}
	if s.Changelog {
		h = append(h, RPMInt32s(1080, 1700000000), RPMStrings(1081, "Test <t@example.invalid> - "+evr), RPMStrings(1082, "- Initial package & <tests>"))
	}
	if s.Header != nil {
		h = s.Header(h)
	}
	header := rpmHeaderBytes(63, h)
	cpio := []byte("070701" + strings.Repeat("00000000", 4) + "00000001" + strings.Repeat("00000000", 6) + "0000000B" + "00000000" + "TRAILER!!!\x00\x00\x00\x00")
	var payload bytes.Buffer
	zw := gzip.NewWriter(&payload)
	_, _ = zw.Write(cpio)
	_ = zw.Close()
	hsum := sha256.Sum256(header)
	md := md5.New() //nolint:gosec // see the import.
	md.Write(header)
	md.Write(payload.Bytes())
	sig := rpmHeaderBytes(62, []RPMEntry{
		RPMInt32s(1000, uint32(len(header)+payload.Len())), //nolint:gosec // a test package's small size.
		{Tag: 1004, Type: rpmBin, Count: 16, Data: md.Sum(nil)},
		RPMInt32s(1007, uint32(len(cpio))), //nolint:gosec // a few bytes.
		RPMString(273, hex.EncodeToString(hsum[:])),
	})
	lead := make([]byte, 96)
	copy(lead, []byte{0xed, 0xab, 0xee, 0xdb, 3, 0})
	binary.BigEndian.PutUint16(lead[8:], 1)
	copy(lead[10:76], s.Name+"-"+evr)
	binary.BigEndian.PutUint16(lead[76:], 1)
	binary.BigEndian.PutUint16(lead[78:], 5)
	out := slices.Concat(lead, sig)
	for len(out)%8 != 0 {
		out = append(out, 0)
	}
	out = append(out, header...)
	return append(out, payload.Bytes()...)
}
