package apt

// The source packages of an apt group (ADR 0123): the members' Sources
// indexes merged into one Sources.gz per component, by the rules of its
// Packages.
//
//   - Members are read in order, hosted ones first. Of two entries for one
//     source package and version, or for one path with different bytes, the
//     first member's stays. A source package is listed whole or not at all:
//     one file that is another member's drops all of it, so that no entry
//     names a file the group would answer with other bytes. The same bytes
//     at one path (the upstream tarball two archives share) are no clash.
//   - A proxy's source package is left out when its name, or the name of a
//     binary package it says it builds, is a hosted member's or matches an
//     exclusive pattern. apt-get source finds a source package by either.
//     Hosted names are here also the source packages the hosted packages
//     say they were built from.
//   - Policy judges a download, as for binary packages: a refused version
//     stays listed, and the member answers its files with 403.
//
// Sources only add to what the group serves, so a proxy that lists an
// index and does not have it (a mirror without sources), or has one that
// cannot be read or is too large to merge, loses its source packages and
// not the whole index. A member that is down, or refuses, fails the
// request as it does for Packages: its packages must not come and go. A
// hosted member's failure is final: without its index the group does not
// know which names are internal.

import (
	"bufio"
	"bytes"
	"cmp"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/group"
)

// maxSourceStanzaBytes bounds one stanza of a member's Sources, which the
// merge holds in memory. Debian's largest are some tens of KiB.
const maxSourceStanzaBytes = 4 << 20

// mergedSources is the merged Sources index of one component.
type mergedSources struct {
	component string
	gz        []byte
	// sum and size are of the plain index, which the Release lists and
	// the group does not serve.
	sum  [sha256.Size]byte
	size int64
}

// sourcePackage is what the merge needs to know of a Sources stanza.
type sourcePackage struct {
	pkg, version string
	// binaries are the binary packages it says it builds.
	binaries []string
	// files are the files it lists, by their path below the archive root
	// as the stanza gives it.
	files map[string]sourceContent
}

// sourceContent identifies a file's bytes.
type sourceContent struct {
	digest blob.Digest
	size   int64
}

// sourceID identifies a source package of the merge.
type sourceID struct{ pkg, version string }

// sourceMerge is the state of one merge, for one snapshot.
type sourceMerge struct {
	// owned are the names no proxy's source package may have or build.
	owned map[string]bool
	// from is the member and component that keeps each source package.
	from  map[sourceID]mergedFrom
	files map[string]sourceContent
	pool  map[string]string
	out   map[string]*sourceWriter // by component
}

type mergedFrom struct{ member, component string }

// sourceWriter writes one component's merged index, compressed as it is
// written.
type sourceWriter struct {
	buf  bytes.Buffer
	zw   *gzip.Writer
	open hash.Hash
	size int64
	n    int
}

func (w *sourceWriter) write(b []byte) {
	w.size += int64(len(b))
	_, _ = w.open.Write(b)
	_, _ = w.zw.Write(b)
}

func (w *sourceWriter) add(stanza []byte) {
	if w.zw == nil {
		// A valid level and a bytes.Buffer: nothing here can fail.
		w.zw, _ = gzip.NewWriterLevel(&w.buf, gzip.BestCompression)
		w.open = sha256.New()
	}
	if w.n > 0 {
		w.write([]byte("\n"))
	}
	w.write(stanza)
	if stanza[len(stanza)-1] != '\n' {
		w.write([]byte("\n"))
	}
	w.n++
}

// mergeSources merges the members' Sources indexes and records the member
// of every file they list in pool. It adds the names of hosted source
// packages to owned. A component without a source package has no index.
func (h *GroupHandler) mergeSources(r *http.Request, members []*groupMember, stanzas map[indexPair][][]packageStanza, owned map[string]bool, pool map[string]string) ([]mergedSources, *group.Response) {
	m := &sourceMerge{owned: maps.Clone(owned), from: map[sourceID]mergedFrom{}, files: map[string]sourceContent{}, pool: pool, out: map[string]*sourceWriter{}}
	for mi, gm := range members {
		if !gm.hosted {
			continue
		}
		for _, perMember := range stanzas {
			for _, st := range perMember[mi] {
				if st.source != "" {
					m.owned[st.source] = true
				}
			}
		}
	}
	for _, gm := range members {
		for _, component := range slices.Sorted(maps.Keys(gm.sources)) {
			if fail := h.mergeMemberSources(r, m, gm, component, owned); fail != nil {
				return nil, fail
			}
		}
	}
	var out []mergedSources
	for _, component := range slices.Sorted(maps.Keys(m.out)) {
		if w := m.out[component]; w.n > 0 {
			_ = w.zw.Close()
			m := mergedSources{component: component, gz: w.buf.Bytes(), size: w.size}
			w.open.Sum(m.sum[:0])
			out = append(out, m)
		}
	}
	return out, nil
}

// mergeMemberSources merges one Sources index of gm. The document is
// buffered on its own, not with the group's other ones, so that a Debian
// archive's 12 MiB do not count against what its Packages may take.
func (h *GroupHandler) mergeMemberSources(r *http.Request, m *sourceMerge, gm *groupMember, component string, names map[string]bool) *group.Response {
	buf := h.g.Buffers()
	defer buf.Release()
	p, body, fail := h.readSources(r, buf, gm, gm.sources[component])
	if fail != nil || body == nil {
		return fail
	}
	d, err := h.selectSources(m, gm, component, p, body)
	if err != nil {
		if gm.hosted {
			return h.g.Failure(gm.Member, http.StatusBadGateway, "member "+gm.Name+" served a "+p+" this group cannot read: "+err.Error())
		}
		h.g.Log().WarnContext(r.Context(), "apt: a member's source packages left out of the group: its index cannot be read",
			"repo", h.repo, "member", gm.Name, "index", gm.suite.root+p, "err", err)
		return nil
	}
	if err := d.commit(m, gm, component, names, p, body); err != nil {
		return h.internal(r, err) // It was read a moment ago.
	}
	return nil
}

// readSources returns the first of variants the member serves. A proxy
// that serves none has no source packages: nil.
func (h *GroupHandler) readSources(r *http.Request, buf *group.Buffers, gm *groupMember, variants []string) (string, []byte, *group.Response) {
	for _, p := range variants {
		if gm.rel.files[p].size > group.MaxDocumentBytes {
			continue
		}
		resp := h.g.Fetch(r, buf, gm.Member, http.MethodGet, "/"+gm.suite.root+p, nil)
		switch resp.Result() {
		case group.ResultHit:
			return p, resp.Body, nil
		case group.ResultMiss:
		default:
			return "", nil, resp
		}
	}
	if gm.hosted {
		return "", nil, h.g.Failure(gm.Member, http.StatusBadGateway, "member "+gm.Name+" lists "+variants[0]+" in its Release but serves none this group can read")
	}
	h.g.Log().WarnContext(r.Context(), "apt: a member's source packages left out of the group: its Release lists an index it does not have, or one too large to merge",
		"repo", h.repo, "member", gm.Name, "index", gm.suite.root+variants[0])
	return "", nil, nil
}

// sourceSelection is what one index adds to a merge, applied only once
// the whole index was read.
type sourceSelection struct {
	keep  []bool // by stanza
	ids   map[sourceID]bool
	files map[string]sourceContent
	// clashing are paths the index lists with two contents, which its
	// member serves neither of.
	clashing map[string]bool
	names    []string // of a hosted member's source packages
	binaries []string // and of the binaries they build
}

// selectSources decides which stanzas of the index body stay.
func (h *GroupHandler) selectSources(m *sourceMerge, gm *groupMember, component, p string, body []byte) (*sourceSelection, error) {
	d := &sourceSelection{ids: map[sourceID]bool{}, files: map[string]sourceContent{}, clashing: map[string]bool{}}
	err := eachSource(p, body, func(block []byte) error {
		s, ok := parseSourceStanza(block, gm.file)
		if ok && gm.hosted {
			d.names, d.binaries = append(d.names, s.pkg), append(d.binaries, s.binaries...)
		}
		d.keep = append(d.keep, ok && h.keepSource(m, d, gm, component, s))
		return nil
	})
	return d, err
}

// keepSource reports whether the group lists s of gm, and if so records
// what it names in d.
func (h *GroupHandler) keepSource(m *sourceMerge, d *sourceSelection, gm *groupMember, component string, s sourcePackage) bool {
	if !gm.hosted {
		internal := func(name string) bool { return m.owned[name] || h.g.Exclusive(name) }
		if internal(s.pkg) || slices.ContainsFunc(s.binaries, internal) {
			return false
		}
	}
	id := sourceID{s.pkg, s.version}
	if from, ok := m.from[id]; ok && (from.member != gm.Name || from.component == component) || d.ids[id] {
		return false
	}
	for file, c := range s.files {
		if have, ok := d.files[file]; ok && have != c {
			d.clashing[file] = true
		}
	}
	for file, c := range s.files {
		if have, ok := m.files[file]; ok && have != c || d.clashing[file] {
			return false
		}
	}
	d.ids[id] = true
	for file, c := range s.files {
		if _, ok := m.files[file]; !ok {
			d.files[file] = c
		}
	}
	return true
}

// commit applies d to the merge and writes the stanzas it keeps.
func (d *sourceSelection) commit(m *sourceMerge, gm *groupMember, component string, names map[string]bool, p string, body []byte) error {
	for _, n := range d.names {
		names[n], m.owned[n] = true, true
	}
	for _, n := range d.binaries {
		m.owned[n] = true
	}
	if !slices.Contains(d.keep, true) {
		return nil
	}
	w := m.out[component]
	if w == nil {
		w = &sourceWriter{}
		m.out[component] = w
	}
	i := -1
	return eachSource(p, body, func(block []byte) error {
		if i++; !d.keep[i] {
			return nil
		}
		s, _ := parseSourceStanza(block, gm.file)
		for file := range s.files {
			if d.clashing[file] {
				return nil
			}
		}
		for file, c := range s.files {
			if _, ok := m.files[file]; !ok {
				m.files[file], m.pool[file] = c, gm.Name
			}
		}
		m.from[sourceID{s.pkg, s.version}] = mergedFrom{gm.Name, component}
		w.add(block)
		return nil
	})
}

// eachSource calls fn with every stanza of body, the Sources variant p.
// fn may not keep the bytes.
func eachSource(p string, body []byte, fn func([]byte) error) error {
	rd, err := openIndex(p, body)
	if err != nil {
		return err
	}
	defer rd.Close()
	return eachStanza(rd, fn)
}

// eachStanza calls fn with every stanza of the deb822 document r, as
// written; a line of white space alone separates two. Only one is held at a
// time. One over maxSourceStanzaBytes wraps errMalformed.
func eachStanza(r io.Reader, fn func([]byte) error) error {
	br := bufio.NewReaderSize(r, 64<<10)
	var block []byte
	line := 0 // where the line being read starts in block
	for {
		frag, err := br.ReadSlice('\n')
		if block = append(block, frag...); len(block) > maxSourceStanzaBytes {
			return fmt.Errorf("%w: a stanza larger than %d bytes", errMalformed, maxSourceStanzaBytes)
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		end := errors.Is(err, io.EOF)
		if err != nil && !end {
			return err
		}
		blank := len(bytes.TrimSpace(block[line:])) == 0
		if blank {
			block = block[:line]
		}
		if (blank || end) && len(block) > 0 {
			if err := fn(block); err != nil {
				return err
			}
			block = block[:0]
		}
		if line = len(block); end {
			return nil
		}
	}
}

// parseSourceStanza parses one stanza of a Sources index. file is
// groupMember.file. ok is false for one the group does not list, because
// a client could not use it or could read something else in it than the
// group did: without a name, a version or a .dsc, a field given twice, a
// line that is no field, a control character, a file without a SHA-256, or
// one at a path the group does not serve.
func parseSourceStanza(block []byte, file func(string) (string, bool)) (s sourcePackage, ok bool) {
	fields := map[string]string{}
	cur := ""
	var read []byte // the value of cur, when sourceField(cur)
	end := func() {
		if sourceField(cur) {
			fields[cur] = string(read)
		}
	}
	for line := range bytes.SplitSeq(bytes.TrimSuffix(block, []byte("\n")), []byte("\n")) {
		if len(line) == 0 || bytes.ContainsFunc(line, func(r rune) bool { return r < ' ' && r != '\t' || r == 0x7f }) {
			return s, false
		}
		if line[0] == ' ' || line[0] == '\t' {
			if cur == "" {
				return s, false
			}
			if sourceField(cur) {
				read = append(append(read, '\n'), bytes.TrimSpace(line)...)
			}
			continue
		}
		end()
		name, value, found := bytes.Cut(line, []byte(":"))
		cur = strings.ToLower(string(name))
		if _, dup := fields[cur]; !found || cur == "" || strings.ContainsAny(cur, " \t#") || dup {
			return s, false
		}
		fields[cur] = ""
		if sourceField(cur) {
			read = append(read[:0], bytes.TrimSpace(value)...)
		}
	}
	end()
	s.pkg, s.version = fields["package"], fields["version"]
	if !validOwner(s.pkg, s.version) {
		return s, false
	}
	s.binaries = strings.FieldsFunc(fields["binary"], func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' })
	dir := strings.TrimRight(fields["directory"], "/")
	if dir == "." {
		dir = ""
	}
	s.files = map[string]sourceContent{}
	names, dsc := map[string]bool{}, false
	for line := range strings.SplitSeq(fields["checksums-sha256"], "\n") {
		if line == "" {
			continue
		}
		name, sum, size, valid := hashLine(line)
		digest, err := hex.DecodeString(sum)
		if _, deb := debName(name); !valid || err != nil || len(digest) != len(blob.Digest{}) || names[name] || deb {
			return s, false
		}
		at, valid := file(cmp.Or(dir, ".") + "/" + name)
		if !valid {
			return s, false
		}
		c := sourceContent{size: size}
		copy(c.digest[:], digest)
		s.files[at], names[name] = c, true
		dsc = dsc || strings.HasSuffix(name, ".dsc")
	}
	// apt takes the files of every hash field together.
	for k, v := range fields {
		if k != "files" && !strings.HasPrefix(k, "checksums-") {
			continue
		}
		for line := range strings.SplitSeq(v, "\n") {
			if line == "" {
				continue
			}
			if name, _, _, valid := hashLine(line); !valid || !names[name] {
				return s, false
			}
		}
	}
	return s, dsc
}

// sourceField reports whether parseSourceStanza reads the value of the
// field name.
func sourceField(name string) bool {
	switch name {
	case "package", "version", "binary", "directory", "files":
		return true
	}
	return strings.HasPrefix(name, "checksums-")
}

// hashLine splits "<hash> <size> <file name>".
func hashLine(line string) (name, sum string, size int64, ok bool) {
	col := strings.Fields(line)
	if len(col) != 3 || !config.ValidAptSegment(col[2]) {
		return "", "", 0, false
	}
	size, err := strconv.ParseInt(col[1], 10, 64)
	return col[2], col[0], size, err == nil && size >= 0
}
