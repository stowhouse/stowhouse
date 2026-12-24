package rpm

// The advisories and package groups of an rpm group (ADR 0123): the
// members' updateinfo and comps merged, so that each says something about
// packages the group serves, and about no others.
//
//   - An advisory's packages stay when the group lists that very package
//     (name, epoch, version, release and architecture), and a proxy's
//     advisory names no package of a hosted member's or an exclusive name.
//     An advisory without a package left is dropped.
//   - A package group's packages stay when the group lists a package of
//     that name. A group without one is dropped, and with it its mention in
//     categories and environments, which are dropped when they are empty.
//   - An advisory or group id of a hosted member is that member's: what a
//     proxy says under it is left out. Between proxies, or between hosted
//     members, the first one's text stays and the later ones' packages are
//     added: a distribution's repositories (BaseOS and AppStream) share
//     ids, each naming its own packages.
//
// Elements are written again from what was parsed, never copied, so that a
// member's document cannot break out of its place in the signed one.
//
// Both documents only describe packages, so one that a member does not
// have, or that cannot be read, is left out and logged. A member that is
// down, or refuses, fails the request, as for the other metadata.

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/stowhouse/stowhouse/internal/decompress"
	"github.com/stowhouse/stowhouse/internal/group"
	"github.com/stowhouse/stowhouse/internal/hosted"
)

const (
	// maxElementBytes bounds one advisory or package group, which the
	// merge holds in memory. The largest advisories (a texlive rebuild)
	// are 2 MiB.
	maxElementBytes = 8 << 20
	// maxGroupUpdateinfoBytes bounds one member's decompressed updateinfo,
	// which is streamed.
	maxGroupUpdateinfoBytes = 1 << 30
	// maxGroupCompsBytes bounds one member's decompressed comps, and the
	// merged one, which is held in memory. Fedora's is 2 MiB.
	maxGroupCompsBytes = 64 << 20
)

// compsTypes are the repomd.xml types of comps the group reads, the
// cheapest to read first.
var compsTypes = []string{"group_gz", "group_zst", "group_xz", "group_bz2", "group"}

// mergedDoc is a metadata file the group adds to its repomd.xml.
type mergedDoc struct {
	typ, href string
	body      []byte
	sum       [sha256.Size]byte
	open      []byte // nil for a file that is not compressed
	openSize  int64
}

// mergeExtras merges the members' updateinfo and comps. served maps every
// package the group lists to its path, and owned reports a name that is
// only a hosted member's. A document no member contributes to is absent.
func (h *GroupHandler) mergeExtras(r *http.Request, members []*groupMember, served map[nevra]string, owned func(string) bool) ([]mergedDoc, *group.Response) {
	var out []mergedDoc
	updates, fail := h.mergeUpdateinfo(r, members, served, owned)
	if fail != nil {
		return nil, fail
	}
	if updates != nil {
		out = append(out, gzipped("updateinfo", "updateinfo", updates.gz.Bytes(), updates.open.Sum(nil), updates.openSize))
	}
	comps, fail := h.mergeComps(r, members, served)
	if fail != nil {
		return nil, fail
	}
	if comps != nil {
		sum := sha256.Sum256(comps)
		out = append(out,
			mergedDoc{typ: "group", href: "repodata/" + hex.EncodeToString(sum[:]) + "-comps.xml", body: comps, sum: sum},
			gzipped("group_gz", "comps", hosted.Gzip(comps), sum[:], int64(len(comps))))
	}
	return out, nil
}

func gzipped(typ, base string, gz, open []byte, openSize int64) mergedDoc {
	sum := sha256.Sum256(gz)
	return mergedDoc{typ: typ, href: "repodata/" + hex.EncodeToString(sum[:]) + "-" + base + ".xml.gz", body: gz, sum: sum, open: open, openSize: openSize}
}

// extraDocOf reads the first of m's documents of types that it serves:
// false when it has none the group can use.
func (h *GroupHandler) extraDocOf(r *http.Request, buf *group.Buffers, m *groupMember, types ...string) (memberDoc, bool, *group.Response) {
	why := ""
	for _, typ := range types {
		ref, ok := m.md.byType(typ)
		switch {
		case !ok:
			continue
		case !ref.usable:
			why = "it is listed at a location this group cannot read"
			continue
		case ref.size > group.MaxDocumentBytes:
			why = "it is too large to merge"
			continue
		}
		d := h.g.Fetch(r, buf, m.Member, http.MethodGet, "/"+m.prefix+ref.href, nil)
		switch d.Result() {
		case group.ResultHit:
			return memberDoc{href: ref.href, body: d.Body}, true, nil
		case group.ResultMiss:
			why = "it is listed but not served"
		default:
			return memberDoc{}, false, d
		}
	}
	if why != "" {
		h.leftOut(r, m, types[0], errors.New(why))
	}
	return memberDoc{}, false, nil
}

func (h *GroupHandler) leftOut(r *http.Request, m *groupMember, typ string, err error) {
	h.g.Log().WarnContext(r.Context(), "rpm: a member's metadata document left out of the group",
		"repo", h.repo, "member", m.Name, "path", m.prefix, "type", typ, "err", err)
}

// element is one parsed XML element: its attributes and, in order, its
// text and child elements.
type element struct {
	name  string
	attrs []xml.Attr
	nodes []node
}

// node is a child element, or text when el is nil.
type node struct {
	el   *element
	text string
}

func (e *element) attr(name string) string {
	for _, a := range e.attrs {
		if a.Name.Local == name && a.Name.Space == "" {
			return a.Value
		}
	}
	return ""
}

// text is the element's own text, trimmed.
func (e *element) text() string {
	var b strings.Builder
	for _, n := range e.nodes {
		if n.el == nil {
			b.WriteString(n.text)
		}
	}
	return strings.TrimSpace(b.String())
}

// children are the child elements named name.
func (e *element) children(name string) []*element {
	var out []*element
	for _, n := range e.nodes {
		if n.el != nil && n.el.name == name {
			out = append(out, n.el)
		}
	}
	return out
}

// id is the text of the one <id> child; "" when there is none, more than
// one, or it is longer than any id is.
func (e *element) id() string {
	ids := e.children("id")
	if len(ids) != 1 || len(ids[0].text()) > maxFieldBytes {
		return ""
	}
	return ids[0].text()
}

// startTag writes the start tag of e, without its end.
func (x *xmlWriter) startTag(e *element) {
	x.raw("<" + e.name)
	for _, a := range e.attrs {
		x.raw(" ")
		if a.Name.Space != "" {
			x.raw("xml:")
		}
		x.raw(a.Name.Local + `="`)
		x.attr(a.Value)
		x.raw(`"`)
	}
}

// textElement writes e with its own text, without its child elements.
func (x *xmlWriter) textElement(e *element) {
	x.startTag(e)
	x.raw(">")
	x.text(e.text())
	x.raw("</" + e.name + ">")
}

// quotaReader fails, rather than ends, past left bytes in all or past
// element bytes since element was last set: the XML decoder holds a whole
// token, however long.
type quotaReader struct {
	r             io.Reader
	left, element int64
}

func (q *quotaReader) Read(p []byte) (int, error) {
	n := min(q.left, q.element)
	if n <= 0 {
		return 0, fmt.Errorf("%w: larger than this group merges", errMalformed)
	}
	m, err := q.r.Read(p[:min(int64(len(p)), n)])
	q.left -= int64(m)
	q.element -= int64(m)
	return m, err
}

// eachElement reads d, an XML document of at most limit decompressed bytes
// whose root element is root, and calls fn with every element below the
// root. Comments, processing instructions, declarations and what is in
// another namespace than the root are left out. An error wraps
// errMalformed or errUnsupported, or is fn's.
func (d memberDoc) eachElement(root string, limit int64, fn func(*element) error) error {
	if strings.HasSuffix(d.href, ".xz") {
		err := decompress.CheckXZ(func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(d.body)), nil })
		if err != nil {
			return decompressErr(d.href, err)
		}
	}
	zr, err := decompressor(d.href, bytes.NewReader(d.body))
	if err != nil {
		return err
	}
	if c, ok := zr.(io.Closer); ok {
		defer c.Close()
	}
	q := &quotaReader{r: zr, left: limit, element: maxElementBytes}
	dec := xml.NewDecoder(q)
	var rootSpace string
	var open []*element // below the root
	rooted, ended, skip := false, false, 0
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("%w: %s: %w", errMalformed, root, err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch {
			case !rooted:
				if t.Name.Local != root {
					return fmt.Errorf("%w: root is <%s>, want <%s>", errMalformed, t.Name.Local, root)
				}
				rooted, rootSpace = true, t.Name.Space
			case ended:
				return fmt.Errorf("%w: %s: more than one root", errMalformed, root)
			case skip > 0 || t.Name.Space != rootSpace || strings.Contains(t.Name.Local, ":"):
				skip++
			default:
				open = append(open, &element{name: t.Name.Local, attrs: plainAttrs(t.Attr)})
			}
			if len(open)+skip > maxUploadedDocDepth {
				return fmt.Errorf("%w: %s: elements are nested more than %d deep", errMalformed, root, maxUploadedDocDepth)
			}
		case xml.CharData:
			if skip == 0 && len(open) > 0 {
				e := open[len(open)-1]
				e.nodes = append(e.nodes, node{text: string(t)})
			}
		case xml.EndElement:
			switch n := len(open); {
			case skip > 0:
				skip--
			case n == 0:
				ended = true
			case n == 1:
				e := open[0]
				open = open[:0]
				if err := fn(e); err != nil {
					return err
				}
			default:
				e := open[n-1]
				open = open[:n-1]
				open[n-2].nodes = append(open[n-2].nodes, node{el: e})
			}
			if len(open)+skip == 0 {
				q.element = maxElementBytes
			}
		}
	}
	if !ended {
		return fmt.Errorf("%w: %s: incomplete document", errMalformed, root)
	}
	return nil
}

// plainAttrs returns the attributes without a namespace, and xml:lang,
// each once.
func plainAttrs(in []xml.Attr) []xml.Attr {
	var out []xml.Attr
	seen := map[xml.Name]bool{}
	for _, a := range in {
		lang := a.Name.Local == "lang" && a.Name.Space == "http://www.w3.org/XML/1998/namespace"
		if a.Name.Space != "" && !lang || a.Name.Local == "xmlns" || strings.Contains(a.Name.Local, ":") || seen[a.Name] {
			continue
		}
		seen[a.Name] = true
		out = append(out, a)
	}
	return out
}

// collection is one <collection> of an advisory with the packages the
// group serves.
type collection struct {
	// head are the start tag and what stands before the packages.
	head []byte
	pkgs []advisoryPackage
}

type advisoryPackage struct {
	id nevra
	b  []byte
}

// advisoryID names an <update> of the merge: the member's index and the
// ordinal within its document.
type advisoryID struct{ member, n int }

// mergeUpdateinfo merges the members' advisories: nil when there are none
// about a package the group serves.
func (h *GroupHandler) mergeUpdateinfo(r *http.Request, members []*groupMember, served map[nevra]string, owned func(string) bool) (*doc, *group.Response) {
	buf := h.g.Buffers()
	defer buf.Release()
	docs := make([]*memberDoc, len(members))
	// Pass 1 finds which <update> each id's text is from, and collects what
	// the others add to it.
	from := map[string]advisoryID{}
	more := map[string][]collection{}
	hostedIDs := map[string]bool{}
	type addition struct {
		id   string
		cols []collection
		at   advisoryID
	}
	var held int64 // the listed sizes of the documents held
	for mi, m := range members {
		if ref, ok := m.md.byType("updateinfo"); ok && ref.size > 0 {
			if held+ref.size > group.MaxDocumentBytes {
				h.leftOut(r, m, "updateinfo", errors.New("the members' are too large to merge"))
				continue
			}
			held += ref.size
		}
		d, ok, fail := h.extraDocOf(r, buf, m, "updateinfo")
		if fail != nil {
			return nil, fail
		}
		if !ok {
			continue
		}
		var adds []addition
		var ids []string
		n := 0
		err := d.eachElement("updates", maxGroupUpdateinfoBytes, func(u *element) error {
			at := advisoryID{mi, n}
			n++
			id := u.id()
			if u.name != "update" || id == "" {
				return nil
			}
			ids = append(ids, id)
			cols := collections(u, m.hosted, served, owned)
			if len(cols) == 0 || !m.hosted && hostedIDs[id] {
				return nil
			}
			if _, dup := from[id]; !dup {
				from[id] = at // Taken back below when the document is unreadable.
				cols = nil
			}
			adds = append(adds, addition{id: id, cols: cols, at: at})
			return nil
		})
		if err != nil {
			for _, a := range adds {
				if from[a.id] == a.at {
					delete(from, a.id)
				}
			}
			h.leftOut(r, m, "updateinfo", err)
			continue
		}
		docs[mi] = &d
		for _, a := range adds {
			more[a.id] = append(more[a.id], a.cols...)
		}
		if m.hosted {
			for _, id := range ids {
				hostedIDs[id] = true
			}
		}
	}
	if len(from) == 0 {
		return nil, nil
	}

	out := newDoc()
	var x xmlWriter
	x.raw(`<?xml version="1.0" encoding="UTF-8"?>` + "\n<updates>\n")
	for mi, m := range members {
		if docs[mi] == nil {
			continue
		}
		n := 0
		err := docs[mi].eachElement("updates", maxGroupUpdateinfoBytes, func(u *element) error {
			at := advisoryID{mi, n}
			n++
			id := u.id()
			if got, ok := from[id]; !ok || got != at {
				return nil
			}
			x.advisory(u, slices.Concat(collections(u, m.hosted, served, owned), more[id]))
			return out.flush(&x)
		})
		if err != nil { // It was readable a moment ago: the result is too large.
			h.leftOut(r, m, "updateinfo", err)
			return nil, nil
		}
	}
	x.raw("</updates>\n")
	if err := out.flush(&x); err != nil {
		return nil, h.internal(r, err)
	}
	_ = out.zw.Close()
	return out, nil
}

// collections returns the collections of the advisory u with the packages
// that stay, those without one left out.
func collections(u *element, isHosted bool, served map[nevra]string, owned func(string) bool) []collection {
	var out []collection
	for _, list := range u.children("pkglist") {
		for _, c := range list.children("collection") {
			var col collection
			for _, p := range c.children("package") {
				epoch, err := strconv.ParseUint(cmp.Or(p.attr("epoch"), "0"), 10, 32)
				id := nevra{p.attr("name"), strconv.FormatUint(epoch, 10), p.attr("version"), p.attr("release"), p.attr("arch")}
				href, ok := served[id]
				if err != nil || !ok || !isHosted && owned(id.name) {
					continue
				}
				col.pkgs = append(col.pkgs, advisoryPackage{id, packageXML(p, id, href)})
			}
			if len(col.pkgs) == 0 {
				continue
			}
			var x xmlWriter
			x.raw("      ")
			x.startTag(&element{name: c.name, attrs: c.attrs})
			x.raw(">\n")
			for _, n := range c.nodes {
				if n.el != nil && (n.el.name == "name" || n.el.name == "module") {
					x.raw("        ")
					x.textElement(n.el)
					x.raw("\n")
				}
			}
			col.head = x.b
			out = append(out, col)
		}
	}
	return out
}

// packageXML writes the <package> p of an advisory from id, the package
// the group lists at href: not the member's file name, checksum or source
// package, which can name something else.
func packageXML(p *element, id nevra, href string) []byte {
	var x xmlWriter
	x.raw(`        <package`)
	for _, a := range [][2]string{{"name", id.name}, {"version", id.ver}, {"release", id.rel}, {"epoch", id.epoch}, {"arch", id.arch}} {
		x.raw(" " + a[0] + `="`)
		x.attr(a[1])
		x.raw(`"`)
	}
	x.raw(">\n          <filename>")
	x.text(href[strings.LastIndexByte(href, '/')+1:])
	x.raw("</filename>\n")
	for _, flag := range []string{"reboot_suggested", "restart_suggested", "relogin_suggested"} {
		if f := p.children(flag); len(f) > 0 {
			x.elem("          ", flag, f[0].text())
		}
	}
	x.raw("        </package>\n")
	return x.b
}

// advisory writes the <update> u with cols as its packages, each package
// once.
func (x *xmlWriter) advisory(u *element, cols []collection) {
	x.raw("  ")
	x.startTag(u)
	x.raw(">")
	written := false
	for _, n := range u.nodes {
		switch {
		case n.el == nil:
			x.text(n.text)
		case n.el.name == "pkglist":
			if !written {
				x.pkglist(cols)
			}
			written = true
		default:
			x.description(n.el)
		}
	}
	x.raw("</" + u.name + ">\n")
}

// description writes a part of an advisory that is not its package list,
// without elements that belong to one.
func (x *xmlWriter) description(e *element) {
	switch e.name {
	case "update", "pkglist", "collection", "package":
		return
	}
	x.startTag(e)
	x.raw(">")
	for _, n := range e.nodes {
		if n.el == nil {
			x.text(n.text)
		} else {
			x.description(n.el)
		}
	}
	x.raw("</" + e.name + ">")
}

func (x *xmlWriter) pkglist(cols []collection) {
	x.raw("<pkglist>\n")
	seen := map[nevra]bool{}
	for _, c := range cols {
		started := false
		for _, p := range c.pkgs {
			if seen[p.id] {
				continue
			}
			if !started {
				x.b = append(x.b, c.head...)
			}
			seen[p.id], started = true, true
			x.b = append(x.b, p.b...)
		}
		if started {
			x.raw("      </collection>\n")
		}
	}
	x.raw("    </pkglist>")
}

// compsLists are the lists of a comps element whose entries the merge
// judges, by the element's name, with the name of an entry.
var compsLists = map[string]map[string]string{
	"group":       {"packagelist": "packagereq"},
	"category":    {"grouplist": "groupid"},
	"environment": {"grouplist": "groupid", "optionlist": "groupid"},
}

// compsEntry is one <group>, <category> or <environment> of the merge.
type compsEntry struct {
	hosted bool
	el     *element // the first member's, its lists emptied
	// lists are the entries of each of its lists, by the list's name.
	lists map[string][]compsItem
}

type compsItem struct {
	key string // the package name or group id
	b   []byte
}

// mergeComps merges the members' package groups: nil when there are none
// with a package the group serves.
func (h *GroupHandler) mergeComps(r *http.Request, members []*groupMember, served map[nevra]string) ([]byte, *group.Response) {
	names := map[string]bool{}
	type key struct{ kind, id string }
	entries := map[key]*compsEntry{}
	var order []key
	for _, m := range members {
		buf := h.g.Buffers()
		d, ok, fail := h.extraDocOf(r, buf, m, compsTypes...)
		if fail != nil {
			buf.Release()
			return nil, fail
		}
		if !ok {
			buf.Release()
			continue
		}
		if len(names) == 0 {
			for id := range served {
				names[id.name] = true
			}
		}
		type found struct {
			k key
			e *compsEntry
		}
		var got []found
		err := d.eachElement("comps", maxGroupCompsBytes, func(el *element) error {
			k := key{el.name, el.id()}
			if lists := compsLists[el.name]; lists != nil && k.id != "" {
				got = append(got, found{k, newCompsEntry(el, lists, m.hosted, names)})
			}
			return nil
		})
		buf.Release()
		if err != nil {
			h.leftOut(r, m, "group", err)
			continue
		}
		for _, f := range got {
			have, dup := entries[f.k]
			switch {
			case !dup:
				entries[f.k] = f.e
				order = append(order, f.k)
			case have.hosted == f.e.hosted:
				for list, items := range f.e.lists {
					have.addList(list)
					have.lists[list] = append(have.lists[list], items...)
				}
			}
		}
	}

	var x xmlWriter
	x.raw(`<?xml version="1.0" encoding="UTF-8"?>` + "\n" + `<!DOCTYPE comps PUBLIC "-//Red Hat, Inc.//DTD Comps info//EN" "comps.dtd">` + "\n<comps>\n")
	start := len(x.b)
	groups := map[string]bool{}
	for _, kind := range []string{"group", "category", "environment"} {
		for _, k := range order {
			if k.kind != kind {
				continue
			}
			if x.compsEntry(entries[k], groups) && kind == "group" {
				groups[k.id] = true
			}
			if len(x.b) > maxGroupCompsBytes {
				h.g.Log().WarnContext(r.Context(), "rpm: the members' package groups left out of the group: too large to merge", "repo", h.repo)
				return nil, nil
			}
		}
	}
	if len(x.b) == start {
		return nil, nil
	}
	x.raw("</comps>\n")
	return x.b, nil
}

// newCompsEntry takes el apart. Of a group, the packages in names stay;
// which groups a category or environment may name is known only later.
func newCompsEntry(el *element, lists map[string]string, isHosted bool, names map[string]bool) *compsEntry {
	e := &compsEntry{hosted: isHosted, el: &element{name: el.name, attrs: el.attrs}, lists: map[string][]compsItem{}}
	for _, n := range el.nodes {
		if n.el == nil {
			continue // Indentation.
		}
		item := lists[n.el.name]
		if item == "" {
			e.el.nodes = append(e.el.nodes, node{el: &element{name: n.el.name, attrs: n.el.attrs, nodes: []node{{text: n.el.text()}}}})
			continue
		}
		e.addList(n.el.name)
		for _, i := range n.el.children(item) {
			name := i.text()
			if name == "" || el.name == "group" && !names[name] {
				continue
			}
			var x xmlWriter
			x.textElement(i)
			e.lists[n.el.name] = append(e.lists[n.el.name], compsItem{name, x.b})
		}
	}
	return e
}

// addList gives e the list name when it has none, so that its entries are
// written.
func (e *compsEntry) addList(name string) {
	if len(e.el.children(name)) == 0 {
		e.el.nodes = append(e.el.nodes, node{el: &element{name: name}})
	}
}

// compsEntry writes e, each entry of a list once, and reports whether it
// had one to write. groups are the group ids a category or environment may
// name.
func (x *xmlWriter) compsEntry(e *compsEntry, groups map[string]bool) bool {
	start, wrote := len(x.b), false
	x.raw("  <" + e.el.name + ">\n")
	for _, n := range e.el.nodes {
		x.raw("    ")
		if _, isList := compsLists[e.el.name][n.el.name]; !isList {
			x.textElement(n.el)
			x.raw("\n")
			continue
		}
		x.raw("<" + n.el.name + ">\n")
		seen := map[string]bool{}
		for _, i := range e.lists[n.el.name] {
			if seen[i.key] || e.el.name != "group" && !groups[i.key] {
				continue
			}
			seen[i.key], wrote = true, true
			x.raw("      ")
			x.b = append(x.b, i.b...)
			x.raw("\n")
		}
		x.raw("    </" + n.el.name + ">\n")
	}
	x.raw("  </" + e.el.name + ">\n")
	if !wrote {
		x.b = x.b[:start]
	}
	return wrote
}
