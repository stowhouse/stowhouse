package oci

// OCI group repositories (ADR 0041) serve their members' images under one
// registry prefix, /v2/<group>/ (internal/group has the member rules, as
// for npm, PyPI and generic groups; ADR 0019). Image names play the part
// of package names:
//
//   - GET or HEAD <image>/manifests/<ref> and <image>/blobs/<digest>: the
//     first member, hosted members first, that has it, streamed. When no
//     hosted member has it, they are asked whether they hold the image
//     name at all (tags/list?n=0); if one does, or the name matches
//     group.exclusive, it is 404 and no proxy is asked.
//   - GET <image>/tags/list: the members' tags merged (hosted members
//     only when one has the image name), sorted, paged by the group.
//   - GET <image>/referrers/<digest>: the members' referrers merged by
//     digest, an earlier member's winning, filtered and paged by the
//     group.
//   - Everything under <image>/blobs/uploads/, and every PUT and DELETE,
//     goes to writable_member, which authorizes it against itself; its
//     Locations are moved below the group's mount, and a cross-repository
//     mount from an image of the group mounts from the member's. Without
//     one, 405.
//
// A member's refusal (a policy 403) is final, so a digest one member
// refuses is never served from a later one in the same request.

import (
	"encoding/json/v2"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/group"
	"github.com/stowhouse/stowhouse/internal/meta"
)

var _ format.GroupFormat = Format{}

// NewGroupHandler implements format.GroupFormat.
func (Format) NewGroupHandler(repo config.Repository, deps format.Deps) (http.Handler, error) {
	return NewGroup(repo, deps)
}

// GroupHandler serves one oci group repository. It is safe for concurrent
// use.
type GroupHandler struct {
	g *group.Group
	// writable is group.writable_member, "" for none.
	writable string
}

// NewGroup returns the handler for repo, an oci group repository that
// passed config validation, to be mounted at MountPath(repo.Name). deps
// must pass ValidateGroup and have Auth.
func NewGroup(repo config.Repository, deps format.Deps) (*GroupHandler, error) {
	if repo.Format != config.FormatOCI {
		return nil, errors.New("oci: repository " + repo.Name + " has format " + repo.Format + ", not " + config.FormatOCI)
	}
	if deps.Auth == nil {
		return nil, errors.New("format: Deps.Auth is required")
	}
	g, err := group.New(repo, deps, writeGroupError, group.WithMount(MountPath))
	if err != nil {
		return nil, err
	}
	return &GroupHandler{g: g, writable: repo.Group.WritableMember}, nil
}

// ServeHTTP implements http.Handler.
func (h *GroupHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set(APIVersionHeader, APIVersion)
	rest, ok := strings.CutPrefix(r.URL.EscapedPath(), h.g.Mount())
	if !ok {
		WriteError(w, http.StatusNotFound, CodeNameUnknown, "no such route")
		return
	}
	rt, err := ParseRoute(rest)
	if err != nil {
		writeErr(w, err)
		return
	}
	if rt.Kind == KindUploads || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
		// Never as a read of the group: an upload session's GET is part of
		// a push, which the member authorizes against itself.
		h.g.ForwardWrite(w, h.mountFrom(r), "/"+rest)
		return
	}
	if !h.g.AuthorizeRead(w, r, rt.Name) {
		return
	}
	switch rt.Kind {
	case KindManifest, KindBlob:
		kw := &kindWriter{ResponseWriter: w, kind: rt.Kind}
		if rt.Kind == KindManifest && h.serveOwnTag(kw, r, rt, "/"+rest) {
			return
		}
		h.g.Serve(kw, r, "/"+rest, nameProbe(rt.Name))
	case KindReferrers:
		h.referrers(w, r, rt)
	default:
		h.tags(w, r, rt)
	}
}

// mountFrom moves the from of a cross-repository mount (POST
// <image>/blobs/uploads/?mount=<digest>&from=<repo>/<image>) that names
// an image of the group to that image of the writable member, which holds
// what was pushed through the group; the member then mounts it as it
// would from itself. Any other request is returned as it is.
func (h *GroupHandler) mountFrom(r *http.Request) *http.Request {
	q := r.URL.Query()
	img, ok := strings.CutPrefix(q.Get("from"), h.g.Name()+"/")
	if !ok || r.Method != http.MethodPost || h.writable == "" {
		return r
	}
	q.Set("from", h.writable+"/"+img)
	out := r.Clone(r.Context())
	out.URL.RawQuery = q.Encode()
	return out
}

// nameProbe asks a hosted member whether it holds image name at all: a
// hosted repository answers tags/list 200 for a name holding any
// manifest or blob link, 404 otherwise.
func nameProbe(name string) *group.Probe {
	return &group.Probe{Name: name, Sub: "/" + name + "/tags/list?n=0"}
}

// Merged listings are paged by the group and are exact across pages. Every
// member is asked for its listing after the client's last (members list in
// byte order of tag or digest, as the spec and the hosted handler do), and
// a member whose answer says it has more (a Link rel="next") bounds the
// page: nothing after the last key it listed is answered yet, since its
// next page may hold keys before another member's. Such a page carries a
// Link, so a member's next page is never silently dropped. A truncated
// member that lists nothing, or nothing after last, is not paging and is
// answered 502 rather than looping.

// errMemberPaging is a member's listing that says it has more but cannot
// be continued.
var errMemberPaging = errors.New("oci: group: a member's listing has a next page but no entries after last")

// hasNext reports whether hdr, a member's answer, links a next page.
func hasNext(hdr http.Header) bool {
	for _, v := range hdr.Values("Link") {
		if strings.Contains(v, `rel="next"`) {
			return true
		}
	}
	return false
}

// listing is the merged keys of a listing (sorted, each once), and the
// bound truncated members set on it.
type listing struct {
	keys []string
	// bound is the least last key of the members that have more; bounded
	// whether any has.
	bound   string
	bounded bool
}

// add notes a member's listed keys (after last), and its bound when it
// has more. It returns errMemberPaging for a member with more that lists
// nothing after last.
func (l *listing) add(keys []string, last string, more bool) error {
	if !more {
		return nil
	}
	top := ""
	for _, k := range keys {
		top = max(top, k)
	}
	if top == "" || top <= last {
		return errMemberPaging
	}
	if !l.bounded || top < l.bound {
		l.bound, l.bounded = top, true
	}
	return nil
}

// window returns the indexes of the sorted keys after last and, when the
// listing is bounded, no later than its bound.
func (l *listing) window(last string) (lo, hi int) {
	lo, found := slices.BinarySearch(l.keys, last)
	if found && last != "" {
		lo++
	}
	hi = len(l.keys)
	if l.bounded {
		hi, found = slices.BinarySearch(l.keys, l.bound)
		if found {
			hi++
		}
	}
	return lo, max(lo, hi)
}

// page cuts the keys after last into one page of at most limit keys, and
// at most maxBytes of size(key) + 1 each (a page holds one key whatever its
// size; maxBytes <= 0 is no limit). more reports whether anything follows
// the page, in this listing or a truncated member's next page, and next is
// the last key to continue after ("" when nothing follows or limit is 0).
func (l *listing) page(last string, limit int, size func(string) int, maxBytes int) (page []string, more bool, next string) {
	lo, hi := l.window(last)
	page, more = []string{}, l.bounded
	used := 0
	for i := lo; i < hi; i++ {
		n := 0
		if size != nil {
			n = size(l.keys[i]) + 1
		}
		if len(page) == limit || (maxBytes > 0 && len(page) > 0 && used+n > maxBytes) {
			more = true
			break
		}
		used += n
		page = append(page, l.keys[i])
	}
	switch {
	case !more || limit == 0:
		return page, more, ""
	case len(page) > 0:
		return page, true, page[len(page)-1]
	}
	// Nothing in the window: the bound is after last (add checked), so
	// continue after it.
	return page, true, l.bound
}

// tags answers GET <image>/tags/list: the members' tags merged, sorted
// and paged with n and last as a hosted repository pages them.
func (h *GroupHandler) tags(w http.ResponseWriter, r *http.Request, rt Route) {
	q := r.URL.Query()
	limit, last := maxTags, q.Get("last")
	if v := q.Get("n"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			WriteError(w, http.StatusBadRequest, CodeUnsupported, "n must be a non-negative integer")
			return
		}
		limit = min(n, maxTags)
	}
	if last != "" && !ValidTag(last) {
		// Passed on to every member, and a proxy takes only a tag.
		WriteError(w, http.StatusBadRequest, CodeUnsupported, "last must be a tag")
		return
	}
	sub := "/" + rt.Name + "/tags/list?"
	if last != "" {
		sub += url.Values{"last": {last}}.Encode()
	}
	buf := h.g.Buffers()
	defer buf.Release()
	hits, fail := h.g.Collect(r, buf, rt.Name, http.MethodGet, sub, nil)
	if len(hits) == 0 {
		h.missing(w, r, fail, CodeNameUnknown, "repository name not known to registry: "+h.g.Name()+"/"+rt.Name)
		return
	}
	hits = h.followTags(r, buf, rt.Name, hits, last, limit)
	l, err := h.mergeTags(r, hits, last)
	if err != nil {
		WriteError(w, http.StatusBadGateway, CodeUnknown, err.Error())
		return
	}
	tags, more, next := l.page(last, limit, nil, 0)
	if more && next != "" {
		v := url.Values{"n": {strconv.Itoa(limit)}, "last": {next}}
		w.Header().Set("Link", "<"+h.g.Mount()+rt.Name+"/tags/list?"+v.Encode()+`>; rel="next"`)
	}
	w.Header().Set("Cache-Control", "no-cache")
	writeJSON(w, tagList{Name: h.g.Name() + "/" + rt.Name, Tags: tags})
}

// maxMemberTagPages bounds the further pages one group tag read asks of
// one member.
var maxMemberTagPages = 10

// followTags follows the next pages of every member in hits whose tag
// listing has more, so that a member's short first page does not cut the
// group's page short (OCI-G3). A member is followed until it has no more,
// it has listed limit tags after last (the group's page is then full
// without its next page), maxMemberTagPages further pages are read, or a
// page fails, does not decode or does not move past the previous one; it
// then stands as one answer: every tag it listed, and the last page's
// Link, so a member that still has more bounds the page as before. A
// failed further page is logged and leaves the member bounded, never
// fails the read. The merge memory (buf) bounds what is read.
func (h *GroupHandler) followTags(r *http.Request, buf *group.Buffers, name string, hits []*group.Response, last string, limit int) []*group.Response {
	out := slices.Clone(hits)
	for i, resp := range hits {
		if !hasNext(resp.Header) {
			continue
		}
		var tl tagList
		if json.Unmarshal(resp.Body, &tl) != nil {
			continue // mergeTags leaves it out
		}
		tags, cur := tl.Tags, resp
		for pages := 0; hasNext(cur.Header) && afterLast(tags, last) < limit && pages < maxMemberTagPages; pages++ {
			top := topTag(tags)
			if top == "" || top <= last {
				break // mergeTags answers 502 for a member that is not paging
			}
			next := h.g.Fetch(r, buf, resp.Member, http.MethodGet, "/"+name+"/tags/list?"+url.Values{"last": {top}}.Encode(), nil)
			var nl tagList
			if next.Status != http.StatusOK || json.Unmarshal(next.Body, &nl) != nil {
				h.g.Log().WarnContext(r.Context(), "oci: group: member's next tag page failed; its listing bounds the page",
					"repo", h.g.Name(), "member", resp.Member.Name, "status", next.Status)
				break
			}
			if t := topTag(nl.Tags); t == "" || t <= top {
				if hasNext(next.Header) {
					break // no progress: the member stays bounded at top
				}
				cur = next
				break
			}
			tags, cur = append(tags, nl.Tags...), next
		}
		if cur == resp {
			continue
		}
		body, err := json.Marshal(tagList{Name: tl.Name, Tags: tags})
		if err != nil {
			continue
		}
		out[i] = &group.Response{Member: resp.Member, Status: resp.Status, Header: cur.Header, Body: body}
	}
	return out
}

// topTag is the greatest valid tag of tags, "" for none.
func topTag(tags []string) string {
	top := ""
	for _, t := range tags {
		if ValidTag(t) {
			top = max(top, t)
		}
	}
	return top
}

// afterLast counts the valid tags of tags after last.
func afterLast(tags []string, last string) int {
	n := 0
	for _, t := range tags {
		if t > last && ValidTag(t) {
			n++
		}
	}
	return n
}

// mergeTags merges the valid tags of the members' listings, each once, in
// byte order, bounded by the members that have more. A listing that does
// not decode is left out.
func (h *GroupHandler) mergeTags(r *http.Request, hits []*group.Response, last string) (*listing, error) {
	seen := map[string]bool{}
	l := &listing{keys: []string{}}
	for _, resp := range hits {
		var tl tagList
		if err := json.Unmarshal(resp.Body, &tl); err != nil {
			h.g.Log().WarnContext(r.Context(), "oci: group: member tag list does not decode; left out",
				"repo", h.g.Name(), "member", resp.Member.Name, "err", err)
			continue
		}
		var listed []string
		for _, t := range tl.Tags {
			if !ValidTag(t) {
				continue
			}
			listed = append(listed, t)
			if !seen[t] {
				seen[t] = true
				l.keys = append(l.keys, t)
			}
		}
		if err := l.add(listed, last, hasNext(resp.Header)); err != nil {
			return nil, errors.New("member " + resp.Member.Name + ": " + err.Error())
		}
	}
	slices.Sort(l.keys)
	return l, nil
}

// referrers answers GET <image>/referrers/<digest>[?artifactType=][&last=]:
// the members' listings merged by digest (an earlier member's descriptor
// winning), filtered by artifactType and paged by the group. Members are
// asked unfiltered, so the answer does not depend on whether a member (or
// its upstream) filters.
func (h *GroupHandler) referrers(w http.ResponseWriter, r *http.Request, rt Route) {
	d, err := ParseDigest(rt.Reference)
	if err != nil {
		writeErr(w, err)
		return
	}
	q := r.URL.Query()
	artifactType, last := q.Get("artifactType"), q.Get("last")
	if last != "" {
		if _, err := ParseDigest(last); err != nil {
			writeErr(w, err)
			return
		}
	}
	sub := "/" + rt.Name + "/referrers/" + d.String() + "?"
	if last != "" {
		sub += url.Values{"last": {last}}.Encode()
	}
	buf := h.g.Buffers()
	defer buf.Release()
	// A proxy's empty listing for a subject its upstream does not hold is
	// weak: it does not hide another proxy's refusal or failure.
	hits, fail := h.g.CollectWeak(r, buf, rt.Name, http.MethodGet, sub, nil, subjectUnknown)
	// With no listing the group answers 404, so that a client falls back to
	// the tag schema a proxy's upstream may use. A group of hosted members
	// only has no such upstream, and the spec forbids a 404 from a registry
	// that supports the API, so it lists none.
	if len(hits) == 0 && (fail != nil || !h.allHosted()) {
		h.missing(w, r, fail, CodeNameUnknown, "no referrers listing for "+h.g.Name()+"/"+rt.Name+"@"+d.String())
		return
	}
	// A proxy's empty listing for a subject its upstream does not hold is
	// the answer only when every proxy gave it. A proxy that had no
	// listing may hold the subject on an upstream without the API, with
	// its signatures under the tag schema: the 404 that sends the client
	// there must not be hidden by another member's empty index.
	if h.onlyUnknown(hits) {
		WriteError(w, http.StatusNotFound, CodeNameUnknown, "no referrers listing for "+h.g.Name()+"/"+rt.Name+"@"+d.String())
		return
	}
	// A hosted member holding the subject answers alone: its manifest's
	// signatures are its own, never another member's.
	for _, resp := range hits {
		if resp.Header.Get(format.HeaderOCISubjectHeld) == "1" {
			hits = []*group.Response{resp}
			break
		}
	}
	l, descs, err := h.mergeReferrers(r, hits, last, artifactType)
	if err != nil {
		WriteError(w, http.StatusBadGateway, CodeUnknown, err.Error())
		return
	}
	size := func(k string) int {
		b, _ := json.Marshal(descs[k], json.Deterministic(true))
		return len(b)
	}
	keys, more, next := l.page(last, maxReferrers, size, maxReferrersBytes)
	idx := referrerIndex{SchemaVersion: 2, MediaType: MediaTypeImageIndex, Manifests: make([]referrerDescriptor, 0, len(keys))}
	for _, k := range keys {
		idx.Manifests = append(idx.Manifests, descs[k])
	}
	hdr := w.Header()
	if artifactType != "" {
		hdr.Set(filtersHeader, "artifactType")
	}
	if more {
		v := url.Values{"last": {next}}
		if artifactType != "" {
			v.Set("artifactType", artifactType)
		}
		hdr.Set("Link", "<"+h.g.Mount()+rt.Name+"/referrers/"+d.String()+"?"+v.Encode()+`>; rel="next"`)
	}
	b, _ := json.Marshal(idx, json.Deterministic(true))
	hdr.Set("Content-Type", MediaTypeImageIndex)
	hdr.Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(b)
	}
}

// onlyUnknown reports whether hits, the members' referrers listings, are
// all a proxy's empty answer for a subject its upstream does not hold
// (format.HeaderOCISubjectUnknown) while some member that is not hosted
// gave no listing at all. Hosted members do not count: on a group's read
// one that does not hold the name answers 404, and one that does has a
// listing, which is not such an answer.
func (h *GroupHandler) onlyUnknown(hits []*group.Response) bool {
	if len(hits) == 0 {
		return false
	}
	for _, resp := range hits {
		if !subjectUnknown(resp) {
			return false
		}
	}
	others := 0
	for _, m := range h.g.Members() {
		if m.Type != config.TypeHosted {
			others++
		}
	}
	return len(hits) < others
}

// subjectUnknown reports whether resp, a member's referrers listing, is a
// proxy's empty answer for a subject its upstream does not hold.
func subjectUnknown(resp *group.Response) bool {
	return resp.Header.Get(format.HeaderOCISubjectUnknown) == "1"
}

// allHosted reports whether every member of the group is a hosted oci
// repository.
func (h *GroupHandler) allHosted() bool {
	for _, m := range h.g.Members() {
		if m.Type != config.TypeHosted {
			return false
		}
	}
	return true
}

// mergeReferrers merges the descriptors of the members' listings with a
// valid digest, each digest once (an earlier member's winning), bounded by
// the members that have more, and keeps those of artifactType (every one
// when it is ""). A listing that does not decode is left out.
func (h *GroupHandler) mergeReferrers(r *http.Request, hits []*group.Response, last, artifactType string) (*listing, map[string]referrerDescriptor, error) {
	seen := map[string]bool{}
	descs := map[string]referrerDescriptor{}
	l := &listing{keys: []string{}}
	for _, resp := range hits {
		var idx referrerIndex
		if err := json.Unmarshal(resp.Body, &idx); err != nil {
			h.g.Log().WarnContext(r.Context(), "oci: group: member referrers listing does not decode; left out",
				"repo", h.g.Name(), "member", resp.Member.Name, "err", err)
			continue
		}
		var listed []string
		for _, rd := range idx.Manifests {
			if _, err := ParseDigest(rd.Digest); err != nil {
				continue
			}
			listed = append(listed, rd.Digest)
			if seen[rd.Digest] {
				continue
			}
			seen[rd.Digest] = true
			if artifactType == "" || rd.ArtifactType == artifactType {
				descs[rd.Digest] = rd
				l.keys = append(l.keys, rd.Digest)
			}
		}
		if err := l.add(listed, last, hasNext(resp.Header)); err != nil {
			return nil, nil, errors.New("member " + resp.Member.Name + ": " + err.Error())
		}
	}
	slices.Sort(l.keys)
	return l, descs, nil
}

// serveOwnTag answers a manifest request by a cosign tag
// (sha256-<hex>.sig, .att, or the referrers tag schema's sha256-<hex>) from
// the first hosted member holding the manifest it names, and reports
// whether it answered: that member's signatures are the manifest's, and
// another member's tag must not stand in for them when it has none. The
// members are asked with HEAD of the subject's referrers, which judges
// the subject (a refusal is the answer) without using it.
func (h *GroupHandler) serveOwnTag(w http.ResponseWriter, r *http.Request, rt Route, sub string) bool {
	subject, ok := meta.FallbackTagSubject(rt.Reference)
	if !ok {
		return false
	}
	buf := h.g.Buffers()
	defer buf.Release()
	for _, m := range h.g.Members() {
		if m.Type == config.TypeProxy {
			continue
		}
		resp := h.g.Fetch(r, buf, m, http.MethodHead, "/"+rt.Name+"/referrers/"+subject.String(), nil)
		switch {
		case resp.Result() == group.ResultRefused || resp.Result() == group.ResultError:
			h.g.Relay(w, r, resp)
			return true
		case resp.Header.Get(format.HeaderOCISubjectHeld) != "1":
			continue
		}
		if resp, served := h.g.Stream(w, r, m, sub); !served {
			h.g.Relay(w, r, resp)
		}
		return true
	}
	return false
}

// missing answers a listing no member had: the member failure fail, or
// 404 with code and msg.
func (h *GroupHandler) missing(w http.ResponseWriter, r *http.Request, fail *group.Response, code, msg string) {
	if fail != nil {
		h.g.Relay(w, r, fail)
		return
	}
	WriteError(w, http.StatusNotFound, code, msg)
}

// kindWriter is the client's ResponseWriter for a manifest or blob
// request, so that writeGroupError answers a 404 with the code of what
// was not found.
type kindWriter struct {
	http.ResponseWriter
	kind Kind
}

// Unwrap lets http.ResponseController reach the client's writer.
func (k *kindWriter) Unwrap() http.ResponseWriter { return k.ResponseWriter }

// writeGroupError is the group's error writer (group.WriteErrorFunc): the
// spec's error body with the code StatusCode gives status, except that a
// 404 of a manifest or blob request is MANIFEST_UNKNOWN or BLOB_UNKNOWN.
func writeGroupError(w http.ResponseWriter, status int, msg string) {
	code := StatusCode(status)
	if kw, ok := w.(*kindWriter); ok && status == http.StatusNotFound {
		code = CodeManifestUnknown
		if kw.kind == KindBlob {
			code = CodeBlobUnknown
		}
	}
	WriteError(w, status, code, msg)
}
