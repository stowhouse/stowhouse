package npm

// npm group repositories (M3) serve their members' packages from one
// registry URL (internal/group has the member rules). Under
// /repository/<name>/:
//
//   - GET /<pkg>: the members' packuments merged: "versions" (an earlier
//     member's manifest wins a version both have), each version's "time"
//     from the member it came from, "created" the earliest and "modified"
//     the latest, "dist-tags" (an earlier member's tag wins), the other
//     top-level fields from the first member that has the package. Every
//     tarball URL points at the group. The abbreviated form is honoured by
//     asking the members for it. The ETag is a hash of the merged
//     document. If a hosted member has the package, proxy members are not
//     asked (dependency confusion), so a public package that takes an
//     internal name never shows. With ?write=true, or from npm publish,
//     unpublish or deprecate (the Npm-Command header), the writable
//     member's own packument is answered, with its _rev: what npm reads to
//     change a package is the package it changes.
//   - GET or HEAD /<pkg>/-/<file>.tgz and
//     /-/npm/v1/attestations/<pkg>@<version>: the first member that has
//     it, hosted members first; proxies only when no hosted member has
//     the package at all. dist.attestations.url points at the group, as
//     tarball URLs do.
//   - GET /-/package/<pkg>/dist-tags: the merged packument's dist-tags.
//   - GET /-/ping, GET /-/whoami: answered by the group.
//   - GET /-/v1/search: npm search over the members' packages, read as
//     the group and with its dependency confusion rule (search.go).
//   - POST /-/npm/v1/security/*: npm audit, answered from the proxy
//     members (audit.go).
//   - Everything else (publish, dist-tag changes, deprecate, unpublish,
//     with their /-rev/<rev> paths unchanged) goes to writable_member,
//     which authorizes it against itself; without one, 405.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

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

// GroupHandler serves one npm group repository. It is safe for concurrent
// use.
type GroupHandler struct {
	g      *group.Group
	index  meta.Search
	claims meta.Hosted
}

// NewGroup returns the handler for repo, an npm group repository that
// passed config validation, to be mounted at format.MountPath(repo.Name).
func NewGroup(repo config.Repository, deps format.Deps) (*GroupHandler, error) {
	if repo.Format != config.FormatNPM {
		return nil, &formatMismatchError{repo: repo.Name, got: repo.Format}
	}
	g, err := group.New(repo, deps, format.WriteJSONError)
	if err != nil {
		return nil, err
	}
	return &GroupHandler{g: g, index: deps.Search, claims: deps.Hosted}, nil
}

// ServeHTTP implements http.Handler.
func (h *GroupHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rest, ok := strings.CutPrefix(r.URL.EscapedPath(), strings.TrimSuffix(h.g.Mount(), "/"))
	if !ok {
		format.WriteJSONError(w, http.StatusNotFound, "not found")
		return
	}
	if IsAudit(r, rest) {
		h.serveAudit(w, r, rest)
		return
	}
	rt, err := parseHostedPath(rest)
	if err != nil {
		format.WriteJSONError(w, http.StatusNotFound, "not found")
		return
	}
	if (r.Method != http.MethodGet && r.Method != http.MethodHead) || rt.rev != "" || rt.kind == routeDistTag {
		h.g.Forward(w, r, rest)
		return
	}
	switch rt.kind {
	case routePing:
		writeJSONBody(w, http.StatusOK, struct{}{})
	case routeSearch:
		h.searcher(r).serve(w, r, h.g.Log().ErrorContext)
	case routeWhoami:
		if h.g.Authenticated(w, r) {
			writeWhoami(w, r)
		}
	case routePackument:
		if (r.URL.Query().Get("write") == "true" || writeCommands[r.Header.Get("Npm-Command")]) && h.g.HasWritable() {
			h.serveWritePackument(w, r, rt.name, rest)
			return
		}
		h.servePackument(w, r, rt.name)
	case routeKeys:
		h.g.Serve(w, r, rest, nil)
	case routeTarball, routeAttestations:
		if !h.g.AuthorizeRead(w, r, rt.name) {
			return
		}
		h.g.Serve(w, r, rest, &group.Probe{Name: rt.name, Sub: "/" + escapedName(rt.name), Header: http.Header{"Accept": {contentTypeJSON}}})
	case routeDistTags:
		if !h.g.AuthorizeRead(w, r, rt.name) {
			return
		}
		buf := h.g.Buffers()
		defer buf.Release()
		m, fail := h.merged(r, buf, rt.name, false)
		if m == nil {
			h.fail(w, r, rt.name, fail)
			return
		}
		w.Header().Set("Cache-Control", "no-cache")
		writeJSONBody(w, http.StatusOK, m.tags)
	}
}

// searcher is the npm search of the group for r's principal: its members'
// packages whose names the principal may read in the group, with the
// group's dependency confusion rule. A member not served now counts as
// hosted, as for every read.
func (h *GroupHandler) searcher(r *http.Request) *searcher {
	s := &searcher{
		index:     h.index,
		canRead:   func(name string) bool { return h.g.CanRead(r, name) },
		exclusive: h.g.Exclusive,
	}
	for _, m := range h.g.Members() {
		s.members = append(s.members, searchMember{name: m.Name, hosted: m.Type != config.TypeProxy, patterns: m.Patterns})
	}
	if h.claims != nil {
		s.claimed = func(ctx context.Context, member, name string) (bool, error) {
			_, err := h.claims.GetHostedClaim(ctx, member, name)
			if errors.Is(err, meta.ErrNotFound) {
				return false, nil
			}
			return err == nil, err
		}
	}
	return s
}

// writeCommands are the npm commands (npm sends the one running in the
// Npm-Command header) that read a packument to change it, so that what
// they read must be the writable member's: npm publish refuses to tag a
// first internal version "latest" when the merged packument shows a
// higher public version of the name, and deprecate and unpublish send the
// _rev they read back.
var writeCommands = map[string]bool{"publish": true, "unpublish": true, "deprecate": true}

// fail answers a packument no member had (fail nil: 404) or the member
// answer that ended the merge.
func (h *GroupHandler) fail(w http.ResponseWriter, r *http.Request, name string, fail *group.Response) {
	if fail == nil {
		format.WriteJSONError(w, http.StatusNotFound, "not found: "+name)
		return
	}
	h.g.Relay(w, r, fail)
}

// servePackument answers the merged packument of name.
func (h *GroupHandler) servePackument(w http.ResponseWriter, r *http.Request, name string) {
	if !h.g.AuthorizeRead(w, r, name) {
		return
	}
	abbreviated := wantsAbbreviated(r.Header.Values("Accept"))
	buf := h.g.Buffers()
	defer buf.Release()
	m, fail := h.merged(r, buf, name, abbreviated)
	if m == nil {
		h.fail(w, r, name, fail)
		return
	}
	h.writePackument(w, r, m, abbreviated)
}

// serveWritePackument answers the writable member's own packument of
// name (rest is the request path below the mount), tarball URLs moved to
// the group and _rev kept.
func (h *GroupHandler) serveWritePackument(w http.ResponseWriter, r *http.Request, name, rest string) {
	if !h.g.AuthorizeRead(w, r, name) {
		return
	}
	wm, ok := h.g.Writable(w, r)
	if !ok {
		return
	}
	buf := h.g.Buffers()
	defer buf.Release()
	resp := h.g.Fetch(r, buf, wm, http.MethodGet, rest, http.Header{"Accept": {contentTypeJSON}})
	if resp.Result() != group.ResultHit {
		h.g.Relay(w, r, resp)
		return
	}
	m := newMerge(name, h.g.URL(r)+"/")
	if err := m.add(resp.Body, h.g.MemberURL(r, wm.Name)+"/", true, nil); err != nil {
		h.malformed(w, r, wm.Name, name, err)
		return
	}
	h.writePackument(w, r, m, false)
}

// malformed answers a member packument the group could not merge.
func (h *GroupHandler) malformed(w http.ResponseWriter, r *http.Request, member, name string, err error) {
	h.g.Log().WarnContext(r.Context(), "npm: group: member packument does not merge",
		"repo", h.g.Name(), "member", member, "name", name, "err", err)
	w.Header().Set("Cache-Control", "no-store")
	format.WriteJSONError(w, http.StatusBadGateway, "member "+member+" answered a packument the group cannot merge: "+name)
}

// merged collects name's packuments from the members into buf and merges
// them; a nil merge comes with the answer to relay instead (nil: 404).
// The versions a member's policy refused are left out of every later
// member's contribution.
func (h *GroupHandler) merged(r *http.Request, buf *group.Buffers, name string, abbreviated bool) (*merge, *group.Response) {
	accept := contentTypeJSON
	if abbreviated {
		accept = contentTypeAbbreviated
	}
	hits, fail := h.g.Collect(r, buf, name, http.MethodGet, "/"+escapedName(name), http.Header{"Accept": {accept}})
	if len(hits) == 0 {
		return nil, fail
	}
	m := newMerge(name, h.g.URL(r)+"/")
	for _, resp := range hits {
		refused := format.List(resp.Header, format.HeaderRefusedVersions)
		if err := m.add(resp.Body, h.g.MemberURL(r, resp.Member.Name)+"/", false, refused); err != nil {
			h.g.Log().WarnContext(r.Context(), "npm: group: member packument does not merge; left out",
				"repo", h.g.Name(), "member", resp.Member.Name, "name", name, "err", err)
		}
		// Merged: the copy in m is all that is needed now.
		resp.Body = nil
	}
	m.repointLatest()
	if m.top == nil {
		rec := &group.Response{Status: http.StatusBadGateway, Header: http.Header{"Content-Type": {contentTypeJSON}},
			Body: []byte(`{"error":"no member answered a packument the group can merge"}` + "\n")}
		return nil, rec
	}
	return m, nil
}

// writePackument answers m.
func (h *GroupHandler) writePackument(w http.ResponseWriter, r *http.Request, m *merge, abbreviated bool) {
	body, err := m.document(abbreviated)
	if err != nil {
		format.WriteJSONError(w, http.StatusInternalServerError, "internal error")
		return
	}
	sum := sha256.Sum256(body)
	etag := `"` + hex.EncodeToString(sum[:16]) + `"`
	hdr := w.Header()
	h.g.SetMetadataCaching(hdr)
	hdr.Set("ETag", etag)
	if abbreviated {
		hdr.Set("Content-Type", contentTypeAbbreviated)
	} else {
		hdr.Set("Content-Type", contentTypeJSON)
	}
	if format.ETagMatches(r.Header.Get("If-None-Match"), etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	hdr.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

// merge is the merge of members' packuments of one package.
type merge struct {
	name string
	// to is the group's URL with a trailing slash, which tarball URLs
	// move to.
	to string
	// top are the top-level members of the first packument, without the
	// ones merged.
	top      map[string]json.RawMessage
	versions map[string]json.RawMessage
	times    map[string]json.RawMessage
	tags     map[string]string
	// refused are the versions an earlier member's policy refused, which
	// no later member contributes.
	refused map[string]bool
	// created and modified are the earliest "created" and latest
	// "modified" (time map, or top-level in the abbreviated form).
	created, modified string
}

func newMerge(name, to string) *merge {
	return &merge{name: name, to: to, versions: map[string]json.RawMessage{},
		times: map[string]json.RawMessage{}, tags: map[string]string{}, refused: map[string]bool{}}
}

// merged are the top-level members a merge computes.
var merged = map[string]bool{"versions": true, "time": true, "dist-tags": true, "modified": true, "_rev": true}

var errForeignTarball = errors.New("tarball URL outside the member")

// add merges one member's packument, whose tarball URLs start with from;
// keepRev keeps its _rev (the writable member's own packument), and
// refused are the versions the member's policy left out of it. A version
// an earlier packument has, or an earlier member refused, is skipped, as
// is one whose tarball URL is not the member's.
func (m *merge) add(body []byte, from string, keepRev bool, refused map[string]bool) error {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(body, &doc); err != nil {
		return err
	}
	var versions, times map[string]json.RawMessage
	var tags map[string]string
	var modified string
	for k, dst := range map[string]any{"versions": &versions, "time": &times, "dist-tags": &tags, "modified": &modified} {
		if raw, ok := doc[k]; ok && !bytes.Equal(raw, []byte("null")) {
			if err := json.Unmarshal(raw, dst); err != nil {
				return err
			}
		}
	}
	// Every version is moved before anything is merged, so a packument
	// that fails leaves the merge as it was.
	moved := make(map[string]json.RawMessage, len(versions))
	for ver, manifest := range versions {
		if _, ok := m.versions[ver]; ok || m.refused[ver] {
			continue
		}
		mv, err := moveTarball(manifest, from, m.to)
		if errors.Is(err, errForeignTarball) {
			continue
		} else if err != nil {
			return err
		}
		moved[ver] = mv
	}
	if m.top == nil {
		m.top = map[string]json.RawMessage{}
		for k, v := range doc {
			if !merged[k] || (keepRev && k == "_rev") {
				m.top[k] = v
			}
		}
		for k, v := range times {
			if k != "created" && k != "modified" && versions[k] == nil {
				m.times[k] = v // "unpublished" and the like
			}
		}
	}
	for ver, manifest := range moved {
		m.versions[ver] = manifest
		if t, ok := times[ver]; ok {
			m.times[ver] = t
		}
	}
	for tag, ver := range tags {
		if _, ok := m.tags[tag]; !ok && !m.refused[ver] {
			m.tags[tag] = ver
		}
	}
	for ver := range refused {
		if _, ok := m.versions[ver]; !ok {
			m.refused[ver] = true
		}
	}
	var created, mod string
	if raw, ok := times["created"]; ok {
		_ = json.Unmarshal(raw, &created)
	}
	if raw, ok := times["modified"]; ok {
		_ = json.Unmarshal(raw, &mod)
	}
	if mod == "" {
		mod = modified
	}
	if created != "" && (m.created == "" || before(created, m.created)) {
		m.created = created
	}
	if mod != "" && (m.modified == "" || before(m.modified, mod)) {
		m.modified = mod
	}
	return nil
}

// repointLatest sets "latest" to the highest merged version when no
// member's "latest" survived: the one that would have won named a version
// an earlier member refused.
func (m *merge) repointLatest() {
	if _, ok := m.tags["latest"]; ok || len(m.versions) == 0 || len(m.refused) == 0 {
		return
	}
	if l := pickLatest(slices.Collect(maps.Keys(m.versions)), nil); l != "" {
		m.tags["latest"] = l
	}
}

// before reports whether timestamp a is before b, comparing as RFC 3339
// when both parse and as strings otherwise.
func before(a, b string) bool {
	ta, errA := time.Parse(time.RFC3339Nano, a)
	tb, errB := time.Parse(time.RFC3339Nano, b)
	if errA != nil || errB != nil {
		return a < b
	}
	return ta.Before(tb)
}

// moveTarball returns manifest with its dist.tarball moved from the
// member's URL prefix from to to, or errForeignTarball when it is not
// below from. dist.attestations.url moves the same way; attestations
// listed elsewhere are dropped, so the group never sends a client past
// itself.
func moveTarball(manifest json.RawMessage, from, to string) (json.RawMessage, error) {
	var man map[string]json.RawMessage
	if err := json.Unmarshal(manifest, &man); err != nil {
		return nil, err
	}
	var dist map[string]json.RawMessage
	if err := json.Unmarshal(man["dist"], &dist); err != nil {
		return nil, err
	}
	var tarball string
	if err := json.Unmarshal(dist["tarball"], &tarball); err != nil {
		return nil, err
	}
	rest, ok := strings.CutPrefix(tarball, from)
	if !ok {
		return nil, errForeignTarball
	}
	dist["tarball"], _ = json.Marshal(to + rest)
	if raw, ok := dist["attestations"]; ok {
		moved, keep := moveAttestations(raw, from, to)
		if keep {
			dist["attestations"] = moved
		} else {
			delete(dist, "attestations")
		}
	}
	var err error
	if man["dist"], err = marshal(dist); err != nil {
		return nil, err
	}
	return marshal(man)
}

// moveAttestations returns dist.attestations raw with its url moved from
// the member's URL prefix from to to, and false when it is not an object
// or its url is not below from.
func moveAttestations(raw json.RawMessage, from, to string) (json.RawMessage, bool) {
	var att map[string]json.RawMessage
	if json.Unmarshal(raw, &att) != nil || att == nil {
		return nil, false
	}
	var u string
	if json.Unmarshal(att["url"], &u) != nil {
		return nil, false
	}
	rest, ok := strings.CutPrefix(u, from)
	if !ok {
		return nil, false
	}
	att["url"], _ = json.Marshal(to + rest)
	moved, err := marshal(att)
	return moved, err == nil
}

// document returns the merged packument.
func (m *merge) document(abbreviated bool) ([]byte, error) {
	out := make(map[string]any, len(m.top)+4)
	for k, v := range m.top {
		out[k] = v
	}
	out["versions"] = m.versions
	out["dist-tags"] = m.tags
	if abbreviated {
		if m.modified != "" {
			out["modified"] = m.modified
		}
	} else {
		times := make(map[string]json.RawMessage, len(m.times)+2)
		for k, v := range m.times {
			times[k] = v
		}
		if m.created != "" {
			times["created"], _ = json.Marshal(m.created)
		}
		if m.modified != "" {
			times["modified"], _ = json.Marshal(m.modified)
		}
		out["time"] = times
	}
	return marshal(out)
}

// marshal encodes v as compact JSON without escaping HTML characters,
// which packuments carry in descriptions and readmes.
func marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}
