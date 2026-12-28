package pypi

// PyPI group repositories (M3) serve their members' projects from one
// index URL (internal/group has the member rules). Under
// /repository/<name>/:
//
//   - GET /simple/: the union of the members' project lists (proxies
//     have none; see the package documentation), sorted.
//   - GET /simple/<project>/: the members' pages merged, in PEP 691 JSON
//     or PEP 503 HTML by the Accept header, written by the same renderer
//     as proxy and hosted pages. Files are merged by file name (an
//     earlier member's file wins) in the order members list them, and
//     "versions" is the union; every file URL points at the group. If a
//     hosted member has the project, proxy members are not asked
//     (dependency confusion), so a public project that takes an internal
//     name never shows.
//   - GET /pypi/<project>/json and /pypi/<project>/<version>/json (the
//     JSON API, ADR 0104): the versions and files of the merged page, and
//     what the member the described version came from says about it.
//   - GET or HEAD /files/... and /integrity/.../provenance (PEP 740): the
//     first member that has the file, hosted members first; proxies only
//     when no hosted member has the project. A hosted member that has the
//     file answers its provenance itself, if empty, so a group never
//     serves another member's attestations for it. Provenance URLs on the
//     merged page point at the group, as file URLs do.
//   - POST /, POST /legacy/ (uploads) and DELETE /files/... go to
//     writable_member, which authorizes them against itself; without one,
//     405.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/group"
)

var _ format.GroupFormat = Format{}

// NewGroupHandler implements format.GroupFormat.
func (Format) NewGroupHandler(repo config.Repository, deps format.Deps) (http.Handler, error) {
	return NewGroup(repo, deps)
}

// GroupHandler serves one PyPI group repository. It is safe for
// concurrent use.
type GroupHandler struct {
	g    *group.Group
	deps format.Deps
}

// NewGroup returns the handler for repo, a pypi group repository that
// passed config validation, to be mounted at format.MountPath(repo.Name).
func NewGroup(repo config.Repository, deps format.Deps) (*GroupHandler, error) {
	if repo.Format != config.FormatPyPI {
		return nil, &formatError{repo: repo.Name, got: repo.Format}
	}
	g, err := group.New(repo, deps, format.WriteTextError)
	if err != nil {
		return nil, err
	}
	return &GroupHandler{g: g, deps: deps}, nil
}

type formatError struct{ repo, got string }

func (e *formatError) Error() string {
	return "pypi: repository " + e.repo + " has format " + e.got + ", not " + config.FormatPyPI
}

// jsonAccept asks a member for its PEP 691 JSON page.
var jsonAccept = http.Header{"Accept": {mediaJSON}}

// ServeHTTP implements http.Handler.
func (h *GroupHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rest, ok := strings.CutPrefix(r.URL.EscapedPath(), strings.TrimSuffix(h.g.Mount(), "/"))
	if !ok {
		format.WriteTextError(w, http.StatusNotFound, "not found")
		return
	}
	if rest == "/" || rest == "/legacy/" || rest == "/legacy" || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
		h.g.Forward(w, r, rest)
		return
	}
	rt, err := parsePath(rest)
	if err != nil {
		format.WriteTextError(w, http.StatusNotFound, "not found")
		return
	}
	switch rt.kind {
	case routeRoot:
		h.serveProjects(w, r)
	case routeRedirect:
		w.Header().Set("Location", h.g.URL(r)+projectPath(rt.project))
		w.WriteHeader(http.StatusMovedPermanently)
	case routeProject:
		h.serveProject(w, r, rt.project)
	case routeJSON:
		h.serveJSON(w, r, rt)
	case routeFile, routeIntegrity:
		if !h.g.AuthorizeRead(w, r, rt.project) {
			return
		}
		h.g.Serve(w, r, rest, &group.Probe{Name: rt.project, Sub: projectPath(rt.project), Header: jsonAccept})
	}
}

// serveProjects answers /simple/: the union of the members' lists.
func (h *GroupHandler) serveProjects(w http.ResponseWriter, r *http.Request) {
	media, ok := negotiated(w, r)
	if !ok || !h.g.AuthorizeRead(w, r, "") {
		return
	}
	buf := h.g.Buffers()
	defer buf.Release()
	hits, fail := h.g.Collect(r, buf, "", http.MethodGet, "/simple/", jsonAccept)
	if len(hits) == 0 && fail != nil {
		h.g.Relay(w, r, fail)
		return
	}
	seen := map[string]bool{}
	names := []string{}
	for _, resp := range hits {
		var list struct {
			Projects []struct {
				Name string `json:"name"`
			} `json:"projects"`
		}
		if err := json.Unmarshal(resp.Body, &list); err != nil {
			h.g.Log().WarnContext(r.Context(), "pypi: group: member project list does not decode; left out",
				"repo", h.g.Name(), "member", resp.Member.Name, "err", err)
			continue
		}
		for _, p := range list.Projects {
			if !seen[p.Name] && validProject(p.Name) && h.g.CanRead(r, p.Name) {
				seen[p.Name] = true
				names = append(names, p.Name)
			}
		}
	}
	slices.Sort(names)
	writeProjectList(w, r, media, h.g.URL(r), names, h.deps.BaseURL, h.deps.TrustedProxies)
}

// serveProject answers the merged page of project.
func (h *GroupHandler) serveProject(w http.ResponseWriter, r *http.Request, project string) {
	media, ok := negotiated(w, r)
	if !ok || !h.g.AuthorizeRead(w, r, project) {
		return
	}
	buf := h.g.Buffers()
	defer buf.Release()
	merged, sum, ok := h.collectProject(w, r, buf, project)
	if !ok {
		return
	}
	doc := merged.doc
	base := h.g.URL(r)
	v := &view{
		media: media, project: project, sum: sum, refused: map[string]bool{}, refusedFiles: map[string]bool{},
		fileURL:       func(ver, file string) string { return base + filePath(project, ver, file) },
		provenanceURL: func(ver, file string) string { return base + integrityPath(project, ver, file) },
	}
	var body bytes.Buffer
	if err := render(bytes.NewReader(doc), &body, v); err != nil {
		h.g.Log().ErrorContext(r.Context(), "pypi: group: merged page does not render", "repo", h.g.Name(), "project", project, "err", err)
		format.WriteTextError(w, http.StatusInternalServerError, "internal error")
		return
	}
	sumBody := sha256.Sum256(body.Bytes())
	etag := `"` + hex.EncodeToString(sumBody[:16]) + `"`
	hdr := w.Header()
	h.g.SetMetadataCaching(hdr)
	hdr.Set("ETag", etag)
	setPageType(hdr, media)
	if format.ETagMatches(r.Header.Get("If-None-Match"), etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	hdr.Set("Content-Length", strconv.Itoa(body.Len()))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body.Bytes())
	}
}

// collectProject merges the members' pages of project and scans the result,
// or answers the request itself and returns false.
func (h *GroupHandler) collectProject(w http.ResponseWriter, r *http.Request, buf *group.Buffers, project string) (mergedPage, *summary, bool) {
	hits, fail := h.g.Collect(r, buf, project, http.MethodGet, projectPath(project), jsonAccept)
	if len(hits) == 0 {
		if fail == nil {
			format.WriteTextError(w, http.StatusNotFound, "not found: "+project)
			return mergedPage{}, nil, false
		}
		h.g.Relay(w, r, fail)
		return mergedPage{}, nil, false
	}
	merged := h.mergePages(r, project, hits)
	sum, err := scan(bytes.NewReader(merged.doc), project, "")
	if err != nil {
		h.g.Log().ErrorContext(r.Context(), "pypi: group: merged page does not scan", "repo", h.g.Name(), "project", project, "err", err)
		format.WriteTextError(w, http.StatusInternalServerError, "internal error")
		return mergedPage{}, nil, false
	}
	return merged, sum, true
}

// serveJSON answers a JSON API request (ADR 0104). The member that has the
// first file of the version described on the merged page describes it: the
// one an installer that reads the page takes the version from.
func (h *GroupHandler) serveJSON(w http.ResponseWriter, r *http.Request, rt route) {
	if !h.g.AuthorizeRead(w, r, rt.project) {
		return
	}
	buf := h.g.Buffers()
	defer buf.Release()
	merged, sum, ok := h.collectProject(w, r, buf, rt.project)
	if !ok {
		return
	}
	d := &jsonDocument{project: rt.project, names: sum.spellings(), lastSerial: sum.lastSerial}
	if rt.version != "" {
		if d.key = sum.find(rt.version); d.key == "" {
			h.noVersion(w, r, buf, rt, merged)
			return
		}
	}
	fail := func(err error) {
		h.g.Log().ErrorContext(r.Context(), "pypi: group: JSON API document", "repo", h.g.Name(), "project", rt.project, "err", err)
		format.WriteTextError(w, http.StatusInternalServerError, "internal error")
	}
	var err error
	if d.files, err = collectFiles(bytes.NewReader(merged.doc), rt.project, func(key, _ string) bool {
		return rt.version == "" || key == d.key
	}); err != nil {
		fail(err)
		return
	}
	if rt.version == "" {
		if len(sum.order) == 0 {
			format.WriteTextError(w, http.StatusNotFound, "not found: "+rt.project+" has no files")
			return
		}
		d.keys = sortedVersions(sum.order)
		d.key = newest(d.keys, d.files)
	}
	member := merged.from[d.key]
	resp := h.g.Fetch(r, buf, member, http.MethodGet, jsonPath(rt.project, d.key), nil)
	if resp.Result() != group.ResultHit {
		h.g.Relay(w, r, resp)
		return
	}
	if d.described, err = decodeDescribed(resp.Body, rt.project, d.key); err != nil {
		fail(fmt.Errorf("member %s: %w", member.Name, err))
		return
	}
	d.vulnerabilities = withoutFixes(d.vulnerabilities, func(ver string) bool {
		_, out := merged.refused[versionKey(ver)]
		return out
	})
	d.finish()
	base := h.g.URL(r)
	d.fileURL = func(ver, file string) string { return base + filePath(rt.project, ver, file) }
	h.g.SetMetadataCaching(w.Header())
	if err := d.serve(w, r, 0); err != nil {
		h.g.Log().ErrorContext(r.Context(), "pypi: group: JSON API document failed", "repo", h.g.Name(), "project", rt.project, "err", err)
		panic(http.ErrAbortHandler)
	}
}

// noVersion answers for a version that is not on the merged page: with the
// refusal of the member that left it out, or 404.
func (h *GroupHandler) noVersion(w http.ResponseWriter, r *http.Request, buf *group.Buffers, rt route, merged mergedPage) {
	for _, key := range slices.Sorted(maps.Keys(merged.refused)) {
		if !sameVersion(key, rt.version) {
			continue
		}
		if resp := h.g.Fetch(r, buf, merged.refused[key], http.MethodGet, jsonPath(rt.project, key), nil); resp.Result() != group.ResultHit {
			h.g.Relay(w, r, resp)
			return
		}
		break
	}
	format.WriteTextError(w, http.StatusNotFound, "not found: "+rt.project+"=="+rt.version)
}

// mergedPage is what mergePages makes of the members' pages.
type mergedPage struct {
	// doc is the PEP 691 document.
	doc []byte
	// from is the member whose file of a version comes first, and refused
	// the first member whose policy refused a version, by versionKey.
	from, refused map[string]format.Member
}

// mergePages merges the members' PEP 691 pages of project into one PEP
// 691 document: files by file name, an earlier member's winning, in the
// order the members list them; "versions" the union in first-seen order;
// "project-status" the first member's. The versions and files a member's
// policy refused (format.HeaderRefusedVersions, HeaderRefusedFiles) are
// left out of every later member's contribution. A page that does not
// decode is left out (and logged).
func (h *GroupHandler) mergePages(r *http.Request, project string, hits []*group.Response) mergedPage {
	type page struct {
		ProjectStatus json.RawMessage   `json:"project-status,omitempty"`
		Versions      []string          `json:"versions"`
		Files         []json.RawMessage `json:"files"`
	}
	out := struct {
		Meta struct {
			APIVersion string `json:"api-version"`
		} `json:"meta"`
		Name string `json:"name"`
		page
	}{Name: project}
	out.Meta.APIVersion = apiVersion
	out.Versions, out.Files = []string{}, []json.RawMessage{}
	files, versions := map[string]bool{}, map[string]bool{}
	refusedFiles := map[string]bool{}
	from, refused := map[string]format.Member{}, map[string]format.Member{}
	isRefused := func(key string) bool {
		_, ok := refused[key]
		return ok
	}
	for _, resp := range hits {
		var p page
		err := json.Unmarshal(resp.Body, &p)
		resp.Body = nil // decoded: p is all that is needed now
		if err != nil {
			h.g.Log().WarnContext(r.Context(), "pypi: group: member page does not decode; left out",
				"repo", h.g.Name(), "member", resp.Member.Name, "project", project, "err", err)
			continue
		}
		if out.ProjectStatus == nil {
			out.ProjectStatus = p.ProjectStatus
		}
		for _, raw := range p.Files {
			var f struct {
				Filename string `json:"filename"`
			}
			if json.Unmarshal(raw, &f) != nil || f.Filename == "" || files[f.Filename] || refusedFiles[f.Filename] {
				continue
			}
			if v, ok := fileVersion(project, f.Filename); ok {
				key := versionKey(v)
				if isRefused(key) {
					continue
				}
				if _, seen := from[key]; !seen {
					from[key] = resp.Member
				}
			}
			files[f.Filename] = true
			out.Files = append(out.Files, raw)
		}
		for _, v := range p.Versions {
			if !versions[v] && !isRefused(versionKey(v)) {
				versions[v] = true
				out.Versions = append(out.Versions, v)
			}
		}
		for key := range format.List(resp.Header, format.HeaderRefusedVersions) {
			if !isRefused(key) {
				refused[key] = resp.Member
			}
		}
		maps.Copy(refusedFiles, format.List(resp.Header, format.HeaderRefusedFiles))
	}
	b, _ := json.Marshal(out)
	return mergedPage{doc: b, from: from, refused: refused}
}
