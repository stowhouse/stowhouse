package npm

// npm audit (ADR 0069). npm sends the names and versions of a whole
// dependency tree and gets the advisories that affect them:
//
//   - POST /-/npm/v1/security/advisories/bulk: {"<name>": ["<version>"]},
//     answered {"<name>": [advisory]}. npm 7 and later.
//   - POST /-/npm/v1/security/audits and /audits/quick: the older form, a
//     lockfile's tree, answered with a report. npm 6, pnpm up to 10, and
//     npm when the first fails. (yarn 1 sends it to the public registry,
//     whatever its configuration says.)
//
// The bodies are gzipped. A proxy asks its upstream, always with the bulk
// request, which it writes itself: the older form's project name, its
// ranges and its git URLs never leave. Nor does a name that is internal
// (policy.Engine.InternalNames) or that the upstream patterns refuse. How
// many were held back is said in an npm-notice header, which npm prints: an
// audit that skipped packages must not pass for a clean one.
//
// A group asks each of its proxies and merges the advisories. Every proxy
// is asked every name, as for a packument (group.Collect), so an audit tells
// no upstream a name that installing did not. A hosted repository has no
// upstream and answers 404.

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/group"
	"github.com/stowhouse/stowhouse/internal/upstream"
	"github.com/stowhouse/stowhouse/internal/version"
)

// Paths of the audit endpoints, below a repository's mount.
const (
	auditBulkPath  = "/-/npm/v1/security/advisories/bulk"
	auditFullPath  = "/-/npm/v1/security/audits"
	auditQuickPath = "/-/npm/v1/security/audits/quick"
)

// Audit limits. A tree of a few thousand packages is some 100 KB in the
// bulk form and a few MB in the older one.
const (
	// maxAuditBody bounds a request body, both as sent and unpacked.
	maxAuditBody = 8 << 20
	// maxAuditEntries bounds the package versions in a request, and the
	// nodes of the older form's tree.
	maxAuditEntries = 100_000
	// maxAuditAnswer bounds an upstream's answer.
	maxAuditAnswer = 16 << 20
	// maxAuditPathBytes bounds what the places of the older form's packages
	// add up to: a deep tree's are far longer than its body.
	maxAuditPathBytes = 64 << 20
	// maxAuditPaths bounds the places the older report lists per version.
	maxAuditPaths = 20
)

// IsAudit reports whether r, whose escaped path below a repository's mount
// is rest, is an npm audit: a POST that only reads, which the server's
// guard must decide as a read.
func IsAudit(r *http.Request, rest string) bool {
	return r.Method == http.MethodPost && isAuditPath(rest)
}

func isAuditPath(rest string) bool {
	return rest == auditBulkPath || rest == auditFullPath || rest == auditQuickPath
}

// auditRequest is a parsed audit.
type auditRequest struct {
	// packages are the versions asked about by name, sorted.
	packages map[string][]string
	// tree is set for the older form, which is answered with a report.
	tree *auditTree
}

// auditTree is where the older form's packages are in its tree.
type auditTree struct {
	nodes int
	// pathBytes is the length of every node's place together.
	pathBytes int
	// paths are, by name and version, the first maxAuditPaths places of
	// the package ("a>b"), and count all of them.
	paths map[[2]string][]string
	count map[[2]string]int
}

// auditNode is a node of the older form's tree. A name's version is a
// version, or for an alias "npm:<name>@<version>", or a URL.
type auditNode struct {
	Version      string               `json:"version"`
	Dependencies map[string]auditNode `json:"dependencies"`
}

// readAudit reads the audit request r, answering a bad one itself.
func readAudit(w http.ResponseWriter, r *http.Request, rest string) (*auditRequest, bool) {
	refuse := func(status int, msg string) (*auditRequest, bool) {
		format.WriteJSONError(w, status, msg)
		return nil, false
	}
	var body io.Reader = http.MaxBytesReader(w, r.Body, maxAuditBody)
	switch enc := strings.ToLower(r.Header.Get("Content-Encoding")); enc {
	case "", "identity":
	case "gzip", "x-gzip":
		zr, err := gzip.NewReader(body)
		if err != nil {
			return refuse(http.StatusBadRequest, "the body is not gzip")
		}
		body = zr
	default:
		return refuse(http.StatusUnsupportedMediaType, "send the body plain or with Content-Encoding: gzip")
	}
	b, err := io.ReadAll(io.LimitReader(body, maxAuditBody+1))
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge) || len(b) > maxAuditBody:
		return refuse(http.StatusRequestEntityTooLarge, fmt.Sprintf("an audit request may have at most %d bytes", maxAuditBody))
	case err != nil:
		return refuse(http.StatusBadRequest, "the body could not be read")
	}
	q := &auditRequest{packages: map[string][]string{}}
	if rest == auditBulkPath {
		err = json.Unmarshal(b, &q.packages)
	} else {
		var root auditNode
		if err = json.Unmarshal(b, &root); err == nil {
			q.tree = &auditTree{paths: map[[2]string][]string{}, count: map[[2]string]int{}}
			err = q.walk(root, "")
		}
	}
	if errors.Is(err, errAuditTree) {
		return refuse(http.StatusRequestEntityTooLarge, "the audit's dependency tree is too large")
	}
	if err != nil {
		return refuse(http.StatusBadRequest, "the body is not an npm audit request")
	}
	n := 0
	for name, versions := range q.packages {
		// A version that is none is a URL or a path: it has no advisories,
		// and where a project gets its packages is its own business.
		versions = slices.DeleteFunc(versions, func(v string) bool { _, err := version.ParseSemVer(v); return err != nil })
		slices.Sort(versions)
		if versions = slices.Compact(versions); len(versions) == 0 {
			delete(q.packages, name)
			continue
		}
		q.packages[name] = versions
		n += len(versions)
	}
	if n > maxAuditEntries {
		return refuse(http.StatusRequestEntityTooLarge, fmt.Sprintf("an audit may ask about at most %d package versions", maxAuditEntries))
	}
	return q, true
}

var errAuditTree = errors.New("npm: audit tree too large")

// walk adds the packages below n, which is at path, to q.
func (q *auditRequest) walk(n auditNode, path string) error {
	for name, d := range n.Dependencies {
		if q.tree.nodes++; q.tree.nodes > maxAuditEntries {
			return errAuditTree
		}
		if q.tree.pathBytes += len(path) + 1 + len(name); q.tree.pathBytes > maxAuditPathBytes {
			return errAuditTree
		}
		at := name
		if path != "" {
			at = path + ">" + name
		}
		v := d.Version
		if alias, ok := strings.CutPrefix(v, "npm:"); ok {
			if i := strings.LastIndexByte(alias, '@'); i > 0 {
				name, v = alias[:i], alias[i+1:]
			}
		}
		// pnpm's roots are named "." and the like: no package, but its
		// dependencies are.
		if validName(name) == nil && v != "" {
			q.packages[name] = append(q.packages[name], v)
			k := [2]string{name, v}
			if q.tree.count[k]++; q.tree.count[k] <= maxAuditPaths {
				q.tree.paths[k] = append(q.tree.paths[k], at)
			}
		}
		if err := q.walk(d, at); err != nil {
			return err
		}
	}
	return nil
}

// advisories are an upstream's advisories by package name.
type advisories map[string][]json.RawMessage

// serveAudit answers an audit through the proxy.
func (h *Handler) serveAudit(w http.ResponseWriter, r *http.Request, rest string) {
	q, ok := readAudit(w, r, rest)
	if !ok {
		return
	}
	ctx := r.Context()
	held, err := h.withhold(ctx, q.packages)
	if err != nil {
		h.log.ErrorContext(ctx, "npm: audit refused: cannot tell which names are internal", "repo", h.repo, "err", err)
		format.WriteJSONError(w, http.StatusServiceUnavailable, "the audit was not sent: which names are internal cannot be read now")
		return
	}
	found := advisories{}
	if len(q.packages) > 0 {
		if found, err = h.askAudit(ctx, q.packages); errors.Is(err, upstream.ErrNotFound) {
			format.WriteJSONError(w, http.StatusNotFound, "the upstream registry of this repository offers no audit")
			return
		} else if err != nil {
			h.upstreamFailed(ctx, w, "audit", err)
			return
		}
	}
	if _, ok := auth.ReadAuthorizedBy(ctx, h.repo); ok {
		format.SetList(w.Header(), format.HeaderAuditWithheld, held)
	} else {
		auditNotice(w, r, len(held))
	}
	q.answer(w, found)
}

// withhold removes from packages the names that must not leave, and
// returns them.
func (h *Handler) withhold(ctx context.Context, packages map[string][]string) ([]string, error) {
	internal, err := h.deps.Policy.InternalNames(ctx, config.FormatNPM, slices.Collect(maps.Keys(packages)))
	if err != nil {
		return nil, err
	}
	var held []string
	for name := range packages {
		if _, refused := h.patterns.Refusal(name); refused || internal[name] || validName(name) != nil {
			held = append(held, name)
			delete(packages, name)
		}
	}
	return held, nil
}

// askAudit asks the upstream for the advisories of packages. What it
// answers about other names is dropped.
func (h *Handler) askAudit(ctx context.Context, packages map[string][]string) (advisories, error) {
	body, err := json.Marshal(packages)
	if err != nil {
		return nil, err
	}
	b, err := h.deps.Upstream.Post(ctx, auditBulkPath, body, maxAuditAnswer)
	if err != nil {
		return nil, err
	}
	var found advisories
	if err := json.Unmarshal(b, &found); err != nil {
		return nil, fmt.Errorf("%w: the audit answer is malformed: %w", upstream.ErrUnavailable, err)
	}
	maps.DeleteFunc(found, func(name string, a []json.RawMessage) bool { return packages[name] == nil || len(a) == 0 })
	return found, nil
}

// auditNotice says that n packages were not audited. A client without
// credentials is not told: on a proxy open to everyone, which names are
// internal is not theirs to learn (ADR 0070).
func auditNotice(w http.ResponseWriter, r *http.Request, n int) {
	if n == 0 || auth.IdentityFrom(r.Context()).IsAnonymous() {
		return
	}
	what := "1 package was not audited: its name is"
	if n > 1 {
		what = fmt.Sprintf("%d packages were not audited: their names are", n)
	}
	w.Header().Set("npm-notice", what+" internal or excluded in stowhouse, and was not sent to the upstream registry")
}

// answer writes found in the form q asked for.
func (q *auditRequest) answer(w http.ResponseWriter, found advisories) {
	w.Header().Set("Cache-Control", "no-store")
	if q.tree == nil {
		if found == nil {
			found = advisories{}
		}
		writeJSONBody(w, http.StatusOK, found)
		return
	}
	writeJSONBody(w, http.StatusOK, q.report(found))
}

// serveAudit answers an audit through the group: the advisories of every
// proxy member that offers an audit.
func (h *GroupHandler) serveAudit(w http.ResponseWriter, r *http.Request, rest string) {
	if !h.g.AuthorizeRead(w, r, "") {
		return
	}
	q, ok := readAudit(w, r, rest)
	if !ok {
		return
	}
	var proxies []format.Member
	for _, m := range h.g.Members() {
		switch m.Type {
		case config.TypeProxy:
			proxies = append(proxies, m)
		case config.TypeHosted:
		default:
			// Not served now. It may be a hosted one, whose names the
			// proxies then do not know to hold back.
			w.Header().Set("Cache-Control", "no-store")
			format.WriteJSONError(w, http.StatusServiceUnavailable, "member "+m.Name+" of the group is not available, so nothing was audited")
			return
		}
	}
	// held counts, by name, the proxies that did not send it.
	held := map[string]int{}
	excluded := 0
	for name := range q.packages {
		if h.g.Exclusive(name) {
			excluded++
			delete(q.packages, name)
		}
	}
	body, err := json.Marshal(q.packages)
	if err != nil {
		format.WriteJSONError(w, http.StatusInternalServerError, "internal error")
		return
	}
	buf := h.g.Buffers()
	defer buf.Release()
	found := advisories{}
	answered := 0
	for _, m := range proxies {
		resp := h.g.Post(r, buf, m, auditBulkPath, body, http.Header{"Accept": {contentTypeJSON}, "Content-Type": {contentTypeJSON}})
		switch resp.Result() {
		case group.ResultMiss:
			// Its upstream has no audit, as private registries often have
			// none.
			continue
		case group.ResultHit:
		default:
			h.g.Relay(w, r, resp)
			return
		}
		var a advisories
		if err := json.Unmarshal(resp.Body, &a); err != nil {
			format.WriteJSONError(w, http.StatusBadGateway, "member "+m.Name+" answered an audit the group cannot read")
			return
		}
		answered++
		found.merge(a)
		for name := range format.List(resp.Header, format.HeaderAuditWithheld) {
			held[name]++
		}
	}
	if answered == 0 {
		format.WriteJSONError(w, http.StatusNotFound, "no member of this group offers an audit; it takes a proxy whose upstream does")
		return
	}
	for _, n := range held {
		if n == answered {
			excluded++
		}
	}
	auditNotice(w, r, excluded)
	q.answer(w, found)
}

// merge adds b's advisories that a does not have, by their id.
func (a advisories) merge(b advisories) {
	for name, list := range b {
		seen := map[string]bool{}
		for _, x := range a[name] {
			seen[advisoryKey(x)] = true
		}
		for _, x := range list {
			if k := advisoryKey(x); !seen[k] {
				seen[k] = true
				a[name] = append(a[name], x)
			}
		}
	}
}

func advisoryKey(raw json.RawMessage) string {
	var a struct {
		ID json.RawMessage `json:"id"`
	}
	if json.Unmarshal(raw, &a) != nil || len(a.ID) == 0 {
		return string(raw)
	}
	return string(a.ID)
}

// auditReport is the answer to the older form: what npm 6 and pnpm read of
// it.
type auditReport struct {
	Actions    []auditAction              `json:"actions"`
	Advisories map[string]auditedAdvisory `json:"advisories"`
	Muted      []struct{}                 `json:"muted"`
	Metadata   auditMetadata              `json:"metadata"`
}

// auditAction is a "review": stowhouse does not work out which update
// fixes an advisory.
type auditAction struct {
	Action   string          `json:"action"`
	Module   string          `json:"module"`
	Resolves []auditResolves `json:"resolves"`
}

type auditResolves struct {
	ID       json.RawMessage `json:"id"`
	Path     string          `json:"path"`
	Dev      bool            `json:"dev"`
	Optional bool            `json:"optional"`
	Bundled  bool            `json:"bundled"`
}

// auditedAdvisory is an advisory of the bulk answer with what the report
// adds.
type auditedAdvisory struct {
	ID         json.RawMessage `json:"id"`
	Title      string          `json:"title"`
	URL        string          `json:"url"`
	Severity   string          `json:"severity"`
	Module     string          `json:"module_name"`
	Vulnerable string          `json:"vulnerable_versions"`
	Patched    string          `json:"patched_versions"`
	Findings   []auditFinding  `json:"findings"`
	CWE        json.RawMessage `json:"cwe,omitempty"`
	CVSS       json.RawMessage `json:"cvss,omitempty"`
	CVEs       []string        `json:"cves"`
}

type auditFinding struct {
	Version string   `json:"version"`
	Paths   []string `json:"paths"`
}

type auditMetadata struct {
	Vulnerabilities map[string]int `json:"vulnerabilities"`
	Dependencies    int            `json:"dependencies"`
	Dev             int            `json:"devDependencies"`
	Optional        int            `json:"optionalDependencies"`
	Total           int            `json:"totalDependencies"`
}

// report is found as the older form's answer.
func (q *auditRequest) report(found advisories) auditReport {
	r := auditReport{Actions: []auditAction{}, Advisories: map[string]auditedAdvisory{}, Muted: []struct{}{},
		Metadata: auditMetadata{Vulnerabilities: map[string]int{"info": 0, "low": 0, "moderate": 0, "high": 0, "critical": 0},
			Dependencies: q.tree.nodes, Total: q.tree.nodes}}
	for _, name := range slices.Sorted(maps.Keys(found)) {
		act := auditAction{Action: "review", Module: name}
		for _, raw := range found[name] {
			var a auditedAdvisory
			if json.Unmarshal(raw, &a) != nil || len(a.ID) == 0 {
				continue
			}
			a.Module, a.Findings, a.CVEs = name, []auditFinding{}, []string{}
			a.Severity, a.Vulnerable = cmp.Or(a.Severity, "high"), cmp.Or(a.Vulnerable, "*")
			a.Patched = patchedVersions(a.Vulnerable)
			for _, v := range q.packages[name] {
				if !inVulnerable(a.Vulnerable, v) {
					continue
				}
				k := [2]string{name, v}
				a.Findings = append(a.Findings, auditFinding{Version: v, Paths: q.tree.paths[k]})
				for _, p := range q.tree.paths[k] {
					act.Resolves = append(act.Resolves, auditResolves{ID: a.ID, Path: p})
				}
				r.Metadata.Vulnerabilities[a.Severity] += q.tree.count[k]
			}
			if len(a.Findings) > 0 {
				r.Advisories[string(bytes.Trim(a.ID, `"`))] = a
			}
		}
		if len(act.Resolves) > 0 {
			r.Actions = append(r.Actions, act)
		}
	}
	return r
}

// inVulnerable reports whether v is in rng, an advisory's
// vulnerable_versions: alternatives joined by "||", each comparators
// joined by spaces ("<1.2.3", ">=2.0.0 <2.1.4"). A range written in any
// other way counts as holding v, which the upstream listed the advisory for.
func inVulnerable(rng, v string) bool {
	for alt := range strings.SplitSeq(rng, "||") {
		in := true
		for _, c := range comparators(alt) {
			parsed, err := version.ParseRange(version.SchemeSemVer, c)
			if err != nil {
				return true
			}
			if ok, err := parsed.Contains(v); err != nil {
				return true
			} else if !ok {
				in = false
			}
		}
		if in {
			return true
		}
	}
	return false
}

// comparators splits "> 1.0.0 <=2.0.0" into ">1.0.0" and "<=2.0.0", and a
// bare version into "=" it. "*" is no comparator.
func comparators(alt string) []string {
	var out []string
	op := ""
	for _, f := range strings.Fields(alt) {
		if strings.Trim(f, "<>=") == "" {
			op = f
			continue
		}
		if f = op + f; f == "*" {
			continue
		}
		op = ""
		if f[0] >= '0' && f[0] <= '9' {
			f = "=" + f
		}
		out = append(out, f)
	}
	return out
}

// patchedVersions is the first version past the last vulnerable range, as
// ">=1.2.3", or "<0.0.0", which the clients read as no patch, when the range
// does not name one.
func patchedVersions(rng string) string {
	if i := strings.LastIndex(rng, "||"); i >= 0 {
		rng = rng[i+2:]
	}
	cs := comparators(rng)
	if len(cs) == 0 {
		return "<0.0.0"
	}
	if v, ok := strings.CutPrefix(cs[len(cs)-1], "<"); ok && v[0] != '=' {
		return ">=" + v
	}
	return "<0.0.0"
}
