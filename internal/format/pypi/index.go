package pypi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// maxRefusalExamples is how many refused versions the 403 for a project
// whose every version is refused lists by name and reason.
const maxRefusalExamples = 3

// serveProject answers a project page request: negotiate the
// representation, fetch (or reuse) the cached JSON page, scan it, evaluate
// every version, then stream the rewritten page.
func (h *Handler) serveProject(w http.ResponseWriter, r *http.Request, project string) {
	ctx := r.Context()
	media, ok := negotiate(r.Header.Values("Accept"))
	if !ok {
		w.Header().Set("Vary", "Accept")
		format.WriteTextError(w, http.StatusNotAcceptable,
			"not acceptable: this index serves "+mediaJSON+", "+mediaHTMLv1+" and "+mediaHTML)
		return
	}
	doc, err := h.index(ctx, project)
	if err != nil {
		h.upstreamFailed(ctx, w, project, err)
		return
	}
	if doc.Stale {
		h.log.InfoContext(ctx, "pypi: serving stale project page", "repo", h.repo, "project", project, "err", doc.UpstreamErr)
	}
	sum, err := scan(doc.Body, project, "")
	_ = doc.Body.Close()
	if err != nil {
		h.documentFailed(ctx, w, project, doc, err)
		return
	}
	if !h.nameMatches(ctx, w, project, sum.name) {
		return
	}

	h.writePage(w, r, project, media, sum, doc, func() (io.ReadCloser, error) {
		body, _, err := h.deps.Blobs.Get(ctx, doc.Digest)
		return body, err
	}, func(err error) { h.documentFailed(ctx, w, project, doc, err) })
}

// writePage answers a project page from sum, the scan of a PEP 691 JSON
// document (a proxy's cached upstream page, a hosted repository's page
// built from its files), whose digest doc carries: it evaluates every
// version, answers 403 when policy refuses them all, and otherwise streams
// the page in media rendered from the document open returns. openFailed
// answers a failure to open it. A proxy and a hosted repository share it,
// so both apply policy and write pages alike.
func (h *Handler) writePage(w http.ResponseWriter, r *http.Request, project, media string, sum *summary,
	doc *upstream.Document, open func() (io.ReadCloser, error), openFailed func(error)) {
	ctx := r.Context()
	refused, refusedFiles, wouldRefuse, err := h.evaluateAll(ctx, r, project, sum)
	if err != nil {
		if ctx.Err() == nil {
			h.log.ErrorContext(ctx, "pypi: policy evaluation failed", "repo", h.repo, "project", project, "err", err)
			format.WriteTextError(w, http.StatusInternalServerError, "internal error")
		}
		return
	}
	if len(sum.order) > 0 && len(refused) == len(sum.order) {
		format.WriteTextError(w, http.StatusForbidden, allRefusedMessage(project, sum.order, refused))
		return
	}

	base := format.RepoURL(r, h.deps.BaseURL, h.deps.TrustedProxies, h.repo)
	v := &view{
		media:         media,
		project:       project,
		sum:           sum,
		refused:       make(map[string]bool, len(refused)),
		refusedFiles:  refusedFiles,
		fileURL:       func(ver, file string) string { return base + filePath(project, ver, file) },
		provenanceURL: func(ver, file string) string { return base + integrityPath(project, ver, file) },
	}
	for key := range refused {
		v.refused[key] = true
	}

	etag := pageETag(doc, media, base, v.refused, v.refusedFiles, wouldRefuse)
	hdr := w.Header()
	if format.GroupRead(r, h.repo) {
		// For a group: what policy left out, so the group leaves it out of
		// later members' pages too.
		format.SetList(hdr, format.HeaderRefusedVersions, slices.Sorted(maps.Keys(v.refused)))
		format.SetList(hdr, format.HeaderRefusedFiles, slices.Sorted(maps.Keys(v.refusedFiles)))
	}
	format.SetMetadataCaching(hdr, h.deps.BaseURL, h.deps.TrustedProxies)
	format.SetDryRunCount(hdr, len(wouldRefuse))
	hdr.Set("ETag", etag)
	setPageType(hdr, media)
	if etagMatches(r.Header.Get("If-None-Match"), etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	body, err := open()
	if err != nil {
		hdr.Del("ETag")
		openFailed(err)
		return
	}
	defer body.Close()
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	if err := render(body, w, v); err != nil {
		// The status is sent; the only honest signal left is to cut the
		// response short so the client does not take a truncated page.
		h.log.ErrorContext(ctx, "pypi: project page rewrite failed mid-response", "repo", h.repo, "project", project, "err", err)
		panic(http.ErrAbortHandler)
	}
}

// evaluateAll evaluates every version in s with one policy.EvaluateMany,
// then judges each file of every allowed version by its own upload-time
// (policy.Engine.EvaluateUpload, the per-file min-age check). It returns the
// refused versions (by versionKey) mapped to "rule: reason" and the files
// refused on their own, by name. A version whose every file is refused is
// refused too, so it leaves the "versions" list. A version string that is
// not valid coordinates is refused without evaluation. Following the audit
// volume rule, only refusals and dry-run findings are audited (a file's
// dry-run finding only when its version does not already carry it); plain
// allows are counted by the policy Observer alone. When the repository is
// in policy dry-run, wouldRefuse holds the versions with a would-refuse
// finding of their own or on any of their files (nil otherwise).
func (h *Handler) evaluateAll(ctx context.Context, r *http.Request, project string, s *summary) (refused map[string]string, refusedFiles, wouldRefuse map[string]bool, err error) {
	return h.evaluate(ctx, r, project, s, s.order, meta.AskedListing)
}

// evaluate is evaluateAll for the versions of s named by keys only. asked is
// what the client asked for, as the audit log records it (meta.AuditEvent),
// or "" to audit nothing: nobody asked for a version that is judged only to
// know whether another's document may name it.
func (h *Handler) evaluate(ctx context.Context, r *http.Request, project string, s *summary, keys []string, asked string) (refused map[string]string, refusedFiles, wouldRefuse map[string]bool, err error) {
	refused = map[string]string{}
	refusedFiles = map[string]bool{}
	cs := make([]coord.Coordinates, 0, len(keys))
	for _, key := range keys {
		c := coord.Coordinates{Ecosystem: config.FormatPyPI, Name: project, Version: key}
		if policy.CheckCoordinates(c) != nil {
			refused[key] = "invalid version"
			continue
		}
		cs = append(cs, c)
	}
	results, err := h.deps.Policy.EvaluateMany(ctx, cs, publishTimes(s.releases))
	if err != nil {
		return nil, nil, nil, err
	}
	req := format.AuditRequest(r, h.repo, h.deps.TrustedProxies)
	dryRun := h.deps.Policy.DryRun()
	markWould := func(key string, res policy.Result) {
		if dryRun && res.WouldRefuse() {
			if wouldRefuse == nil {
				wouldRefuse = map[string]bool{}
			}
			wouldRefuse[key] = true
		}
	}
	for _, res := range results {
		key := res.Coordinates.Version
		res.Listed = asked == meta.AskedListing
		if asked != "" {
			h.auditPage(ctx, req, res)
		}
		markWould(key, res)
		if res.Refused() {
			refused[key] = refusalText(res)
			continue
		}
		files := s.releases[key].files
		var firstRefusal string
		for _, f := range files {
			fres, err := h.deps.Policy.EvaluateUpload(ctx, res.Coordinates, f.name, f.uploaded)
			if err != nil {
				return nil, nil, nil, err
			}
			fres.Listed = res.Listed
			markWould(key, fres)
			if asked != "" && (fres.Refused() || newFindings(fres, res)) {
				h.auditPage(ctx, req, fres)
			}
			if fres.Refused() {
				refusedFiles[f.name] = true
				if firstRefusal == "" {
					firstRefusal = refusalText(fres)
				}
			}
		}
		if len(files) > 0 && firstRefusal != "" && allRefused(files, refusedFiles) {
			refused[key] = firstRefusal
		}
	}
	return refused, refusedFiles, wouldRefuse, nil
}

// newFindings reports whether the file result f has a dry-run finding the
// version result v does not. A version whose dry-run min-age rule would
// refuse it has files at least as young, so their identical findings are
// not audited again for every file.
func newFindings(f, v policy.Result) bool {
	for _, name := range f.DryRunFindings {
		if !slices.Contains(v.DryRunFindings, name) {
			return true
		}
	}
	return false
}

// allRefused reports whether every one of files is in refused.
func allRefused(files []fileStamp, refused map[string]bool) bool {
	for _, f := range files {
		if !refused[f.name] {
			return false
		}
	}
	return true
}

// auditPage audits a project page's policy result when the audit volume
// rule asks for it: a refusal or a dry-run finding.
func (h *Handler) auditPage(ctx context.Context, req audit.Request, res policy.Result) {
	if !res.Refused() && !format.DryRunWouldRefuse(res) {
		return
	}
	if err := h.deps.Audit.Decision(ctx, req, res); err != nil {
		h.log.ErrorContext(ctx, "pypi: audit decision", "repo", h.repo, "coords", res.Coordinates.String(), "err", err)
	}
}

// publishTimes is the policy.Provider for the versions of one project
// page: each version's earliest file upload-time, or zero when none of its
// files has one, which the min-age rule turns into its on_error outcome,
// and what its files say about attestations (release.attestationHint),
// the provenance rules' metadata hint.
func publishTimes(releases map[string]*release) policy.Provider {
	return policy.ProviderFunc(func(_ context.Context, c coord.Coordinates) (policy.VersionInfo, error) {
		info := policy.VersionInfo{Coordinates: c}
		if r, ok := releases[c.Version]; ok {
			info.Published, info.AttestationHint = r.published, r.attestationHint()
		}
		return info, nil
	})
}

// refusalText is a refusal as shown to a client: "<rule>: <reason>".
func refusalText(res policy.Result) string {
	if res.Rule == "" {
		return string(res.Verdict) + ": " + res.Reason
	}
	return res.Rule + ": " + res.Reason
}

// allRefusedMessage explains a 403 for a project with no allowed version,
// listing the first few refusals in document order.
func allRefusedMessage(project string, keys []string, refused map[string]string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "every version of %s is refused by stowhouse policy", project)
	n := 0
	for _, k := range keys {
		if n == maxRefusalExamples {
			break
		}
		fmt.Fprintf(&b, "; %s==%s refused by %s", project, k, refused[k])
		n++
	}
	if more := len(keys) - n; more > 0 {
		fmt.Fprintf(&b, "; and %d more", more)
	}
	return b.String()
}

// pageETag identifies a rewritten page: it is a function of the upstream
// document, the representation, the public base URL and the refused
// versions and files, which together determine every byte render writes,
// and of the dry-run would-refuse versions, which determine
// format.PolicyHeader. An empty would-refuse set adds nothing, so enforcing
// repositories keep their tags.
func pageETag(doc *upstream.Document, media, base string, refused, refusedFiles, wouldRefuse map[string]bool) string {
	h := sha256.New()
	fmt.Fprintf(h, "pypi-page-v2\x00%s\x00%s\x00%s\x00", doc.Digest, media, base)
	sets := []map[string]bool{refused, refusedFiles}
	if len(wouldRefuse) > 0 {
		h.Write([]byte("dry-run\x00"))
		sets = append(sets, wouldRefuse)
	}
	for _, set := range sets {
		keys := make([]string, 0, len(set))
		for k := range set {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			h.Write([]byte(k))
			h.Write([]byte{0})
		}
		h.Write([]byte{1})
	}
	return `"` + hex.EncodeToString(h.Sum(nil)[:16]) + `"`
}

// etagMatches implements If-None-Match's weak comparison against etag.
func etagMatches(header, etag string) bool {
	if header == "" {
		return false
	}
	for t := range strings.SplitSeq(header, ",") {
		t = strings.TrimSpace(t)
		if t == "*" || strings.TrimPrefix(t, "W/") == etag {
			return true
		}
	}
	return false
}
