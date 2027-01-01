package npm

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// maxRefusalExamples is how many refused versions the 403 for a package
// whose every version is refused lists by name and reason.
const maxRefusalExamples = 3

// servePackument answers a packument request: fetch (or reuse) the cached
// full packument, scan it, evaluate every version, then stream the
// rewritten document. What the scan read and the document written are kept
// in format.Deps.Documents; the evaluation runs for every request.
func (h *Handler) servePackument(w http.ResponseWriter, r *http.Request, name string) {
	ctx := r.Context()
	abbreviated := wantsAbbreviated(r.Header.Values("Accept"))
	doc, err := h.packument(ctx, name)
	if err != nil {
		h.upstreamFailed(ctx, w, name, err)
		return
	}
	if doc.Stale {
		h.log.InfoContext(ctx, "npm: serving stale packument", "repo", h.repo, "name", name, "err", doc.UpstreamErr)
	}
	sum, err := h.summary(doc)
	_ = doc.Body.Close()
	if err != nil {
		h.documentFailed(ctx, w, name, err)
		return
	}
	if !h.nameMatches(ctx, w, name, sum.name) {
		return
	}
	if sum.unpublished != nil && len(sum.versions) == 0 {
		format.WriteJSONError(w, http.StatusNotFound,
			fmt.Sprintf("%s was unpublished from the upstream registry at %s", name, sum.unpublished.Time))
		return
	}

	refused, wouldRefuse, err := h.evaluateAll(ctx, r, name, sum)
	if err != nil {
		if ctx.Err() == nil {
			h.log.ErrorContext(ctx, "npm: policy evaluation failed", "repo", h.repo, "name", name, "err", err)
			format.WriteJSONError(w, http.StatusInternalServerError, "internal error")
		}
		return
	}
	if len(sum.versions) > 0 && len(refused) == len(sum.versions) {
		format.WriteJSONError(w, http.StatusForbidden, allRefusedMessage(name, sum.versions, refused))
		return
	}

	base := format.RepoURL(r, h.deps.BaseURL, h.deps.TrustedProxies, h.repo)
	prefix := base + "/" + namePath(name) + "/-/"
	v := &view{
		abbreviated: abbreviated,
		refused:     make(map[string]bool, len(refused)),
		modified:    sum.modified,
		tarballURL: func(ver string) string {
			return prefix + url.PathEscape(tarballFile(name, ver))
		},
		attestationsURL: attestationsURLFunc(base, name),
	}
	for ver := range refused {
		v.refused[ver] = true
	}
	if len(refused) > 0 {
		v.latest = pickLatest(sum.versions, v.refused)
	}

	id := packumentID(doc, abbreviated, base, v.refused, wouldRefuse)
	etag := idETag(id)
	hdr := w.Header()
	setRefused(r, h.repo, hdr, v.refused)
	format.SetMetadataCaching(hdr, h.deps.BaseURL, h.deps.TrustedProxies)
	format.SetDryRunCount(hdr, len(wouldRefuse))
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
	key := "npm-packument\x00" + name + "\x00" + string(id[:])
	if b, ok := h.deps.Documents.Body(key); ok {
		hdr.Set("Content-Length", strconv.FormatInt(b.Size(), 10))
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodHead {
			return
		}
		if _, err := b.WriteTo(w); err != nil {
			// The client is gone. Cut the response off, as below, so that
			// the access log marks it as aborted.
			panic(http.ErrAbortHandler)
		}
		return
	}
	body, _, err := h.deps.Blobs.Get(ctx, doc.Digest)
	if err != nil {
		hdr.Del("ETag")
		h.documentFailed(ctx, w, name, err)
		return
	}
	defer body.Close()
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	kept := h.deps.Documents.Capture(key)
	defer kept.Close()
	if err := rewrite(body, io.MultiWriter(w, kept), v); err != nil {
		// The status is sent; the only way left to signal the failure is to cut
		// the response short, so the client does not take a truncated document.
		h.log.ErrorContext(ctx, "npm: packument rewrite failed mid-response", "repo", h.repo, "name", name, "err", err)
		panic(http.ErrAbortHandler)
	}
	kept.Keep()
}

// setRefused lists the versions policy refused in hdr for a group's read
// of repo (format.HeaderRefusedVersions), so that the group does not take
// them from a later member either.
func setRefused(r *http.Request, repo string, hdr http.Header, refused map[string]bool) {
	if len(refused) > 0 && format.GroupRead(r, repo) {
		format.SetList(hdr, format.HeaderRefusedVersions, slices.Sorted(maps.Keys(refused)))
	}
}

// packument returns the cached full packument for name.
func (h *Handler) packument(ctx context.Context, name string) (*upstream.Document, error) {
	return fetchPackument(ctx, h.deps.Upstream, name)
}

// nameMatches checks the packument's top-level "name" against the
// requested package name, exactly: npm names are case-sensitive (legacy
// mixed-case packages exist, and OSV records use exact names), so no
// normalisation is applied. A mismatch means upstream answered for a
// different package than policy is about to evaluate, so it is answered
// 502 and logged; nameMatches reports whether the caller may continue.
func (h *Handler) nameMatches(ctx context.Context, w http.ResponseWriter, requested, got string) bool {
	if got == requested {
		return true
	}
	h.log.WarnContext(ctx, "npm: upstream packument name does not match the request",
		"repo", h.repo, "name", requested, "packument_name", got)
	format.WriteJSONError(w, http.StatusBadGateway,
		fmt.Sprintf("upstream packument for %s names a different package (%q)", requested, got))
	return false
}

// documentFailed answers a failure to read or parse a cached packument.
func (h *Handler) documentFailed(ctx context.Context, w http.ResponseWriter, name string, err error) {
	if ctx.Err() != nil {
		return
	}
	if errors.Is(err, errMalformed) {
		h.log.WarnContext(ctx, "npm: malformed upstream packument", "repo", h.repo, "name", name, "err", err)
		format.WriteJSONError(w, http.StatusBadGateway, "upstream packument for "+name+" is malformed")
		return
	}
	h.log.ErrorContext(ctx, "npm: read cached packument", "repo", h.repo, "name", name, "err", err)
	format.WriteJSONError(w, http.StatusInternalServerError, "internal error")
}

// evaluateAll evaluates every version in s with one policy.EvaluateMany and
// returns the refused ones mapped to "rule: reason" and, when the
// repository is in policy dry-run, the versions policy would have refused
// (nil otherwise). A version string that
// is not valid coordinates (whitespace, control characters), or whose
// manifest's "version" disagrees with its key, is refused without
// evaluation. Following the audit volume rule, only refusals and
// dry-run findings are audited; plain allows are counted by the policy
// Observer alone.
func (h *Handler) evaluateAll(ctx context.Context, r *http.Request, name string, s *summary) (refused map[string]string, wouldRefuse map[string]bool, err error) {
	refused = map[string]string{}
	cs := make([]coord.Coordinates, 0, len(s.versions))
	for _, ver := range s.versions {
		if s.mismatched[ver] {
			// rewrite drops this manifest; dist-tags and pickLatest must
			// not point at it either.
			refused[ver] = "manifest version does not match its key"
			continue
		}
		c := coord.Coordinates{Ecosystem: config.FormatNPM, Name: name, Version: ver}
		if policy.CheckCoordinates(c) != nil {
			refused[ver] = "invalid version"
			continue
		}
		cs = append(cs, c)
	}
	results, err := h.deps.Policy.EvaluateMany(ctx, cs, versionInfos(s, h.hints))
	if err != nil {
		return nil, nil, err
	}
	req := format.AuditRequest(r, h.repo, h.deps.TrustedProxies)
	dryRun := h.deps.Policy.DryRun()
	for _, res := range results {
		if res.Refused() {
			refused[res.Coordinates.Version] = format.RefusalText(res)
		}
		if dryRun && res.WouldRefuse() {
			if wouldRefuse == nil {
				wouldRefuse = map[string]bool{}
			}
			wouldRefuse[res.Coordinates.Version] = true
		}
		if res.Refused() || format.DryRunWouldRefuse(res) {
			if err := h.deps.Audit.Decision(ctx, req, res); err != nil {
				h.log.ErrorContext(ctx, "npm: audit decision", "repo", h.repo, "coords", res.Coordinates.String(), "err", err)
			}
		}
	}
	return refused, wouldRefuse, nil
}

// versionInfos is the policy.Provider for the versions of one packument:
// each version's time from its "time" map, or zero when it has none, and
// its manifest's declared licence, or nil. With hints (an upstream
// packument), each version's attestation hint says whether its dist lists
// attestations (present) or not (none); without (a hosted packument, whose
// bundles may have been uploaded after the publish), it is left unknown.
func versionInfos(s *summary, hints bool) policy.Provider {
	return policy.ProviderFunc(func(_ context.Context, c coord.Coordinates) (policy.VersionInfo, error) {
		info := policy.VersionInfo{Coordinates: c, Published: s.published[c.Version], Licences: s.licences[c.Version]}
		switch {
		case !hints:
		case s.attested[c.Version]:
			info.AttestationHint = policy.AttestationPresent
		default:
			info.AttestationHint = policy.AttestationNone
		}
		return info, nil
	})
}

// versionInfo is the policy.Provider for one version: its time from the
// packument's "time" map, or zero when the packument has none, which the
// min-age rule turns into its on_error outcome, its declared licence, or
// nil, which the licence rule treats as unknown, and the tarball's digest
// ("sha512:<hex>", the algorithm npm attestations name; "" when it is not
// known), which the provenance rules bind bundles to, with the metadata's
// attestation hint ("" when it says nothing).
func versionInfo(t time.Time, licences []string, digest string, hint policy.AttestationHint) policy.Provider {
	return policy.ProviderFunc(func(_ context.Context, c coord.Coordinates) (policy.VersionInfo, error) {
		return policy.VersionInfo{Coordinates: c, Published: t, Licences: licences, ArtifactDigest: digest, AttestationHint: hint}, nil
	})
}

// distHint is the attestation hint of a proxied version's dist: present
// when it lists attestations, none otherwise.
func distHint(d dist) policy.AttestationHint {
	if _, listed := d.attestationsURL(); listed {
		return policy.AttestationPresent
	}
	return policy.AttestationNone
}

// allRefusedMessage explains a 403 for a package with no allowed version,
// listing the first few refusals in document order.
func allRefusedMessage(name string, versions []string, refused map[string]string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "every version of %s is refused by policy", name)
	n := 0
	for _, v := range versions {
		if n == maxRefusalExamples {
			break
		}
		fmt.Fprintf(&b, "; %s@%s refused by %s", name, v, refused[v])
		n++
	}
	if more := len(versions) - n; more > 0 {
		fmt.Fprintf(&b, "; and %d more", more)
	}
	return b.String()
}

// wantsAbbreviated reports whether the Accept header values list the
// abbreviated packument type with a non-zero quality.
func wantsAbbreviated(accept []string) bool {
	for _, a := range accept {
		for item := range strings.SplitSeq(a, ",") {
			mt, params, _ := strings.Cut(item, ";")
			if !strings.EqualFold(strings.TrimSpace(mt), contentTypeAbbreviated) {
				continue
			}
			if !zeroQuality(params) {
				return true
			}
		}
	}
	return false
}

func zeroQuality(params string) bool {
	for p := range strings.SplitSeq(params, ";") {
		k, v, _ := strings.Cut(strings.TrimSpace(p), "=")
		if strings.EqualFold(k, "q") {
			v = strings.TrimRight(strings.TrimSpace(v), "0")
			return v == "" || v == "." || v == "0" || v == "0."
		}
	}
	return false
}

// packumentID identifies a rewritten packument of a package; its ETag is the
// first half, and format.Deps.Documents keeps the document under it and the
// package's name. It is a function of the upstream document, the form, the
// public base URL and the refused set, which together determine every byte
// the rewrite writes, and of the dry-run would-refuse set, which determines
// format.PolicyHeader. An empty would-refuse set adds nothing, so enforcing
// repositories keep their tags.
func packumentID(doc *upstream.Document, abbreviated bool, base string, refused, wouldRefuse map[string]bool) [sha256.Size]byte {
	h := sha256.New()
	fmt.Fprintf(h, "npm-packument-v1\x00%s\x00%t\x00%s\x00", doc.Digest, abbreviated, base)
	writeSet(h, refused)
	if len(wouldRefuse) > 0 {
		h.Write([]byte("\x01dry-run\x00"))
		writeSet(h, wouldRefuse)
	}
	return [sha256.Size]byte(h.Sum(nil))
}

// idETag is the ETag of the packument id identifies.
func idETag(id [sha256.Size]byte) string { return `"` + hex.EncodeToString(id[:16]) + `"` }

// writeSet writes the keys of set to w in sorted order, each followed by a
// NUL byte.
func writeSet(w io.Writer, set map[string]bool) {
	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		_, _ = io.WriteString(w, k)
		_, _ = w.Write([]byte{0})
	}
}
