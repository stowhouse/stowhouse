package pypi

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// serveFile answers a distribution file or core metadata request. The file
// must be listed on the project's cached page, which supplies its upstream
// URL, its digests, its own upload-time and its version's publish time; a
// client-supplied upstream URL is never followed. Policy judges the version
// first, then the file by its own upload-time (per-file min-age; a core
// metadata request is judged as its distribution file). Every request that
// reaches policy gets exactly one audit event: Decision for a refusal, Serve
// for a completed download (a HEAD request, which sends no bytes, gets
// none).
func (h *Handler) serveFile(w http.ResponseWriter, r *http.Request, rt route) {
	ctx := r.Context()
	name := rt.file
	if rt.metadata {
		name += metadataSuffix
	}
	notFound := "not found: " + rt.project + "/" + name
	doc, err := h.index(ctx, rt.project)
	if err != nil {
		h.upstreamFailed(ctx, w, rt.project, err)
		return
	}
	sum, err := h.fileSummary(doc, rt.project, rt.file)
	_ = doc.Body.Close()
	if err != nil {
		h.documentFailed(ctx, w, rt.project, doc, err)
		return
	}
	if !h.nameMatches(ctx, w, rt.project, sum.name) {
		return
	}
	f := sum.target
	if f == nil || sum.targetKey == "" || (rt.metadata && !f.metadata) {
		format.WriteTextError(w, http.StatusNotFound, notFound)
		return
	}
	c := coord.Coordinates{Ecosystem: config.FormatPyPI, Name: rt.project, Version: sum.targetKey}

	req := format.AuditRequest(r, h.repo, h.deps.TrustedProxies)
	res, fres, ok := h.judgeFile(w, r, c, sum, name)
	if !ok {
		return
	}

	src, err := h.fileUpstreamURL(f.url, rt.project, rt.metadata)
	if err != nil {
		h.log.WarnContext(ctx, "pypi: refused upstream file URL", "repo", h.repo, "coords", c.String(), "file", name, "err", err)
		format.WriteTextError(w, http.StatusBadGateway, "upstream file URL for "+name+" is not on an allowed host")
		return
	}
	hashes := f.hashes
	if rt.metadata {
		hashes = f.metadataHashes
	}
	expect, integrity := digests(hashes)
	areq := upstream.ArtifactRequest{
		Key:       meta.ArtifactKey{Coordinates: c, Filename: name},
		URL:       src,
		Expect:    expect,
		Integrity: integrity,
	}
	if !rt.metadata {
		areq.Licences = fileLicences
	}
	art, err := h.deps.Upstream.Artifact(ctx, areq)
	if err != nil {
		h.upstreamFailed(ctx, w, rt.project+"/"+name, err)
		return
	}
	defer art.Body.Close()
	etag := `"` + art.Digest.String() + `"`
	if format.ETagMatches(r.Header.Get("If-None-Match"), etag) {
		// The client already holds these bytes: the ETag is their
		// digest, which the stored artifact was verified against.
		// Policy has passed above, so a newly refused file still gets
		// its 403.
		w.Header().Set("ETag", etag)
		w.WriteHeader(http.StatusNotModified)
		h.deps.Touch(h.repo, c)
		return
	}
	served := withFileFindings(res, fres)
	hdr := w.Header()
	if h.deps.Policy.DryRun() {
		format.SetDryRunRules(hdr, served.DryRunFindings)
	}
	hdr.Set("Content-Type", "application/octet-stream")
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("Content-Length", strconv.FormatInt(art.Size, 10))
	hdr.Set("ETag", etag)
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	n, err := format.CopyHoldingLast(w, art.Body)
	if h.deps.Metrics != nil {
		h.deps.Metrics.BlobServed(h.repo, n)
	}
	if err != nil {
		h.log.ErrorContext(ctx, "pypi: file stream failed", "repo", h.repo, "coords", c.String(), "file", name, "err", err)
		panic(http.ErrAbortHandler)
	}
	h.deps.Downloaded(h.repo, c, name)
	err = h.deps.Audit.Serve(ctx, req, audit.Serve{
		Coordinates: c,
		Policy:      &served,
		Size:        n,
		Digest:      art.Digest.String(),
		Cache:       string(art.Result),
	})
	if err != nil {
		h.log.ErrorContext(ctx, "pypi: audit serve", "repo", h.repo, "coords", c.String(), "err", err)
	}
}

// judgeFile judges a request for the target file of the page sum (its
// distribution, its core metadata or its provenance, named name in
// messages), at coordinates c: policy judges the version first, with the
// file's SHA-256 as the artifact digest and its own provenance member as
// the attestation hint (fileFacts), then the file by its own upload-time
// (per-file min-age). It answers the request itself and returns false
// when the version is invalid (404), refused (403, audited) or the
// evaluation fails (500); otherwise it returns the version's and the
// file's results.
func (h *Handler) judgeFile(w http.ResponseWriter, r *http.Request, c coord.Coordinates, sum *summary, name string) (res, fres policy.Result, ok bool) {
	ctx := r.Context()
	f := sum.target
	res, err := h.deps.Policy.Evaluate(ctx, c, policy.WithLicences(fileFacts(sum.releases, f), h.upstreamLicences))
	if err == nil && !res.Refused() {
		fres, err = h.deps.Policy.EvaluateUpload(ctx, c, f.filename, f.uploaded)
		if err == nil && fres.Refused() {
			res = fres
		}
	}
	switch {
	case errors.Is(err, policy.ErrInvalid):
		format.WriteTextError(w, http.StatusNotFound, "not found: "+c.Name+"/"+name)
		return res, fres, false
	case err != nil:
		if ctx.Err() == nil {
			h.log.ErrorContext(ctx, "pypi: policy evaluation failed", "repo", h.repo, "coords", c.String(), "err", err)
			format.WriteTextError(w, http.StatusInternalServerError, "internal error")
		}
		return res, fres, false
	case res.Refused():
		if err := h.deps.Audit.Decision(ctx, format.AuditRequest(r, h.repo, h.deps.TrustedProxies), res); err != nil {
			h.log.ErrorContext(ctx, "pypi: audit decision", "repo", h.repo, "coords", c.String(), "err", err)
		}
		format.WriteTextError(w, http.StatusForbidden,
			fmt.Sprintf("%s==%s (%s) is refused by stowhouse policy rule %s", c.Name, c.Version, name, format.RefusalText(res)))
		return res, fres, false
	}
	return res, fres, true
}

// fileFacts is the policy.Provider for a request for file f of a version
// on a page whose releases are releases: the version's facts
// (publishTimes), with f's SHA-256 as the artifact digest, which the
// provenance rules bind bundles to (PEP 740 attestations are over it;
// "" when the page gives none), and what f's own provenance member says
// as the attestation hint.
func fileFacts(releases map[string]*release, f *fileEntry) policy.Provider {
	return policy.ProviderFunc(func(ctx context.Context, c coord.Coordinates) (policy.VersionInfo, error) {
		info, err := publishTimes(releases).VersionInfo(ctx, c)
		info.ArtifactDigest, info.ArtifactName, info.AttestationHint = sha256Digest(f.hashes), f.filename, f.attested
		if info.ArtifactDigest == "" && info.AttestationHint == policy.AttestationUnknown {
			// A PyPI attestation is bound to the file's SHA-256, so a
			// file upstream gives no SHA-256 for has none that could be
			// checked: the provenance rule refuses it rather than
			// erring into on_error, which fail-open would allow.
			info.AttestationHint = policy.AttestationNone
		}
		return info, err
	})
}

// sha256Digest is "sha256:<hex>" of a hashes object's sha256 entry, or ""
// when it has none of the right length.
func sha256Digest(hashes map[string]string) string {
	if h := hashes["sha256"]; len(h) == 2*sha256.Size {
		return "sha256:" + h
	}
	return ""
}

// withFileFindings is the version's allowing result v, extended with the
// dry-run findings of the file's own check f (and its reason) when it has
// any v lacks, and with the reason of any approval that let the file past
// a rule (an old release with a young file: only the file's check needs
// the approval), so that the one Serve event records both.
func withFileFindings(v, f policy.Result) policy.Result {
	findings := f.WouldRefuse() && newFindings(f, v)
	approved := fileApprovals(f, v)
	if !findings && len(approved) == 0 {
		return v
	}
	out := v
	if findings {
		out.DryRunFindings = slices.Clone(v.DryRunFindings)
		for _, name := range f.DryRunFindings {
			if !slices.Contains(out.DryRunFindings, name) {
				out.DryRunFindings = append(out.DryRunFindings, name)
			}
		}
		// f's allow reason names its findings and its approvals.
		out.Reason = v.Reason + "; " + f.Reason
		return out
	}
	out.Reason = v.Reason + "; file: " + strings.Join(approved, "; ")
	return out
}

// fileApprovals returns the reasons of f's rule results that an approval
// turned into an allow and that v's reason does not already give.
func fileApprovals(f, v policy.Result) []string {
	var out []string
	for _, r := range f.Rules {
		if r.Approval != "" && !strings.Contains(v.Reason, r.Reason) {
			out = append(out, r.Reason)
		}
	}
	return out
}

// fileUpstreamURL resolves a file's URL from the project page (absolute, or
// relative to the page as PEP 503 allows) to the absolute URL to fetch, with
// any fragment removed and, for core metadata, ".metadata" appended to the
// path (PEP 658). The result must pass upstream.Client.ArtifactURLAllowed: on the
// upstream's own origin or an https host in upstream.artifact_hosts.
func (h *Handler) fileUpstreamURL(ref, project string, metadata bool) (string, error) {
	page, err := h.deps.Upstream.ResolveURL(projectPath(project))
	if err != nil {
		return "", err
	}
	pu, err := url.Parse(page)
	if err != nil {
		return "", err
	}
	ru, err := url.Parse(ref)
	if err != nil {
		return "", fmt.Errorf("pypi: file URL %q: %w", ref, err)
	}
	u := pu.ResolveReference(ru)
	u.Fragment, u.RawFragment = "", ""
	if metadata {
		u.Path += metadataSuffix
		if u.RawPath != "" {
			u.RawPath += metadataSuffix
		}
	}
	abs, err := h.deps.Upstream.ResolveURL(u.String())
	if err != nil {
		return "", err
	}
	if !h.deps.Upstream.ArtifactURLAllowed(abs) {
		return "", fmt.Errorf("pypi: %s is not on the upstream host or in upstream.artifact_hosts", u.Redacted())
	}
	return abs, nil
}

// digests picks what to verify a download against from a hashes object: its
// sha256 as the content address the bytes must have, and its sha512 as an
// additional check when present. A file with neither is still stored and
// served by SHA-256, unverified against the index.
func digests(hashes map[string]string) (blob.Digest, *upstream.Integrity) {
	var expect blob.Digest
	if s, ok := hashes["sha256"]; ok {
		if d, err := blob.ParseHex(s); err == nil {
			expect = d
		}
	}
	var integrity *upstream.Integrity
	if s, ok := hashes["sha512"]; ok {
		if sum, err := hex.DecodeString(s); err == nil && len(sum) == sha512.Size {
			integrity = &upstream.Integrity{Algorithm: "sha512", New: sha512.New, Sum: sum}
		}
	}
	return expect, integrity
}
