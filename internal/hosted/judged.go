package hosted

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// What the hosted formats whose stored files are judged by the version
// they belong to (go and cargo, ADR 0053) share: judging one version on a
// read and streaming a stored file under that verdict.

// Judge evaluates the repository's rules on info, a stored version read
// by a client, and audits a refusal. It returns the result and whether the
// read may go on; when it may not, the request is answered: 403 with
// refusedMessage(result), or 500 when the evaluation failed.
func (h *Repo) Judge(w http.ResponseWriter, r *http.Request, info policy.VersionInfo, refusedMessage func(policy.Result) string) (policy.Result, bool) {
	ctx := r.Context()
	c := info.Coordinates
	res, err := h.policy.Evaluate(ctx, c, policy.ProviderFunc(func(context.Context, coord.Coordinates) (policy.VersionInfo, error) {
		return info, nil
	}))
	if err != nil {
		h.Fail(w, r, c, err)
		return res, false
	}
	if res.Refused() {
		if err := h.audit.Decision(ctx, format.AuditRequest(r, h.name, h.trusted), res); err != nil {
			h.log.ErrorContext(ctx, "hosted: audit decision", "repo", h.name, "coords", c.String(), "err", err)
		}
		h.answer(w, http.StatusForbidden, refusedMessage(res))
		return res, false
	}
	return res, true
}

// ServeJudged answers a GET or HEAD of f, a stored file of the version c
// names, which res allowed (Judge): its bytes with an ETag of its digest,
// answering If-None-Match with 304. The download is touched for retention,
// counted (format.CountsAsDownload) and audited as served with the verdict.
func (h *Repo) ServeJudged(w http.ResponseWriter, r *http.Request, f meta.HostedFile, c coord.Coordinates, res policy.Result) {
	ctx := r.Context()
	hdr := w.Header()
	if h.policy.DryRun() {
		format.SetDryRunRules(hdr, res.DryRunFindings)
	}
	tag := `"` + f.Digest.Hex() + `"`
	hdr.Set("ETag", tag)
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("Last-Modified", f.CreatedAt.UTC().Format(http.TimeFormat))
	if ETagMatches(r.Header.Get("If-None-Match"), tag) {
		h.touch(h.name, c)
		w.WriteHeader(http.StatusNotModified)
		return
	}
	var body io.ReadCloser
	var err error
	if r.Method == http.MethodHead {
		// HEAD sends no bytes; the blob must still be there.
		_, err = h.blobs.Stat(ctx, f.Digest)
	} else {
		body, _, err = h.blobs.Get(ctx, f.Digest)
	}
	if err != nil {
		hdr.Del("ETag")
		h.Fail(w, r, c, fmt.Errorf("hosted: reading the content of %s: %w", f.Path, err))
		return
	}
	hdr.Set("Content-Type", f.ContentType)
	hdr.Set("Content-Length", strconv.FormatInt(f.Size, 10))
	w.WriteHeader(http.StatusOK)
	if body == nil {
		return
	}
	defer body.Close()
	n, err := format.CopyHoldingLast(w, body)
	if h.metrics != nil {
		h.metrics.BlobServed(h.name, n)
	}
	if err != nil {
		h.log.ErrorContext(ctx, "hosted: file stream failed", "repo", h.name, "path", f.Path, "err", err)
		panic(http.ErrAbortHandler)
	}
	h.downloaded(h.name, c, f.Path)
	err = h.audit.Serve(ctx, format.AuditRequest(r, h.name, h.trusted), audit.Serve{
		Coordinates: c, Policy: &res, Size: n, Digest: f.Digest.String(), Cache: "hosted",
	})
	if err != nil {
		h.log.ErrorContext(ctx, "hosted: audit serve", "repo", h.name, "path", f.Path, "err", err)
	}
}

// JudgeMany evaluates the repository's rules on every version of one
// package a metadata document lists, auditing refusals and dry-run
// findings. It returns the refused versions with their results and the
// number of versions with a dry-run finding (in a repository in dry-run).
func (h *Repo) JudgeMany(r *http.Request, infos []policy.VersionInfo) (refused map[string]policy.Result, would int, err error) {
	return h.judgeMany(r, infos, true)
}

// JudgeDocument is JudgeMany for a document about one version, which the
// client asked for.
func (h *Repo) JudgeDocument(r *http.Request, info policy.VersionInfo) (refused map[string]policy.Result, would int, err error) {
	return h.judgeMany(r, []policy.VersionInfo{info}, false)
}

func (h *Repo) judgeMany(r *http.Request, infos []policy.VersionInfo, listed bool) (refused map[string]policy.Result, would int, err error) {
	ctx := r.Context()
	byVersion := make(map[string]policy.VersionInfo, len(infos))
	cs := make([]coord.Coordinates, 0, len(infos))
	for _, in := range infos {
		byVersion[in.Coordinates.Version] = in
		cs = append(cs, in.Coordinates)
	}
	results, err := h.policy.EvaluateMany(ctx, cs, policy.ProviderFunc(func(_ context.Context, c coord.Coordinates) (policy.VersionInfo, error) {
		return byVersion[c.Version], nil
	}))
	if err != nil {
		return nil, 0, fmt.Errorf("hosted: %s: policy evaluation: %w", h.name, err)
	}
	req := format.AuditRequest(r, h.name, h.trusted)
	refused = map[string]policy.Result{}
	for _, res := range results {
		res.Listed = listed
		if res.Refused() || format.DryRunWouldRefuse(res) {
			if err := h.audit.Decision(ctx, req, res); err != nil {
				h.log.ErrorContext(ctx, "hosted: audit decision", "repo", h.name, "coords", res.Coordinates.String(), "err", err)
			}
		}
		if h.policy.DryRun() && res.WouldRefuse() {
			would++
		}
		if res.Refused() {
			refused[res.Coordinates.Version] = res
		}
	}
	return refused, would, nil
}
