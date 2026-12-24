// Package goproxy serves a Go module proxy repository through the GOPROXY
// protocol (https://go.dev/ref/mod#goproxy-protocol), with policy applied
// to every version and every module zip and go.mod verified against the
// Go checksum database before it is cached or served (ADR 0011). It also
// proxies that checksum database, so a go command whose GOPROXY is
// stowhouse verifies its downloads without reaching sum.golang.org itself.
//
// Version lists are rewritten, never passed through (ADR 0003): /@v/list
// drops every version the policy refuses, and /@latest answers the
// highest allowed version when the upstream latest is refused. A direct
// request for a refused version (.info, .mod or .zip) is answered 403 with
// the reason as plain text, which the go command treats as a hard error
// and prints ("server response: ..."), so a go.sum pinning a refused
// version fails loudly instead of falling through to another proxy.
// Anything stowhouse does not have is 404, which the go command treats as
// "not found here, try the next GOPROXY entry": clients must therefore
// list stowhouse alone (GOPROXY=<stowhouse>, no ",direct"), or a refusal
// that is a 404 (a module matching private_patterns, a list with every
// version refused) would send them straight to the origin.
//
// Policy coordinates are go:<module path>@<version>, the module path as
// the go command spells it (decoded from the case-encoded URL) and the
// canonical version. A version's publish time is the Time of its .info
// document upstream; for a list, .info documents are fetched only for the
// versions whose decision is not cached (policy.Engine.EvaluateMany calls
// the provider lazily, with bounded concurrency), each cached as an
// immutable document. A version whose .info cannot be fetched gets the
// min-age rule's on_error outcome. Note that .info Time is the commit time
// of the version, which the module author controls.
//
// Integrity: before a zip or go.mod is indexed, its "h1:" hash (dirhash)
// is compared with the hash the checksum database records for it,
// looked up and verified with golang.org/x/mod/sumdb (signed tree head,
// inclusion proof, tree consistency). A mismatch is answered 502, never
// cached, audited as a refusal by the built-in rule IntegrityRule and
// counted in stowhouse_integrity_failures_total. A module version the
// database does not know is not served either (502). Modules matching
// go.private_patterns are neither proxied nor looked up: 404, so their
// names never leave the cluster; clients fetch them directly (GOPRIVATE).
package goproxy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"

	"golang.org/x/mod/module"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// IntegrityRule is the rule name on the audit event of a module zip or
// go.mod refused because its hash does not match the checksum database.
// It is built in, not a configured rule.
const IntegrityRule = config.RuleGoChecksumDatabase

// Format is the Go module proxy format. Its zero value is ready to use.
type Format struct{}

// Name implements format.Format.
func (Format) Name() string { return config.FormatGo }

// NewHandler implements format.Format.
func (Format) NewHandler(repo config.Repository, deps format.Deps) (http.Handler, error) {
	return New(repo, deps)
}

// Handler serves one Go module proxy repository. It is safe for
// concurrent use.
type Handler struct {
	repo    string
	mount   string
	deps    format.Deps
	log     *slog.Logger
	private string // go.private_patterns, comma-separated
	sumdb   *sumDB
	// patterns are upstream.include and upstream.exclude.
	patterns format.UpstreamFilter
}

// New returns the handler for repo, which must be a go repository that
// passed config validation (so repo.Go is set), to be mounted at
// format.MountPath(repo.Name). deps.SumDB must fetch from
// repo.Go.SumDB.URL.
func New(repo config.Repository, deps format.Deps) (*Handler, error) {
	if err := deps.Validate(); err != nil {
		return nil, err
	}
	switch {
	case repo.Format != config.FormatGo:
		return nil, errors.New("goproxy: repository " + repo.Name + " has format " + repo.Format + ", not " + config.FormatGo)
	case repo.Go == nil:
		return nil, errors.New("goproxy: repository " + repo.Name + " has no go settings")
	case deps.SumDB == nil:
		return nil, errors.New("goproxy: Deps.SumDB is required")
	}
	h := &Handler{
		repo:    repo.Name,
		mount:   format.MountPath(repo.Name),
		deps:    deps,
		log:     deps.Logger,
		private: strings.Join(repo.Go.PrivatePatterns, ","),

		patterns: format.NewUpstreamFilter(repo),
	}
	if h.log == nil {
		h.log = slog.New(slog.DiscardHandler)
	}
	h.sumdb = newSumDB(repo.Go.SumDB.Name, repo.Go.SumDB.PublicKey, deps.SumDB, repo.Upstream.Timeout.Std(), h.log)
	return h, nil
}

// ServeHTTP routes GET and HEAD requests below the mount path.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rest, ok := strings.CutPrefix(r.URL.EscapedPath(), strings.TrimSuffix(h.mount, "/"))
	if !ok {
		format.WriteTextError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		format.WriteTextError(w, http.StatusMethodNotAllowed, "method not allowed: this is a read-only proxy repository")
		return
	}
	rt, err := parsePath(rest)
	if err != nil {
		format.WriteTextError(w, http.StatusNotFound, "not found")
		return
	}
	if rt.kind != routeSumDB && h.isPrivate(rt.module) {
		h.privateNotFound(w, rt.module)
		return
	}
	if rt.kind != routeSumDB && h.refuseModule(w, r, rt.module) {
		return
	}
	switch rt.kind {
	case routeList:
		h.serveList(w, r, rt)
	case routeLatest:
		h.serveLatest(w, r, rt)
	case routeInfo:
		h.serveInfo(w, r, rt)
	case routeMod, routeZip:
		h.serveArtifact(w, r, rt)
	case routeSumDB:
		h.serveSumDB(w, r, rt)
	}
}

// isPrivate reports whether mod matches go.private_patterns.
func (h *Handler) isPrivate(mod string) bool {
	return h.private != "" && module.MatchPrefixPatterns(h.private, mod)
}

// refuseModule answers 403 for a module that upstream.include or
// upstream.exclude keeps out, and reports whether it did.
func (h *Handler) refuseModule(w http.ResponseWriter, r *http.Request, mod string) bool {
	msg, refused := h.deps.RefuseUpstream(r, h.repo, h.patterns, coords(mod, ""))
	if refused {
		format.WriteTextError(w, http.StatusForbidden, msg)
	}
	return refused
}

func (h *Handler) privateNotFound(w http.ResponseWriter, mod string) {
	format.WriteTextError(w, http.StatusNotFound,
		"not found: "+mod+" matches this repository's private_patterns; stowhouse does not proxy it (fetch it directly with GOPRIVATE)")
}

// upstreamFailed answers an upstream error and logs what the client is not
// told.
func (h *Handler) upstreamFailed(ctx context.Context, w http.ResponseWriter, what string, err error) {
	if ctx.Err() != nil {
		return
	}
	status, msg := format.UpstreamStatus(err)
	if status != http.StatusNotFound {
		h.log.WarnContext(ctx, "goproxy: upstream request failed", "repo", h.repo, "what", what, "err", err)
	}
	format.SetRetryAfter(w, err)
	format.WriteTextError(w, status, msg+": "+what)
}

// internalError answers an unexpected failure (a store or policy error).
func (h *Handler) internalError(ctx context.Context, w http.ResponseWriter, what string, err error) {
	if ctx.Err() != nil {
		return
	}
	h.log.ErrorContext(ctx, "goproxy: "+what, "repo", h.repo, "err", err)
	format.WriteTextError(w, http.StatusInternalServerError, "internal error")
}

// malformed answers an upstream document that is not what the protocol
// says it is.
func (h *Handler) malformed(ctx context.Context, w http.ResponseWriter, what string, err error) {
	h.log.WarnContext(ctx, "goproxy: malformed upstream document", "repo", h.repo, "what", what, "err", err)
	format.WriteTextError(w, http.StatusBadGateway, "upstream sent a malformed document for "+what)
}

// auditPage audits a metadata policy result when the audit volume rule
// asks for it: a refusal or a dry-run finding.
func (h *Handler) auditPage(ctx context.Context, req audit.Request, res policy.Result) {
	if !res.Refused() && !format.DryRunWouldRefuse(res) {
		return
	}
	if err := h.deps.Audit.Decision(ctx, req, res); err != nil {
		h.log.ErrorContext(ctx, "goproxy: audit decision", "repo", h.repo, "coords", res.Coordinates.String(), "err", err)
	}
}

// refusalText is a refusal as shown to a client: "<rule>: <reason>".
func refusalText(res policy.Result) string {
	if res.Rule == "" {
		return string(res.Verdict) + ": " + res.Reason
	}
	return res.Rule + ": " + res.Reason
}

// refusedMessage is the body of a 403 for a refused module version.
func refusedMessage(mod, ver string, res policy.Result) string {
	return fmt.Sprintf("%s@%s is refused by stowhouse policy rule %s", mod, ver, refusalText(res))
}

// etag is a strong validator over parts, which together determine every
// byte of a response and its stowhouse headers.
func etag(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return `"` + hex.EncodeToString(h.Sum(nil)[:16]) + `"`
}

// etagMatches implements If-None-Match's weak comparison against tag.
func etagMatches(header, tag string) bool {
	if header == "" {
		return false
	}
	for t := range strings.SplitSeq(header, ",") {
		t = strings.TrimSpace(t)
		if t == "*" || strings.TrimPrefix(t, "W/") == tag {
			return true
		}
	}
	return false
}

// readDocument reads a cached upstream document whole; its size is already
// bounded by the request's MaxBytes.
func readDocument(doc *upstream.Document) ([]byte, error) {
	defer doc.Body.Close()
	return io.ReadAll(doc.Body)
}
