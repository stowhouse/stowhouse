// Package cargo serves a Cargo registry repository through the sparse
// index protocol (https://doc.rust-lang.org/cargo/reference/registry-index.html),
// read-only, with policy applied to every version and every crate file
// verified against the checksum its index entry records before it is
// cached or served.
//
// Index files are rewritten, never passed through (ADR 0003): each is a
// list of JSON lines, one per version, and the lines of the versions policy
// refuses are dropped, so cargo's resolver picks an allowed version as if
// the refused ones had never been published. The other lines are passed
// through byte for byte. A Cargo.lock that pins a refused version then
// fails to resolve. A crate whose every version is refused is answered 403
// with the reasons as plain text, which cargo prints, so the build fails
// with the cause instead of "no matching package". A direct download of a
// refused version is 403 with the reason too.
//
// config.json is stowhouse's own: its "dl" template points downloads at
// this repository (/api/v1/crates/{crate}/{version}/download, the shape of
// crates.io's API), and "auth-required" is true when the repository needs
// a token (format.Deps.Auth), which makes cargo send its token on every
// request. There is no "api" key: the repository does not support publish,
// search, yank or login, which are the only commands that need one.
//
// Policy coordinates are cargo:<name>@<version>, the name as the index
// line spells it (crate names are case-insensitive; the index path is the
// lowercase name). A version's publish time is its line's "pubtime"
// (RFC 3339, which crates.io writes on every line). A line without one, or
// with one that does not parse, has no publish time, so the min-age rule
// applies its on_error outcome; stowhouse does not fall back to the
// crates.io web API.
//
// Every line of an index file must name the requested crate and no
// version may appear twice, or the file is refused (502): an upstream
// answering with another crate's lines must not reach policy or cargo.
// Lines stowhouse cannot parse, or without a valid version and checksum,
// are dropped. Each line is read with bounded memory (maxLineBytes).
//
// Integrity: a download is looked up in the cached index file, never taken
// from the request, and fetched from the upstream's own config.json "dl"
// template (which must point at the upstream origin or an
// upstream.artifact_hosts host). Its SHA-256 must equal the line's
// "cksum" before it is indexed; a mismatch is answered 502, never cached,
// audited as a refusal by the built-in rule IntegrityRule and counted in
// stowhouse_integrity_failures_total.
package cargo

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// IntegrityRule is the rule name on the audit event of a crate refused
// because its SHA-256 is not its index entry's cksum. It is built in, not
// a configured rule, and config validation reserves it.
const IntegrityRule = config.RuleCargoChecksum

// Format is the Cargo sparse registry format. Its zero value is ready to
// use.
type Format struct{}

// Name implements format.Format.
func (Format) Name() string { return config.FormatCargo }

// NewHandler implements format.Format.
func (Format) NewHandler(repo config.Repository, deps format.Deps) (http.Handler, error) {
	return New(repo, deps)
}

// Handler serves one Cargo registry repository. It is safe for concurrent
// use.
type Handler struct {
	repo  string
	mount string
	deps  format.Deps
	log   *slog.Logger
	// patterns are upstream.include and upstream.exclude.
	patterns format.UpstreamFilter
}

// New returns the handler for repo, which must be a cargo repository that
// passed config validation, to be mounted at format.MountPath(repo.Name).
func New(repo config.Repository, deps format.Deps) (*Handler, error) {
	if err := deps.Validate(); err != nil {
		return nil, err
	}
	if repo.Format != config.FormatCargo {
		return nil, errors.New("cargo: repository " + repo.Name + " has format " + repo.Format + ", not " + config.FormatCargo)
	}
	h := &Handler{repo: repo.Name, mount: format.MountPath(repo.Name), deps: deps, log: deps.Logger, patterns: format.NewUpstreamFilter(repo)}
	if h.log == nil {
		h.log = slog.New(slog.DiscardHandler)
	}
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
	if rt.kind != routeConfig {
		if msg, refused := h.deps.RefuseUpstream(r, h.repo, h.patterns, coord.Coordinates{Ecosystem: config.FormatCargo, Name: rt.name, Version: rt.version}); refused {
			format.WriteTextError(w, http.StatusForbidden, msg)
			return
		}
	}
	switch rt.kind {
	case routeConfig:
		h.serveConfig(w, r)
	case routeIndex:
		h.serveIndex(w, r, rt.name)
	case routeDownload:
		h.serveDownload(w, r, rt)
	}
}

// coords returns the policy coordinates of crate name at version vers.
func coords(name, vers string) coord.Coordinates {
	return coord.Coordinates{Ecosystem: config.FormatCargo, Name: name, Version: vers}
}

// failed answers err by its kind: a malformed upstream document (502), an
// upstream failure (format.UpstreamStatus) or anything else (500), and
// logs what the client is not told.
func (h *Handler) failed(ctx context.Context, w http.ResponseWriter, what string, err error) {
	if ctx.Err() != nil {
		return
	}
	if errors.Is(err, errMalformed) {
		h.log.WarnContext(ctx, "cargo: malformed upstream document", "repo", h.repo, "what", what, "err", err)
		format.WriteTextError(w, http.StatusBadGateway, "upstream sent a malformed document for "+what)
		return
	}
	status, msg := format.UpstreamStatus(err)
	switch status {
	case http.StatusInternalServerError:
		h.internalError(ctx, w, what, err)
		return
	case http.StatusNotFound:
	default:
		h.log.WarnContext(ctx, "cargo: upstream request failed", "repo", h.repo, "what", what, "err", err)
	}
	format.SetRetryAfter(w, err)
	format.WriteTextError(w, status, msg+": "+what)
}

// internalError answers an unexpected failure (a store or policy error).
func (h *Handler) internalError(ctx context.Context, w http.ResponseWriter, what string, err error) {
	if ctx.Err() != nil {
		return
	}
	h.log.ErrorContext(ctx, "cargo: "+what, "repo", h.repo, "err", err)
	format.WriteTextError(w, http.StatusInternalServerError, "internal error")
}

// auditPage audits a metadata policy result when the audit volume rule
// asks for it: a refusal or a dry-run finding.
func (h *Handler) auditPage(ctx context.Context, req audit.Request, res policy.Result) {
	if !res.Refused() && !format.DryRunWouldRefuse(res) {
		return
	}
	if err := h.deps.Audit.Decision(ctx, req, res); err != nil {
		h.log.ErrorContext(ctx, "cargo: audit decision", "repo", h.repo, "coords", res.Coordinates.String(), "err", err)
	}
}

// refusalText is a refusal as shown to a client: "<rule>: <reason>".
func refusalText(res policy.Result) string {
	if res.Rule == "" {
		return string(res.Verdict) + ": " + res.Reason
	}
	return res.Rule + ": " + res.Reason
}

// refusedMessage is the body of a 403 for a refused crate version.
func refusedMessage(name, vers string, res policy.Result) string {
	return fmt.Sprintf("%s@%s is refused by stowhouse policy rule %s", name, vers, refusalText(res))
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

// metadataHeaders sets the headers of a metadata response (config.json or
// an index file) and reports whether the request's If-None-Match matches
// tag, in which case the caller answers 304 with no body.
//
// No Last-Modified is sent, on purpose: a rewritten index file changes
// when policy does (a version passing its minimum age, a new advisory)
// while the upstream file's modification time stays put, so
// If-Modified-Since against it could confirm a stale file. Cargo uses the
// ETag (If-None-Match) whenever a response has one.
func (h *Handler) metadataHeaders(w http.ResponseWriter, r *http.Request, contentType, tag string, would int) bool {
	hdr := w.Header()
	format.SetMetadataCaching(hdr, h.deps.BaseURL, h.deps.TrustedProxies)
	format.SetDryRunCount(hdr, would)
	hdr.Set("ETag", tag)
	hdr.Set("Content-Type", contentType)
	hdr.Set("X-Content-Type-Options", "nosniff")
	return etagMatches(r.Header.Get("If-None-Match"), tag)
}

// readDocument reads a cached upstream document whole; its size is already
// bounded by the request's MaxBytes.
func readDocument(doc *upstream.Document) ([]byte, error) {
	defer doc.Body.Close()
	return io.ReadAll(doc.Body)
}

// writeSmall writes a complete small metadata body with its length.
func writeSmall(w http.ResponseWriter, r *http.Request, body []byte) {
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}
