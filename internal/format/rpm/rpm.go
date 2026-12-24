// Package rpm serves rpm repositories. A hosted one (HostedHandler, ADR
// 0050) stores uploaded binary .rpm files and serves repodata/ it
// generates, with repomd.xml signed by a configured key. A proxy is a
// read-only proxy of one yum/dnf repository (the directory holding
// repodata/repomd.xml), as dnf reaches it through a .repo file such as
//
//	[fedora-updates]
//	baseurl=https://stowhouse/repository/fedora-updates/
//	gpgcheck=1
//	repo_gpgcheck=0
//
// Nothing upstream sends is served before it is verified (ADR 0047):
//
//   - repodata/repomd.xml is served only once repomd.xml.asc, a detached
//     OpenPGP signature over it, verifies against the repository's keyring
//     (rpm.keyring_files and rpm.keys, through internal/pgp). Only with the
//     explicit rpm.verify_repomd: false (and an https upstream) is the
//     signature not checked. A repomd.xml whose newest data timestamp is
//     older than the newest one already accepted, or more than a day in
//     the future, is refused as a replay or roll-back.
//   - Every file repomd.xml lists (primary, filelists, other, updateinfo,
//     comps, prestodelta, in any compression) is served only once its
//     bytes match the SHA-256 repomd.xml lists for it; one listed without
//     a SHA-256 is not served, unless it lists a SHA-1 and the repository
//     sets rpm.allow_sha1 (EL5-era repositories).
//   - An .rpm is served only when the verified primary metadata lists its
//     location, and only once its bytes match the checksum listed there.
//     A delta rpm (.drpm) is served only when verified prestodelta
//     metadata lists it, for a version the verified primary lists, and is
//     judged by policy as that version.
//     Reading primary needs it decompressed: gzip, bzip2, xz, zstd and
//     plain are read, an xz dictionary or zstd window over 64 MiB refused
//     (package decompress).
//
// With rpm.filter_metadata (the default) refused versions disappear from
// the metadata, as ADR 0003 asks: stowhouse serves its own primary.xml.gz
// with those package elements left out, streamed and never held whole in
// memory, and a repomd.xml rewritten to list it (and without the sqlite
// and zchunk variants of the metadata, which would still list them). That
// repomd.xml is not upstream's and stowhouse holds no signing key, so it
// serves no repomd.xml.asc: clients keep repo_gpgcheck off (dnf's default)
// and rely on package signatures (gpgcheck), which pass through untouched.
// With filter_metadata off, repomd.xml and repomd.xml.asc pass through
// byte for byte, as apt's indexes do (ADR 0037), and a refused version
// fails with a 403 at download.
//
// With rpm.paths one stowhouse repository proxies several rpm
// repositories below upstream.url, each at its own path (a site), and a
// path may hold dnf's $releasever and $basearch, so a client's baseurl
// keeps them. Each site has its own verified repomd.xml, replay guard and
// filtered primary. A site also answers mirrorlist and metalink, naming
// itself as the one mirror, for .repo files that use those instead of
// baseurl. .rpm, .drpm and metadata files take a single byte range, for
// resumed downloads.
//
// A mismatching file is answered 502, never cached, counted in
// stowhouse_integrity_failures_total and, for an .rpm, audited as a
// refusal by the built-in rule IntegrityRule.
//
// Policy coordinates are rpm:<name>@<version>, the version being
// [<epoch>:]<version>-<release>.<arch> from the verified primary entry,
// with the epoch only when it is not 0, as rpm prints an EVR
// ("rpm:openssl@1:3.2.2-3.fc40.x86_64", "rpm:bash@5.2.26-3.fc40.x86_64").
// The primary entry's file time is the version's publish time for min-age
// and its rpm:license its licence; OSV has no feed of malicious rpm
// packages, so config validation refuses osv-malicious.
package rpm

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/pgp"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// IntegrityRule is the rule name on the audit event of an .rpm refused
// because its SHA-256 is not the one its verified primary entry lists.
const IntegrityRule = config.RuleRPMChecksum

// ecosystem is the coordinates ecosystem: the format name.
const ecosystem = config.FormatRPM

// Errors wrapped by what the handler refuses, each answered 502.
var (
	// errUnverified: a repomd.xml whose signature did not verify, or that
	// is older than one already accepted.
	errUnverified = errors.New("rpm: repomd.xml not verified")
	// errMalformed: a metadata document that does not parse.
	errMalformed = errors.New("rpm: malformed metadata")
	// errUnsupported: metadata stowhouse cannot read (an unknown
	// compression, a window over the cap, no SHA-256).
	errUnsupported = errors.New("rpm: unsupported metadata")
)

// Format is the rpm format. Its zero value is ready to use.
type Format struct{}

// Name implements format.Format.
func (Format) Name() string { return config.FormatRPM }

// NewHandler implements format.Format.
func (Format) NewHandler(repo config.Repository, deps format.Deps) (http.Handler, error) {
	return New(repo, deps)
}

// Handler serves one stowhouse rpm repository: the rpm repository at
// upstream.url, or with rpm.paths each rpm repository below it at one of
// those paths (a site). It is safe for concurrent use.
type Handler struct {
	repo    string
	mount   string
	deps    format.Deps
	log     *slog.Logger
	keyring *pgp.Keyring // nil: repomd.xml is not signature-checked
	filter  bool
	// sha1 serves what is listed with a SHA-1 checksum only
	// (rpm.allow_sha1).
	sha1 bool
	now  func() time.Time
	// paths are rpm.paths, parsed; empty serves the one site at
	// upstream.url.
	paths []config.RPMPath
	sites siteTable
	// audited remembers the refusals audited while filtering, across
	// sites.
	audited format.AuditMemory
	// gen bounds the filtered primaries generated at once, across sites.
	gen chan struct{}
	// patterns are upstream.include and upstream.exclude.
	patterns format.UpstreamFilter
}

// New returns the handler for repo, an rpm repository that passed config
// validation. It reads the keyring files, so a missing or unparseable
// keyring fails here, at startup.
func New(repo config.Repository, deps format.Deps) (*Handler, error) {
	if err := deps.Validate(); err != nil {
		return nil, err
	}
	if repo.Format != config.FormatRPM || repo.RPM == nil {
		return nil, errors.New("rpm: repository " + repo.Name + " is not an rpm repository with an rpm block")
	}
	h := &Handler{
		repo:   repo.Name,
		mount:  format.MountPath(repo.Name),
		deps:   deps,
		log:    deps.Logger,
		filter: repo.RPM.FilterMetadata,
		sha1:   repo.RPM.AllowSHA1,
		now:    time.Now,
		gen:    make(chan struct{}, maxGenerations),

		patterns: format.NewUpstreamFilter(repo),
	}
	if h.log == nil {
		h.log = slog.New(slog.DiscardHandler)
	}
	for i, p := range repo.RPM.Paths {
		rp, err := config.ParseRPMPath(p)
		if err != nil {
			return nil, fmt.Errorf("rpm: repository %s: rpm.paths[%d]: %w", repo.Name, i, err)
		}
		h.paths = append(h.paths, rp)
	}
	if h.sha1 {
		h.log.Warn("rpm: allow_sha1 is true; files listed with a SHA-1 checksum only are verified against it, which does not resist a prepared collision", "repo", repo.Name)
	}
	if !repo.RPM.VerifyRepomd {
		h.log.Warn("rpm: verify_repomd is false; repomd.xml is trusted as the upstream connection delivers it", "repo", repo.Name)
		return h, nil
	}
	var rings []*pgp.Keyring
	if len(repo.RPM.KeyringFiles) > 0 {
		k, err := pgp.ReadKeyringFiles(repo.RPM.KeyringFiles...)
		if err != nil {
			return nil, fmt.Errorf("rpm: repository %s: %w", repo.Name, err)
		}
		rings = append(rings, k)
	}
	for i, s := range repo.RPM.Keys {
		k, err := pgp.ParseKeyring([]byte(s))
		if err != nil {
			return nil, fmt.Errorf("rpm: repository %s: rpm.keys[%d]: %w", repo.Name, i, err)
		}
		rings = append(rings, k)
	}
	if len(rings) == 0 {
		return nil, errors.New("rpm: repository " + repo.Name + " has no keyring and does not set verify_repomd: false")
	}
	kr := pgp.Merge(rings...)
	if err := kr.CheckUsable(time.Now()); err != nil {
		return nil, fmt.Errorf("rpm: repository %s: %w", repo.Name, err)
	}
	h.keyring = kr
	h.log.Info("rpm: repository keyring loaded", "repo", repo.Name, "fingerprints", kr.Fingerprints())
	return h, nil
}

// ServeHTTP routes GET and HEAD requests below the mount path.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rest, ok := strings.CutPrefix(r.URL.Path, strings.TrimSuffix(h.mount, "/"))
	if !ok {
		format.WriteTextError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		format.WriteTextError(w, http.StatusMethodNotAllowed, "method not allowed: this is a read-only proxy repository")
		return
	}
	if esc := strings.ToLower(r.URL.EscapedPath()); strings.Contains(esc, "%2f") {
		format.WriteTextError(w, http.StatusNotFound, "not found")
		return
	}
	p, ok := strings.CutPrefix(rest, "/")
	if !ok || !validRelPath(p) {
		format.WriteTextError(w, http.StatusNotFound, "not found")
		return
	}
	st, p, ok := h.route(p)
	if !ok {
		format.WriteTextError(w, http.StatusNotFound, "not found: "+p+" is not below one of this repository's rpm.paths")
		return
	}
	if st == nil {
		format.WriteTextError(w, http.StatusServiceUnavailable, fmt.Sprintf(
			"this repository already serves %d rpm repositories below its upstream, the most one stowhouse repository holds; split rpm.paths over several", maxSites))
		return
	}
	switch p {
	case repomdFile:
		st.serveRepomd(w, r)
	case signatureFile:
		st.serveSignature(w, r)
	case mirrorlistFile:
		st.serveMirrorlist(w, r)
	case metalinkFile:
		st.serveMetalink(w, r)
	default:
		st.serveFile(w, r, p)
	}
}

// failed answers err by its kind: content upstream should not have sent
// (502, logged and counted as an integrity failure), metadata stowhouse
// cannot read (502), an upstream failure (format.UpstreamStatus) or
// anything else (500).
func (h *Handler) failed(ctx context.Context, w http.ResponseWriter, what string, err error) {
	if ctx.Err() != nil {
		return
	}
	switch {
	case errors.Is(err, errSiteEvicted):
		w.Header().Set("Retry-After", "1")
		format.WriteTextError(w, http.StatusServiceUnavailable, err.Error())
		return
	case errors.Is(err, errUnverified):
		h.integrityFailure(ctx, what, err)
		format.WriteTextError(w, http.StatusBadGateway, "upstream repomd.xml for "+what+" failed verification; refusing to serve it: "+err.Error())
		return
	case errors.Is(err, upstream.ErrIntegrity):
		h.integrityFailure(ctx, what, err)
		format.WriteTextError(w, http.StatusBadGateway, what+" does not match the SHA-256 its verified metadata lists; refusing to serve it")
		return
	case errors.Is(err, errMalformed), errors.Is(err, errUnsupported):
		h.log.WarnContext(ctx, "rpm: unusable upstream metadata", "repo", h.repo, "what", what, "err", err)
		format.WriteTextError(w, http.StatusBadGateway, "upstream metadata for "+what+" cannot be used: "+err.Error())
		return
	}
	status, msg := format.UpstreamStatus(err)
	switch status {
	case http.StatusInternalServerError:
		h.internalError(ctx, w, what, err)
		return
	case http.StatusNotFound:
	default:
		h.log.WarnContext(ctx, "rpm: upstream request failed", "repo", h.repo, "what", what, "err", err)
	}
	format.WriteTextError(w, status, msg+": "+what)
}

// integrityFailure logs and counts content upstream should not have sent.
func (h *Handler) integrityFailure(ctx context.Context, what string, err error) {
	h.log.ErrorContext(ctx, "rpm: refusing unverified upstream content", "repo", h.repo, "what", what, "err", err)
	if h.deps.Metrics != nil {
		h.deps.Metrics.IntegrityFailure(h.repo)
	}
}

// internalError answers an unexpected failure (a store or policy error).
func (h *Handler) internalError(ctx context.Context, w http.ResponseWriter, what string, err error) {
	if ctx.Err() != nil {
		return
	}
	h.log.ErrorContext(ctx, "rpm: "+what, "repo", h.repo, "err", err)
	format.WriteTextError(w, http.StatusInternalServerError, "internal error")
}

// auditDecision records a refusal.
func (h *Handler) auditDecision(ctx context.Context, req audit.Request, res policy.Result) {
	if err := h.deps.Audit.Decision(ctx, req, res); err != nil {
		h.log.ErrorContext(ctx, "rpm: audit decision", "repo", h.repo, "coords", res.Coordinates.String(), "err", err)
	}
}

// maxPathBytes bounds a request path and every path served.
const maxPathBytes = 1024

// validRelPath reports whether p is a relative path of safe segments:
// letters, digits and "._-+~^", none empty or starting with '.'.
func validRelPath(p string) bool {
	if p == "" || len(p) > maxPathBytes {
		return false
	}
	for seg := range strings.SplitSeq(p, "/") {
		if seg == "" || seg[0] == '.' {
			return false
		}
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			switch {
			case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
			case c == '.', c == '_', c == '-', c == '+', c == '~', c == '^':
			default:
				return false
			}
		}
	}
	return true
}

// etagMatches implements If-None-Match's weak comparison against tag.
func etagMatches(header, tag string) bool {
	for t := range strings.SplitSeq(header, ",") {
		t = strings.TrimSpace(t)
		if t == "*" || strings.TrimPrefix(t, "W/") == tag {
			return true
		}
	}
	return false
}
