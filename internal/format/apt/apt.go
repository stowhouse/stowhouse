// Package apt serves apt repositories. A hosted one (HostedHandler, ADR
// 0048) stores uploaded .debs and serves indexes it generates and signs.
// A proxy is a read-only proxy of a
// Debian-style archive (dists/ and pool/), as apt reaches it through a
// sources.list line such as
//
//	deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] https://stowhouse/repository/debian bookworm main
//
// or of a flat repository (apt.flat: no dists/ and no pool/, each
// directory holding its own Release and one Packages file), reached as
//
//	deb [signed-by=/etc/apt/keyrings/vendor.gpg] https://stowhouse/repository/vendor ./
//
// Nothing upstream sends is served before it is verified (ADR 0037):
//
//   - dists/<dist>/InRelease (or a flat directory's InRelease) is served
//     only when its clearsigned signature
//     verifies against the repository's keyring (apt.keyring_files and
//     apt.keys, through internal/pgp), and Release only when Release.gpg
//     verifies over it. An unsigned, tampered or wrongly signed release,
//     or one past its Valid-Until (apt.check_valid_until), is answered
//     502 and never served. Release files are passed through byte for
//     byte, so apt verifies the same upstream signature itself with the
//     archive's own key: stowhouse does not re-sign anything.
//   - Every other file below dists/<dist>/ or beside a flat directory's
//     Release (Packages, Sources,
//     Translation, Contents, in any compression) is served only when the
//     verified Release lists it, by path or by hash (by-hash/SHA256 or
//     SHA512), and only after its bytes match the SHA256 the Release
//     lists. It is fetched from upstream by hash when the archive
//     announces Acquire-By-Hash, so an archive updating mid-request
//     cannot hand stowhouse a file of the next release.
//   - A .deb (or .udeb, .ddeb) below pool/ is served only when a Packages
//     index of a configured distribution (itself verified as above) lists
//     its path, and only after its bytes match that stanza's SHA256. The
//     index searched is the one for the file name's architecture
//     (binary-<arch>), or for an _all package binary-all and then
//     apt.architectures. Stowhouse parses the .gz, .xz, .zst, .bz2 or
//     plain variant of a Packages file, an xz dictionary or zstd window
//     over 64 MiB refused (package decompress). In a flat repository the
//     .deb is at its Packages Filename, relative to the upstream URL, and
//     every directory's one Packages file is searched.
//   - Any other file below pool/ is a file of a source package (a .dsc or
//     a tarball): it is served only when a verified Sources index
//     (<component>/source/Sources, or a flat directory's Sources) lists
//     it in a Checksums-Sha256 list, at its Directory, and only after its
//     bytes match that line's SHA256.
//
// A mismatching file is answered 502, never cached, counted in
// stowhouse_integrity_failures_total and, for a package file, audited as
// a refusal by the built-in rule IntegrityRule.
//
// Policy coordinates are apt:<Package>@<Version>, from the verified
// Packages or Sources stanza (the Version keeps its epoch, "1:2.3-1"; a
// source package and the binary package of its name share coordinates).
// Policy runs on package file downloads only: the indexes are signed by
// the archive and passed
// through unchanged, so a refused version stays listed and apt fails on a
// 403 for it instead of resolving another (unlike npm or PyPI, ADR 0003).
// Packages stanzas carry no publish time, so the min-age rule counts from
// the first time the repository saw the version (ADR 0037 as amended).
// OSV has no feed of malicious Debian packages, so config validation
// refuses that rule on apt repositories.
//
// A package file download can be resumed with a Range request, and its
// Last-Modified date names one content of its path (servePool).
package apt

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

// IntegrityRule is the rule name on the audit event of a .deb refused
// because its SHA-256 is not the one its verified Packages stanza lists.
// It is built in, not a configured rule, and config validation reserves
// it.
const IntegrityRule = config.RuleAptChecksum

// ecosystem is the coordinates ecosystem: the format name, as for every
// format (config.Repository.Ecosystem).
const ecosystem = config.FormatApt

// Format is the apt format. Its zero value is ready to use.
type Format struct{}

// Name implements format.Format.
func (Format) Name() string { return config.FormatApt }

// NewHandler implements format.Format.
func (Format) NewHandler(repo config.Repository, deps format.Deps) (http.Handler, error) {
	return New(repo, deps)
}

// Handler serves one apt repository. It is safe for concurrent use.
type Handler struct {
	repo    string
	mount   string
	deps    format.Deps
	log     *slog.Logger
	keyring *pgp.Keyring
	// suites are the configured distributions, or the directories of a
	// flat repository (flat).
	suites          []suite
	flat            bool
	archs           []string
	checkValidUntil bool
	now             func() time.Time
	releases        releaseCache
	dates           releaseDates
	indexes         indexCache
	pathDates       dateCache
	// patterns are upstream.include and upstream.exclude.
	patterns format.UpstreamFilter
}

// New returns the handler for repo, an apt repository that passed config
// validation, to be mounted at format.MountPath(repo.Name). It reads the
// keyring files, so a missing or unparseable keyring fails here, at
// startup.
func New(repo config.Repository, deps format.Deps) (*Handler, error) {
	if err := deps.Validate(); err != nil {
		return nil, err
	}
	if repo.Format != config.FormatApt || repo.Apt == nil {
		return nil, errors.New("apt: repository " + repo.Name + " is not an apt repository with an apt block")
	}
	rings := make([]*pgp.Keyring, 0, 1+len(repo.Apt.Keys))
	if len(repo.Apt.KeyringFiles) > 0 {
		k, err := pgp.ReadKeyringFiles(repo.Apt.KeyringFiles...)
		if err != nil {
			return nil, fmt.Errorf("apt: repository %s: %w", repo.Name, err)
		}
		rings = append(rings, k)
	}
	for i, s := range repo.Apt.Keys {
		k, err := pgp.ParseKeyring([]byte(s))
		if err != nil {
			return nil, fmt.Errorf("apt: repository %s: apt.keys[%d]: %w", repo.Name, i, err)
		}
		rings = append(rings, k)
	}
	kr := pgp.Merge(rings...)
	if len(kr.Fingerprints()) == 0 {
		return nil, errors.New("apt: repository " + repo.Name + " has no keyring")
	}
	if err := kr.CheckUsable(time.Now()); err != nil {
		return nil, fmt.Errorf("apt: repository %s: %w", repo.Name, err)
	}
	h := &Handler{
		repo:            repo.Name,
		mount:           format.MountPath(repo.Name),
		deps:            deps,
		log:             deps.Logger,
		keyring:         kr,
		archs:           repo.Apt.Architectures,
		checkValidUntil: repo.Apt.CheckValidUntil,
		now:             time.Now,
		indexes:         indexCache{max: defaultIndexCacheSize},
		patterns:        format.NewUpstreamFilter(repo),
	}
	for _, d := range repo.Apt.Distributions {
		h.suites = append(h.suites, distSuite(d))
	}
	if len(h.suites) == 0 {
		h.flat = true
		for _, d := range repo.Apt.Flat {
			h.suites = append(h.suites, flatSuite(d))
		}
	}
	if len(h.suites) == 0 {
		return nil, errors.New("apt: repository " + repo.Name + " has neither distributions nor flat directories")
	}
	if h.log == nil {
		h.log = slog.New(slog.DiscardHandler)
	}
	h.log.Info("apt: repository keyring loaded", "repo", repo.Name, "fingerprints", kr.Fingerprints())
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
	// An escaped '/' would decode into a segment boundary the client did
	// not send.
	if esc := strings.ToLower(r.URL.EscapedPath()); strings.Contains(esc, "%2f") {
		format.WriteTextError(w, http.StatusNotFound, "not found")
		return
	}
	var rt route
	if h.flat {
		rt, ok = parseFlatPath(rest, h.suites)
	} else {
		rt, ok = parsePath(rest, h.distNames())
	}
	if !ok && h.flat {
		format.WriteTextError(w, http.StatusNotFound, "not found: not a path of this flat repository")
		return
	}
	if !ok {
		format.WriteTextError(w, http.StatusNotFound, "not found: only dists/<distribution>/ of "+h.suiteNames()+" and pool/ files are served")
		return
	}
	switch rt.kind {
	case routeRelease:
		h.serveRelease(w, r, rt)
	case routeIndex:
		h.serveIndex(w, r, rt)
	case routeDeb, routeSource:
		h.servePool(w, r, rt)
	}
}

// distNames are the configured distributions.
func (h *Handler) distNames() []string {
	out := make([]string, len(h.suites))
	for i, s := range h.suites {
		out[i] = s.name
	}
	return out
}

// suiteNames lists the configured distributions or flat directories for a
// message.
func (h *Handler) suiteNames() string {
	if h.flat {
		return "the flat directories " + strings.Join(h.distNames(), ", ")
	}
	return strings.Join(h.distNames(), ", ")
}

// failed answers err by its kind: an unverified or expired release or a
// malformed document (502, logged as an error and counted as an integrity
// failure: upstream is serving something it should not), an upstream
// failure (format.UpstreamStatus) or anything else (500).
func (h *Handler) failed(ctx context.Context, w http.ResponseWriter, what string, err error) {
	if ctx.Err() != nil {
		return
	}
	switch {
	case errors.Is(err, errUnverified):
		h.integrityFailure(ctx, what, err)
		format.WriteTextError(w, http.StatusBadGateway, "upstream release for "+what+" failed signature verification against the repository keyring; refusing to serve it: "+err.Error())
		return
	case errors.Is(err, errExpired):
		h.integrityFailure(ctx, what, err)
		format.WriteTextError(w, http.StatusBadGateway, "upstream release for "+what+" has expired (Valid-Until); refusing to serve it: "+err.Error())
		return
	case errors.Is(err, upstream.ErrIntegrity):
		h.integrityFailure(ctx, what, err)
		format.WriteTextError(w, http.StatusBadGateway, what+" does not match the SHA256 its verified index lists; refusing to serve it")
		return
	case errors.Is(err, errMalformed):
		h.log.WarnContext(ctx, "apt: malformed upstream document", "repo", h.repo, "what", what, "err", err)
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
		h.log.WarnContext(ctx, "apt: upstream request failed", "repo", h.repo, "what", what, "err", err)
	}
	format.WriteTextError(w, status, msg+": "+what)
}

// integrityFailure logs and counts content upstream should not have sent.
func (h *Handler) integrityFailure(ctx context.Context, what string, err error) {
	h.log.ErrorContext(ctx, "apt: refusing unverified upstream content", "repo", h.repo, "what", what, "err", err)
	if h.deps.Metrics != nil {
		h.deps.Metrics.IntegrityFailure(h.repo)
	}
}

// internalError answers an unexpected failure (a store or policy error).
func (h *Handler) internalError(ctx context.Context, w http.ResponseWriter, what string, err error) {
	if ctx.Err() != nil {
		return
	}
	h.log.ErrorContext(ctx, "apt: "+what, "repo", h.repo, "err", err)
	format.WriteTextError(w, http.StatusInternalServerError, "internal error")
}

// auditDecision records a refusal.
func (h *Handler) auditDecision(ctx context.Context, req audit.Request, res policy.Result) {
	if err := h.deps.Audit.Decision(ctx, req, res); err != nil {
		h.log.ErrorContext(ctx, "apt: audit decision", "repo", h.repo, "coords", res.Coordinates.String(), "err", err)
	}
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
