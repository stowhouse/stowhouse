// Package maven serves a Maven repository (the layout Maven, Gradle and
// every other JVM build tool read: https://maven.apache.org/repository/layout.html)
// as a read-only proxy of an upstream such as Maven Central, with policy
// applied to every version listed or served and every file verified
// against the strongest checksum its upstream publishes beside it before
// it is cached or served (ADR 0027). Hosted and group repositories
// (hosted.go, group.go, ADR 0049) serve the same layout from what clients
// deploy and from their members.
//
// Two kinds of path are served below the mount path:
//
//   - <group path>/<artifactId>/maven-metadata.xml: the list of an
//     artifact's versions. It is parsed and rendered again, never passed
//     through (ADR 0003): the versions policy refuses are left out of
//     <versions>, <latest> names the newest remaining version and
//     <release> the newest without a pre-release qualifier, so version
//     ranges, LATEST and RELEASE resolve to an allowed version. An artifact whose every
//     version is refused is answered 403 with the reasons as plain text.
//     The metadata's own checksums (.sha1, .md5, .sha256, .sha512) are
//     computed over the rendered document. Plugin-group metadata (a
//     <plugins> list, for plugin prefixes) has no versions and is rendered
//     as is.
//   - <group path>/<artifactId>/<version>/<file>: a file of one version
//     (the POM, the jar, sources, Gradle module metadata, signatures),
//     whose name must start with "<artifactId>-<version>". Policy judges
//     the version first; a refused one is 403 with the reason. Its
//     checksum files are computed from the verified, cached file.
//
// A proxy serves no SNAPSHOT version (404) unless maven.version_policy is
// snapshot or mixed (proxysnapshot.go, ADR 0078): Maven Central has none.
// The policy also says which versions a hosted repository takes and
// serves, and which a group merges.
//
// Policy coordinates are maven:<groupId>:<artifactId>@<version>, the OSV
// package name ("<groupId>:<artifactId>", ecosystem "Maven"), so
// osv-malicious applies. Maven metadata has no per-version publish time,
// so a version's publish time is the Last-Modified header of its POM,
// fetched once and cached for good (release POMs are immutable). A version
// whose POM has no parsable Last-Modified has no publish time, so the
// min-age rule applies its on_error outcome. The files of a version
// upstream has no POM for are not served (404): every release on Maven
// Central has one, and without it policy has no publish time to judge.
//
// Integrity: a file is fetched with the first checksum its upstream
// publishes beside it of .sha512, .sha256 and .sha1 (Maven Central has a
// .sha1 for every file), and must match it before it is indexed. A
// mismatch, or a missing checksum while maven.require_checksums is on (the
// default), is answered 502, never cached, audited as a refusal by the
// built-in rule IntegrityRule and counted in
// stowhouse_integrity_failures_total; a malformed checksum file is 502 and
// dropped from the cache. A detached signature (.asc) without a checksum
// is served unverified: Central does not publish checksums for
// signatures, and a tampered signature fails verification at the client
// anyway.
//
// A listing fetches POMs for its newest maxTimedVersions versions only;
// older versions are judged with no publish time. Renderings are kept
// briefly per replica (listingCache), so a document and its checksums
// always match.
package maven

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// IntegrityRule is the rule name on the audit event of a file refused
// because it does not match its upstream checksum, or has none. It is built
// in, not a configured rule, and config validation reserves it.
const IntegrityRule = config.RuleMavenChecksum

// Format is the Maven repository format. Its zero value is ready to use.
type Format struct{}

// Name implements format.Format.
func (Format) Name() string { return config.FormatMaven }

// NewHandler implements format.Format.
func (Format) NewHandler(repo config.Repository, deps format.Deps) (http.Handler, error) {
	return New(repo, deps)
}

// Handler serves one Maven proxy repository. It is safe for concurrent
// use.
type Handler struct {
	repo  string
	mount string
	deps  format.Deps
	log   *slog.Logger
	// patterns are upstream.include and upstream.exclude.
	patterns format.UpstreamFilter
	// versions is the effective maven.version_policy.
	versions versionPolicy
	// snapshotTTL is the TTL of a SNAPSHOT version's own metadata.
	snapshotTTL time.Duration
	// requireChecksums is maven.require_checksums.
	requireChecksums bool
	// listings holds recently rendered metadata (listingCache).
	listings *listingCache
	// poms holds the POMs a licence rule read.
	poms pomCache
	// timedVersions is maxTimedVersions; tests lower it.
	timedVersions int
}

// New returns the handler for repo, which must be a maven repository that
// passed config validation, to be mounted at format.MountPath(repo.Name).
func New(repo config.Repository, deps format.Deps) (*Handler, error) {
	if err := deps.Validate(); err != nil {
		return nil, err
	}
	if repo.Format != config.FormatMaven {
		return nil, errors.New("maven: repository " + repo.Name + " has format " + repo.Format + ", not " + config.FormatMaven)
	}
	settings := config.DefaultMaven()
	if repo.Maven != nil {
		settings = *repo.Maven
	}
	h := &Handler{repo: repo.Name, mount: format.MountPath(repo.Name), deps: deps, log: deps.Logger, patterns: format.NewUpstreamFilter(repo),
		versions:         versionPolicy(repo.MavenVersionPolicy()),
		snapshotTTL:      min(repo.Upstream.MetadataTTL.Std(), snapshotMetadataTTL),
		requireChecksums: settings.RequireChecksums, listings: newListingCache(), timedVersions: maxTimedVersions}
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
	rt, err := h.parse(rest)
	if err != nil {
		format.WriteTextError(w, http.StatusNotFound, "not found")
		return
	}
	c := coord.Coordinates{Ecosystem: config.FormatMaven, Name: packageName(rt), Version: rt.version}
	if msg, refused := h.deps.RefuseUpstream(r, h.repo, h.patterns, c); refused {
		format.WriteTextError(w, http.StatusForbidden, msg)
		return
	}
	switch rt.kind {
	case routeMetadata:
		h.serveMetadata(w, r, rt)
	case routeSnapshotMetadata:
		h.serveSnapshotMetadata(w, r, rt)
	case routeFile:
		h.serveFile(w, r, rt)
	}
}

// coords returns the policy coordinates of version v of artifact
// group:artifact.
func coords(group, artifact, v string) coord.Coordinates {
	return coord.Coordinates{Ecosystem: config.FormatMaven, Name: group + ":" + artifact, Version: v}
}

// failed answers err by its kind: a malformed upstream document (502), an
// upstream failure (format.UpstreamStatus) or anything else (500), and
// logs what the client is not told.
func (h *Handler) failed(ctx context.Context, w http.ResponseWriter, what string, err error) {
	if ctx.Err() != nil {
		return
	}
	if errors.Is(err, errMalformed) {
		h.log.WarnContext(ctx, "maven: malformed upstream document", "repo", h.repo, "what", what, "err", err)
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
		h.log.WarnContext(ctx, "maven: upstream request failed", "repo", h.repo, "what", what, "err", err)
	}
	format.WriteTextError(w, status, msg+": "+what)
}

// internalError answers an unexpected failure (a store or policy error).
func (h *Handler) internalError(ctx context.Context, w http.ResponseWriter, what string, err error) {
	if ctx.Err() != nil {
		return
	}
	h.log.ErrorContext(ctx, "maven: "+what, "repo", h.repo, "err", err)
	format.WriteTextError(w, http.StatusInternalServerError, "internal error")
}

// auditDecision records a policy result, logging a failure to.
func (h *Handler) auditDecision(ctx context.Context, req audit.Request, res policy.Result) {
	if err := h.deps.Audit.Decision(ctx, req, res); err != nil {
		h.log.ErrorContext(ctx, "maven: audit decision", "repo", h.repo, "coords", res.Coordinates.String(), "err", err)
	}
}

// refusalText is a refusal as shown to a client: "<rule>: <reason>".
func refusalText(res policy.Result) string {
	if res.Rule == "" {
		return string(res.Verdict) + ": " + res.Reason
	}
	return res.Rule + ": " + res.Reason
}

// refusedMessage is the body of a 403 for a refused version.
func refusedMessage(c coord.Coordinates, res policy.Result) string {
	return fmt.Sprintf("%s:%s is refused by stowhouse policy rule %s", c.Name, c.Version, refusalText(res))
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

// writeSmall writes a complete small body with its length.
func writeSmall(w http.ResponseWriter, r *http.Request, body []byte) {
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body) //nolint:gosec // Rendered XML or a hex digest, sent sandboxed as text/xml or text/plain.
	}
}
