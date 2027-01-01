// Package format holds what every package format handler (npm, PyPI, and
// later Go, Cargo and OCI) shares: the Format interface the server mounts,
// the dependencies a handler is built from, and the HTTP conventions all
// handlers follow.
//
// A format handler is the only component that understands an ecosystem's
// wire protocol. It maps requests to coordinates (internal/coord), asks the
// policy engine for a verdict on every version it lists or serves, rewrites
// upstream metadata so that refused versions disappear and artifact URLs
// point back at stowhouse (ADR 0003), and streams artifacts from the cache.
// Everything downstream of it is ecosystem-neutral.
//
// The conventions here exist so that handlers behave alike where clients and
// operators can tell:
//
//   - A repository is served under MountPath(name). The handler receives the
//     full request path, prefix included, and answers 404 for anything
//     outside it, so the server can mount it on a plain http.ServeMux
//     pattern without http.StripPrefix.
//   - Public URLs written into rewritten metadata come from
//     server.base_url when it is set, otherwise from the request. Forwarded
//     headers (X-Forwarded-Proto, X-Forwarded-Host) are believed only from a
//     peer inside server.trusted_proxies, the same rule audit.ClientIP
//     applies, so a client cannot make stowhouse write URLs to a host it
//     chooses into a response another client may see.
//   - A refused version is answered 403 with the reason in the body, in the
//     shape the ecosystem's client expects (npm prints a JSON "error"
//     member; pip and uv get plain text, though they print only the status,
//     so for them the reason reaches the operator through the audit log).
//     Upstream failures with nothing cached are
//     502 (upstream answered wrongly) or 503 (upstream unreachable or its
//     breaker open), never 500, so an operator can tell them from bugs.
//   - In a repository in policy dry-run (policy.Engine.DryRun), a successful
//     response that policy would have refused carries PolicyHeader, so an
//     operator trying out a policy sees what it would have refused in the
//     client's debug output, and in the audit log and metrics.
package format

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/metrics"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/provenance"
	"github.com/stowhouse/stowhouse/internal/sigstore"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// SBOMs stores the SBOMs that arrive attached to an artifact, given by its
// version and sha256: as an attestation's predicate, or as a document of
// its own. *sbom.Attacher implements it, logging its failures.
type SBOMs interface {
	provenance.SBOMs
	AttachDocument(ctx context.Context, c coord.Coordinates, artifact blob.Digest, mediaType string, open func() (io.ReadCloser, error), actor string)
}

// UpstreamSBOMs stores the SBOMs an upstream sends along with what a proxy
// caches (ADR 0131). *sbom.Attacher implements it.
type UpstreamSBOMs interface {
	// Attached says which SBOMs the artifact has: one that counts as evidence
	// of what it contains, and one that an upstream sent.
	Attached(ctx context.Context, c coord.Coordinates, artifact blob.Digest) (trusted, upstream bool, err error)
	// AttachUpstream stores the SBOM st carries, if it does and it can be
	// read; err is a failure that may pass.
	AttachUpstream(ctx context.Context, c coord.Coordinates, artifact blob.Digest, st *sigstore.Statement) (stored bool, err error)
}

// Background runs work that no request waits for, a few pieces at a time
// across the server.
type Background interface {
	// Go queues fn and returns at once: false when too much waits or the
	// server is closing, and fn is not run. fn's context ends after a while
	// and when the server closes.
	Go(fn func(context.Context)) bool
}

// VEX stores the VEX documents attached to an image, given by its version and
// sha256 (ADR 0101): as an attestation's predicate, or as a document of its
// own. *vex.Attacher implements it, logging its failures.
type VEX interface {
	AttachStatement(ctx context.Context, c coord.Coordinates, artifact blob.Digest, st *sigstore.Statement, actor string)
	AttachDocument(ctx context.Context, c coord.Coordinates, artifact blob.Digest, data []byte, actor string)
}

// Deps are the shared components a format handler is built from. One Deps
// is built per repository, because the upstream client and policy engine
// are per repository.
type Deps struct {
	// Upstream fetches and caches the repository's upstream documents and
	// artifacts. Required by proxy handlers; nil for a hosted repository,
	// which has no upstream.
	Upstream *upstream.Client
	// Hosted stores a hosted repository's versions, files and dist-tags.
	// Required by hosted handlers, unused by proxies. A group reads its
	// hosted members' name claims from it for npm search; nil there
	// leaves claims out.
	Hosted meta.Hosted
	// HostedIndexes shares a hosted repository's generated indexes between
	// replicas (ADR 0054): the apt hosted handler keeps there the indexes
	// it serves by hash. Nil shares nothing: a replica then serves by hash
	// only the indexes it built itself. Unused by the other handlers.
	HostedIndexes meta.HostedIndexes
	// LFSLocks stores the file locks of a gitlfs repository (ADR 0148).
	// Nil leaves it without the locking API. Unused by the other handlers.
	LFSLocks meta.LFSLocks
	// OCI stores an oci hosted repository's manifests, tags and blob
	// links. Required by the oci format's hosted handler, unused by the
	// others.
	OCI meta.OCI
	// Members resolves a group repository's members. Required by group
	// handlers; the oci hosted handler uses it to find the repository a
	// cross-repository blob mount names. Unused by the others.
	Members Members
	// GroupMemory bounds the bytes every group handler of the server
	// buffers at once to merge its members' metadata (config
	// server.group_merge_memory); groups share one. Nil limits nothing
	// beyond each request's own MaxDocumentBytes. Unused by the others.
	GroupMemory *MemoryBudget
	// Documents keeps what the npm and pypi proxy handlers read of upstream
	// documents and write from them (config server.metadata_cache_memory).
	// Nil keeps nothing: every request then reads the document again.
	// Unused by the others.
	Documents *DocumentCache
	// SumDB fetches and caches documents from a go repository's checksum
	// database (go.sumdb.url), an upstream of its own with its own breaker.
	// Required by the go format, unused by the others.
	SumDB *upstream.Client
	// Blobs is the blob store Upstream writes to. Handlers read a cached
	// document body from it again by digest when one pass over the
	// document is not enough (see the npm handler). Required.
	Blobs blob.Store
	// Policy evaluates the repository's rules. Required.
	Policy *policy.Engine
	// Audit records refusals and artifact serves. Required.
	Audit *audit.Recorder
	// Metrics counts artifact bytes served. Nil disables it.
	Metrics *metrics.Metrics
	// BaseURL is config.Server.BaseURL: the absolute URL clients reach the
	// server at, or "" to derive it from each request.
	BaseURL string
	// TrustedProxies is config.Server.TrustedProxyPrefixes(): peers whose
	// forwarding headers are believed.
	TrustedProxies []netip.Prefix
	// Logger receives operational errors (upstream failures, malformed
	// documents). Nil discards them.
	Logger *slog.Logger
	// Search is the package search index (ADR 0026). Hosted handlers
	// index what they publish in it, and npm hosted and group handlers
	// answer npm search from it. Nil indexes nothing, and npm search then
	// finds nothing.
	Search meta.Search
	// Provenance checks, stores and reads the attestation bundles a
	// format receives (an npm publish's provenance attachment, the
	// bundles a proxy reads upstream; ADR 0034). Nil stores none: a
	// handler then refuses a publish that carries a bundle and serves no
	// stored attestations.
	Provenance *provenance.Recorder
	// SBOMs indexes the SBOMs attached to images pushed to a hosted oci
	// repository (ADR 0036). Nil indexes none.
	SBOMs SBOMs
	// UpstreamSBOMs stores the SBOMs an oci proxy with
	// oci.index_upstream_sboms finds, and Background runs its look-ups. It
	// looks for none unless both are set.
	UpstreamSBOMs UpstreamSBOMs
	Background    Background
	// VEX stores the VEX documents attached to them (ADR 0101). Nil stores
	// none.
	VEX VEX
	// Auth is the authenticator the server wraps the handler in. Handlers
	// do not authenticate themselves; they consult Auth.Required when the
	// protocol must tell the client to send credentials up front (cargo's
	// config.json "auth-required"). Nil means no authentication.
	Auth *auth.Authenticator
	// SigningKeys is the configuration's signing_keys, of which an apt,
	// rpm or apk repository may name one (Signers, RSASigners).
	SigningKeys config.SigningKeys
	// RemoteKeys are those of SigningKeys that a key management service
	// holds (ADR 0155), opened at start. Nil when there is none.
	RemoteKeys *RemoteKeys
	// Access records uses for retention's last use (ADR 0040) and counts
	// downloads (ADR 0081). Handlers call Deps.Touch or Deps.Downloaded
	// with the unit's key as the store holds it.
	// Nil records nothing.
	Access Toucher
	// Usage reads a repository's storage usage, for a hosted handler's
	// early quota check before it reads an upload (ADR 0044). Nil skips
	// the early check; the store's transaction enforces the quota either
	// way.
	Usage meta.Usage
	// QuotaCap returns the most bytes a hosted repository may hold, given
	// its own quota (0 for none): what the quota of its project leaves it
	// (ADR 0156). Nil: the repository's own quota.
	QuotaCap func(repo string, own int64) int64
}

// Toucher records the download of a unit: the version, generic file
// (no version) or OCI manifest (its digest as version) c names in repo.
// It must not block.
type Toucher interface {
	Touch(repo string, c coord.Coordinates)
	// Download is Touch for a use that is also one download of the unit,
	// which adds to its count (ADR 0081).
	Download(repo string, c coord.Coordinates)
}

// Touch records a download of c in repo with d.Access, if set. c must be
// the unit's key as the metadata store holds it (a hosted version as it
// was stored, a proxy artifact's coordinates), or retention never sees the
// use.
func (d Deps) Touch(repo string, c coord.Coordinates) {
	if d.Access != nil {
		d.Access.Touch(repo, c)
	}
}

// Downloaded records that a GET of file, one of c's files, was answered
// with the content to its end: a use of c, as Touch, and one download when
// CountsAsDownload(c.Ecosystem, file). c is the unit's key, as for Touch.
// file may be a path; it is not used for a format whose versions have one
// file. A ranged answer that stops before the content's end is a Touch.
func (d Deps) Downloaded(repo string, c coord.Coordinates, file string) {
	switch {
	case d.Access == nil:
	case CountsAsDownload(c.Ecosystem, file):
		d.Access.Download(repo, c)
	default:
		d.Access.Touch(repo, c)
	}
}

// Validate reports a missing required dependency.
func (d Deps) Validate() error {
	switch {
	case d.Upstream == nil:
		return errors.New("format: Deps.Upstream is required")
	case d.Blobs == nil:
		return errors.New("format: Deps.Blobs is required")
	case d.Policy == nil:
		return errors.New("format: Deps.Policy is required")
	case d.Audit == nil:
		return errors.New("format: Deps.Audit is required")
	}
	return nil
}

// ValidateHosted reports a missing dependency of a hosted handler: Hosted,
// Blobs, Policy and Audit (Upstream is not used).
func (d Deps) ValidateHosted() error {
	switch {
	case d.Hosted == nil:
		return errors.New("format: Deps.Hosted is required")
	case d.Blobs == nil:
		return errors.New("format: Deps.Blobs is required")
	case d.Policy == nil:
		return errors.New("format: Deps.Policy is required")
	case d.Audit == nil:
		return errors.New("format: Deps.Audit is required")
	}
	return nil
}

// ValidateGroup reports a missing dependency of a group handler: Members
// (a group has no upstream, store or policy of its own; its members do).
func (d Deps) ValidateGroup() error {
	if d.Members == nil {
		return errors.New("format: Deps.Members is required")
	}
	return nil
}

// Format builds the HTTP handler for one package format. Implementations
// are stateless values, so the server can keep one per format in a map
// keyed by Name.
type Format interface {
	// Name is the config.Repository.Format value the Format serves, for
	// example config.FormatNPM.
	Name() string
	// NewHandler returns the handler for repo, to be mounted at
	// MountPath(repo.Name). repo must have passed config validation and
	// have this Format's Name as its format.
	NewHandler(repo config.Repository, deps Deps) (http.Handler, error)
}

// AttestationFormat is a Format whose proxy repositories read attestation
// bundles from their upstream for the provenance and signature rules
// (ADR 0034). The server asks a Format for it with a type assertion and
// gives the Source to the repository's policy evidence
// (provenance.NewFacts) before it builds the policy engine and the
// handler.
type AttestationFormat interface {
	Format
	// AttestationSource returns the Source of proxy repository repo.
	// deps has Upstream, Blobs, Provenance and Logger set; Policy is not
	// built yet.
	AttestationSource(repo config.Repository, deps Deps) (provenance.Source, error)
}

// HostedAttestationFormat is a HostedFormat whose hosted repositories hold
// attestation bundles as content of their own (OCI signatures and
// attestations are manifests), which the rules read through a Source over
// the repository's store, as a proxy's through AttestationFormat's.
type HostedAttestationFormat interface {
	HostedFormat
	// HostedAttestationSource returns the Source of hosted repository
	// repo. deps has OCI, Blobs, Provenance and Logger set; Policy is not
	// built yet.
	HostedAttestationSource(repo config.Repository, deps Deps) (provenance.Source, error)
}

// HostedFormat is a Format that also serves hosted repositories
// (config.TypeHosted). The server asks a Format for it with a type
// assertion, so a format gains hosted repositories by implementing it;
// hosted repositories of a format that does not are refused at startup
// (and at runtime) as not served yet.
type HostedFormat interface {
	Format
	// NewHostedHandler returns the handler for repo, a hosted repository
	// of this format that passed config validation, to be mounted at
	// MountPath(repo.Name) behind auth.Authenticator.WritableMiddleware.
	// deps passes ValidateHosted.
	NewHostedHandler(repo config.Repository, deps Deps) (http.Handler, error)
}

// GroupFormat is a Format that also serves group repositories
// (config.TypeGroup), found by a type assertion as HostedFormat is.
type GroupFormat interface {
	Format
	// NewGroupHandler returns the handler for repo, a group repository of
	// this format that passed config validation, to be mounted at
	// MountPath(repo.Name) behind auth.Authenticator.WritableMiddleware.
	// deps passes ValidateGroup.
	NewGroupHandler(repo config.Repository, deps Deps) (http.Handler, error)
}

// Member is a group's member as the server serves it at the moment of a
// request.
type Member struct {
	// Name, Type and Format are the member repository's.
	Name, Type, Format string
	// Handler serves the member at MountPath(Name), authentication
	// included. A request a group hands it keeps the identity the group's
	// guard established, and reads are marked with
	// auth.WithReadAuthorized, so the member authenticates nothing again.
	Handler http.Handler
	// Patterns are a proxy member's upstream patterns: what a listing the
	// group answers itself (npm search) leaves out of that member.
	Patterns UpstreamFilter
	// AptFlat is apt.flat of a flat apt proxy, and RPMPaths rpm.paths of an
	// rpm proxy: where below its mount the member serves the repositories
	// an apt or rpm group merges (ADR 0123).
	AptFlat, RPMPaths []string
}

// Members looks up the repositories groups name. Groups resolve their
// members at every request rather than when they are built, so a member
// the runtime rebuilds (a changed rule, a changed upstream) is used at
// once without rebuilding the groups naming it.
type Members interface {
	// Member returns the repository named name, or false when none of
	// that name is served now (a runtime repository deleted or failing to
	// build since the group was validated).
	Member(name string) (Member, bool)
}

// MountPath returns the path prefix a repository is served under:
// "/repository/<name>/".
func MountPath(repo string) string { return "/repository/" + repo + "/" }

// RepoURL returns the absolute public URL of repository repo for request r,
// without a trailing slash: PublicBase followed by "/repository/<repo>".
func RepoURL(r *http.Request, baseURL string, trusted []netip.Prefix, repo string) string {
	return PublicBase(r, baseURL, trusted) + strings.TrimSuffix(MountPath(repo), "/")
}

// PublicBase returns the scheme, host and any path prefix clients use to
// reach the server, without a trailing slash.
//
// When baseURL (server.base_url) is set it is used as is. Otherwise the
// scheme is https for a TLS connection and http without one, and the host is
// the request's Host header. X-Forwarded-Proto and X-Forwarded-Host replace
// them only when the connection's peer is inside trusted, and only with a
// value that is a plain scheme (http or https) or host[:port]; anything
// else in them is ignored.
func PublicBase(r *http.Request, baseURL string, trusted []netip.Prefix) string {
	if baseURL != "" {
		return strings.TrimSuffix(baseURL, "/")
	}
	scheme, host := PublicHost(r, trusted)
	return scheme + "://" + host
}

// PublicHost returns the scheme and the host[:port] the client of r used,
// as PublicBase derives them without server.base_url: the connection's and
// the Host header, or X-Forwarded-Proto and X-Forwarded-Host from a peer
// inside trusted.
func PublicHost(r *http.Request, trusted []netip.Prefix) (scheme, host string) {
	scheme = "http"
	if r.TLS != nil {
		scheme = "https"
	}
	host = r.Host
	if peerTrusted(r.RemoteAddr, trusted) {
		if p := strings.ToLower(firstValue(r.Header.Get("X-Forwarded-Proto"))); p == "http" || p == "https" {
			scheme = p
		}
		if h := firstValue(r.Header.Get("X-Forwarded-Host")); validHost(h) {
			host = h
		}
	}
	if !validHost(host) {
		host = "localhost"
	}
	return scheme, host
}

// firstValue returns the first comma-separated element of a forwarding
// header, which the client-facing proxy wrote.
func firstValue(s string) string {
	v, _, _ := strings.Cut(s, ",")
	return strings.TrimSpace(v)
}

func peerTrusted(remoteAddr string, trusted []netip.Prefix) bool {
	if len(trusted) == 0 {
		return false
	}
	ap, err := netip.ParseAddrPort(remoteAddr)
	if err != nil {
		return false
	}
	a := ap.Addr().Unmap()
	for _, p := range trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// validHost reports whether s is a plausible host[:port]: non-empty, at most
// 255 bytes, made only of letters, digits and ".-_:[]". It excludes
// everything that could change a URL's meaning ("/", "?", "#", "@", "\",
// whitespace).
func validHost(s string) bool {
	if s == "" || len(s) > 255 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.', c == '-', c == '_', c == ':', c == '[', c == ']':
		default:
			return false
		}
	}
	return true
}

// AuditRequest builds the audit.Request for r routed to repo, with the
// principal the server's authentication middleware put in r's context
// (auth.Principal: a token name, or "anonymous").
func AuditRequest(r *http.Request, repo string, trusted []netip.Prefix) audit.Request {
	return audit.Request{Repo: repo, ClientIP: audit.ClientIP(r, trusted), Principal: auth.Principal(r.Context())}
}

// errorHeaders sets the headers every error response carries: errors are
// never cached, because the condition behind them (upstream down, a version
// under the minimum age) is temporary.
func errorHeaders(w http.ResponseWriter, contentType string) {
	h := w.Header()
	h.Del("Content-Length")
	h.Del("ETag")
	h.Set("Content-Type", contentType)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
}

// WriteJSONError writes status with the body {"error": msg}, the shape npm
// clients append to their error message.
func WriteJSONError(w http.ResponseWriter, status int, msg string) {
	errorHeaders(w, "application/json")
	w.WriteHeader(status)
	b, _ := json.Marshal(struct {
		Error string `json:"error"`
	}{msg})
	_, _ = w.Write(append(b, '\n'))
}

// WriteTextError writes status with msg as a text/plain body, the shape pip
// and uv print.
func WriteTextError(w http.ResponseWriter, status int, msg string) {
	errorHeaders(w, "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(msg + "\n"))
}

// UpstreamStatus maps an error from upstream.Client to the status a handler
// answers with and a message safe to show the client:
//
//   - ErrNotFound: 404.
//   - ErrUnavailable (transport error, timeout, 5xx, 429, open breaker)
//     with nothing usable cached: 503.
//   - ErrOffline (upstream.offline and not cached): 503. Not 404, which
//     would tell the client, and a group, that the content does not exist.
//   - ErrTooLarge, ErrIntegrity, ErrURLRefused (a redirect or URL outside
//     the allowed hosts) or another unexpected upstream status: 502.
//   - meta.ErrBlobUnpinned (garbage collection is deleting the content's
//     blob, ADR 0038): 503; SetRetryAfter adds its Retry-After.
//   - Anything else (a store failure, a cancelled request): 500, with a
//     generic message; the caller logs the error itself.
func UpstreamStatus(err error) (int, string) {
	var se *upstream.StatusError
	switch {
	case errors.Is(err, meta.ErrBlobUnpinned):
		return http.StatusServiceUnavailable, "content is being garbage collected; retry shortly"
	case errors.Is(err, upstream.ErrNotFound):
		return http.StatusNotFound, "not found"
	case errors.Is(err, upstream.ErrOffline):
		return http.StatusServiceUnavailable, "this repository is offline (upstream.offline): it serves only what it has cached, and this is not"
	case errors.Is(err, upstream.ErrCredential):
		return http.StatusServiceUnavailable, "this repository's credential for its upstream cannot be used (the server's administrators see why), and this is not cached"
	case errors.Is(err, upstream.ErrBreakerOpen):
		return http.StatusServiceUnavailable, "upstream registry unavailable (circuit breaker open) and nothing cached"
	case errors.Is(err, upstream.ErrUnavailable):
		return http.StatusServiceUnavailable, "upstream registry unavailable and nothing cached"
	case errors.Is(err, upstream.ErrTooLarge):
		return http.StatusBadGateway, "upstream response larger than the configured limit"
	case errors.Is(err, upstream.ErrIntegrity):
		return http.StatusBadGateway, "upstream content failed its integrity check"
	case errors.Is(err, upstream.ErrURLRefused):
		return http.StatusBadGateway, "upstream pointed at a URL stowhouse does not fetch from"
	case errors.As(err, &se):
		return http.StatusBadGateway, "upstream registry answered " + http.StatusText(se.Code)
	default:
		return http.StatusInternalServerError, "internal error"
	}
}

// RetryAfterUnpinned is the Retry-After, in seconds, of a 503 for a write
// that garbage collection refused (meta.ErrBlobUnpinned): the retry stores
// and pins the blob anew.
const RetryAfterUnpinned = "5"

// SetRetryAfter sets Retry-After on a response to err when err is
// meta.ErrBlobUnpinned; otherwise it does nothing.
func SetRetryAfter(w http.ResponseWriter, err error) {
	if errors.Is(err, meta.ErrBlobUnpinned) {
		w.Header().Set("Retry-After", RetryAfterUnpinned)
	}
}

// DryRunWouldRefuse reports whether an allowed result carries a dry-run
// finding: a dry-run rule that would have refused the version. It reads the
// structured Result.DryRunFindings, which a cached result keeps too. The
// audit volume rule logs metadata decisions only for refusals and for these.
func DryRunWouldRefuse(res policy.Result) bool { return res.WouldRefuse() }

// PolicyHeader is the response header that marks, in a repository in policy
// dry-run, a response policy would have refused had the repository been
// enforcing. Its value is "dry-run would-refuse <count>" on a metadata
// document (count: the versions with a would-refuse finding) and
// "dry-run would-refuse <rule>[,<rule>...]" on an artifact. It is
// informational: clients ignore it, and it never appears on an enforcing
// repository.
const PolicyHeader = "Stowhouse-Policy"

// SetDryRunCount sets PolicyHeader on a metadata response that lists n
// versions policy would have refused, when n > 0. A handler calls it only
// for a repository in dry-run, and must fold the would-refuse set into the
// response's ETag so that a 304 never confirms a stale header.
func SetDryRunCount(h http.Header, n int) {
	if n > 0 {
		h.Set(PolicyHeader, "dry-run would-refuse "+strconv.Itoa(n))
	}
}

// SetDryRunRules sets PolicyHeader on an artifact response that the named
// rules would have refused, when there are any. A handler calls it only for
// a repository in dry-run. Rule names come from the configuration, so they
// are safe header text.
func SetDryRunRules(h http.Header, rules []string) {
	if len(rules) > 0 {
		h.Set(PolicyHeader, "dry-run would-refuse "+strings.Join(rules, ","))
	}
}

// SetMetadataCaching sets the caching headers of a rewritten metadata
// response (npm packument, PyPI project page), whose body varies with Accept
// (the representation) and embeds the public base URL in every artifact
// link.
//
// With server.base_url set, the base URL is fixed, so only Accept varies.
// Without it, the base URL comes from the request's Host header (and, from
// trusted proxies, X-Forwarded-Host and X-Forwarded-Proto), so a shared
// cache in front of stowhouse could hand one client's Host-derived links to
// another. The response then varies on those headers too (and on
// Accept-Encoding, for caches or proxies that compress) and is marked
// Cache-Control: no-cache, so a cache must revalidate it with stowhouse,
// whose ETag covers the base URL. Production deployments should set
// base_url.
func SetMetadataCaching(h http.Header, baseURL string, trustedProxies []netip.Prefix) {
	if baseURL != "" {
		h.Set("Vary", "Accept")
		return
	}
	vary := "Accept, Accept-Encoding, Host"
	if len(trustedProxies) > 0 {
		vary += ", X-Forwarded-Host, X-Forwarded-Proto"
	}
	h.Set("Vary", vary)
	h.Set("Cache-Control", "no-cache")
}
