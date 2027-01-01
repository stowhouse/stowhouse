// Package server assembles a running stowhouse node from its configuration.
//
// ADR 0007 makes the configuration file the whole of a node's settings, so
// everything `stowhouse serve` does is decided here from a *config.Config:
// it opens the blob and metadata stores, builds one upstream client, policy
// engine and format handler per repository, wires every component's
// observer to one metrics registry, and runs the cluster-wide background
// jobs (the OSV sync, decision-cache, negative-cache and session garbage
// collection, every policy.gc_interval for the last three), which take
// their own advisory locks so that any number of replicas may run them
// (ADR 0004). Keeping the wiring in a package rather than in main lets the
// tests build exactly what production builds, with fakes where they choose.
//
// Routes on the one listener:
//
//   - /repository/<name>/: each repository, by format, behind the
//     authentication middleware (internal/auth, which also accepts the
//     robot tokens admins create through the admin API and every replica
//     loads from the metadata store): those in the file and,
//     with runtime_repositories.enabled, those admins created at runtime
//     (ADR 0014), which every replica loads from the metadata store and
//     applies without a restart (see router.go and runtime.go). npm login
//     and logout below an npm repository come before that authentication
//     (ADR 0069, internal/npmlogin).
//   - /v2/<name>/: each oci repository (ADR 0021), at the root the OCI
//     distribution spec fixes, through the same routes (see oci.go); GET
//     /v2/ itself tells clients whether they need credentials, and
//     /v2/_catalog lists the images the caller may pull (ADR 0079).
//   - PUT /api/v1/hosted/<repo>/sboms/<name>/<version>: the SBOM upload
//     (ADR 0036, internal/sbom), behind the repository's authentication
//     like a publish, whatever ui.enabled says (see sbom.go).
//   - /ui/auth/: web UI sign-in through OIDC and sign-out (ADR 0016,
//     internal/session), only with ui.enabled.
//   - /api/v1/: the admin API (ADR 0015, internal/api), only with
//     ui.enabled: a session cookie or a bearer token with the admin scope.
//   - /api/v1/promotions: promotion between hosted repositories (ADR
//     0035, internal/promote), always: repository credentials, authorized
//     per repository, or with ui.enabled a session cookie. Below it,
//     /files is for generic files by path (ADR 0119).
//   - /api/v1/builds: records of what CI builds published, and the
//     promotion of a build's versions (ADR 0112, internal/builds), always:
//     repository credentials, authorized per artifact.
//   - POST /api/v1/query: the query language over stored files and build
//     records (ADR 0145), only with query.enabled.
//   - /api/v1/releases: named, signed sets of versions, promoted as one
//     unit (ADR 0127, internal/builds), always: repository credentials,
//     authorized per entry.
//   - GET /api/v1/profiles/<name>/client-config: the client configuration
//     of a profile's repositories (ADR 0135, internal/profile), always:
//     repository credentials, authorized per repository.
//   - GET /api/v1/replication/<repo>/feed and GET /api/v1/blobs/<digest>:
//     the source side of replication (ADR 0045, internal/replication),
//     always: credentials with the replicate scope on the repository.
//   - POST /auth/workload-token: workload token exchange (ADR 0023,
//     internal/auth), only with auth.token_exchange.key_file: a workload's
//     platform OIDC token, verified as on a repository, for a short
//     stowhouse token.
//   - /ui/: the web UI (ADR 0015, internal/ui), only with ui.enabled,
//     which also makes / redirect to /ui/.
//   - /healthz: liveness. The process is up and serving HTTP. It checks
//     nothing else, so a database outage never gets a node restarted.
//   - /readyz: readiness; see Server.Ready.
//   - /version: the build version.
//   - metrics.path (default /metrics): Prometheus text exposition, when
//     metrics.enabled; it needs a token granted every repository when
//     metrics.require_token is set, and is unauthenticated otherwise.
//
// With server.access_log (the default) every request but the probes is
// logged as one JSON line once it completes; see accesslog.go.
//
// /healthz, /readyz and /version are never authenticated: probes and
// load balancers carry no credentials, and they reveal nothing about
// what is stored.
//
// With server.rate_limits the requests of a token, or of an address without
// credentials, are limited (ADR 0128): in internal/auth, where a request is
// authenticated, and so for every route above that takes a token but the
// metrics and replication's. See ratelimit.go.
//
// With server.tls the listener speaks HTTPS, HTTP/2 included, and nothing
// else, for every route above (ADR 0093); see tls.go.
//
// Timeouts: artifacts are streamed and unbounded in size (ADR 0008), so the
// http.Server has no WriteTimeout or ReadTimeout, either of which would cut
// a long tarball or wheel download off mid-stream (a ReadTimeout also
// cancels the request context once it expires during the response).
// Instead ReadHeaderTimeout bounds a slow request head and a TLS handshake, IdleTimeout bounds
// idle keep-alive connections, upstream fetches are bounded by each
// repository's upstream.timeout, and the small built-in endpoints set their
// own write deadline through http.ResponseController.
package server

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/stowhouse/stowhouse/internal/access"
	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/agentrun"
	"github.com/stowhouse/stowhouse/internal/api"
	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auditlog"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/blobmove"
	"github.com/stowhouse/stowhouse/internal/builds"
	"github.com/stowhouse/stowhouse/internal/clientcert"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/decompress"
	"github.com/stowhouse/stowhouse/internal/evaluate"
	"github.com/stowhouse/stowhouse/internal/exploit"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/format/ansible"
	"github.com/stowhouse/stowhouse/internal/format/apk"
	"github.com/stowhouse/stowhouse/internal/format/apt"
	"github.com/stowhouse/stowhouse/internal/format/cargo"
	"github.com/stowhouse/stowhouse/internal/format/composer"
	"github.com/stowhouse/stowhouse/internal/format/conan"
	"github.com/stowhouse/stowhouse/internal/format/conda"
	"github.com/stowhouse/stowhouse/internal/format/cran"
	"github.com/stowhouse/stowhouse/internal/format/generic"
	"github.com/stowhouse/stowhouse/internal/format/gitlfs"
	"github.com/stowhouse/stowhouse/internal/format/goproxy"
	"github.com/stowhouse/stowhouse/internal/format/helm"
	"github.com/stowhouse/stowhouse/internal/format/hex"
	"github.com/stowhouse/stowhouse/internal/format/huggingface"
	"github.com/stowhouse/stowhouse/internal/format/maven"
	"github.com/stowhouse/stowhouse/internal/format/npm"
	"github.com/stowhouse/stowhouse/internal/format/nuget"
	"github.com/stowhouse/stowhouse/internal/format/oci"
	"github.com/stowhouse/stowhouse/internal/format/pub"
	"github.com/stowhouse/stowhouse/internal/format/pypi"
	"github.com/stowhouse/stowhouse/internal/format/rpm"
	"github.com/stowhouse/stowhouse/internal/format/rubygems"
	"github.com/stowhouse/stowhouse/internal/format/swift"
	"github.com/stowhouse/stowhouse/internal/format/terraform"
	"github.com/stowhouse/stowhouse/internal/gc"
	"github.com/stowhouse/stowhouse/internal/inspector"
	"github.com/stowhouse/stowhouse/internal/jobs"
	"github.com/stowhouse/stowhouse/internal/ldap"
	"github.com/stowhouse/stowhouse/internal/loglevel"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/metrics"
	"github.com/stowhouse/stowhouse/internal/npmlogin"
	"github.com/stowhouse/stowhouse/internal/oidc"
	"github.com/stowhouse/stowhouse/internal/osv"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/promote"
	"github.com/stowhouse/stowhouse/internal/provenance"
	"github.com/stowhouse/stowhouse/internal/replication"
	"github.com/stowhouse/stowhouse/internal/requestid"
	"github.com/stowhouse/stowhouse/internal/retention"
	"github.com/stowhouse/stowhouse/internal/saml"
	"github.com/stowhouse/stowhouse/internal/sbom"
	"github.com/stowhouse/stowhouse/internal/scan"
	"github.com/stowhouse/stowhouse/internal/session"
	"github.com/stowhouse/stowhouse/internal/sigstore"
	"github.com/stowhouse/stowhouse/internal/trash"
	"github.com/stowhouse/stowhouse/internal/ui"
	"github.com/stowhouse/stowhouse/internal/upstream"
	"github.com/stowhouse/stowhouse/internal/urlguard"
	"github.com/stowhouse/stowhouse/internal/usage"
	"github.com/stowhouse/stowhouse/internal/users"
	"github.com/stowhouse/stowhouse/internal/vex"
	"github.com/stowhouse/stowhouse/internal/webhook"
)

const (
	// DefaultShutdownGrace is how long Serve waits for in-flight requests
	// after its context ends before closing their connections.
	DefaultShutdownGrace = 10 * time.Second
	// ReadHeaderTimeout bounds reading one request's line and headers.
	ReadHeaderTimeout = 10 * time.Second
	// IdleTimeout bounds how long an idle keep-alive connection is kept.
	IdleTimeout = 120 * time.Second
	// endpointWriteTimeout is the write deadline of the built-in endpoints
	// (health, readiness, version, metrics), whose responses are small.
	endpointWriteTimeout = 30 * time.Second
	// closeTimeout bounds flushing the audit log at shutdown.
	closeTimeout = 10 * time.Second
)

// formats are the package formats this build serves, by config name.
var formats = map[string]format.Format{
	config.FormatNPM:         npm.Format{},
	config.FormatPyPI:        pypi.Format{},
	config.FormatGo:          goproxy.Format{},
	config.FormatCargo:       cargo.Format{},
	config.FormatApt:         apt.Format{},
	config.FormatRPM:         rpm.Format{},
	config.FormatMaven:       maven.Format{},
	config.FormatGeneric:     generic.Format{},
	config.FormatOCI:         oci.Format{},
	config.FormatHelm:        helm.Format{},
	config.FormatConda:       conda.Format{},
	config.FormatRubyGems:    rubygems.Format{},
	config.FormatTerraform:   terraform.Format{},
	config.FormatComposer:    composer.Format{},
	config.FormatConan:       conan.Format{},
	config.FormatAPK:         apk.Format{},
	config.FormatNuGet:       nuget.Format{},
	config.FormatHuggingFace: huggingface.Format{},
	config.FormatGitLFS:      gitlfs.Format{},
	config.FormatSwift:       swift.Format{},
	config.FormatAnsible:     ansible.Format{},
	config.FormatCRAN:        cran.Format{},
	config.FormatHex:         hex.Format{},
	config.FormatPub:         pub.Format{},
}

// Options configure New. Only Config is required; the other fields exist
// for tests and for main to pass build information.
type Options struct {
	// Config is a configuration that passed config.Validate (config.Load
	// returns one). Required.
	Config *config.Config
	// Version is the build version ("v0.1.0", or "dev"), sent upstream in
	// the User-Agent header and exported as stowhouse_build_info.
	Version string
	// BuildInfo is the body of /version. Empty means "stowhouse <Version>".
	BuildInfo string
	// Logger receives operational logs. Nil discards them. Audit events go
	// to config audit.output instead.
	Logger *slog.Logger
	// LogLevel is the controller of the level of Logger (ADR 0155), whose
	// handler Logger must already pass through. Nil means one of the
	// server's own over Logger, which can then only lower what Logger's
	// own handler lets through.
	LogLevel *loglevel.Controller
	// OpenMeta opens the metadata store. Nil means meta.Open.
	OpenMeta func(context.Context, config.Metadata) (meta.Store, error)
	// OpenBlobs opens the blob store. Nil means blob.New.
	OpenBlobs func(context.Context, config.Blob) (blob.Store, error)
	// AuditOutput receives the audit log. Nil means audit.OpenOutput of
	// config audit.output. The Server does not close a writer given here.
	AuditOutput io.Writer
	// HTTPClient sends upstream and OSV requests. Its Timeout must be zero
	// (each component bounds its own requests). Nil gives every component
	// its own client with a private transport.
	HTTPClient *http.Client
	// ShutdownGrace overrides DefaultShutdownGrace when positive.
	ShutdownGrace time.Duration
	// OIDCHTTPClient sends the OIDC discovery and token requests of web UI
	// sign-in. Nil means a client of the OIDC package's own; tests pass one
	// that trusts their fake provider's certificate.
	OIDCHTTPClient *http.Client
	// ReplicationApplier writes the records replicated repositories pull
	// (ADR 0045). Nil means the node's own: the bundle import apply path
	// (bundle.ApplyPage) over its stores, policy and audit.
	ReplicationApplier replication.Applier
	// ReplicationHTTPClient sends replication's requests to sources. Nil
	// means a client of the server's own.
	ReplicationHTTPClient *http.Client
}

// Server is one assembled stowhouse node. Build it with New, then call
// Serve once; or call Close to release it without serving.
type Server struct {
	cfg       *config.Config
	log       *slog.Logger
	buildInfo string
	version   string
	grace     time.Duration
	// httpClient is Options.HTTPClient, used by file repositories;
	// runtimeHTTP is the client of runtime repositories (see
	// runtimeHTTPClient).
	httpClient  *http.Client
	runtimeHTTP *http.Client
	// credentials is upstream_credentials.dir (ADR 0088); nil without one.
	credentials *upstream.CredentialDir
	// cert is the listener's certificate (server.tls, ADR 0093); nil when
	// it serves plain HTTP. certReload is how often its files are read.
	cert       *certificate
	certReload time.Duration
	// clientCerts verifies TLS client certificates (server.tls.client_auth,
	// ADR 0142); nil when the listener asks for none.
	clientCerts *clientcert.Authority

	meta meta.Store
	// search runs the background indexing of upstream metadata.
	search *searchIndexer
	// cacheIndex runs the background indexing of packages from their
	// cached files.
	cacheIndex *cacheIndexer
	// lookUps runs what repositories ask for in the background
	// (format.Deps.Background).
	lookUps *backgroundPool
	// claimGen moves on every hosted claim this process writes or
	// releases (claimNotifier), for routerClaims.ClaimGeneration.
	claimGen atomic.Uint64
	blobs    blob.Store
	auditOut io.Closer
	audit    *audit.Recorder
	registry *metrics.Registry
	metrics  *metrics.Metrics
	syncer   *osv.Syncer
	// exploits sync the exploit feeds that are enabled (ADR 0099).
	exploits []*exploit.Syncer
	// webhooks sends events (ADR 0068); nil on a store without an outbox.
	webhooks *webhook.Service
	// auditForwarder and auditPruner look after the audit log's rows (ADR
	// 0077); nil when not configured.
	auditForwarder *auditlog.Forwarder
	auditPruner    *auditlog.Pruner
	// auditSealer extends the audit log's hash chain (ADR 0146), which is
	// auditChain and verifies with auditChainKeys; all nil or empty unless
	// audit.chain is enabled.
	auditSealer    *auditlog.Sealer
	auditChain     meta.AuditChain
	auditChainKeys []ed25519.PublicKey
	// auditChainOff is the store's chain while audit.chain is off, to
	// record that.
	auditChainOff meta.AuditChain
	gc            *policy.GC
	negGC         *upstream.NegativeGC
	sessGC        *session.GC
	runGC         *agentrun.GC
	authn         *auth.Authenticator
	// held is the approval queue of held names, every engine's review
	// source (ADR 0032, as amended).
	held *heldNames
	// approvals is every engine's approval source: the configuration's
	// approvals and this replica's copy of the runtime store's (ADR 0052).
	approvals *approvals
	// blobGC is blob garbage collection (ADR 0038): scheduled runs when
	// gc.enabled, the hourly pin purge always, and the admin API's runs.
	blobGC *gc.GC
	// jobs lists and starts the background jobs, whose runs jobRuns records
	// (ADR 0116).
	jobs *jobs.Service
	// remoteKeys are the keys of signing_keys that Vault holds (ADR 0155),
	// opened once at start; nil without one.
	remoteKeys *format.RemoteKeys
	// logLevel changes the level of log at runtime (ADR 0155).
	logLevel *loglevel.Controller
	jobRuns  *jobs.Recorder
	// tombstones is the source's tombstone pruner, nil without one.
	tombstones *replication.Pruner
	// access records downloads (ADR 0040) through the audit log's serve
	// events; retention runs retention policies.
	access    *access.Tracker
	retention *retention.Retention
	// trash is the trash can of hosted repositories (ADR 0137).
	trash *trash.Service
	// usage reports storage usage and reconciles it (ADR 0044).
	usage *usage.Usage
	// projectUsage reads the usage of projects and enforces their quotas
	// (ADR 0156); nil while projects.enabled is off.
	projectUsage *usage.Projects
	// scanFacts are the scan results the vulnerability rule reads and
	// rescanner the rescan loop (ADR 0042); both nil unless scan.enabled.
	scanFacts *scan.Facts
	rescanner *scan.Rescanner
	// inspector is the content inspection loop (ADR 0140); nil unless
	// inspect.enabled.
	inspector *inspector.Inspector
	// sigstore is the trusted root signatures and attestations are verified
	// against (ADR 0025).
	sigstore *sigstore.Roots
	// sboms indexes the SBOMs that attestations and image pushes carry.
	sboms *sbom.Attacher
	// sbomLicences are the licences licence rules read of the stored SBOMs
	// (ADR 0090).
	sbomLicences *sbom.LicenceFacts
	// groupMemory is shared by every group handler (server.
	// group_merge_memory).
	groupMemory *format.MemoryBudget
	// documents is shared by the proxy handlers and their attestation
	// sources (server.metadata_cache_memory); nil when it is 0.
	documents *format.DocumentCache
	ready     *readiness
	router    *router
	runtime   *runtimeRepos // nil unless runtime_repositories.enabled
	admin     *admin.Service
	logins    *npmlogin.Service // set before anything is served
	sessions  *session.Manager  // nil unless ui.enabled
	api       *api.Service      // nil unless ui.enabled
	promote   *promote.Service
	builds    *builds.Service
	releases  *builds.Releases
	// pullers replicate the file's replicated repositories (ADR 0045).
	pullers []*replication.Puller
	// replMetrics are the pullers' metrics; nil without a puller.
	replMetrics *replication.Metrics
	// notifier tells the targets of replication.notify of changes (ADR
	// 0143); nil when the list is empty.
	notifier *replication.Notifier
	// configPuller takes over a source's runtime configuration (ADR 0125);
	// nil without replication.config.
	configPuller *replication.ConfigPuller
	// sourceMetrics are the replication source's metrics, nil unless
	// replication.source is set.
	sourceMetrics *replication.SourceMetrics
	// feedSigner signs the source's feed pages (ADR 0058); nil signs none.
	feedSigner *replication.Signer
	handler    http.Handler
	// endpoints are the patterns endpoint mounted, in order.
	endpoints []string

	closeOnce sync.Once
	closeErr  error
}

// New opens the stores and builds every component o.Config describes. On
// error, whatever it had opened is closed again. Secrets (the Postgres
// connection string, blob store keys) are read from the environment variables the
// config names and never appear in errors or logs.
func New(ctx context.Context, o Options) (_ *Server, err error) {
	if o.Config == nil {
		return nil, errors.New("server: Options.Config is required")
	}
	cfg := o.Config
	decompress.SetBudget(cmp.Or(cfg.Server.DecompressMemory, config.DefaultDecompressMemory))
	s := &Server{cfg: cfg, log: o.Logger, buildInfo: o.BuildInfo, version: o.Version, grace: o.ShutdownGrace, httpClient: o.HTTPClient,
		groupMemory: format.NewMemoryBudget(cmp.Or(cfg.Server.GroupMergeMemory, config.DefaultGroupMergeMemory)),
		documents:   format.NewDocumentCache(cfg.Server.MetadataCacheMemory), search: newSearchIndexer(), cacheIndex: newCacheIndexer(), lookUps: newBackgroundPool()}
	if s.log == nil {
		s.log = slog.New(slog.DiscardHandler)
	}
	if s.logLevel = o.LogLevel; s.logLevel == nil {
		s.logLevel = loglevel.New(loglevel.Options{Default: cfg.Log.SlogLevel()})
		s.log = slog.New(s.logLevel.Handler(s.log.Handler()))
	}
	// Every line logged with a request's context names the request.
	s.log = slog.New(requestid.Handler(s.log.Handler()))
	if s.buildInfo == "" {
		s.buildInfo = "stowhouse " + versionOrDev(o.Version)
	}
	if s.grace <= 0 {
		s.grace = DefaultShutdownGrace
	}
	defer func() {
		if err != nil {
			_ = s.closeStores(ctx)
		}
	}()
	// Before anything is opened: it is the operator's to repair.
	s.certReload = tlsReload
	if s.cert, err = newCertificate(ctx, cfg.Server.TLS, s.log); err != nil {
		return nil, fmt.Errorf("server: %w", err)
	}
	if t := cfg.Server.TLS; t != nil && t.ClientAuth.On() {
		if s.clientCerts, err = clientcert.New(clientcert.Options{Config: t.ClientAuth, Logger: s.log}); err != nil {
			return nil, fmt.Errorf("server: %w", err)
		}
	}

	openMeta, openBlobs := o.OpenMeta, o.OpenBlobs
	if openMeta == nil {
		openMeta = meta.Open
	}
	// Assigned only on success: a failed constructor may return a typed nil
	// inside the interface, which closeStores must not call.
	ms, err := openMeta(ctx, cfg.Storage.Metadata)
	if err != nil {
		return nil, fmt.Errorf("server: metadata store: %w", err)
	}
	s.meta = claimNotifier{Store: ms, gen: &s.claimGen}
	bs, err := blobmove.Open(ctx, blobmove.Options{Storage: &cfg.Storage, Meta: ms, OpenBlobs: openBlobs, Probe: probeDigest, Log: s.log})
	if err != nil {
		return nil, fmt.Errorf("server: blob store: %w", err)
	}
	s.blobs = bs
	s.sboms = sbom.NewAttacher(sbom.NewIngester(s.meta, s.blobs, nil), s.log)
	s.sbomLicences = sbom.NewLicenceFacts(s.meta, s.blobs)
	// Every Put pins its digest before the blob becomes visible, whether
	// or not GC is enabled, so enabling it later never depends on how
	// replicas were configured (ADR 0038).
	if ps, ok := bs.(blob.PinnerSetter); ok {
		ps.SetPinner(StorePinner(ms, cfg.GC.PinTTL.Std()))
	}
	putCtx := ctx
	if s3 := cfg.Storage.Blob.S3; s3 != nil && s3.SSE != (config.S3SSE{}) {
		// Upload the probe even if it is stored: only an upload shows that
		// the service encrypts as asked and that the key may be used.
		putCtx = blob.WithRewrite(ctx)
	}
	if _, err := bs.Put(putCtx, bytes.NewReader(probeContent), probeDigest); err != nil {
		return nil, fmt.Errorf("server: blob store: storing the readiness probe blob %s (check write credentials and the bucket or path): %w", probeDigest, err)
	}

	s.registry = metrics.NewRegistry()
	metrics.RegisterRuntime(s.registry, versionOrDev(o.Version))
	s.metrics = metrics.New(s.registry)
	if slices.ContainsFunc(cfg.SigningKeys, func(k config.SigningKey) bool { return k.Vault != nil }) {
		// Before any repository is built: one that signs with a key in
		// Vault takes its signers from here.
		s.remoteKeys = format.OpenRemoteKeys(ctx, cfg.SigningKeys, format.RemoteKeyOptions{Observe: s.metrics.ObserveKMS, Logger: s.log})
	}
	s.search.obs = s.metrics
	s.cert.observe(s.metrics)
	if s.clientCerts != nil {
		s.clientCerts.Observe(s.metrics)
		s.metrics.ObserveClientCAReload("")
	}
	if ro, ok := ms.(meta.RetryObserver); ok {
		ro.SetRetryHook(s.metrics.MetadataRetry)
	}
	stores := []blob.Store{bs}
	if d, ok := bs.(*blob.Dual); ok {
		d.SetFallbackHook(s.metrics.BlobFallbackRead)
		stores = []blob.Store{d.First(), d.Second()}
	}
	for i, b := range cfg.Storage.Blobs() {
		if ro, ok := stores[i].(blob.RetryObserver); ok {
			ro.SetRetryHook(func() { s.metrics.BlobStoreRetry(b.Type) })
		}
	}

	// An identity that may not sign, or whose key cannot be had, is known now
	// and not at the first download.
	for i, b := range cfg.Storage.Blobs() {
		if signer, ok := stores[i].(blob.URLSigner); ok && b.SignedURLs != nil {
			if _, err := signer.SignURL(ctx, probeDigest, math.MaxInt64); err != nil {
				return nil, fmt.Errorf("server: %s.signed_urls: cannot sign a URL: %w", b.Setting, err)
			}
		}
	}

	out := o.AuditOutput
	if out == nil {
		wc, err := audit.OpenOutput(cfg.Audit.Output)
		if err != nil {
			return nil, fmt.Errorf("server: %w", err)
		}
		s.auditOut, out = wc, wc
	}
	// Turning tracking back on restarts its clock: downloads while it was
	// off were not recorded, so unused_for must not count that gap.
	if _, err := s.meta.SetAccessTracking(ctx, cfg.Access.Enabled); err != nil {
		return nil, fmt.Errorf("server: %w", err)
	}
	s.access = access.New(access.Options{Config: cfg.Access, Store: s.meta, Registry: s.registry, Logger: s.log})
	if s.audit, err = audit.New(audit.Options{
		Output: out, Store: s.meta, Logger: s.log, Observer: s.metrics,
		Sink: s.observeAudit,
	}); err != nil {
		return nil, fmt.Errorf("server: %w", err)
	}
	s.jobRuns = jobs.NewRecorder(s.meta, s.log)
	if s.trash, err = trash.New(trash.Options{
		Config: cfg, Store: s.meta, Repository: s.repository, Audit: s.audit, Metrics: s.registry,
		Restored: s.indexRestored, Logger: s.log, Jobs: s.jobRuns,
	}); err != nil {
		return nil, fmt.Errorf("server: %w", err)
	}
	if err := s.setupWebhooks(ms); err != nil {
		return nil, err
	}
	if err := s.setupAuditLog(ms); err != nil {
		return nil, err
	}

	gcMetrics := gc.NewMetrics(s.registry)
	if pw, ok := s.meta.(meta.PinWaitObserver); ok {
		pw.SetPinWaitHook(gcMetrics.PutWait)
	}
	if s.blobGC, err = gc.New(gc.Options{
		Config: cfg.GC, Store: s.meta, Blobs: s.blobs, Roots: []blob.Digest{probeDigest},
		Audit: s.audit, Metrics: gcMetrics, Logger: s.log, Jobs: s.jobRuns,
	}); err != nil {
		return nil, fmt.Errorf("server: %w", err)
	}
	if s.gc, err = policy.NewGC(policy.GCOptions{
		Store: s.meta, Interval: cfg.Policy.GCInterval.Std(), Logger: s.log, Jobs: s.jobRuns,
	}); err != nil {
		return nil, fmt.Errorf("server: %w", err)
	}
	if s.negGC, err = upstream.NewNegativeGC(upstream.NegativeGCOptions{
		Store: s.meta, Interval: cfg.Policy.GCInterval.Std(), CurrentMaxAge: s.maxNegativeTTL, Logger: s.log, Jobs: s.jobRuns,
	}); err != nil {
		return nil, fmt.Errorf("server: %w", err)
	}
	// Sessions are collected even with the UI off, so that turning it off
	// does not leave sessions and their CSRF tokens stored for good.
	if s.sessGC, err = session.NewGC(session.GCOptions{
		Store: s.meta, Interval: cfg.Policy.GCInterval.Std(), IdleTimeout: cfg.UI.SessionIdleTimeout.Std(), Logger: s.log, Jobs: s.jobRuns,
	}); err != nil {
		return nil, fmt.Errorf("server: %w", err)
	}
	// Also with auth.agent_runs off, for the runs made while it was on.
	if s.runGC, err = agentrun.NewGC(agentrun.GCOptions{
		Store: s.meta, Interval: cfg.Policy.GCInterval.Std(), Logger: s.log, Jobs: s.jobRuns,
	}); err != nil {
		return nil, fmt.Errorf("server: %w", err)
	}
	if s.sigstore, err = sigstore.Load(cfg.SupplyChain.Sigstore, s.log); err != nil {
		return nil, fmt.Errorf("server: %w", err)
	}
	if cfg.OSV.Enabled {
		if s.syncer, err = osv.NewSyncer(osv.Options{
			Config: cfg.OSV, Store: s.meta, Vulnerabilities: s.meta, HTTPClient: o.HTTPClient,
			Version: o.Version, Logger: s.log, Observer: s.metrics,
		}); err != nil {
			return nil, fmt.Errorf("server: %w", err)
		}
	}

	for _, f := range exploitFeeds(cfg) {
		sy, err := exploit.NewSyncer(exploit.Options{Feed: f.name, Config: f.config, Store: s.meta, HTTPClient: o.HTTPClient,
			Version: o.Version, Logger: s.log, Observe: s.metrics.ObserveExploitSync})
		if err != nil {
			return nil, fmt.Errorf("server: %w", err)
		}
		s.exploits = append(s.exploits, sy)
	}

	if err := s.newScanning(); err != nil {
		return nil, err
	}
	if err := s.newInspecting(); err != nil {
		return nil, err
	}

	if s.authn, err = auth.New(auth.Options{
		Config: cfg, TrustedProxies: cfg.Server.TrustedProxyPrefixes(), Logger: s.log, Observer: s.metrics,
		RobotTokens: s.meta, FederationRules: s.meta, OnRateLimited: noteLimited, RateLimitBody: s.rateLimitBody,
		OnAddressRefused: s.auditAddressRefusal, AgentRuns: s.meta,
		ClientCertificates: s.clientCerts, OnCertificate: s.auditCertificate,
	}); err != nil {
		return nil, fmt.Errorf("server: %w", err)
	}
	if store, ok := ms.(meta.RuntimeLogLevels); ok {
		s.logLevel.Attach(store, s.audit, s.log, cfg.RuntimeRepositories.PollInterval.Std())
		// A failure leaves the file's level until the next poll.
		_ = s.logLevel.Load(ctx)
	}
	s.held = newHeldNames(s.meta, cfg.RuntimeRepositories.PollInterval.Std(), s.log)
	// A store failure here only delays the decisions to the next poll;
	// load has logged it.
	_ = s.held.load(ctx)
	s.approvals = newApprovals(s.meta, staticApprovals(cfg), cfg.RuntimeRepositories.PollInterval.Std(), s.log)
	s.approvals.expired = s.auditApprovalExpiry
	// As above: a failure delays the runtime approvals to the next poll,
	// and the configuration's apply meanwhile.
	_ = s.approvals.load(ctx)
	if cfg.Auth.AnonymousRead {
		s.log.Warn("auth: anonymous read is on; every repository is readable without a token, unless its own anonymous_read closes it")
	}

	if s.runtimeHTTP, err = runtimeHTTPClient(cfg.RuntimeRepositories, o.HTTPClient); err != nil {
		return nil, err
	}
	if s.credentials, err = upstream.NewCredentialDir(ctx, upstream.CredentialDirOptions{
		Config: cfg.UpstreamCredentials, Logger: s.log, Observe: s.metrics.ObserveCredentialDir,
	}); err != nil {
		return nil, fmt.Errorf("server: %w", err)
	}
	routes := make(map[string]*repoRoute, len(cfg.Repositories))
	for _, repo := range cfg.Repositories {
		h, eng, err := s.repositoryHandler(cfg, repo, s.httpClient, nil)
		if err != nil {
			return nil, err
		}
		outer, member := s.mount(repo, h)
		routes[repo.Name] = &repoRoute{repo: repo, source: admin.SourceFile, handler: outer, member: member, raw: rawHandler(repo, h), policy: eng}
	}
	s.router = newRouter(routes)
	// Before the first runtime load, which sets what readiness waits for.
	s.ready = newReadiness(cfg, s.meta, s.blobs, s.metrics, s.log, time.Now)
	if cfg.RuntimeRepositories.Enabled {
		s.runtime = newRuntimeRepos(s, s.meta)
		// A store failure here only delays the runtime repositories to the
		// next poll; it must not keep the file's repositories from serving.
		// apply has logged it at error level.
		_ = s.runtime.apply(ctx)
	}
	// The full rescan request (ADR 0055) exists only with scanning on:
	// without a rescan loop nothing would ever work through one.
	var rescans admin.Rescans
	if cfg.Scan.Enabled {
		rescans = s.meta
	}
	// One hasher for sign-in and for the passwords admins set, so that the
	// cap on concurrent hashes holds over both. A nil interface, not a nil
	// pointer in one, while local users are off.
	var hasher *users.Hasher
	var passwords admin.PasswordHasher
	if cfg.UI.LocalUsers.Enabled {
		if hasher, err = session.NewHasher(cfg.UI.LocalUsers); err != nil {
			return nil, fmt.Errorf("server: %w", err)
		}
		passwords = hasher
	}
	if s.admin, err = admin.New(admin.Options{
		Config: cfg, Store: s.meta, Applier: s, Logger: s.log, Credentials: s.credentials, RemoteKeys: s.remoteKeys,
		Tokens: s.meta, TokenAuthority: s.authn, Audit: s.audit, Hosted: s.meta, Search: s.meta, Trash: s.trash,
		Federation: s.meta, FederationAuthority: s.authn, HeldNames: s.meta, HeldNameAuthority: s.held,
		Rescans:   rescans,
		Approvals: s.meta, ApprovalAuthority: s.approvals, Users: s.meta, Passwords: passwords, RoleBindings: s.meta,
		Documents: s.meta, CachedPackager: func(name string) format.CachedPackager {
			p, _ := formats[name].(format.CachedPackager)
			return p
		},
	}); err != nil {
		return nil, fmt.Errorf("server: %w", err)
	}

	if s.logins, err = npmlogin.New(npmlogin.Options{
		Config: cfg, Store: s.meta, Tokens: s.admin, Auth: s.authn, Logger: s.log,
		Repository: func(name string) (config.Repository, bool) {
			if route := s.router.snapshot()[name]; route != nil {
				return route.repo, true
			}
			return config.Repository{}, false
		},
	}); err != nil {
		return nil, fmt.Errorf("server: %w", err)
	}

	s.promote = s.newPromotions()
	s.builds = s.newBuilds()
	if s.releases, err = s.newReleases(); err != nil {
		return nil, err
	}
	if s.retention, err = retention.New(retention.Options{
		Config: cfg.Retention, Store: s.meta, Blobs: s.blobs, Repositories: s.repositories, Latest: npm.PickLatest,
		Flush: s.access.Flush, Audit: s.audit, Trash: s.trash, Metrics: retention.NewMetrics(s.registry), Logger: s.log,
		RepositoriesComplete: s.repositoriesComplete,
	}); err != nil {
		return nil, fmt.Errorf("server: %w", err)
	}
	if s.usage, err = usage.New(usage.Options{
		Store: s.meta, Blobs: s.blobs, Repositories: s.repositories, Interval: cfg.Usage.ReconcileInterval.Std(),
		Metrics: s.registry, Logger: s.log, Jobs: s.jobRuns,
	}); err != nil {
		return nil, fmt.Errorf("server: %w", err)
	}

	if cfg.Projects.Enabled {
		if s.projectUsage, err = usage.NewProjects(s.meta, cfg.DeclaresRepository, s.registry, s.log); err != nil {
			return nil, fmt.Errorf("server: %w", err)
		}
	}

	if s.pullers, err = s.newPullers(o.ReplicationApplier, replicationClient(o.ReplicationHTTPClient)); err != nil {
		return nil, err
	}
	if s.configPuller, err = s.newConfigPuller(replicationClient(o.ReplicationHTTPClient)); err != nil {
		return nil, err
	}
	if s.feedSigner, err = s.newFeedSigner(); err != nil {
		return nil, err
	}

	if err := s.setupJobs(); err != nil {
		return nil, err
	}

	mux := http.NewServeMux()
	mux.Handle("/repository/", s.router)
	mux.Handle(config.OCIPrefix, ociRouter{s})
	s.endpoint(mux, "GET "+config.OCIPrefix+"{$}", ociRouter{s}.endpoint(ociBase))
	s.endpoint(mux, "GET "+oci.CatalogPath, ociRouter{s}.endpoint(ociCatalog))
	if s.authn.RegistryTokensEnabled() {
		// The registry token flow (ADR 0144), only with
		// oci.token_auth.key_file.
		s.endpoint(mux, "GET "+ociTokenPath, ociRouter{s}.endpoint(ociToken))
	}
	s.mountSBOM(mux)
	s.mountVEX(mux)
	if cfg.Server.TerraformRepository != "" {
		s.endpoint(mux, "GET /"+terraform.DiscoveryPath, http.HandlerFunc(s.terraformDiscovery))
	}
	s.endpoint(mux, attestationRoute, http.HandlerFunc(s.putAttestation))
	if s.authn.ExchangeEnabled() {
		// Workload token exchange (ADR 0023), only with
		// auth.token_exchange.key_file: it authenticates the platform token
		// itself.
		s.endpoint(mux, "POST "+auth.ExchangePath, s.authn.ExchangeHandler())
	}
	evaluations := evaluate.New(evaluateRepos{s}, s.log)
	if cfg.UI.Enabled {
		if s.sessions, err = newSessions(cfg, s.meta, s.authn, s.clientCerts, o.OIDCHTTPClient, s.log, s.audit, s.disableRoleless, hasher); err != nil {
			return nil, err
		}
		s.sessions.Mount(func(pattern string, h http.Handler) { s.endpoint(mux, pattern, h) })
		if s.api, err = api.NewService(cfg, s.admin, s.meta); err != nil {
			return nil, fmt.Errorf("server: %w", err)
		}
		s.api.SetEvaluator(versionEvaluator{evaluations})
		s.api.SetTrash(s.trash)
		var apiHandler *api.Handler
		if apiHandler, err = api.NewHandler(s.api, s.sessions, s.log); err != nil {
			return nil, fmt.Errorf("server: %w", err)
		}
		apiHandler.SetGC(s.blobGC)
		apiHandler.SetRetention(s.retention)
		apiHandler.SetUsage(s.usage)
		if s.projectUsage != nil {
			apiHandler.SetProjectUsage(s.projectUsage)
		}
		apiHandler.SetJobs(s.jobs)
		apiHandler.SetLogLevel(s.logLevel)
		if s.auditChain != nil {
			apiHandler.SetAuditChain(s.verifyAuditChain)
		}
		if cfg.Replication.Config != nil {
			apiHandler.SetConfigReplication(s.meta)
		}
		if len(s.pullers) > 0 || cfg.Replication.Source {
			apiHandler.SetReplication(replicationAPI{s})
		}
		apiHandler.Mount(func(pattern string, h http.Handler) { s.endpoint(mux, pattern, h) })
		uiOptions := ui.Options{Config: cfg, API: s.api, Sessions: s.sessions, Ready: s.Ready, LastReady: s.LastReady, BuildInfo: s.buildInfo, Promote: s.promote, Builds: s.builds, Releases: s.releases, Retention: s.retention, Usage: s.usage, Replication: s.meta, NPMLogins: s.logins,
			UsageList: s.usage, RetentionRuns: s.retention, GC: s.blobGC, Jobs: s.jobs, LogLevel: s.logLevel, Repositories: s.uploadTarget, Logger: s.log}
		if s.projectUsage != nil {
			uiOptions.ProjectUsage = s.projectUsage
		}
		if s.webhooks != nil {
			apiHandler.SetWebhooks(s.webhooks)
			uiOptions.Webhooks = s.webhooks
		}
		uiHandler, err := ui.New(uiOptions)
		if err != nil {
			return nil, fmt.Errorf("server: %w", err)
		}
		uiHandler.Mount(func(pattern string, h http.Handler) { s.endpoint(mux, pattern, h) })
		s.endpoint(mux, "GET /{$}", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, ui.Prefix, http.StatusFound)
		}))
	}
	s.mountPromotions(mux)
	s.mountAgentRuns(mux)
	s.mountEvaluate(mux, evaluations)
	s.mountMCP(mux)
	s.mountSCIM(mux)
	s.mountLatest(mux)
	s.mountProfiles(mux)
	s.mountProperties(mux)
	s.mountBuilds(mux)
	s.mountQuery(mux)
	s.mountReplication(mux)
	s.mountNotify(mux)
	if cfg.OSV.Enabled {
		s.restoreOSVMetrics(ctx)
	}
	for _, f := range exploitFeeds(cfg) {
		// As for OSV's gauge.
		if st, err := s.meta.GetExploitFeed(ctx, f.name); err == nil {
			s.metrics.RestoreExploitLastSuccess(f.name, st.LastSuccess)
		}
	}
	s.endpoint(mux, "GET /healthz", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeText(w, http.StatusOK, "ok\n")
	}))
	s.endpoint(mux, "GET /readyz", http.HandlerFunc(s.serveReady))
	s.endpoint(mux, "GET /version", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeText(w, http.StatusOK, s.buildInfo+"\n")
	}))
	if cfg.Metrics.Enabled {
		h := s.registry.Handler()
		if cfg.Metrics.RequireToken {
			h = s.authn.Uncounted(s.authn.RequireAll(h))
		}
		s.endpoint(mux, "GET "+cfg.Metrics.Path, h)
	}
	counted := s.authn.CountRequests(mux)
	s.handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// For the audit events; the access log does it itself.
		counted.ServeHTTP(w, r.WithContext(audit.TrackRun(r.Context())))
	})
	if cfg.Server.AccessLog {
		s.handler = accessLog(s.log, cfg.Server.TrustedProxyPrefixes(), cfg.Server.AccessLogProbes, time.Now, s.handler)
	}
	s.handler = requestid.Middleware(s.handler)
	if s.sessions != nil {
		// Outermost: what a reverse proxy says about people is for the
		// sessions alone (ADR 0136), not for the log or an upstream.
		s.handler = s.sessions.HideProxyHeaders(s.handler)
	}
	return s, nil
}

// exploitFeed is an enabled exploit feed.
type exploitFeed struct {
	name   string
	config config.ExploitFeed
}

// exploitFeeds returns the exploit feeds cfg enables.
func exploitFeeds(cfg *config.Config) []exploitFeed {
	var out []exploitFeed
	for _, f := range []exploitFeed{{meta.FeedKEV, cfg.ExploitFeeds.KEV}, {meta.FeedEPSS, cfg.ExploitFeeds.EPSS}} {
		if f.config.Enabled {
			out = append(out, f)
		}
	}
	return out
}

// restoreOSVMetrics sets each synced ecosystem's last-success gauge from
// the shared feed state, so the gauge exists from start rather than from
// this replica's first own sync (see metrics.RestoreOSVLastSuccess). A
// feed state that cannot be read leaves the gauge unset; readiness reports
// the store.
func (s *Server) restoreOSVMetrics(ctx context.Context) {
	for _, eco := range s.cfg.OSV.Ecosystems {
		st, err := s.meta.GetFeedState(ctx, eco)
		if err != nil {
			continue
		}
		at := st.LastSuccess
		if s.cfg.OSV.Vulnerabilities {
			// A sync succeeds only when it stored both kinds of record.
			v, err := s.meta.GetVulnerabilityFeed(ctx, eco)
			if err != nil {
				continue
			}
			if v.LastSuccess.Before(at) {
				at = v.LastSuccess
			}
		}
		s.metrics.RestoreOSVLastSuccess(eco, at)
	}
}

// logAnonymousRead warns about a repository that its own anonymous_read
// opens, and about a group that is set (or inherits) open but is closed
// because a member is (config.AnonymousReadFor), which its settings alone do
// not show. cfg is the configuration the repository is built with.
func (s *Server) logAnonymousRead(cfg *config.Config, repo config.Repository) {
	set := cfg.Auth.AnonymousRead
	if repo.AnonymousRead != nil {
		set = *repo.AnonymousRead
	}
	switch open := cfg.AnonymousReadFor(repo); {
	case open && repo.AnonymousRead != nil:
		s.log.Warn("auth: the repository's anonymous_read is on; it is readable without a token", "repo", repo.Name)
	case set && !open && repo.Group != nil:
		s.log.Warn("auth: the group needs a token to read, although anonymous read is on for it: a member is closed to anonymous reads",
			"repo", repo.Name, "members", repo.Group.Members)
	}
}

// mount wraps a repository's format handler in what every repository gets:
// the access-log notes, the HTTP metrics (and its stowhouse_repository_info
// series) and authentication. A proxy is only read, so every request needs
// read on it; a hosted repository
// refuses a write from a token that may not write it before its handler
// reads the body, and the handler authorizes the write's path (see
// auth.WritableMiddleware); a group hands writes to its writable member,
// whose guard does the same (auth.GroupMiddleware). member is the same without the access log's
// repository note: what a group calls, so that the access log names the
// group a client asked, not the last member the group asked.
func (s *Server) mount(repo config.Repository, h http.Handler) (outer, member http.Handler) {
	guard := s.authn.Middleware
	switch repo.Type {
	case config.TypeHosted:
		guard = s.authn.WritableMiddleware
	case config.TypeGroup:
		guard = s.authn.GroupMiddleware
	}
	guarded := guard(repo.Name, notePrincipal(h))
	if repo.Format == config.FormatNPM {
		guarded = s.mountNPM(repo, guarded, h)
	}
	if repo.Format == config.FormatComposer && repo.Type == config.TypeGroup {
		guarded = s.readsAudit(repo.Name, guarded, h, composer.IsAudit)
	}
	if repo.Format == config.FormatGitLFS {
		// A batch request is a POST that a download only reads with:
		// the handler authorizes it by its operation.
		guarded = s.readsAudit(repo.Name, guarded, h, gitlfs.IsBatch)
	}
	if repo.Format == config.FormatAnsible {
		guarded = ansible.TokenAuth(guarded) // "Authorization: Token" is the credential the guard reads
	}
	if repo.Format == config.FormatHex {
		guarded = hex.KeyAuth(guarded) // mix sends its key as the whole Authorization header
	}
	if repo.Format == config.FormatSwift {
		guarded = swift.Problems(guarded)
	}
	if repo.Format == config.FormatPub {
		guarded = pub.Challenge(guarded) // the 401 that `dart pub` prints
	}
	if repo.Format == config.FormatNuGet && repo.Type != config.TypeProxy {
		guarded = nuget.APIKey(guarded) // the key is the credential the guard reads
	}
	if repo.Type == config.TypeHosted && len(s.cfg.Replication.Notify) > 0 {
		guarded = s.notifyChanged(repo.Name, guarded)
	}
	member = s.metrics.InstrumentHTTP(repo.Name, guarded)
	s.metrics.SetRepositoryInfo(repo.Name, repo.Type, repo.Format)
	return noteRepo(repo.Name, member), member
}

// mountNPM adds to guarded, the npm repository repo behind its guard, what
// the guard decides otherwise: npm login and logout, which come before
// authentication (npmlogin), and in a group npm audit, a POST that only
// reads and so needs read on the group rather than going to its writable
// member. h is the handler without its guard.
func (s *Server) mountNPM(repo config.Repository, guarded, h http.Handler) http.Handler {
	next := guarded
	if repo.Type == config.TypeGroup {
		next = s.readsAudit(repo.Name, guarded, h, npm.IsAudit)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// s.logins is set after the file's repositories are mounted.
		s.logins.Handler(repo.Name, next).ServeHTTP(w, r)
	})
}

// readsAudit adds to guarded, the group repo behind its guard, that the
// requests isAudit reports, by the escaped path below the mount, are reads: a
// POST that asks about packages. h is the handler without its guard.
func (s *Server) readsAudit(repo string, guarded, h http.Handler, isAudit func(r *http.Request, rest string) bool) http.Handler {
	read := s.authn.Middleware(repo, notePrincipal(h))
	mount := strings.TrimSuffix(format.MountPath(repo), "/")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isAudit(r, strings.TrimPrefix(r.URL.EscapedPath(), mount)) {
			read.ServeHTTP(w, r)
			return
		}
		guarded.ServeHTTP(w, r)
	})
}

// routerMembers resolves group members through the router at request time
// (format.Members), so a group always calls a member's current handler: a
// runtime member rebuilt or removed takes effect in its groups at once.
// Groups never nest, so a group is no member.
type routerMembers struct{ s *Server }

func (m routerMembers) Member(name string) (format.Member, bool) {
	route := m.s.router.snapshot()[name]
	if route == nil || route.repo.Type == config.TypeGroup {
		return format.Member{}, false
	}
	out := format.Member{Name: name, Type: route.repo.Type, Format: route.repo.Format, Handler: route.member,
		Patterns: format.NewUpstreamFilter(route.repo)}
	if route.repo.Apt != nil {
		out.AptFlat = route.repo.Apt.Flat
	}
	if route.repo.RPM != nil {
		out.RPMPaths = route.repo.RPM.Paths
	}
	return out, true
}

// routerClaims lists hosted claims for the dependency-confusion rule
// (policy.ClaimSource): the claims of the hosted repositories of the
// format that the router serves at the time, file and runtime alike, so a
// runtime hosted repository added or removed counts from the rule's next
// claim load.
type routerClaims struct{ s *Server }

func (c routerClaims) HostedClaims(ctx context.Context, ecosystem string) ([]meta.HostedClaim, error) {
	var repos []string
	for name, r := range c.s.router.snapshot() {
		if r.repo.Type == config.TypeHosted && r.repo.Ecosystem() == ecosystem {
			repos = append(repos, name)
		}
	}
	if len(repos) == 0 {
		return nil, nil
	}
	slices.Sort(repos)
	return c.s.meta.ListHostedClaimsIn(ctx, repos)
}

// ClaimHidden implements policy.ClaimPrivacy: the proxy reader may be read
// without credentials and the hosted repository repo may not, so a refusal
// by reader must not say what repo holds (ADR 0070).
func (c routerClaims) ClaimHidden(reader, repo string) bool {
	return !c.s.authn.Required(reader) && c.s.authn.Required(repo)
}

// maxNegativeTTL is the largest upstream.negative_ttl of the repositories
// served now, the age past which the negative-cache GC may delete entries.
func (s *Server) maxNegativeTTL() time.Duration {
	var d time.Duration
	for _, r := range s.router.snapshot() {
		d = max(d, r.repo.Upstream.NegativeTTL.Std())
	}
	return d
}

// Admin returns the service layer of the admin API and web UI.
func (s *Server) Admin() *admin.Service { return s.admin }

// Sessions returns the sign-in and identity layer of the admin API and web
// UI, or nil when ui.enabled is false.
func (s *Server) Sessions() *session.Manager { return s.sessions }

// API returns the authorized operations behind the admin API, which the
// web UI calls in process, or nil when ui.enabled is false.
func (s *Server) API() *api.Service { return s.api }

// Audit returns the audit recorder; its Flush lets a caller read the
// metadata store's audit rows without racing their asynchronous write.
func (s *Server) Audit() *audit.Recorder { return s.audit }

// Sigstore returns the trusted root source signatures and attestations are
// verified against.
func (s *Server) Sigstore() *sigstore.Roots { return s.sigstore }

// disableRoleless disables a user whose SSO sign-in matched no role and
// revokes their tokens, as an admin's disable does by default (ADR 0062).
func (s *Server) disableRoleless(ctx context.Context, userID int64) error {
	_, err := s.admin.DisableLeaver(ctx, meta.AuditPrincipalSystem, userID)
	return err
}

// newSessions builds the OIDC relying parties, the SAML service providers, the LDAP directory and the
// session manager. The client secret, the directory's bind password and the
// reverse proxy's secret are
// read from the environment variables the client_secret_env keys,
// ui.ldap.bind_password_env and ui.proxy_sign_in.secret_env name, and the keys of
// ui.local_users.mfa.key_envs likewise; an error names the variable, never
// the value.
func newSessions(cfg *config.Config, store meta.Store, authn *auth.Authenticator, certs *clientcert.Authority, hc *http.Client, log *slog.Logger, rec *audit.Recorder, disable func(context.Context, int64) error, hasher *users.Hasher) (*session.Manager, error) {
	// With neither ui.oidc nor ui.oidc_providers there is no relying party.
	var client *oidc.Client
	providers := map[string]*oidc.Client{}
	for _, oc := range cfg.UI.SSO() {
		secret := os.Getenv(oc.ClientSecretEnv)
		if secret == "" {
			return nil, fmt.Errorf("server: environment variable %s, which should hold the OIDC client secret (%s), is unset or empty", oc.ClientSecretEnv, oc.Key())
		}
		c, err := oidc.New(oidc.Options{
			Issuer: oc.Issuer, ClientID: oc.ClientID, ClientSecret: secret,
			RedirectURI: session.RedirectURI(cfg.Server.BaseURL, oc.Name), Scopes: oc.Scopes, HTTPClient: hc, Logger: log,
		})
		if err != nil {
			return nil, fmt.Errorf("server: %s: %w", oc.Key(), err)
		}
		if oc.Name == config.DefaultOIDCProvider {
			client = c
		} else {
			providers[oc.Name] = c
		}
	}
	samlProviders, err := newSAMLProviders(cfg, hc, log)
	if err != nil {
		return nil, err
	}
	var directory session.Directory
	if l := cfg.UI.LDAP; l != nil {
		d, err := newDirectory(l, log)
		if err != nil {
			return nil, err
		}
		directory = d
	}
	keys, err := session.MFAKeyring(cfg.UI.LocalUsers, os.Getenv)
	if err != nil {
		return nil, fmt.Errorf("server: %w", err)
	}
	proxySecret := ""
	if p := cfg.UI.ProxySignIn; p != nil {
		proxySecret = os.Getenv(p.SecretEnv)
		if err := config.CheckProxySecret(proxySecret); err != nil {
			return nil, fmt.Errorf("server: environment variable %s, which should hold the secret of the reverse proxy that signs people in (ui.proxy_sign_in), %w", p.SecretEnv, err)
		}
	}
	m, err := session.New(session.Options{Config: cfg, Certificates: certs, MFAKeys: keys, ProxySecret: proxySecret, Store: store, OIDC: client, OIDCProviders: providers, SAMLProviders: samlProviders, Directory: directory, Tokens: authn, Logger: log, Page: ui.PageWriter(cfg), Audit: rec, DisableUser: disable, Hasher: hasher})
	if err != nil {
		return nil, fmt.Errorf("server: %w", err)
	}
	return m, nil
}

// newSAMLProviders builds the service providers of ui.saml_providers (ADR
// 0138). The metadata file and the request signing key, from the file or
// the environment variable the provider names, are read here; an error names
// the file or the variable, never the key. A metadata URL is not fetched
// until the first sign-in.
func newSAMLProviders(cfg *config.Config, hc *http.Client, log *slog.Logger) (map[string]*saml.Provider, error) {
	out := map[string]*saml.Provider{}
	for i := range cfg.UI.SAMLProviders {
		c := &cfg.UI.SAMLProviders[i]
		o := saml.Options{EntityID: c.ServiceEntityID(cfg.Server.BaseURL), ACSURL: c.ACSURL(cfg.Server.BaseURL), IDPEntityID: c.IDPEntityID,
			MetadataURL: c.IDPMetadataURL, Skew: c.ClockSkew.Std(), HTTPClient: hc, Logger: log}
		if c.IDPMetadataFile != "" {
			md, err := readBounded(c.IDPMetadataFile, saml.MaxMetadata)
			if err != nil {
				return nil, fmt.Errorf("server: %s.idp_metadata_file: %w", c.Key(), err)
			}
			o.Metadata = md
		}
		var pemKey []byte
		var from string
		switch {
		case c.RequestSigningKeyFile != "":
			from = "file " + c.RequestSigningKeyFile
			k, err := readBounded(c.RequestSigningKeyFile, 64<<10)
			if err != nil {
				return nil, fmt.Errorf("server: %s.request_signing_key_file: %w", c.Key(), err)
			}
			pemKey = k
		case c.RequestSigningKeyEnv != "":
			from = "environment variable " + c.RequestSigningKeyEnv
			if pemKey = []byte(os.Getenv(c.RequestSigningKeyEnv)); len(pemKey) == 0 {
				return nil, fmt.Errorf("server: environment variable %s, which should hold the SAML request signing key (%s), is unset or empty", c.RequestSigningKeyEnv, c.Key())
			}
		}
		if from != "" {
			key, err := saml.ParseSigningKey(pemKey)
			if err != nil {
				return nil, fmt.Errorf("server: the SAML request signing key of %s in %s %w", c.Key(), from, err)
			}
			o.SigningKey = key
		}
		p, err := saml.New(o)
		if err != nil {
			return nil, fmt.Errorf("server: %s: %w", c.Key(), err)
		}
		out[c.Name] = p
	}
	return out, nil
}

// readBounded reads the file at path, which may have at most limit bytes.
func readBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // A path of the operator's configuration.
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, limit)
	}
	return b, nil
}

// newDirectory returns the client of ui.ldap. It contacts no server.
func newDirectory(l *config.LDAP, log *slog.Logger) (*ldap.Directory, error) {
	o, err := l.Directory()
	if err != nil {
		return nil, fmt.Errorf("server: %w", err)
	}
	if l.BindPasswordEnv != "" {
		if o.BindPassword = os.Getenv(l.BindPasswordEnv); o.BindPassword == "" {
			return nil, fmt.Errorf("server: environment variable %s, which should hold the password of the LDAP service account, is unset or empty", l.BindPasswordEnv)
		}
	}
	d, err := ldap.New(o)
	if err != nil {
		return nil, fmt.Errorf("server: ui.ldap: %w", err)
	}
	if l.InsecurePlaintext {
		log.Warn("ui.ldap.insecure_plaintext is on: passwords cross the network to ldap:// servers in the clear")
	}
	return d, nil
}

// repositoryHandler builds one repository's handler, with its policy
// engine and, for a proxy, its upstream client, fetching upstream with hc
// (nil: a default client) and reading its upstream credentials through
// getenv (nil: os.Getenv). The policy engine applies the rules repo names
// in cfg: the file configuration for a file repository, the effective
// configuration (the file and the runtime rules, see
// config.WithRuntimeRules) for a runtime one. A hosted repository is
// served by its format's format.HostedFormat and a group by its
// format.GroupFormat; a format without one is refused as not served yet.
// A group has no policy engine of its own: its members apply theirs, and
// its engine is nil. The engine is returned for promotion (ADR 0035);
// the caller closes it when it stops serving the handler
// (Server.closeRoute).
func (s *Server) repositoryHandler(cfg *config.Config, repo config.Repository, hc *http.Client, getenv func(string) string) (http.Handler, *policy.Engine, error) {
	f, ok := formats[repo.Format]
	if !ok {
		return nil, nil, fmt.Errorf("server: repository %q: unsupported format %q", repo.Name, repo.Format)
	}
	s.logAnonymousRead(cfg, repo)
	var hf format.HostedFormat
	switch repo.Type {
	case config.TypeProxy:
	case config.TypeHosted:
		if hf, ok = f.(format.HostedFormat); !ok {
			return nil, nil, fmt.Errorf("server: repository %q: type %q is not served yet for format %q", repo.Name, repo.Type, repo.Format)
		}
	case config.TypeGroup:
		gf, ok := f.(format.GroupFormat)
		if !ok {
			return nil, nil, fmt.Errorf("server: repository %q: type %q is not served yet for format %q", repo.Name, repo.Type, repo.Format)
		}
		h, err := gf.NewGroupHandler(repo, format.Deps{
			Members: routerMembers{s}, GroupMemory: s.groupMemory, Metrics: s.metrics, BaseURL: s.cfg.Server.BaseURL, Search: s.meta, Hosted: s.meta,
			TrustedProxies: s.cfg.Server.TrustedProxyPrefixes(), Logger: s.log, Auth: s.authn,
			SigningKeys: s.cfg.SigningKeys, RemoteKeys: s.remoteKeys,
		})
		if err != nil {
			return nil, nil, fmt.Errorf("server: repository %q: %w", repo.Name, err)
		}
		return h, nil, nil
	default:
		return nil, nil, fmt.Errorf("server: repository %q: type %q is not served yet", repo.Name, repo.Type)
	}
	dryRun := s.cfg.DryRunFor(repo)
	if dryRun {
		s.log.Warn("policy dry-run: repository evaluates and audits every rule but refuses nothing",
			"repo", repo.Name, "rules", repo.Policy)
	}
	if repo.Format == config.FormatGeneric && len(repo.Policy) > 0 {
		s.log.Warn("policy: rules on a generic repository have nothing to judge at a download (generic files have no version); they judge only what is uploaded or promoted into it",
			"repo", repo.Name, "rules", repo.Policy)
	}
	recorder := &provenance.Recorder{Store: s.meta, Blobs: s.blobs, Roots: s.sigstore, SBOMs: s.sboms}
	var (
		up, sumdb *upstream.Client
		sources   []provenance.Source
	)
	if hf == nil {
		// A proxy's upstream comes first: its attestation source (the
		// bundles upstream publishes) is part of the policy evidence.
		var err error
		if up, sumdb, err = s.upstreams(f, repo, hc, getenv); err != nil {
			return nil, nil, err
		}
		if af, ok := f.(format.AttestationFormat); ok {
			src, err := af.AttestationSource(repo, format.Deps{Upstream: up, Documents: s.documents, Blobs: s.blobs, Provenance: recorder, Logger: s.log})
			if err != nil {
				return nil, nil, fmt.Errorf("server: repository %q: %w", repo.Name, err)
			}
			sources = append(sources, src)
		}
	} else if af, ok := f.(format.HostedAttestationFormat); ok {
		// A hosted repository whose formats keep signatures as content
		// (oci) reads them from its own store.
		src, err := af.HostedAttestationSource(repo, format.Deps{OCI: s.meta, Blobs: s.blobs, Provenance: recorder, Logger: s.log})
		if err != nil {
			return nil, nil, fmt.Errorf("server: repository %q: %w", repo.Name, err)
		}
		sources = append(sources, src)
	}
	eng, err := policy.New(policy.Options{
		Repo:             repo.Name,
		Rules:            cfg.RulesFor(repo),
		DecisionCacheTTL: s.cfg.Policy.DecisionCacheTTL.Std(),
		Store:            s.meta,
		Facts:            s.policyFacts(sources...),
		SBOMs:            s.sbomLicences,
		Claims:           routerClaims{s},
		Reviews:          s.held,
		Approvals:        s.approvals,
		Observer:         s.metrics,
		Concurrency:      policyConcurrency(s.cfg),
		DockerHub:        repo.DockerHubProxy(),
		DryRun:           dryRun,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("server: repository %q: %w", repo.Name, err)
	}
	deps := format.Deps{
		Blobs:          s.blobs,
		Policy:         eng,
		Audit:          s.audit,
		Metrics:        s.metrics,
		BaseURL:        s.cfg.Server.BaseURL,
		TrustedProxies: s.cfg.Server.TrustedProxyPrefixes(),
		Logger:         s.log,
		Auth:           s.authn,
		Search:         s.meta,
		Provenance:     recorder,
		Access:         s.access,
		SigningKeys:    s.cfg.SigningKeys,
		RemoteKeys:     s.remoteKeys,
	}
	var h http.Handler
	if hf != nil {
		// A hosted repository has no upstream, so no breaker gauge.
		// The handler's deletes go to the trash when it is on for the
		// repository (ADR 0137).
		deps.Hosted, deps.OCI, deps.Members, deps.Usage = s.trash.Hosted(s.meta, repo), s.meta, routerMembers{s}, s.meta
		deps.QuotaCap = s.quotaCap
		deps.SBOMs = s.sboms
		deps.VEX = vex.NewAttacher(s.meta, s.log)
		deps.HostedIndexes = s.meta
		deps.LFSLocks = s.meta
		if h, err = hf.NewHostedHandler(repo, deps); err != nil {
			eng.Close()
			return nil, nil, fmt.Errorf("server: repository %q: %w", repo.Name, err)
		}
	} else {
		deps.Upstream, deps.SumDB, deps.Documents = up, sumdb, s.documents
		deps.UpstreamSBOMs, deps.Background = s.sboms, s.lookUps
		if h, err = f.NewHandler(repo, deps); err != nil {
			eng.Close()
			return nil, nil, fmt.Errorf("server: repository %q: %w", repo.Name, err)
		}
		// Only a repository that will be served gets its gauges: a
		// runtime repository that fails to build is never unregistered,
		// so registering it earlier would leave series describing
		// nothing.
		s.metrics.RegisterRepo(repo.Name)
		s.metrics.SetUpstreamOffline(repo.Name, repo.Upstream.Offline)
		if repo.Upstream.Offline {
			s.log.Warn("upstream: repository is offline: it serves what is cached and never contacts its upstream", "repo", repo.Name)
		}
	}
	s.metrics.SetPolicyDryRun(repo.Name, dryRun)
	return h, eng, nil
}

// upstreams builds a proxy repository's upstream client and, for a go
// repository, its checksum database's (nil otherwise).
func (s *Server) upstreams(f format.Format, repo config.Repository, hc *http.Client, getenv func(string) string) (up, sumdb *upstream.Client, err error) {
	up, err = upstream.New(upstream.Options{
		Repo: repo.Name, Config: repo.Upstream, Blobs: s.blobs, Meta: s.meta,
		HTTPClient: hc, Version: s.version, Observer: upstream.MultiObserver(s.metrics, &breakerEvents{s: s}), Getenv: getenv, Credentials: s.credentials, Logger: s.log,
		OnStored: s.indexer(f, repo), OnRevalidated: s.revalidated(f, repo),
		OnCached: s.cached(f, repo),
	})
	if err != nil {
		return nil, nil, fmt.Errorf("server: %w", err)
	}
	if repo.Format == config.FormatGo && repo.Go != nil {
		// The checksum database is a second upstream with its own breaker,
		// under its own name ("<repo>/sumdb", which no repository can
		// have) in metrics and the document cache.
		sumCfg := repo.Upstream
		sumCfg.URL, sumCfg.ArtifactHosts, sumCfg.Credentials = repo.Go.SumDB.URL, nil, nil
		if !urlguard.SameOrigin(sumCfg.URL, repo.Upstream.URL) {
			// The client certificate is for the upstream's origin alone
			// (ADR 0076). The proxy, the CA bundle and offline are the
			// repository's, so the database's too.
			sumCfg.ClientCertFile, sumCfg.ClientKeyFile = "", ""
			sumCfg.ForwardTraceparent = false // For that origin alone, too (ADR 0117).
		}
		sumdb, err = upstream.New(upstream.Options{
			Repo: repo.Name + "/sumdb", Config: sumCfg, Blobs: s.blobs, Meta: s.meta,
			HTTPClient: hc, Version: s.version, Observer: upstream.MultiObserver(s.metrics, &breakerEvents{s: s}), Getenv: getenv, Logger: s.log,
		})
		if err != nil {
			return nil, nil, fmt.Errorf("server: %w", err)
		}
	}
	return up, sumdb, nil
}

// policyConcurrency bounds the parallel cache-miss evaluations of one
// EvaluateMany call. Each may hold a metadata-store connection (the OSV
// lookup), so it is kept to half the pool, leaving room for the request
// path's other queries and for other repositories.
func policyConcurrency(cfg *config.Config) int {
	n := policy.DefaultConcurrency
	if pg := cfg.Storage.Metadata.Postgres; pg != nil && pg.MaxConns > 0 {
		n = min(n, max(1, pg.MaxConns/2))
	}
	return n
}

// endpoint mounts a built-in endpoint with its write deadline and the
// HTTP metrics (repo label "").
func (s *Server) endpoint(mux *http.ServeMux, pattern string, h http.Handler) {
	s.endpoints = append(s.endpoints, pattern)
	mux.Handle(pattern, s.metrics.InstrumentHTTP("", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(endpointWriteTimeout))
		h.ServeHTTP(w, r)
	})))
}

// Handler returns the node's HTTP handler: every route the package
// documentation lists.
func (s *Server) Handler() http.Handler { return s.handler }

// Endpoints returns the ServeMux patterns of the built-in endpoints (every
// route but the repositories'), in the order they were mounted: what the
// admin API contract test (ADR 0046) holds the OpenAPI document to.
func (s *Server) Endpoints() []string { return slices.Clone(s.endpoints) }

// Serve starts the background jobs and serves HTTP on ln, or HTTPS with
// server.tls, until ctx ends,
// then shuts down in order: stop accepting and drain in-flight requests for
// the shutdown grace (closing what is still open after it), stop the OSV
// sync and the garbage collectors, flush the audit log, and close the stores.
//
// Shutdown has three phases: /readyz starts answering 503 at once
// (draining), requests keep being served for server.shutdown_drain_delay so
// load balancers take the node out of rotation, then http.Server.Shutdown
// waits up to the shutdown grace for in-flight requests. It
// returns nil after a shutdown caused by ctx, or the error that stopped the
// listener. Serve closes ln and the Server; call it at most once.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	stopProfiling, err := s.startProfiling(ctx)
	if err != nil {
		_ = ln.Close()
		return errors.Join(fmt.Errorf("server: %w", err), s.Close(context.WithoutCancel(ctx)))
	}
	defer stopProfiling()
	bg, stopBG := context.WithCancel(context.WithoutCancel(ctx))
	var wg sync.WaitGroup
	if s.syncer != nil {
		wg.Go(func() { s.syncer.Run(bg) })
	}
	for _, sy := range s.exploits {
		wg.Go(func() { sy.Run(bg) })
	}
	wg.Go(func() { s.gc.Run(bg) })
	s.jobs.Bind(bg)
	s.blobGC.Bind(bg)
	wg.Go(func() { s.blobGC.RunScheduled(bg) })
	wg.Go(func() { s.blobGC.RunPinPurge(bg) })
	wg.Go(func() { s.blobGC.RunScrub(bg) })
	wg.Go(func() { s.access.Run(bg) })
	s.retention.Bind(bg)
	wg.Go(func() { s.retention.RunScheduled(bg) })
	wg.Go(func() { s.retention.RunEviction(bg) })
	wg.Go(func() { s.usage.Run(bg) })
	if s.projectUsage != nil {
		wg.Go(func() { s.projectUsage.Run(bg) })
	}
	wg.Go(func() { s.trash.Run(bg) })
	if s.webhooks != nil {
		wg.Go(func() { s.webhooks.Run(bg) })
		wg.Go(func() { s.runEventSweeps(bg) })
	}
	s.runAuditLog(bg, &wg)
	wg.Go(func() { s.negGC.Run(bg) })
	wg.Go(func() { s.runSearchBackfill(bg) })
	wg.Go(func() { s.sessGC.Run(bg) })
	wg.Go(func() { s.runGC.Run(bg) })
	wg.Go(func() { oci.SweepUploads(bg, s.meta, s.cfg.Policy.GCInterval.Std(), s.log, s.jobRuns) })
	wg.Go(func() { s.authn.Run(bg) })
	wg.Go(func() { s.credentials.Run(bg) })
	wg.Go(func() { s.cert.run(bg, s.certReload) })
	if s.clientCerts != nil {
		wg.Go(func() { s.clientCerts.Run(bg, s.certReload) })
	}
	wg.Go(func() { s.logLevel.Run(bg) })
	wg.Go(func() { s.held.run(bg) })
	wg.Go(func() { s.approvals.run(bg) })
	wg.Go(func() { s.sigstore.Run(bg) })
	if s.rescanner != nil {
		wg.Go(func() { s.rescanner.Run(bg) })
	}
	if s.inspector != nil {
		wg.Go(func() { s.inspector.Run(bg) })
	}
	wg.Go(func() { s.runReadiness(bg) })
	if s.runtime != nil {
		wg.Go(func() { s.runtime.run(bg) })
	}
	for _, p := range s.pullers {
		wg.Go(func() { p.Run(bg) })
	}
	if s.configPuller != nil {
		wg.Go(func() { s.configPuller.Run(bg) })
	}
	if p := s.tombstones; p != nil {
		wg.Go(func() { p.Run(bg) })
	}
	if n := s.notifier; n != nil {
		wg.Go(func() { n.Run(bg) })
	}

	srv := &http.Server{
		Handler:           s.handler,
		ReadHeaderTimeout: ReadHeaderTimeout,
		IdleTimeout:       IdleTimeout,
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
	}
	serve := srv.Serve
	if s.cert != nil {
		s.cert.configure(srv, s.clientCerts)
		serve = func(ln net.Listener) error { return srv.ServeTLS(ln, "", "") }
	}
	errc := make(chan error, 1)
	go func() { errc <- serve(ln) }()
	s.log.LogAttrs(ctx, slog.LevelInfo, "listening",
		slog.String("addr", ln.Addr().String()), slog.Bool("tls", s.cert != nil), slog.String("version", s.buildInfo),
		slog.Int("repositories", len(s.router.snapshot())))

	var serveErr error
	select {
	case serveErr = <-errc:
	case <-ctx.Done():
		s.ready.draining.Store(true)
		drain := s.cfg.Server.ShutdownDrainDelay.Std()
		s.log.LogAttrs(context.WithoutCancel(ctx), slog.LevelInfo, "shutting down",
			slog.Duration("drain_delay", drain), slog.Duration("grace", s.grace))
		if drain > 0 {
			// Keep serving while readiness reports 503, so load balancers
			// stop routing here before the listener closes. A listener
			// failure ends the drain early.
			t := time.NewTimer(drain)
			select {
			case <-t.C:
			case serveErr = <-errc:
				errc <- serveErr
				serveErr = nil
			}
			t.Stop()
		}
		shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.grace)
		if err := srv.Shutdown(shutdownCtx); err != nil {
			// The grace expired with downloads still running: cut them off.
			s.log.LogAttrs(shutdownCtx, slog.LevelWarn, "shutdown grace expired; closing open connections")
			_ = srv.Close()
		}
		cancel()
		if err := <-errc; !errors.Is(err, http.ErrServerClosed) {
			serveErr = err
		}
	}

	stopBG()
	wg.Wait()
	s.jobs.Shutdown()
	s.blobGC.Shutdown()
	s.retention.Shutdown()
	closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), closeTimeout)
	defer cancel()
	closeErr := s.Close(closeCtx)
	if serveErr != nil {
		return fmt.Errorf("server: %w", serveErr)
	}
	return closeErr
}

// Close flushes the audit log and closes the stores. Serve calls it; call
// it directly only for a Server that is never served. It is safe to call
// more than once.
func (s *Server) Close(ctx context.Context) error {
	s.closeOnce.Do(func() { s.closeErr = s.closeStores(ctx) })
	return s.closeErr
}

func (s *Server) closeStores(ctx context.Context) error {
	var errs []error
	if s.search != nil {
		// Indexing in flight reads the blob store and writes the
		// metadata store: cancel it and wait before they close.
		s.search.close()
	}
	if s.sessions != nil {
		// Records the refused sign-ins it has only counted.
		s.sessions.Close()
	}
	if s.cacheIndex != nil {
		s.cacheIndex.close() // What still waits, the backfill finds.
	}
	if s.lookUps != nil {
		s.lookUps.close() // What still waits, a later pull asks for again.
	}
	if s.audit != nil {
		if err := s.audit.Close(ctx); err != nil {
			errs = append(errs, fmt.Errorf("server: flush audit log: %w", err))
		}
	}
	if s.auditOut != nil {
		if err := s.auditOut.Close(); err != nil {
			errs = append(errs, fmt.Errorf("server: close audit output: %w", err))
		}
	}
	if s.meta != nil {
		if err := s.meta.Close(); err != nil {
			errs = append(errs, fmt.Errorf("server: close metadata store: %w", err))
		}
	}
	if s.blobs != nil {
		if err := s.blobs.Close(); err != nil {
			errs = append(errs, fmt.Errorf("server: close blob store: %w", err))
		}
	}
	return errors.Join(errs...)
}

func writeText(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func versionOrDev(v string) string {
	if v == "" {
		return "dev"
	}
	return v
}

// repositoriesComplete reports whether repositories returns every
// repository there is: not before the runtime repositories have loaded
// once, when the router serves only the file's.
func (s *Server) repositoriesComplete() bool {
	return s.runtime == nil || s.runtime.first.Load()
}

// repository returns the repository name in effect, file or runtime, as
// the router serves it. Before the router exists it knows the file's.
func (s *Server) repository(name string) (config.Repository, bool) {
	if s.router == nil {
		return s.cfg.Repository(name)
	}
	if rt, ok := s.router.snapshot()[name]; ok {
		return rt.repo, true
	}
	return config.Repository{}, false
}

// repositories returns every repository in effect, the file's and the
// runtime ones, as the router serves them: what retention runs over.
func (s *Server) repositories() []config.Repository {
	routes := s.router.snapshot()
	out := make([]config.Repository, 0, len(routes))
	for _, rt := range routes {
		out = append(out, rt.repo)
	}
	return out
}

// quotaCap is what the quota of repo's project leaves it of its own quota
// own (usage.Projects.Cap); own itself while projects are off.
func (s *Server) quotaCap(repo string, own int64) int64 {
	if s.projectUsage == nil {
		return own
	}
	return s.projectUsage.Cap(repo, own)
}
