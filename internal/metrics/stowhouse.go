package metrics

import (
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/exploit"
	"github.com/stowhouse/stowhouse/internal/inquiry"
	"github.com/stowhouse/stowhouse/internal/osv"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// Metrics holds stowhouse's own metric families and implements the
// upstream, policy, osv and audit Observer interfaces, so one value is
// passed to every component. Every label it uses is bounded (see the
// package documentation): repo, rule and ecosystem come from the
// configuration (repo also from runtime repositories, which only admins
// create, under the per-family series limit), the rest from fixed sets.
type Metrics struct {
	now func() time.Time

	metadataRetries *CounterVec
	s3Retries       *CounterVec
	blobRetries     *CounterVec
	blobFallbacks   *CounterVec
	blobRedirects   *CounterVec
	sbomLookups     *CounterVec

	upstreamRequests   *CounterVec
	upstreamDuration   *HistogramVec
	breakerState       *GaugeVec
	breakerTransitions *CounterVec
	upstreamOffline    *GaugeVec
	credentialReloads  *CounterVec
	credentialFiles    *GaugeVec
	tlsReloads         *CounterVec
	kmsRequests        *CounterVec
	kmsDuration        *HistogramVec
	staleIndexes       *GaugeVec
	tlsExpiry          *GaugeVec
	clientCAReloads    *CounterVec
	clientCerts        *CounterVec
	cacheResults       *CounterVec
	policyDecisions    *CounterVec
	policyVerdicts     *CounterVec
	policyRuleErrors   *CounterVec
	policyDuration     *HistogramVec
	policyCache        *CounterVec
	policyDryRun       *GaugeVec
	osvSyncs           *CounterVec
	osvRecords         *GaugeVec
	osvVulnerabilities *GaugeVec
	osvLastSuccess     *GaugeVec
	osvDroppedAffected *CounterVec
	exploitSyncs       *CounterVec
	exploitRecords     *GaugeVec
	exploitLastSuccess *GaugeVec
	httpRequests       *CounterVec
	httpDuration       *HistogramVec
	blobBytesServed    *CounterVec
	integrityFailures  *CounterVec
	auditDropped       *Counter
	auditStoreErrors   *Counter
	authFailures       *CounterVec
	rateLimited        *CounterVec
	authReloads        *CounterVec
	runtimeRepos       *Gauge
	runtimeInvalid     *GaugeVec
	runtimeLoads       *CounterVec
	runtimeRuleInvalid *GaugeVec
	hostedUploads      *CounterVec
	hostedUploadBytes  *CounterVec
	groupMembers       *CounterVec
	repoInfo           *GaugeVec
	readyGauge         *Gauge
	readinessFailures  *CounterVec
	searchIndexWork    *CounterVec
	searchIndexPending *Gauge

	// infoMu guards infoLabels, the type and format each repository's
	// stowhouse_repository_info series was last set with, so that a
	// repository rebuilt as another type or format loses its old series.
	infoMu     sync.Mutex
	infoLabels map[string][2]string
}

// Interface checks.
var (
	_ upstream.Observer = (*Metrics)(nil)
	_ policy.Observer   = (*Metrics)(nil)
	_ osv.Observer      = (*Metrics)(nil)
	_ audit.Observer    = (*Metrics)(nil)
	_ auth.Observer     = (*Metrics)(nil)
)

// New registers stowhouse's metric families on r.
func New(r *Registry) *Metrics {
	m := &Metrics{
		now: time.Now,
		upstreamRequests: r.NewCounterVec("stowhouse_upstream_requests_total",
			"Upstream HTTP requests sent, by response status class (error: no response).", "repo", "kind", "code_class"),
		upstreamDuration: r.NewHistogramVec("stowhouse_upstream_request_duration_seconds",
			"Time from sending an upstream request to its response headers.", durationBuckets, "repo", "kind"),
		breakerState: r.NewGaugeVec("stowhouse_upstream_breaker_state",
			"Upstream circuit breaker state: 0 closed, 1 open, 2 half-open.", "repo"),
		breakerTransitions: r.NewCounterVec("stowhouse_upstream_breaker_transitions_total",
			"Upstream circuit breaker state changes.", "repo", "from", "to"),
		credentialReloads: r.NewCounterVec("stowhouse_upstream_credentials_reloads_total",
			"Readings of upstream_credentials.dir: ok when something changed, error when the directory or a file in it cannot be used (its previous content stays in use).", "outcome"),
		credentialFiles: r.NewGaugeVec("stowhouse_upstream_credentials",
			"Files in upstream_credentials.dir, by state: usable, with the present content or the one before it, and invalid, whose present content cannot be used.", "state"),
		tlsReloads: r.NewCounterVec("stowhouse_tls_certificate_reloads_total",
			"Readings of the files of server.tls: ok when they changed and are in use, error when they cannot be used (the certificate before them stays in use).", "outcome"),
		kmsRequests: r.NewCounterVec("stowhouse_kms_requests_total",
			"Requests to the key management service that holds a signing key of signing_keys, by key, operation (public_key, sign) and outcome: ok, unavailable (no answer, or a server that cannot serve now) and error (refused: configuration or permission).", "key", "operation", "outcome"),
		kmsDuration: r.NewHistogramVec("stowhouse_kms_request_duration_seconds",
			"Time a request to the key management service took, by operation.", durationBuckets, "operation"),
		staleIndexes: r.NewGaugeVec("stowhouse_signed_index_stale",
			"Whether the repository serves the last index it could sign because its key management service is unavailable: 1 while it does, 0 once it signs again.", "repo"),
		tlsExpiry: r.NewGaugeVec("stowhouse_tls_certificate_expiry_timestamp_seconds",
			"Unix time the certificate the listener presents expires; absent without server.tls."),
		clientCAReloads: r.NewCounterVec("stowhouse_tls_client_ca_reloads_total",
			"Readings of the files of server.tls.client_auth: ok when they changed and are in use, error when they cannot be used (the ones before them stay in use).", "outcome"),
		clientCerts: r.NewCounterVec("stowhouse_auth_client_certificates_total",
			"Requests that presented a TLS client certificate and no token, by result: accepted, unmatched (no rule), refused (not valid now) and address (outside the rule's allowed_cidrs).", "result"),
		upstreamOffline: r.NewGaugeVec("stowhouse_upstream_offline",
			"Whether the repository is offline (upstream.offline): 1 serves the cache alone, 0 contacts its upstream.", "repo"),
		cacheResults: r.NewCounterVec("stowhouse_cache_results_total",
			"Upstream document and artifact lookups by how they were answered.", "repo", "kind", "result"),
		policyDecisions: r.NewCounterVec("stowhouse_policy_decisions_total",
			"Rule outcomes on fresh evaluations (before dry-run is applied).", "repo", "rule", "verdict", "dry_run"),
		policyVerdicts: r.NewCounterVec("stowhouse_policy_verdicts_total",
			"Final policy verdicts, including cached ones, by deciding rule (empty for allow).", "repo", "rule", "verdict"),
		policyRuleErrors: r.NewCounterVec("stowhouse_policy_rule_errors_total",
			"Rule evaluations that could not decide and fell back to on_error.", "repo", "rule"),
		policyDuration: r.NewHistogramVec("stowhouse_policy_evaluation_duration_seconds",
			"Wall time of one policy evaluation of one version.", fastBuckets, "repo"),
		policyCache: r.NewCounterVec("stowhouse_policy_cache_total",
			"Policy decision cache lookups: hit, miss, or error (cache failed; evaluated fresh or not cached).", "repo", "result"),
		policyDryRun: r.NewGaugeVec("stowhouse_policy_dry_run",
			"1 when the repository runs policy in dry-run mode (never refuses), else 0.", "repo"),
		osvSyncs: r.NewCounterVec("stowhouse_osv_sync_total",
			"OSV feed sync attempts by outcome.", "ecosystem", "outcome"),
		osvRecords: r.NewGaugeVec("stowhouse_osv_records",
			"Malicious-package records held for the ecosystem after the last sync this replica ran.", "ecosystem"),
		osvVulnerabilities: r.NewGaugeVec("stowhouse_osv_vulnerability_records",
			"OSV vulnerability records held after the last sync by this replica; absent without osv.vulnerabilities.", "ecosystem"),
		osvDroppedAffected: r.NewCounterVec("stowhouse_osv_dropped_affected_total",
			"OSV affected-package entries left out of synced data because a name, version or range was unstorable.", "ecosystem"),
		osvLastSuccess: r.NewGaugeVec("stowhouse_osv_last_success_timestamp_seconds",
			"Unix time of the last successful OSV sync (updated or not modified) this replica knows of: its own, or the shared feed state's when it started.", "ecosystem"),
		exploitSyncs: r.NewCounterVec("stowhouse_exploit_feed_sync_total",
			"Exploit feed (kev, epss) sync attempts by outcome.", "feed", "outcome"),
		exploitRecords: r.NewGaugeVec("stowhouse_exploit_feed_records",
			"Exploit feed records held after the last sync this replica ran.", "feed"),
		exploitLastSuccess: r.NewGaugeVec("stowhouse_exploit_feed_last_success_timestamp_seconds",
			"Unix time of the last successful exploit feed sync (updated or not modified) this replica knows of: its own, or the shared feed state's when it started.", "feed"),
		httpRequests: r.NewCounterVec("stowhouse_http_requests_total",
			"HTTP requests served, by repository (empty outside repositories).", "repo", "code_class", "method"),
		httpDuration: r.NewHistogramVec("stowhouse_http_request_duration_seconds",
			"Time to serve an HTTP request, including the response body.", durationBuckets, "repo"),
		blobBytesServed: r.NewCounterVec("stowhouse_blob_bytes_served_total",
			"Artifact bytes sent to clients.", "repo"),
		metadataRetries: r.NewCounterVec("stowhouse_metadata_retries_total",
			"Metadata reads sent again on a live connection because the first attempt failed on its connection."),
		s3Retries: r.NewCounterVec("stowhouse_s3_retries_total",
			"S3 requests sent again after a transport failure, a 5xx, a 429 or a throttling error."),
		blobRetries: r.NewCounterVec("stowhouse_blob_store_retries_total",
			"Blob store requests sent again after a transport failure, a 5xx, a 429 or a throttling error, by store type (s3, azure, gcs).", "store"),
		blobFallbacks: r.NewCounterVec("stowhouse_blob_fallback_reads_total",
			"Blob reads during a move that found nothing in storage.blob and asked the other store, by result (found, missing).", "result"),
		sbomLookups: r.NewCounterVec("stowhouse_upstream_sbom_lookups_total",
			"Look-ups by oci proxies with oci.index_upstream_sboms of the SBOM an upstream has for an image, by result: indexed, none (there is none that can be read), present (the image has one already), failed (tried again at a later pull) or dropped (too many were waiting).", "repo", "result"),
		blobRedirects: r.NewCounterVec("stowhouse_blob_redirects_total",
			"Downloads of repositories with oci.redirect_downloads, by result: redirected to a signed URL of the blob store, or failed (no URL could be signed, so stowhouse served the blob).", "repo", "result"),
		integrityFailures: r.NewCounterVec("stowhouse_integrity_failures_total",
			"Fetched artifacts refused because they did not match the digest their ecosystem publishes for them (a Go checksum database hash).", "repo"),
		auditDropped: r.NewCounterVec("stowhouse_audit_dropped_total",
			"Audit events whose metadata-store row was dropped; their log line was written.").With(),
		auditStoreErrors: r.NewCounterVec("stowhouse_audit_store_errors_total",
			"Audit rows the metadata store failed to write.").With(),
		authFailures: r.NewCounterVec("stowhouse_auth_failures_total",
			"Requests refused by authentication, by repository (empty for the metrics endpoint) and reason.", "repo", "reason"),
		rateLimited: r.NewCounterVec("stowhouse_rate_limited_requests_total",
			"Requests refused by server.rate_limits, by repository (empty for the other endpoints) and kind (principal, anonymous).", "repo", "kind"),
		authReloads: r.NewCounterVec("stowhouse_auth_tokens_file_reloads_total",
			"Loads of a changed auth tokens file, by outcome (ok, error: the previous tokens stay active).", "outcome"),
		runtimeRepos: r.NewGaugeVec("stowhouse_runtime_repositories",
			"Runtime repositories (created through the admin API) this replica serves.").With(),
		runtimeInvalid: r.NewGaugeVec("stowhouse_runtime_repository_invalid",
			"1 for a stored runtime repository that no longer validates against the configuration file and is not served.", "repo"),
		runtimeLoads: r.NewCounterVec("stowhouse_runtime_repository_loads_total",
			"Loads of the runtime repositories after a change, by outcome (ok, error: the previous set stays served).", "outcome"),
		runtimeRuleInvalid: r.NewGaugeVec("stowhouse_runtime_rule_invalid",
			"1 for a stored runtime policy rule that no longer validates against the configuration file and is not applied.", "rule"),
		hostedUploads: r.NewCounterVec("stowhouse_hosted_uploads_total",
			"Publish requests to hosted repositories, by outcome (created, replaced, mounted, conflict, read_only, too_large, over_quota, invalid, denied, error).", "repo", "format", "result"),
		hostedUploadBytes: r.NewCounterVec("stowhouse_hosted_upload_bytes_total",
			"Bytes of files stored by successful publishes to hosted repositories.", "repo"),
		groupMembers: r.NewCounterVec("stowhouse_group_member_requests_total",
			"Requests group repositories handed their members, by outcome (hit, miss: not there, next member asked; refused: a final refusal; error: a failure, next member asked).", "group", "member", "result"),
		repoInfo: r.NewGaugeVec("stowhouse_repository_info",
			"Always 1 for each repository this replica serves; labels carry its type (proxy, hosted, group) and format, to join onto the per-repo families.", "repo", "type", "format"),
		readyGauge: r.NewGaugeVec("stowhouse_ready",
			"1 when this replica's last readiness check (/readyz) passed, 0 when it failed or the replica is shutting down.").With(),
		readinessFailures: r.NewCounterVec("stowhouse_readiness_check_failures_total",
			"Readiness checks that failed, by check (metadata_store, blob_store, osv, exploit_feeds).", "check"),
		searchIndexWork: r.NewCounterVec("stowhouse_search_index_work_total",
			"Proxy documents handed to the package search indexer that were not indexed at once, by result (skipped: every indexer slot busy, kept to retry; retried: a skipped document's indexing started again when upstream confirmed it unchanged; dropped: a skipped document the full retry list had to give up).", "repo", "result"),
		searchIndexPending: r.NewGaugeVec("stowhouse_search_index_pending",
			"Skipped proxy documents waiting for a retry of their package search indexing.").With(),
		infoLabels: map[string][2]string{},
	}
	// Every readiness check's series exists from start at 0, so the first
	// failure is an increase that rate() and increase() see.
	for _, c := range ReadinessChecks {
		m.readinessFailures.With(c)
	}
	return m
}

// ReadinessChecks are the values of the check label of
// stowhouse_readiness_check_failures_total.
var ReadinessChecks = []string{"metadata_store", "blob_store", "osv", "exploit_feeds"}

// zeroSeries are the label values, after repo, of the per-repository
// counter series RegisterRepo creates at 0 for a proxy repository: those
// the alerts take increase() of. A series created by its first event
// starts at 1, and increase() over a window holding only that sample is 0,
// so the first integrity failure, stale answer or upstream error would
// otherwise go unseen.
var (
	zeroUpstream = [][2]string{
		{string(upstream.KindMetadata), "error"}, {string(upstream.KindMetadata), "5xx"},
		{string(upstream.KindArtifact), "error"}, {string(upstream.KindArtifact), "5xx"},
	}
	zeroStale = []string{string(upstream.KindMetadata), string(upstream.CacheStale)}
)

// sumDBRepo is the metrics name of a Go repository's checksum-database
// upstream, which has a breaker of its own (see internal/server).
func sumDBRepo(repo string) string { return repo + "/sumdb" }

// RegisterRepo creates a repository's breaker-state series at 0 (closed),
// so the gauge exists before the first transition. The server calls it for
// each repository it builds, from the file or at runtime, once the build
// succeeded. A rebuilt repository starts with new, closed breakers, so the
// checksum-database breaker's series of an earlier build is removed; the
// new one appears at its first transition.
//
// It also creates, at 0, the counter series the alerts take increase() of
// (integrity failures, stale metadata answers, upstream requests with no
// response or a 5xx), so the first event is seen as an increase.
func (m *Metrics) RegisterRepo(repo string) {
	m.breakerState.With(repo).Set(float64(upstream.BreakerClosed))
	m.breakerState.Delete(sumDBRepo(repo))
	m.integrityFailures.With(repo)
	m.cacheResults.With(repo, zeroStale[0], zeroStale[1])
	for _, l := range zeroUpstream {
		m.upstreamRequests.With(repo, l[0], l[1])
	}
}

// deleteZeroSeries removes the series RegisterRepo created at 0, and the
// counts they have taken since, for a repository that no longer has an
// upstream.
func (m *Metrics) deleteZeroSeries(repo string) {
	m.integrityFailures.Delete(repo)
	m.cacheResults.Delete(repo, zeroStale[0], zeroStale[1])
	for _, l := range zeroUpstream {
		m.upstreamRequests.Delete(repo, l[0], l[1])
	}
}

// UnregisterRepo removes the gauges describing a repository that is no
// longer served (a deleted runtime repository): its breaker states (its
// own and, for Go, its checksum database's) and dry-run flag, which would
// otherwise go on reporting a state nothing has any more.
//
// The counter series RegisterRepo created at 0 are removed too: they
// would otherwise be exposed for a repository that does not exist. Other
// counters and histograms keep their series, as Prometheus expects of a
// counter: removing one would read as a reset. A deleted name's other
// counter series therefore stay until the process restarts. Runtime repositories
// are created only by admins, and every family is capped at its series
// limit (see the package documentation), so names churned by deleting and
// recreating repositories cannot grow memory without bound; past the cap
// new series fold into the overflow series, which
// stowhouse_metrics_series_overflow_total reports.
func (m *Metrics) UnregisterRepo(repo string) {
	m.breakerState.Delete(repo)
	m.breakerState.Delete(sumDBRepo(repo))
	m.upstreamOffline.Delete(repo)
	m.policyDryRun.Delete(repo)
	m.deleteZeroSeries(repo)
	m.infoMu.Lock()
	defer m.infoMu.Unlock()
	if old, ok := m.infoLabels[repo]; ok {
		m.repoInfo.Delete(repo, old[0], old[1])
		delete(m.infoLabels, repo)
	}
}

// SetRepositoryInfo records that repo is served as type typ and format
// format, in stowhouse_repository_info. The server calls it for every
// repository it mounts; a repository rebuilt as another type or format
// has its earlier series removed, so each repository has one. Both values
// come from the configuration's fixed sets.
func (m *Metrics) SetRepositoryInfo(repo, typ, format string) {
	m.infoMu.Lock()
	defer m.infoMu.Unlock()
	labels := [2]string{typ, format}
	if old, ok := m.infoLabels[repo]; ok && old != labels {
		m.repoInfo.Delete(repo, old[0], old[1])
	}
	m.infoLabels[repo] = labels
	m.repoInfo.With(repo, typ, format).Set(1)
}

// ObserveReadiness records one readiness check: whether it passed, and
// which checks failed (each counted once). failed holds the server's fixed
// check names; a replica shutting down reports ready false with none
// failed, since draining is not a fault.
func (m *Metrics) ObserveReadiness(ready bool, failed []string) {
	v := 0.0
	if ready {
		v = 1
	}
	m.readyGauge.Set(v)
	for _, c := range failed {
		m.readinessFailures.With(c).Inc()
	}
}

// RetypeRepo removes the gauges a repository rebuilt as another type (a
// runtime repository updated from proxy to hosted, say) no longer sets:
// its breaker states and offline flag unless it still has an upstream, and its dry-run
// flag unless it still has a policy engine. The new build has set the
// gauges it does have.
func (m *Metrics) RetypeRepo(repo string, upstream, policy bool) {
	if !upstream {
		m.breakerState.Delete(repo)
		m.breakerState.Delete(sumDBRepo(repo))
		m.upstreamOffline.Delete(repo)
		m.deleteZeroSeries(repo)
	}
	if !policy {
		m.policyDryRun.Delete(repo)
	}
}

// ObserveRuntimeRepositories records a load of the runtime repositories:
// whether it succeeded, how many are served, and which stored ones are
// invalid (each set to 1) or were invalid before and no longer are
// (removed from the gauge).
func (m *Metrics) ObserveRuntimeRepositories(ok bool, served int, invalid, cleared []string) {
	if !ok {
		m.runtimeLoads.With("error").Inc()
		return
	}
	m.runtimeLoads.With("ok").Inc()
	m.runtimeRepos.Set(float64(served))
	for _, repo := range cleared {
		m.runtimeInvalid.Delete(repo)
	}
	for _, repo := range invalid {
		m.runtimeInvalid.With(repo).Set(1)
	}
}

// ObserveRuntimeRules records which stored runtime rules a successful load
// of the runtime repositories found invalid (each set to 1) and which were
// invalid before and no longer are (removed from the gauge).
func (m *Metrics) ObserveRuntimeRules(invalid, cleared []string) {
	for _, rule := range cleared {
		m.runtimeRuleInvalid.Delete(rule)
	}
	for _, rule := range invalid {
		m.runtimeRuleInvalid.With(rule).Set(1)
	}
}

// SetUpstreamOffline records whether repo, a proxy, is offline, so that one
// left offline after an incident shows.
func (m *Metrics) SetUpstreamOffline(repo string, offline bool) {
	v := 0.0
	if offline {
		v = 1
	}
	m.upstreamOffline.With(repo).Set(v)
}

// ObserveCredentialDir records one reading of upstream_credentials.dir
// (upstream.CredentialDirOptions.Observe).
func (m *Metrics) ObserveCredentialDir(changed, failed bool, usable, invalid int) {
	if changed {
		m.credentialReloads.With("ok").Inc()
	}
	if failed {
		m.credentialReloads.With("error").Inc()
	}
	m.credentialFiles.With("usable").Set(float64(usable))
	m.credentialFiles.With("invalid").Set(float64(invalid))
}

// ObserveKMS records one request to the key management service that
// holds the signing key named key.
func (m *Metrics) ObserveKMS(key, operation, outcome string, d time.Duration) {
	if m == nil {
		return
	}
	m.kmsRequests.With(key, operation, outcome).Inc()
	m.kmsDuration.With(operation).Observe(d.Seconds())
}

// SetSignedIndexStale records whether repo serves the last index it could
// sign instead of the one its content calls for.
func (m *Metrics) SetSignedIndexStale(repo string, stale bool) {
	if m == nil {
		return
	}
	v := 0.0
	if stale {
		v = 1
	}
	m.staleIndexes.With(repo).Set(v)
}

// ObserveTLSCertificate records one reading of the files of server.tls that
// changed something or failed. expiry is that of the certificate in use.
func (m *Metrics) ObserveTLSCertificate(ok bool, expiry time.Time) {
	outcome := "ok"
	if !ok {
		outcome = "error"
	}
	m.tlsReloads.With(outcome).Inc()
	m.SetTLSCertificateExpiry(expiry)
}

// SetTLSCertificateExpiry records when the certificate the listener starts
// with expires. Both outcomes are counted from 0, so that the first failure
// shows as an increase.
func (m *Metrics) SetTLSCertificateExpiry(expiry time.Time) {
	m.tlsReloads.With("ok").Add(0)
	m.tlsReloads.With("error").Add(0)
	m.tlsExpiry.With().Set(float64(expiry.Unix()))
}

// ObserveClientCAReload implements clientcert.Observer. An empty outcome
// only makes both outcomes count from 0, so that the first failure shows as
// an increase.
func (m *Metrics) ObserveClientCAReload(outcome string) {
	m.clientCAReloads.With("ok").Add(0)
	m.clientCAReloads.With("error").Add(0)
	if outcome != "" {
		m.clientCAReloads.With(outcome).Inc()
	}
}

// ObserveClientCertificate implements auth.CertificateObserver. result is
// one of the auth.Certificate* constants.
func (m *Metrics) ObserveClientCertificate(result string) { m.clientCerts.With(result).Inc() }

// SetPolicyDryRun records whether repo runs policy in dry-run mode, so
// dashboards and alerts can show which repositories are not enforcing.
func (m *Metrics) SetPolicyDryRun(repo string, dryRun bool) {
	v := 0.0
	if dryRun {
		v = 1
	}
	m.policyDryRun.With(repo).Set(v)
}

// codeClasses maps a status code's hundreds digit to its label value.
var codeClasses = [...]string{"other", "1xx", "2xx", "3xx", "4xx", "5xx"}

// codeClass returns "1xx" to "5xx", "error" for 0 (no response) and
// "other" for anything else.
func codeClass(status int) string {
	switch {
	case status == 0:
		return "error"
	case status >= 100 && status < 600:
		return codeClasses[status/100]
	}
	return "other"
}

// method returns the HTTP method label: one of the standard methods, else
// "other", so arbitrary client methods cannot grow the series.
func method(m string) string {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch,
		http.MethodDelete, http.MethodOptions:
		return m
	}
	return "other"
}

// ObserveRequest implements upstream.Observer.
func (m *Metrics) ObserveRequest(e upstream.RequestEvent) {
	kind := string(e.Kind)
	m.upstreamRequests.With(e.Repo, kind, codeClass(e.Status)).Inc()
	m.upstreamDuration.With(e.Repo, kind).Observe(e.Duration.Seconds())
}

// ObserveCache implements upstream.Observer.
func (m *Metrics) ObserveCache(repo string, kind upstream.Kind, result upstream.CacheResult) {
	m.cacheResults.With(repo, string(kind), string(result)).Inc()
}

// ObserveBreaker implements upstream.Observer.
func (m *Metrics) ObserveBreaker(repo string, from, to upstream.BreakerState) {
	m.breakerState.With(repo).Set(float64(to))
	m.breakerTransitions.With(repo, from.String(), to.String()).Inc()
}

// ObserveRule implements policy.Observer.
func (m *Metrics) ObserveRule(repo string, _ coord.Coordinates, r policy.RuleResult) {
	m.policyDecisions.With(repo, r.Rule, string(r.Outcome), strconv.FormatBool(r.DryRun)).Inc()
	if r.Err != nil {
		m.policyRuleErrors.With(repo, r.Rule).Inc()
	}
}

// ObserveEvaluation implements policy.Observer.
func (m *Metrics) ObserveEvaluation(e policy.EvaluationEvent) {
	m.policyVerdicts.With(e.Repo, e.Result.Rule, string(e.Result.Verdict)).Inc()
	m.policyDuration.With(e.Repo).Observe(e.Duration.Seconds())
	result := "miss"
	switch {
	case e.CacheErr != nil:
		result = "error"
	case e.Result.FromCache:
		result = "hit"
	}
	m.policyCache.With(e.Repo, result).Inc()
}

// ObserveSync implements osv.Observer.
func (m *Metrics) ObserveSync(r osv.Result) {
	m.osvSyncs.With(r.Ecosystem, string(r.Outcome)).Inc()
	switch r.Outcome {
	case osv.OutcomeUpdated, osv.OutcomeNotModified:
		m.osvRecords.With(r.Ecosystem).Set(float64(r.Records))
		if r.Vulnerabilities > 0 {
			m.osvVulnerabilities.With(r.Ecosystem).Set(float64(r.Vulnerabilities))
		}
		m.osvDroppedAffected.With(r.Ecosystem).Add(float64(r.Archive.DroppedAffected))
		m.osvLastSuccess.With(r.Ecosystem).Set(float64(m.now().UnixNano()) / 1e9)
	case osv.OutcomeFailed, osv.OutcomeSkipped:
		// Records is unchanged (failed) or unknown (skipped): keep the
		// last value this replica saw.
	}
}

// RestoreOSVLastSuccess sets an ecosystem's last-success gauge from the
// shared feed state when this replica starts. The gauge (and the alert on
// its age) then exists before this replica's own first sync. That sync
// may not come for a sync interval or, while another replica holds the
// sync lock, at all. A zero time (never synced) leaves the gauge unset,
// and a later sync of this replica's overwrites it.
func (m *Metrics) RestoreOSVLastSuccess(ecosystem string, t time.Time) {
	if t.IsZero() {
		return
	}
	m.osvLastSuccess.With(ecosystem).Set(float64(t.UnixNano()) / 1e9)
}

// ObserveExploitSync counts one sync of an exploit feed.
func (m *Metrics) ObserveExploitSync(r exploit.Result) {
	m.exploitSyncs.With(r.Feed, string(r.Outcome)).Inc()
	switch r.Outcome {
	case osv.OutcomeUpdated, osv.OutcomeNotModified:
		m.exploitRecords.With(r.Feed).Set(float64(r.Records))
		m.exploitLastSuccess.With(r.Feed).Set(float64(m.now().UnixNano()) / 1e9)
	case osv.OutcomeFailed, osv.OutcomeSkipped:
		// As for ObserveSync.
	}
}

// RestoreExploitLastSuccess is RestoreOSVLastSuccess for an exploit feed.
func (m *Metrics) RestoreExploitLastSuccess(feed string, t time.Time) {
	if t.IsZero() {
		return
	}
	m.exploitLastSuccess.With(feed).Set(float64(t.UnixNano()) / 1e9)
}

// ObserveAuditDropped implements audit.Observer.
func (m *Metrics) ObserveAuditDropped(n int) { m.auditDropped.Add(float64(n)) }

// ObserveAuditStoreError implements audit.Observer.
func (m *Metrics) ObserveAuditStoreError() { m.auditStoreErrors.Inc() }

// ObserveRateLimited implements auth.Observer. kind is one of the auth.Limit
// constants.
func (m *Metrics) ObserveRateLimited(repo, kind string) { m.rateLimited.With(repo, kind).Inc() }

// ObserveAuthFailure implements auth.Observer. reason is one of the
// auth.Reason constants, so the label stays bounded.
func (m *Metrics) ObserveAuthFailure(repo, reason string) { m.authFailures.With(repo, reason).Inc() }

// ObserveTokensReload implements auth.Observer.
func (m *Metrics) ObserveTokensReload(outcome string) { m.authReloads.With(outcome).Inc() }

// BlobServed counts n artifact bytes sent to a client of repo.
func (m *Metrics) BlobServed(repo string, n int64) { m.blobBytesServed.With(repo).Add(float64(n)) }

// HostedUpload counts one publish request to hosted repository repo of
// format: result is one of the fixed outcomes internal/hosted reports
// (created, replaced, mounted, conflict, read_only, too_large, over_quota,
// invalid, denied, error), and n the bytes a successful one stored (0 otherwise).
func (m *Metrics) HostedUpload(repo, format, result string, n int64) {
	m.hostedUploads.With(repo, format, result).Inc()
	if n > 0 {
		m.hostedUploadBytes.With(repo).Add(float64(n))
	}
}

// GroupMemberRequest counts one request group handed member: result is
// hit, miss, refused or error (internal/group).
func (m *Metrics) GroupMemberRequest(group, member, result string) {
	m.groupMembers.With(group, member, result).Inc()
}

// ObserveSearchIndex counts one proxy document of repo the package search
// indexer did not index at once: result is skipped, retried or dropped
// (internal/server).
func (m *Metrics) ObserveSearchIndex(repo, result string) { m.searchIndexWork.With(repo, result).Inc() }

// SetSearchIndexPending sets the number of skipped documents waiting for an
// indexing retry.
func (m *Metrics) SetSearchIndexPending(n int) { m.searchIndexPending.Set(float64(n)) }

// MetadataRetry counts one metadata read sent again; the server hands it to
// the metadata store (meta.RetryObserver).
func (m *Metrics) MetadataRetry() { m.metadataRetries.With().Inc() }

// BlobStoreRetry counts one request to a blob store of type store sent
// again; the server hands it to the store (blob.RetryObserver).
func (m *Metrics) BlobStoreRetry(store string) {
	m.blobRetries.With(store).Inc()
	if store == "s3" {
		m.S3Retry()
	}
}

// BlobFallbackRead counts one read that went to the other store of a move
// (blob.Dual); found reports whether that store had the blob.
func (m *Metrics) BlobFallbackRead(found bool) {
	result := "missing"
	if found {
		result = "found"
	}
	m.blobFallbacks.With(result).Inc()
}

// UpstreamSBOMLookup counts one look-up of an image's SBOM at the upstream of
// repo.
func (m *Metrics) UpstreamSBOMLookup(repo, result string) { m.sbomLookups.With(repo, result).Inc() }

// BlobRedirect counts one download that was redirected to the blob store,
// or with ok false could not be because signing its URL failed.
func (m *Metrics) BlobRedirect(repo string, ok bool) {
	result := "redirected"
	if !ok {
		result = "failed"
	}
	m.blobRedirects.With(repo, result).Inc()
}

// S3Retry counts one S3 request sent again in the metric that is older than
// the other stores.
func (m *Metrics) S3Retry() { m.s3Retries.With().Inc() }

// IntegrityFailure counts one fetched artifact refused for not matching its
// published digest. Format handlers call it where the ecosystem's own
// verification failed (a Go module against the checksum database).
func (m *Metrics) IntegrityFailure(repo string) { m.integrityFailures.With(repo).Inc() }

// InstrumentHTTP wraps next so each request is counted in
// stowhouse_http_requests_total and timed in
// stowhouse_http_request_duration_seconds under repo. The repo label is
// fixed per handler (step 9 wraps each repository's handler with its
// configured name and the other endpoints with ""), never taken from the
// request, so it stays bounded. The wrapped ResponseWriter keeps Flush,
// ReadFrom (sendfile) and Unwrap for http.ResponseController.
func (m *Metrics) InstrumentHTTP(repo string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if inquiry.Active(r.Context()) {
			next.ServeHTTP(w, r) // No client's request (ADR 0091).
			return
		}
		start := m.now()
		sw := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(sw, r)
		status := sw.status
		if status == 0 {
			status = http.StatusOK
		}
		m.httpRequests.With(repo, codeClass(status), method(r.Method)).Inc()
		m.httpDuration.With(repo).Observe(m.now().Sub(start).Seconds())
	})
}

// statusWriter records the first status code written.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 && code >= 200 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(p)
}

// ReadFrom keeps the underlying writer's io.ReaderFrom (sendfile for file
// bodies) reachable through the wrapper.
func (w *statusWriter) ReadFrom(r io.Reader) (int64, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	if rf, ok := w.ResponseWriter.(io.ReaderFrom); ok {
		return rf.ReadFrom(r)
	}
	return io.Copy(w.ResponseWriter, r)
}

// Flush implements http.Flusher when the underlying writer does.
func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		if w.status == 0 {
			w.status = http.StatusOK
		}
		f.Flush()
	}
}

// Unwrap returns the underlying writer, for http.ResponseController.
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
