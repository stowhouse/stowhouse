// Package config loads and validates the stowhouse configuration file.
//
// ADR 0007 makes one declarative YAML file the whole of a node's settings: a
// running instance must be reproducible from that file and its stores alone,
// and the API and Terraform provider added later expose this same schema. The
// schema is therefore a public contract, and the loader is strict so that a
// typo is an error rather than a silently ignored setting: unknown fields,
// duplicate keys, trailing documents and values of the wrong type are all
// rejected.
//
// Parse and Load return a Config that has defaults applied and has passed
// Validate, so the components built from it can rely on every invariant
// documented on the types below without checking again. Secrets are never
// stored in the file; fields ending in "_env" name the environment variable
// that holds the secret.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// SchemaVersion is the only value of Config.Version this build accepts. It
// changes only with an incompatible schema change, which ADR 0007 requires to
// ship with an upgrade path.
const SchemaVersion = 1

// MaxFileSize bounds how much of a configuration file Parse reads, so that a
// mistaken path (a disk image, /dev/zero) fails fast instead of exhausting
// memory. Real configurations are a few kilobytes.
const MaxFileSize = 16 << 20

// Repository formats. FormatGeneric is plain files at paths, proxied from
// any web server (ADR 0066). FormatOCI (container images and other OCI
// artifacts, ADR 0021) is served under /v2/ rather than /repository/.
const (
	FormatNPM     = "npm"
	FormatPyPI    = "pypi"
	FormatGo      = "go"
	FormatCargo   = "cargo"
	FormatMaven   = "maven"
	FormatGeneric = "generic"
	FormatOCI     = "oci"
	// FormatHelm is classic Helm chart repositories, an index.yaml with
	// .tgz archives (ADR 0067). Charts in an OCI registry are FormatOCI's.
	FormatHelm = "helm"
	// FormatConda is conda channels: a repodata.json for each platform and
	// .conda or .tar.bz2 packages (ADR 0092).
	FormatConda = "conda"
	// FormatRubyGems is RubyGems repositories: the compact index and .gem
	// files (ADR 0100).
	FormatRubyGems = "rubygems"
	// FormatTerraform is registries of Terraform and OpenTofu providers and
	// modules (ADR 0097).
	FormatTerraform = "terraform"
	// FormatComposer is Composer repositories of PHP packages (ADR 0102).
	FormatComposer = "composer"
	// FormatConan is remotes of Conan 2 recipes and binaries for C and C++
	// (ADR 0110).
	FormatConan = "conan"
	// FormatNuGet is .NET packages over the NuGet v3 API (ADR 0073).
	FormatNuGet = "nuget"
)

// Repository types. A proxy repository fetches from an upstream registry;
// a hosted repository stores what clients publish to it; a group serves
// its members, proxy or hosted repositories of its format, as one
// repository.
const (
	TypeProxy  = "proxy"
	TypeHosted = "hosted"
	TypeGroup  = "group"
)

// Hosted repository deployment policies: what publishing a version or file
// that already exists does.
const (
	// DeployAllowRedeploy replaces it.
	DeployAllowRedeploy = "allow_redeploy"
	// DeployDisableRedeploy refuses it; new versions and files are
	// accepted. The default.
	DeployDisableRedeploy = "disable_redeploy"
	// DeployReadOnly refuses every publish and delete: the repository
	// only serves what it holds.
	DeployReadOnly = "read_only"
)

// DefaultGroupMergeMemory is the server.group_merge_memory default: 1 GiB.
const DefaultGroupMergeMemory = 1 << 30

// DefaultMetadataCacheMemory is the server.metadata_cache_memory default: 64
// MiB.
const DefaultMetadataCacheMemory = 64 << 20

// DefaultDecompressMemory is the server.decompress_memory default: 256 MiB.
const DefaultDecompressMemory = 256 << 20

// MinDecompressMemory is the least server.decompress_memory accepts: 64 MiB,
// the largest zstd window or xz dictionary stowhouse decodes, so that one
// always can.
const MinDecompressMemory = 64 << 20

// DefaultMaxUploadBytes is the hosted.max_upload_bytes default: 512 MiB.
const DefaultMaxUploadBytes = 512 << 20

// Blob store backends.
const (
	BlobFS = "fs"
	BlobS3 = "s3"
	// BlobAzure stores blobs in an Azure Blob Storage container.
	BlobAzure = "azure"
	// BlobGCS stores blobs in a Google Cloud Storage bucket.
	BlobGCS = "gcs"
)

// Sources of S3 credentials (ADR 0010).
const (
	// S3CredentialsEnv reads static or session keys from the environment.
	S3CredentialsEnv = "env"
	// S3CredentialsWebIdentity exchanges a projected service account token
	// at STS (IRSA).
	S3CredentialsWebIdentity = "web-identity"
	// S3CredentialsPodIdentity asks the EKS Pod Identity agent.
	S3CredentialsPodIdentity = "pod-identity"
	// S3CredentialsInstanceMetadata reads the EC2 instance role (IMDSv2).
	S3CredentialsInstanceMetadata = "instance-metadata"
)

// Metadata store backends. Postgres is the only one (ADR 0009).
const (
	MetadataPostgres = "postgres"
)

// Policy rule types.
const (
	RuleOSVMalicious = "osv-malicious"
	RuleMinAge       = "min-age"
)

// Built-in rule names. Format handlers audit an artifact refused by an
// integrity check of their own (not a configured rule) under one of these,
// so no configured rule may take them: an audit event's rule would then be
// ambiguous.
const (
	// RuleGoChecksumDatabase: a Go module zip or go.mod that does not
	// match the checksum database.
	RuleGoChecksumDatabase = "go-checksum-database"
	// RuleCargoChecksum: a crate whose SHA-256 is not the cksum its
	// sparse-index entry records.
	RuleCargoChecksum = "cargo-checksum"
	// RuleOCIDigest: an OCI manifest or blob from an upstream registry
	// whose SHA-256 is not the digest it was requested by.
	RuleOCIDigest = "oci-digest"
	// RuleMavenChecksum: a Maven repository file that does not match the
	// .sha1 its upstream publishes beside it, or has none.
	RuleMavenChecksum = "maven-checksum"
	// RuleHelmDigest: a Helm chart whose SHA-256 is not the digest its
	// index.yaml entry states. As RuleUpstreamPatterns, its ':' keeps it
	// from being a configured rule's name.
	RuleHelmDigest = "helm:digest"
	// RuleCondaDigest: a conda package that does not have the SHA-256 (or,
	// where it states only that, the MD5) of its repodata record. Its ':'
	// keeps it from being a configured rule's name.
	RuleCondaDigest = "conda:digest"
	// RuleRubyGemsChecksum: a .gem file that does not have the SHA-256 its
	// line of the compact index states. Its ':' keeps it from being a
	// configured rule's name.
	RuleRubyGemsChecksum = "rubygems:checksum"
	// RuleTerraformDigest: a provider that does not have the SHA-256 its
	// registry signed, or that the registry and the signed list state
	// differently. RuleTerraformSignature: a list of checksums without a
	// valid signature by a key the registry names. Their ':' keeps them from
	// being a configured rule's name.
	RuleTerraformDigest    = "terraform:digest"
	RuleTerraformSignature = "terraform:signature"
	// RuleComposerDigest: a Composer package whose zip does not have the
	// SHA-1 its repository states, or says it is of another commit than the
	// one it was asked for. RuleComposerReference: a release that its
	// repository now says is of another commit than the one that is cached.
	// Their ':' keeps them from being a configured rule's name.
	RuleComposerDigest    = "composer:digest"
	RuleComposerReference = "composer:reference"
	// RuleConanManifest: a file of a Conan recipe or binary that is not what
	// its manifest lists, or a manifest that is not the one its revision is
	// the hash of. Its ':' keeps it from being a configured rule's name.
	RuleConanManifest = "conan:manifest"
	// RuleNuGetIntegrity: a .nupkg whose SHA-512 is not the packageHash
	// its feed states, or that is not the package it was asked for as. Its
	// ':' does what RuleHelmDigest's does.
	RuleNuGetIntegrity = "nuget:integrity"
	// RuleUpstreamPatterns: a package that upstream.include or
	// upstream.exclude keeps out of a proxy repository (ADR 0064). Its ':'
	// is not allowed in a rule name, so no configured rule can have the
	// name and it needs no reservation, which could break a configuration
	// that is valid today (ADR 0061).
	RuleUpstreamPatterns = "upstream:patterns"
	// RuleGenericChecksum: a file of a generic proxy repository whose
	// SHA-256 is not the one generic.checksums pins (ADR 0066). Like
	// RuleUpstreamPatterns, it needs no reservation.
	RuleGenericChecksum = "generic:checksum"
)

// IsReservedRuleName reports whether name is a built-in rule name, which
// policy.rules may not use.
func IsReservedRuleName(name string) bool {
	return name == RuleGoChecksumDatabase || name == RuleCargoChecksum || name == RuleOCIDigest || name == RuleAptChecksum || name == RuleMavenChecksum || name == RuleRPMChecksum
}

// IsBuiltInRuleName reports whether an audit event's rule is one of
// stowhouse's own checks and not a rule of policy.rules, whose names have
// no ':'.
func IsBuiltInRuleName(name string) bool {
	return IsReservedRuleName(name) || strings.Contains(name, ":")
}

// What a rule does when it cannot reach a verdict, for example because the
// OSV feed has never synced or upstream metadata lacks a publish time.
const (
	FailOpen   = "fail-open"
	FailClosed = "fail-closed"
)

// Audit outputs other than a file path.
const (
	AuditStderr = "stderr"
	AuditStdout = "stdout"
)

// Config is the root of the configuration file. Field comments state the
// invariants Validate enforces; see examples/stowhouse.yaml for a complete
// annotated file.
type Config struct {
	// Version is the schema version and must equal SchemaVersion. It is
	// required so that a future schema change can be detected rather than
	// misread.
	Version int `yaml:"version"`
	// Server holds the HTTP listener settings.
	Server Server `yaml:"server"`
	// Storage selects the blob and metadata stores.
	Storage Storage `yaml:"storage"`
	// FileDefinitionsEnabled opts into defining repositories and policy rules in this file.
	FileDefinitionsEnabled bool `yaml:"file_definitions_enabled"`
	// Repositories are served at /repository/<name>/. Names are unique.
	Repositories []Repository `yaml:"repositories"`
	// Policy declares the rules repositories refer to by name.
	Policy Policy `yaml:"policy"`
	// OSV configures the background sync of OSV data: the malicious-package
	// records and, with Vulnerabilities, the vulnerability records.
	OSV OSV `yaml:"osv"`
	// ExploitFeeds configures the background syncs of what is known about
	// the exploitation of vulnerabilities.
	ExploitFeeds ExploitFeeds `yaml:"exploit_feeds"`
	// Audit configures where the audit log is written.
	Audit Audit `yaml:"audit"`
	// Metrics configures the Prometheus endpoint.
	Metrics Metrics `yaml:"metrics"`
	// Auth configures who may read the repositories.
	Auth Auth `yaml:"auth"`
	// UI configures the admin API and web UI (ADR 0015) and their OIDC
	// sign-in (ADR 0016). Off by default.
	UI UI `yaml:"ui"`
	// MCP configures the Model Context Protocol endpoint (ADR 0133). Off by
	// default.
	MCP MCP `yaml:"mcp"`
	// SCIM configures provisioning of users and groups by an identity
	// provider (SCIM 2.0, ADR 0141). Off by default.
	SCIM SCIM `yaml:"scim"`
	// Projects configures projects: repositories with an administrator of
	// their own (ADR 0156). Off by default.
	Projects Projects `yaml:"projects"`
	// RuntimeRepositories lets the admin API add, change and remove
	// repositories stored in the metadata store (ADR 0014). Off by default.
	RuntimeRepositories RuntimeRepositories `yaml:"runtime_repositories"`
	// UpstreamCredentials is a directory of credentials that proxy
	// repositories name in upstream.credentials.name (ADR 0088). None by
	// default.
	UpstreamCredentials CredentialsDir `yaml:"upstream_credentials"`
	// SigningKeys are the keys apt, rpm and apk repositories, also runtime ones,
	// may name to sign their indexes with (ADR 0111). None by default.
	SigningKeys SigningKeys `yaml:"signing_keys"`
	// Profiles are named sets of repositories, one for each format, whose
	// client configuration is asked for at once (ADR 0135). None by default.
	Profiles []Profile `yaml:"profiles"`
	// SupplyChain configures signature and attestation verification.
	SupplyChain SupplyChain `yaml:"supply_chain"`
	// GC configures online blob garbage collection (ADR 0038). Scheduled
	// runs are off by default.
	GC GC `yaml:"gc"`
	// Retention configures scheduled retention runs (ADR 0040). Scheduled
	// runs are off by default; each repository opts in with its own
	// retention block.
	Retention Retention `yaml:"retention"`
	// Trash configures the trash can for deletes in hosted repositories
	// (ADR 0137). Off by default.
	Trash Trash `yaml:"trash"`
	// OCI holds what the oci repositories share as one registry under
	// /v2/ (ADR 0144): the registry token flow and hostnames that name a
	// repository.
	OCI OCIRegistry `yaml:"oci"`
	// Query configures the query language over artifacts and build
	// records (ADR 0145). Off by default.
	Query Query `yaml:"query"`
	// Access configures download tracking, which unused_for retention
	// rules read (ADR 0040). On by default.
	Access Access `yaml:"access"`
	// Usage configures storage usage accounting and its reconcile job
	// (ADR 0044).
	Usage Usage `yaml:"usage"`
	// Scan configures vulnerability rescans of stored SBOMs with Trivy or
	// Grype (ADR 0042). Off by default.
	Scan Scan `yaml:"scan"`
	// Inspect configures content inspection: SBOMs stowhouse generates by
	// unpacking what it stores, and secret detection (ADR 0140). Off by
	// default.
	Inspect Inspect `yaml:"inspect"`
	// Replication holds installation-wide replication settings (ADR
	// 0045): whether this installation is a replication source.
	Replication ReplicationSource `yaml:"replication"`
	// Releases configures releases (ADR 0127).
	Releases Releases `yaml:"releases"`
	// Webhooks sends signed events to HTTP receivers (ADR 0068).
	Webhooks Webhooks `yaml:"webhooks"`
	// Notifications sends mail about events (ADR 0146).
	Notifications Notifications `yaml:"notifications"`
	// Log configures the operational log and Profiling the Go profiles of
	// the server process (ADR 0117).
	Log       Log       `yaml:"log"`
	Profiling Profiling `yaml:"profiling"`

	// runtimeRepos are the valid runtime repositories a runtime group may
	// name as members, set by WithRuntimeRepositories. Never in the file.
	runtimeRepos []Repository

	// listenOverridden is whether OverrideListen replaced Server.Listen.
	listenOverridden bool
}

// OverrideListen replaces server.listen with addr, as `stowhouse serve
// -listen` does for local use, and records that the value is no longer
// the file's, so that the settings view (ADR 0015, as amended) can say
// where it came from. An empty addr changes nothing.
func (c *Config) OverrideListen(addr string) {
	if addr == "" {
		return
	}
	c.Server.Listen = addr
	c.listenOverridden = true
}

// ListenOverridden reports whether OverrideListen replaced server.listen.
func (c *Config) ListenOverridden() bool { return c.listenOverridden }

// Server holds the HTTP listener settings.
type Server struct {
	// Listen is a host:port the server listens on, for example ":8080".
	// Default ":8080".
	Listen string `yaml:"listen"`
	// BaseURL, when set, is the absolute http or https URL clients use to
	// reach this server, with no query, fragment or user info. Rewritten
	// metadata points artifact URLs at it. When empty, the URL is derived from
	// each request's Host header. Required when UI.Enabled, and then https
	// unless its host is loopback (see IsLoopbackHost), because the OIDC
	// redirect URI, the session cookie and the CSRF origin check are built
	// from it and must not depend on a Host header a client chooses.
	BaseURL string `yaml:"base_url"`
	// TLS, when set, makes the listener speak HTTPS and nothing else (ADR
	// 0093); BaseURL, when set, must then be https. Default nil: plain
	// HTTP, for a proxy in front that ends TLS.
	TLS *TLS `yaml:"tls"`
	// TrustedProxies lists the CIDR prefixes, for example "10.0.0.0/8" or
	// "::1/128", of reverse proxies whose X-Forwarded-For header is believed
	// when the audit log records a client IP. Each must be in canonical form
	// (no host bits set). Default none: the client IP is the connection's
	// peer address, which a client cannot forge.
	TrustedProxies []string `yaml:"trusted_proxies"`
	// ShutdownDrainDelay is how long a stopping server keeps serving with
	// /readyz answering 503 before it stops accepting connections, so load
	// balancers and Kubernetes endpoints take it out of rotation first and
	// no client is sent to a closed listener. Zero disables the delay. Must
	// not be negative. Default 5s.
	ShutdownDrainDelay Duration `yaml:"shutdown_drain_delay"`
	// AccessLog writes one JSON line per HTTP request to the operational
	// log (method, repository, path without query string, status, bytes,
	// duration, principal, client IP, user agent, request ID, trace ID;
	// never a credential). The lines have level info, so Log.Level warn or
	// error leaves them out. Default true.
	AccessLog bool `yaml:"access_log"`
	// AccessLogProbes also logs the /healthz and /readyz requests, which
	// Kubernetes sends every few seconds. Default false.
	AccessLogProbes bool `yaml:"access_log_probes"`
	// GroupMergeMemory bounds, in bytes, the member metadata that all group
	// repositories of the server hold in memory at once to merge it (one
	// request holds at most 128 MiB). A group request that would go beyond
	// it waits briefly for others to finish, then answers 503 with
	// Retry-After. Must be positive. Default DefaultGroupMergeMemory (1
	// GiB).
	GroupMergeMemory int64 `yaml:"group_merge_memory"`
	// MetadataCacheMemory bounds, in bytes, what each replica keeps in
	// memory of the npm and PyPI metadata its proxy repositories serve: what
	// it read of the upstream's documents and the documents written for
	// clients, which are otherwise read and written anew for every request,
	// downloads included. Policy is evaluated for every request either way.
	// A document that takes more than half of it is not kept. 0 keeps
	// nothing. Default DefaultMetadataCacheMemory (64 MiB).
	MetadataCacheMemory int64 `yaml:"metadata_cache_memory"`
	// DecompressMemory bounds, in bytes, the zstd windows and xz
	// dictionaries larger than 8 MiB that all decoders of the server hold at
	// once, for upstream apt and rpm metadata and uploaded .debs. A stream
	// declares its window in its header, and a decoder waits for room for it
	// before allocating it. Windows of 8 MiB or less need no room. At least
	// MinDecompressMemory (64 MiB, the largest window accepted). Default
	// DefaultDecompressMemory (256 MiB).
	DecompressMemory int64 `yaml:"decompress_memory"`
	// TerraformRepository, when set, names the terraform repository that
	// /.well-known/terraform.json of this host leads to, so that source
	// addresses can start with the host's name (ADR 0097). It is answered
	// only to those who may read the repository. Default none: 404.
	TerraformRepository string `yaml:"terraform_repository,omitempty"`
	// RateLimits limits how many requests a principal or an anonymous client
	// may make (ADR 0128). Default none: nothing is counted.
	RateLimits *RateLimits `yaml:"rate_limits,omitempty"`
}

// TLS names the certificate the listener presents (ADR 0093). The files are
// read again while the server runs, so a renewal needs no restart.
type TLS struct {
	// CertFile is the absolute path of the PEM certificate, followed by its
	// intermediates. Required.
	CertFile string `yaml:"cert_file"`
	// KeyFile is the absolute path of the certificate's PEM private key,
	// not encrypted. Required; it may be the same file.
	KeyFile string `yaml:"key_file"`
	// ClientAuth asks clients for a certificate of their own (ADR 0142).
	// Default: mode "off".
	ClientAuth ClientAuth `yaml:"client_auth"`
}

// TrustedProxyPrefixes returns TrustedProxies parsed. It must only be called
// on a Server that passed Validate; entries that do not parse are skipped.
func (s Server) TrustedProxyPrefixes() []netip.Prefix {
	out := make([]netip.Prefix, 0, len(s.TrustedProxies))
	for _, p := range s.TrustedProxies {
		if pfx, err := netip.ParsePrefix(p); err == nil {
			out = append(out, pfx)
		}
	}
	return out
}

// Storage selects the blob and metadata stores.
type Storage struct {
	Blob Blob `yaml:"blob"`
	// BlobMove names a second blob store while the blobs move from one to
	// the other (ADR 0121). Unset outside a move.
	BlobMove *BlobMove `yaml:"blob_move"`
	Metadata Metadata  `yaml:"metadata"`
}

// Blob selects the content-addressed blob store. Exactly the sub-block named
// by Type is set.
type Blob struct {
	// Type is BlobFS, BlobS3, BlobAzure or BlobGCS. Required.
	Type string `yaml:"type"`
	// FS is set if and only if Type is BlobFS.
	FS *FSBlob `yaml:"fs"`
	// S3 is set if and only if Type is BlobS3.
	S3 *S3Blob `yaml:"s3"`
	// Azure is set if and only if Type is BlobAzure.
	Azure *AzureBlob `yaml:"azure"`
	// GCS is set if and only if Type is BlobGCS.
	GCS *GCSBlob `yaml:"gcs"`
	// SignedURLs lets repositories redirect downloads to the store (ADR
	// 0126). Unset means that every byte goes through stowhouse.
	SignedURLs *BlobSignedURLs `yaml:"signed_urls"`
}

// FSBlob configures the filesystem blob store.
type FSBlob struct {
	// Path is the directory blobs are stored under. Required.
	Path string `yaml:"path"`
}

// S3Blob configures the S3-compatible blob store.
type S3Blob struct {
	// Endpoint is the absolute http or https URL of the S3 service, with no
	// path, query or user info. Empty means AWS:
	// https://s3.<region>.amazonaws.com.
	Endpoint string `yaml:"endpoint"`
	// Region is the SigV4 signing region. Required.
	Region string `yaml:"region"`
	// Bucket is the bucket name. Required.
	Bucket string `yaml:"bucket"`
	// Prefix, when set, is prepended to every object key. It does not start
	// with '/'.
	Prefix string `yaml:"prefix"`
	// PathStyle addresses objects as <endpoint>/<bucket>/<key> instead of
	// <bucket>.<endpoint>/<key>; most non-AWS services need it.
	PathStyle bool `yaml:"path_style"`
	// Credentials selects where the signing credentials come from: "env"
	// (the default: the three *_env variables below), "web-identity",
	// "pod-identity" or "instance-metadata". There is no chain: exactly
	// the source named is used, and a failure of it is an error.
	Credentials string `yaml:"credentials"`
	// WebIdentity tunes "web-identity"; every field has a default.
	WebIdentity S3WebIdentity `yaml:"web_identity"`
	// PodIdentity tunes "pod-identity"; every field has a default.
	PodIdentity S3PodIdentity `yaml:"pod_identity"`
	// InstanceMetadata tunes "instance-metadata".
	InstanceMetadata S3InstanceMetadata `yaml:"instance_metadata"`
	// AccessKeyIDEnv names the environment variable holding the access key
	// ID. Default "AWS_ACCESS_KEY_ID".
	AccessKeyIDEnv string `yaml:"access_key_id_env"`
	// SecretAccessKeyEnv names the environment variable holding the secret
	// access key. Default "AWS_SECRET_ACCESS_KEY".
	SecretAccessKeyEnv string `yaml:"secret_access_key_env"`
	// SessionTokenEnv names the environment variable holding an optional
	// session token. Default "AWS_SESSION_TOKEN"; an unset variable means no
	// session token.
	SessionTokenEnv string `yaml:"session_token_env"`
	// TempDir is the local directory each Put spools the object to while
	// hashing it, before uploading it under its digest. When set it is an
	// absolute path. Empty means the operating system's temporary
	// directory.
	TempDir string `yaml:"temp_dir"`
	// SSE asks the service to encrypt each object with the key it names.
	// Unset means no such request: the bucket's default encryption applies.
	SSE S3SSE `yaml:"sse"`
}

// S3WebIdentity configures credentials from AssumeRoleWithWebIdentity
// (IRSA). An empty field falls back to the environment variable the EKS
// pod identity webhook injects, read once at start.
type S3WebIdentity struct {
	// RoleARN is the role to assume. Empty means $AWS_ROLE_ARN.
	RoleARN string `yaml:"role_arn"`
	// TokenFile is the absolute path of the projected service account
	// token. Empty means $AWS_WEB_IDENTITY_TOKEN_FILE.
	TokenFile string `yaml:"token_file"`
	// SessionName is the role session name, visible in CloudTrail. Empty
	// means $AWS_ROLE_SESSION_NAME, or "stowhouse" when that is unset.
	SessionName string `yaml:"session_name"`
	// STSEndpoint is the https URL of STS, with no path. Empty means
	// https://sts.<region>.amazonaws.com.
	STSEndpoint string `yaml:"sts_endpoint"`
}

// S3PodIdentity configures credentials from the EKS Pod Identity agent.
// An empty field falls back to the environment variable EKS injects.
type S3PodIdentity struct {
	// CredentialsURL is the agent's http URL on a link-local address.
	// Empty means $AWS_CONTAINER_CREDENTIALS_FULL_URI.
	CredentialsURL string `yaml:"credentials_url"`
	// TokenFile is the absolute path of the pod's token. Empty means
	// $AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE.
	TokenFile string `yaml:"token_file"`
}

// S3InstanceMetadata configures credentials from EC2 instance metadata.
type S3InstanceMetadata struct {
	// Endpoint is the metadata service's http URL on a link-local address,
	// with no path. Empty means http://169.254.169.254; an IPv6-only
	// instance uses http://[fd00:ec2::254].
	Endpoint string `yaml:"endpoint"`
}

// Metadata selects the metadata store.
type Metadata struct {
	// Type is MetadataPostgres. Default MetadataPostgres.
	Type string `yaml:"type"`
	// Postgres is set if and only if Type is MetadataPostgres. When the
	// block is omitted it is filled with its defaults.
	Postgres *PostgresMetadata `yaml:"postgres"`
	// BlobStore is not a setting: it is what the process does with
	// storage.blob, which its database sessions tell the others (ADR 0121).
	BlobStore BlobStoreUse `yaml:"-"`
}

// PostgresMetadata configures the PostgreSQL metadata store. The connection
// string carries a password, so it never appears in the file: DSNEnv names
// the environment variable that holds it.
type PostgresMetadata struct {
	// DSNEnv names the environment variable holding the connection string,
	// in either URL ("postgres://...") or keyword/value form. Default
	// "STOWHOUSE_POSTGRES_DSN".
	DSNEnv string `yaml:"dsn_env"`
	// MaxConns is the connection pool size, from 2 to 1000. Each held
	// cluster-wide lock (meta.Locker) pins a connection of a second pool
	// of the same size, so held locks never reduce the connections queries
	// can use. Default 16.
	MaxConns int `yaml:"max_conns"`
	// MinConns is the number of connections kept open when idle, from 0 to
	// MaxConns. Default 0.
	MinConns int `yaml:"min_conns"`
	// ConnMaxLifetime is how long a connection is used before it is
	// replaced, which spreads load after a database failover. Default 1h.
	ConnMaxLifetime Duration `yaml:"conn_max_lifetime"`
	// Schema is the schema stowhouse's tables live in, created if missing:
	// 1 to 63 lowercase letters, digits and '_', starting with a letter or
	// '_' and not with "pg_". Default "public".
	Schema string `yaml:"schema"`
	// BlobStore is not a setting: meta.Open sets it from
	// Metadata.BlobStore.
	BlobStore BlobStoreUse `yaml:"-"`
}

// Repository is one repository served at /repository/<Name>/.
type Repository struct {
	// Name is 1 to 64 characters of lowercase letters, digits, '.', '_' and
	// '-', starting with a letter or digit, so it is safe in a URL path
	// segment and a metric label.
	Name string `yaml:"name"`
	// Format is FormatNPM, FormatPyPI, FormatGo, FormatCargo, FormatApt,
	// FormatRPM, FormatMaven, FormatGeneric, FormatOCI, FormatHelm,
	// FormatNuGet, FormatConda, FormatRubyGems, FormatTerraform, FormatComposer,
	// FormatConan, FormatAPK, FormatHuggingFace, FormatGitLFS or FormatAnsible. Required. Go and cargo
	// repositories are proxy or hosted, never group.
	Format string `yaml:"format"`
	// Type is TypeProxy, TypeHosted or TypeGroup. Required, so that adding
	// a type later cannot change the meaning of an existing file.
	Type string `yaml:"type"`
	// Upstream is the registry a proxy repository fetches from. Required for
	// TypeProxy, except that a go repository's url defaults to
	// DefaultGoProxyURL, a cargo repository's to DefaultCargoIndexURL, a
	// maven repository's to DefaultMavenCentralURL, a composer
	// repository's to DefaultPackagistURL, a conan repository's to
	// DefaultConanCenterURL and a nuget repository's to DefaultNuGetURL.
	// Not set for any other type.
	Upstream Upstream `yaml:"upstream,omitempty"`
	// Go holds the settings of a go repository; it is set only for
	// FormatGo, and filled with its defaults when omitted there.
	Go *GoSettings `yaml:"go"`
	// Apt holds the settings of an apt repository; it is set only for
	// FormatApt, and filled with its defaults when omitted there.
	Apt *AptSettings `yaml:"apt"`
	// RPM holds the settings of an rpm repository; it is set only for
	// FormatRPM, and filled with its defaults when omitted there.
	RPM *RPMSettings `yaml:"rpm"`
	// APK holds the settings of an apk repository (ADR 0118); it is set only
	// for FormatAPK, and filled with its defaults when omitted there.
	APK *APKSettings `yaml:"apk,omitempty"`
	// Hex holds the settings of a hex repository (ADR 0152); it is set only
	// for FormatHex.
	Hex *HexSettings `yaml:"hex,omitempty"`
	// Maven holds the settings of a maven repository; it is set only for
	// FormatMaven, and filled with its defaults when omitted there.
	Maven *MavenSettings `yaml:"maven"`
	// Terraform holds the settings of a terraform repository; it is set
	// only for FormatTerraform. Nil: its defaults.
	Terraform *TerraformSettings `yaml:"terraform,omitempty"`
	// PyPI holds the settings of a pypi proxy repository (ADR 0104); it is
	// set only for FormatPyPI and TypeProxy. Nil: its defaults.
	PyPI *PyPISettings `yaml:"pypi,omitempty"`
	// Generic holds the settings of a generic proxy repository (ADR
	// 0066); it is set only for FormatGeneric and TypeProxy. Nil: every
	// cached file is revalidated and none is pinned.
	Generic *GenericSettings `yaml:"generic,omitempty"`
	// HuggingFace holds the settings of a huggingface proxy or hosted
	// repository (ADR 0147); it is set only for FormatHuggingFace. Nil:
	// every file is served.
	HuggingFace *HuggingFaceSettings `yaml:"huggingface,omitempty"`
	// Hosted holds the settings of a hosted repository; it is set only for
	// TypeHosted, and filled with its defaults when omitted there.
	Hosted *Hosted `yaml:"hosted"`
	// Group holds the members of a group repository; it is required for
	// TypeGroup and set only for it.
	Group *Group `yaml:"group"`
	// OCI holds the settings of an oci repository; it is set only for
	// FormatOCI.
	OCI *OCISettings `yaml:"oci"`
	// Policy lists the names of rules from Policy.Rules applied to this
	// repository, in evaluation order. Each name appears at most once. Empty
	// means no rules. A group has none of its own (its members apply
	// theirs); a hosted repository's rules see an upload's time as its
	// publish time.
	Policy []string `yaml:"policy"`
	// DryRun puts the repository in policy dry-run mode: every rule is
	// evaluated and its refusals audited and counted as would-refuse, but
	// nothing is refused. Unset (nil) inherits Policy.DryRun; an explicit
	// false enforces the repository even when Policy.DryRun is true. Use
	// Config.DryRunFor for the effective value.
	DryRun *bool `yaml:"dry_run"`
	// AnonymousRead opens (true) or closes (false) the repository to reads
	// without credentials. Unset (nil) inherits Auth.AnonymousRead. It never
	// grants anything but reads. A group is open only while all its members
	// are too (ADR 0070); use Config.AnonymousReadFor for the effective
	// value.
	AnonymousRead *bool `yaml:"anonymous_read,omitempty"`
	// Retention, when set, deletes old content of a proxy or hosted
	// repository by rule (ADR 0040). Nil: nothing is ever deleted by
	// retention.
	Retention *RepositoryRetention `yaml:"retention,omitempty"`
	// Replication, when set on a hosted repository in the file, makes it
	// a read-only mirror of a repository in another installation (ADR
	// 0045).
	Replication *Replication `yaml:"replication,omitempty"`
	// Quota, when set on a hosted repository, caps its stored bytes: a
	// publish over it is refused (ADR 0044). Nil: no limit.
	Quota *RepositoryQuota `yaml:"quota,omitempty"`
	// Cache, when set on a proxy, is its cache budget: retention evicts
	// the least recently used content of a proxy over it (ADR 0044). Nil:
	// no budget.
	Cache *RepositoryCache `yaml:"cache,omitempty"`
	// Trash, when set on a hosted repository, overrides the trash block
	// for it (ADR 0137). Nil: the installation's trash block applies.
	Trash *RepositoryTrash `yaml:"trash,omitempty"`
}

// Ecosystem returns the coordinates ecosystem (see internal/coord) for the
// repository's format, which is the format name itself.
func (r Repository) Ecosystem() string { return r.Format }

// OSVEcosystem returns the OSV ecosystem name for the repository's format, or
// "" for a format OSV does not cover.
func (r Repository) OSVEcosystem() string { return OSVEcosystem(r.Format) }

// OSVEcosystem maps a repository format to the ecosystem name OSV uses in its
// data and bucket paths, or "" for an unknown format.
func OSVEcosystem(format string) string {
	switch format {
	case FormatNPM:
		return "npm"
	case FormatPyPI:
		return "PyPI"
	case FormatGo:
		return "Go"
	case FormatCargo:
		return "crates.io"
	case FormatMaven:
		return "Maven"
	case FormatRubyGems:
		return "RubyGems"
	case FormatComposer:
		return "Packagist"
	case FormatNuGet:
		return "NuGet"
	case FormatPub:
		return "Pub"
	case FormatCRAN:
		return "CRAN"
	case FormatHex:
		return "Hex"
	default:
		return ""
	}
}

// Upstream configures how a proxy repository talks to its upstream registry.
// Durations that are omitted take the defaults below; an explicit zero is
// kept, so "max_stale: 0" disables serve-stale.
type Upstream struct {
	// URL is the absolute http or https base URL of the upstream registry,
	// with no query, fragment or user info. Required.
	URL string `yaml:"url"`
	// Timeout bounds one upstream request, including reading the body. It is
	// positive. Default 60s.
	Timeout Duration `yaml:"timeout"`
	// MetadataTTL is how long a cached metadata document is used without
	// revalidating it upstream. Zero revalidates on every request. Default 5m.
	MetadataTTL Duration `yaml:"metadata_ttl"`
	// MaxStale is how long past MetadataTTL a cached document may still be
	// served when upstream fails or times out. Zero never serves stale.
	// Default 24h.
	MaxStale Duration `yaml:"max_stale"`
	// NegativeTTL is how long an upstream 404 is cached. Zero disables
	// negative caching. Default 5m.
	NegativeTTL Duration `yaml:"negative_ttl"`
	// MaxMetadataBytes and MaxArtifactBytes are operator limits on one
	// upstream response. Zero, the default, means no limit (ADR 0008),
	// except that a cargo repository's MaxArtifactBytes defaults to
	// DefaultCargoMaxArtifactBytes, a maven repository's to
	// DefaultMavenMaxArtifactBytes and a generic one's to
	// DefaultGenericMaxArtifactBytes.
	MaxMetadataBytes int64 `yaml:"max_metadata_bytes"`
	MaxArtifactBytes int64 `yaml:"max_artifact_bytes"`
	// Breaker configures the per-upstream circuit breaker.
	Breaker Breaker `yaml:"breaker"`
	// ArtifactHosts are extra hosts, besides the upstream URL's own, that
	// artifact URLs in upstream metadata may point at: bare lowercase
	// hostnames, without scheme, port or path, fetched from over https on
	// port 443 only. An artifact URL on any other host is refused, so a
	// hostile or compromised upstream document cannot steer stowhouse into
	// requests to hosts the client could not reach itself (an internal
	// address, a cloud metadata endpoint). Omitted, it defaults to
	// [DefaultPyPIArtifactHost] for a pypi repository,
	// [DefaultCargoArtifactHost] for a cargo repository, to
	// [DefaultGoArtifactHost] for a go repository on the public mirror, to
	// the region's layer bucket for an oci repository with aws_ecr
	// credentials (ECRRegistry.LayerHost) and to none otherwise; an explicit
	// empty list allows only the upstream host.
	ArtifactHosts []string `yaml:"artifact_hosts"`
	// Credentials, when set, authenticate stowhouse to the upstream (ADR
	// 0022, ADR 0079, ADR 0088). Nil: anonymous.
	Credentials *UpstreamCredentials `yaml:"credentials,omitempty"`
	// TokenRealmHosts are hosts, besides the upstream URL's own origin, that
	// a bearer challenge may name as its token realm (ADR 0022): bare
	// lowercase hostnames, asked over https on port 443 only, and sent the
	// credentials. auth.docker.io for Docker Hub. Default none.
	TokenRealmHosts []string `yaml:"token_realm_hosts,omitempty"`
	// Include and Exclude are package name patterns (MatchPathPattern
	// syntax, as a token's paths) that limit what the repository proxies
	// (ADR 0064). A package is served only when no Exclude pattern matches
	// its name and, with a non-empty Include, some Include pattern does.
	// Any other request for it is refused, whether or not its content is
	// cached, before anything is asked upstream. Default none: everything.
	Include []string `yaml:"include,omitempty"`
	Exclude []string `yaml:"exclude,omitempty"`
	// Offline serves what is cached, whatever its age, and never contacts
	// the upstream (ADR 0076). A request for anything else is answered 503.
	// Default false.
	Offline bool `yaml:"offline,omitempty"`
	// ForwardTraceparent sends the traceparent header of the client's
	// request along to the upstream URL's own origin, and nowhere else (ADR
	// 0117): the upstream learns the trace ID. Only repositories in the
	// file may set it. Default false.
	ForwardTraceparent bool `yaml:"forward_traceparent,omitempty"`
	// ProxyURL is the HTTP proxy every connection of the repository goes
	// through (the upstream's, those of ArtifactHosts and of token realms),
	// instead of the one HTTPS_PROXY, HTTP_PROXY and NO_PROXY choose: an
	// absolute http or https URL without path or user info. Only
	// repositories in the file may set it and the fields below. Default
	// none: the environment decides.
	ProxyURL string `yaml:"proxy_url,omitempty"`
	// ProxyUsernameEnv and ProxyPasswordEnv name the environment variables
	// holding the credentials for ProxyURL. Both or neither.
	ProxyUsernameEnv string `yaml:"proxy_username_env,omitempty"`
	ProxyPasswordEnv string `yaml:"proxy_password_env,omitempty"`
	// CAFile is the absolute path of a PEM bundle of certificate
	// authorities trusted besides the system's, for every host the
	// repository contacts and for an https ProxyURL.
	CAFile string `yaml:"ca_file,omitempty"`
	// ClientCertFile and ClientKeyFile are the absolute paths of a PEM
	// client certificate (with its chain) and its key, presented to the
	// upstream URL's own origin and to nothing else. Both or neither.
	ClientCertFile string `yaml:"client_cert_file,omitempty"`
	ClientKeyFile  string `yaml:"client_key_file,omitempty"`
}

// IsZero reports whether u is the zero Upstream, which is what an omitted
// upstream block decodes to. A zero Upstream is left out when a
// repository is encoded, so a hosted or group repository encodes without
// one and decodes back to the same zero value.
func (u Upstream) IsZero() bool { return reflect.ValueOf(u).IsZero() }

// Hosted configures a hosted repository. Fields that are omitted take the
// defaults below; an explicit zero or empty value is refused.
type Hosted struct {
	// Deployment is DeployAllowRedeploy, DeployDisableRedeploy or
	// DeployReadOnly. Default DeployDisableRedeploy.
	Deployment string `yaml:"deployment"`
	// MaxUploadBytes bounds one uploaded file (for oci, one blob).
	// Positive. Default DefaultMaxUploadBytes, or DefaultOCIMaxUploadBytes
	// for an oci repository.
	MaxUploadBytes int64 `yaml:"max_upload_bytes"`

	// maxUploadOmitted records that a decoded block left MaxUploadBytes
	// out, so the format's default applies (applyRepositoryDefaults clears
	// it once it has).
	maxUploadOmitted bool
	// deploymentOmitted records that a decoded block left Deployment out,
	// so a replicated repository defaults to DeployReadOnly
	// (applyRepositoryDefaults clears it).
	deploymentOmitted bool
}

// DefaultHosted returns the hosted block an omitted or partial hosted:
// block starts from. Code that builds a hosted Repository for
// MergeRuntimeRepository starts from it, as the YAML and JSON decoders do.
func DefaultHosted() Hosted {
	return Hosted{Deployment: DeployDisableRedeploy, MaxUploadBytes: DefaultMaxUploadBytes}
}

// hostedFields has Hosted's fields without its UnmarshalYAML method.
type hostedFields Hosted

// UnmarshalYAML implements yaml.Unmarshaler. As for Upstream, defaults are
// filled before decoding, so an explicit zero stays distinct from an
// omitted field (and is refused by Validate).
func (h *Hosted) UnmarshalYAML(n *yaml.Node) error {
	if err := newFieldChecker().check(n, reflect.TypeFor[hostedFields]()); err != nil {
		return err
	}
	v := hostedFields(DefaultHosted())
	if err := n.Decode(&v); err != nil {
		return err
	}
	*h = Hosted(v)
	h.maxUploadOmitted = !hasKey(n, "max_upload_bytes")
	h.deploymentOmitted = !hasKey(n, "deployment")
	return nil
}

// Group configures a group repository: one URL serving several
// repositories of its format.
type Group struct {
	// Members are the names of the repositories the group serves, in the
	// order they are asked: at least one, each once, each a proxy or
	// hosted repository of the group's format (groups do not nest). A
	// group in the file names repositories in the file; a runtime group
	// may also name runtime repositories (see WithRuntimeRepositories).
	Members []string `yaml:"members"`
	// WritableMember, when set, is the hosted member that publishes and
	// deletes sent to the group are routed to. Empty: the group is read
	// only.
	WritableMember string `yaml:"writable_member,omitempty"`
	// Exclusive are package name patterns (MatchPathPattern syntax, as a
	// token's paths) that only hosted members serve: a name matching one
	// is never asked of a proxy member, for metadata or files, so it is
	// 404 unless a hosted member has it, as Nexus routing rules and
	// Artifactory include/exclude patterns do. An npm name matches with
	// its scope ("@acme/*"), a PyPI name normalized ("acme-*": '*' within
	// a segment matches any run of characters). An apt or rpm name is the
	// package name, a generic name the file's path ("tools/internal/**").
	Exclusive []string `yaml:"exclusive,omitempty"`
}

// DefaultPyPIArtifactHost is the artifact_hosts default for a pypi
// repository: PyPI serves the files its index lists from
// files.pythonhosted.org, not from pypi.org.
const DefaultPyPIArtifactHost = "files.pythonhosted.org"

// DockerHubRegistryHosts are the hosts of Docker Hub's registry API. An oci
// proxy whose upstream URL is on one of them gets the library/ prefix on
// one-component names and DefaultDockerHubArtifactHosts.
var DockerHubRegistryHosts = []string{"registry-1.docker.io", "index.docker.io", "registry.hub.docker.com"}

// DefaultDockerHubArtifactHosts is the artifact_hosts default for an oci
// proxy of Docker Hub: the hosts it redirects blob downloads to. It moved
// from the Cloudflare host to the CloudFront one, so both are listed.
var DefaultDockerHubArtifactHosts = []string{"production.cloudfront.docker.com", "production.cloudflare.docker.com"}

// DefaultRubyGemsURL is the upstream URL of a rubygems proxy repository that
// sets none: the public registry, which also serves its index from here.
const DefaultRubyGemsURL = "https://rubygems.org"

// DefaultCargoIndexURL is the upstream url default for a cargo
// repository: the crates.io sparse index.
const DefaultCargoIndexURL = "https://index.crates.io"

// DefaultCargoArtifactHost is the artifact_hosts default for a cargo
// repository: the crates.io index's config.json sends downloads to
// static.crates.io.
const DefaultCargoArtifactHost = "static.crates.io"

// DefaultCargoMaxArtifactBytes is the max_artifact_bytes a cargo
// repository gets when it sets none (or 0): crates.io caps a crate at
// 10 MiB unless it grants a crate more, and no published crate comes
// close to this.
const DefaultCargoMaxArtifactBytes = 50 << 20

// DefaultMavenCentralURL is the upstream url default for a maven
// repository: Maven Central, which serves every file of the repository
// layout from its own host.
const DefaultMavenCentralURL = "https://repo.maven.apache.org/maven2"

// DefaultNuGetURL is the upstream url default for a nuget repository: the
// v3 service index of nuget.org, whose registrations, catalog and packages
// are all on that host.
const DefaultNuGetURL = "https://api.nuget.org/v3/index.json"

// DefaultMavenMaxArtifactBytes is the max_artifact_bytes a maven
// repository gets when it sets none (or 0): 2 GiB. Maven Central has no
// size cap of its own, but its largest files (distributions, native
// bundles) are a few hundred MiB; an operator who proxies larger ones
// raises it.
const DefaultMavenMaxArtifactBytes = 2 << 30

// DefaultPackagistURL is the upstream url default for a composer
// repository: Packagist's metadata, which packagist.org sends clients to.
const DefaultPackagistURL = "https://repo.packagist.org"

// DefaultConanCenterURL is the upstream url default for a conan repository:
// ConanCenter, as the Conan 2 client has it.
const DefaultConanCenterURL = "https://center2.conan.io"

// DefaultConanMaxArtifactBytes is the max_artifact_bytes a conan repository
// gets when it sets none (or 0). A binary package may hold static libraries
// with their debug information.
const DefaultConanMaxArtifactBytes = 5 << 30

// DefaultPackagistArtifactHosts is the artifact_hosts default for a composer
// proxy of Packagist. It keeps no packages of its own: it names GitHub's
// archive of a commit, which api.github.com sends on to codeload.github.com.
// Its security advisories are on packagist.org.
var DefaultPackagistArtifactHosts = []string{"api.github.com", "codeload.github.com", "packagist.org"}

// DefaultComposerMaxArtifactBytes is the max_artifact_bytes a composer
// repository gets when it sets none (or 0). Packages are source code; the
// largest on Packagist, which carry assets, are some 200 MiB.
const DefaultComposerMaxArtifactBytes = 500 << 20

// isPackagistURL reports whether u is Packagist.
func isPackagistURL(u string) bool {
	p, err := url.Parse(u)
	return err == nil && (strings.EqualFold(p.Hostname(), "repo.packagist.org") || strings.EqualFold(p.Hostname(), "packagist.org"))
}

// Maven version policies (MavenSettings.VersionPolicy, ADR 0078).
const (
	// MavenRelease serves and stores versions that are not SNAPSHOTs.
	MavenRelease = "release"
	// MavenSnapshot serves and stores SNAPSHOT versions only.
	MavenSnapshot = "snapshot"
	// MavenMixed serves and stores both.
	MavenMixed = "mixed"
)

// MavenSettings configures a maven repository (ADR 0027).
type MavenSettings struct {
	// RequireChecksums refuses a file whose upstream publishes no checksum
	// (.sha512, .sha256 or .sha1) beside it, as an integrity failure.
	// Default true. Set it false only for an upstream that publishes no
	// checksums at all: its files are then served unverified, and a
	// checksum that is published is still checked. Set only for TypeProxy.
	RequireChecksums bool `yaml:"require_checksums"`
	// VersionPolicy is MavenRelease, MavenSnapshot or MavenMixed: which
	// versions the repository serves and takes (ADR 0078). Empty (omitted)
	// is MavenRelease for a proxy and MavenMixed for a hosted or group
	// repository, what each did before the key existed; it stays empty, so
	// that a stored repository that never set it reads as it did. Use
	// Repository.MavenVersionPolicy for the effective value.
	VersionPolicy string `yaml:"version_policy,omitempty"`

	// checksumsOmitted records that a decoded block left RequireChecksums
	// out: a hosted or group repository may not set it, and encodes
	// without it (applyRepositoryDefaults clears it for a proxy).
	checksumsOmitted bool
}

// DefaultMaven returns the maven block an omitted or partial maven: block
// starts from.
func DefaultMaven() MavenSettings { return MavenSettings{RequireChecksums: true} }

// mavenFields has MavenSettings' fields without its UnmarshalYAML method.
type mavenFields MavenSettings

// UnmarshalYAML implements yaml.Unmarshaler: defaults are filled before
// decoding, so an omitted require_checksums stays true.
func (m *MavenSettings) UnmarshalYAML(n *yaml.Node) error {
	if err := newFieldChecker().check(n, reflect.TypeFor[mavenFields]()); err != nil {
		return err
	}
	v := mavenFields(DefaultMaven())
	if err := n.Decode(&v); err != nil {
		return err
	}
	*m = MavenSettings(v)
	m.checksumsOmitted = !hasKey(n, "require_checksums")
	return nil
}

// MarshalYAML implements yaml.Marshaler: a block that was decoded without
// require_checksums and is not a proxy's encodes without it, so that it
// decodes again.
func (m MavenSettings) MarshalYAML() (any, error) {
	if m.checksumsOmitted {
		return struct {
			VersionPolicy string `yaml:"version_policy,omitempty"`
		}{m.VersionPolicy}, nil
	}
	return mavenFields(m), nil
}

// MavenVersionPolicy returns the effective version policy of a maven
// repository (MavenSettings.VersionPolicy).
func (r Repository) MavenVersionPolicy() string {
	switch {
	case r.Maven != nil && r.Maven.VersionPolicy != "":
		return r.Maven.VersionPolicy
	case r.Type == TypeProxy:
		return MavenRelease
	}
	return MavenMixed
}

// DefaultGoProxyURL is the upstream url default for a go repository: the
// public Go module mirror.
const DefaultGoProxyURL = "https://proxy.golang.org"

// DefaultGoArtifactHost is the artifact_hosts default for a go repository
// whose upstream is the public Go module mirror: the mirror answers a large
// module zip with a redirect to storage.googleapis.com. A private upstream
// gets no default.
const DefaultGoArtifactHost = "storage.googleapis.com"

func isGoMirrorURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && strings.EqualFold(u.Hostname(), "proxy.golang.org")
}

// The public Go checksum database, the GoSettings.SumDB default. The key is
// the one the go command has built in (cmd/go/internal/modfetch/key.go).
const (
	DefaultGoSumDBName = "sum.golang.org"
	DefaultGoSumDBURL  = "https://sum.golang.org"
	DefaultGoSumDBKey  = "sum.golang.org+033de0ae+Ac4zctda0e5eza+HJyk9SxEdh+s3Ux18htTTAD8OuAn8"
)

// GoSettings configures a go repository (ADR 0011).
type GoSettings struct {
	// SumDB is the checksum database every module zip and go.mod is
	// verified against before it is cached or served, and the only one
	// /sumdb/<name>/ passes through to clients. Omitted, it is the public
	// sum.golang.org.
	SumDB GoSumDB `yaml:"sumdb"`
	// PrivatePatterns are module path patterns in GONOSUMDB/GOPRIVATE
	// syntax (path.Match globs matching a path prefix, such as
	// "*.corp.example.com" or "github.com/acme/*"). Matching modules are
	// neither fetched nor looked up in the checksum database: every request
	// for one is answered 404, so their names never leave the cluster.
	// Clients fetch them directly (GOPRIVATE). Each pattern is non-empty,
	// has no comma or whitespace and is a valid path.Match pattern.
	PrivatePatterns []string `yaml:"private_patterns"`
}

// GoSumDB names a Go checksum database. With every field omitted it is
// sum.golang.org; a different database needs name, url and public_key.
type GoSumDB struct {
	// Name is the database's name, as in GOSUMDB and in the
	// /sumdb/<name>/ path clients use. It must equal the name in
	// PublicKey. Default DefaultGoSumDBName.
	Name string `yaml:"name"`
	// URL is the database's base URL (same syntax rules as Upstream.URL);
	// stowhouse requests <url>/lookup/..., <url>/tile/... and
	// <url>/latest. Default DefaultGoSumDBURL for sum.golang.org, required
	// otherwise.
	URL string `yaml:"url"`
	// PublicKey is the database's note verifier key
	// ("<name>+<hash>+<key>", as in GOSUMDB). Default DefaultGoSumDBKey for
	// sum.golang.org, required otherwise.
	PublicKey string `yaml:"public_key"`
}

// Breaker configures a circuit breaker: after FailureThreshold consecutive
// failures it opens for OpenFor, then lets one probe request through
// (half-open) and closes again if the probe succeeds.
type Breaker struct {
	// FailureThreshold is at least 1. Default 5.
	FailureThreshold int `yaml:"failure_threshold"`
	// OpenFor is positive. Default 30s.
	OpenFor Duration `yaml:"open_for"`
}

// Policy declares the rules repositories refer to by name.
type Policy struct {
	// Rules have unique names. A rule nothing refers to is allowed and
	// unused.
	Rules []Rule `yaml:"rules"`
	// DecisionCacheTTL is how long a per-version decision is cached before it
	// is evaluated again. Zero disables the cache. Default 1h.
	DecisionCacheTTL Duration `yaml:"decision_cache_ttl"`
	// GCInterval is the positive time between deletions of expired
	// decisions from the shared decision cache (policy.GCOptions.Interval).
	// Default 15m.
	GCInterval Duration `yaml:"gc_interval"`
	// DryRun is the default policy dry-run mode of every repository that
	// does not set its own dry_run (see Repository.DryRun). Default false.
	DryRun bool `yaml:"dry_run"`
	// Approvals let named packages past named rules (ADR 0052).
	Approvals []Approval `yaml:"approvals,omitempty"`
}

// AllRepositories is the Approval.Repository that covers every repository.
const AllRepositories = "*"

// Approval lets the packages it names past the rules it names until it
// expires (ADR 0052). It is the one way a version a rule refuses is served
// without dry-run, so the reason and the expiry are required.
type Approval struct {
	// ID names the approval in decision reasons and the audit log. Same
	// syntax as Repository.Name; unique.
	ID string `yaml:"id"`
	// Repository is a repository's name, static or runtime, or
	// AllRepositories.
	Repository string `yaml:"repository"`
	// Ecosystem limits the approval to one ecosystem (a coordinate's
	// ecosystem, such as "npm" or "pypi"); empty means any.
	Ecosystem string `yaml:"ecosystem,omitempty"`
	// Package is a package name pattern (MatchPathPattern syntax, as a
	// licence rule's exceptions).
	Package string `yaml:"package"`
	// Versions are the exact versions approved. Empty approves every
	// version of the matching packages, but then only past rules that
	// judge time or trust (min-age): never past osv-malicious.
	Versions []string `yaml:"versions,omitempty"`
	// Rules are the names of the rules bypassed, static or runtime. A
	// name no rule of the repository has matches nothing. Required, except
	// with Advisory, which names none.
	Rules []string `yaml:"rules,omitempty"`
	// Advisory makes the approval a waiver (ADR 0101): instead of letting
	// a version past rules, it accepts the findings of this one advisory,
	// by its identifier or an alias in any case, for every rule that judges
	// vulnerabilities. Without Versions it covers every version of the
	// matching packages.
	Advisory string `yaml:"advisory,omitempty"`
	// KnownExploited, on a waiver, also accepts the advisory while it is on
	// the list of known exploited vulnerabilities, for a rule with kev.
	KnownExploited bool `yaml:"known_exploited,omitempty"`
	// Reason says why. Required.
	Reason string `yaml:"reason"`
	// Expires is when the approval stops applying (RFC 3339). Required.
	// An approval already expired is valid and has no effect.
	Expires time.Time `yaml:"expires"`
}

// Rule is one named, configured policy rule.
type Rule struct {
	// Name follows the same syntax as Repository.Name.
	Name string `yaml:"name"`
	// Type is a registered rule type (RuleTypes): RuleOSVMalicious,
	// RuleMinAge or one added by RegisterRuleType. Required.
	Type string `yaml:"type"`
	// MinAge is the minimum time since a version was published before it is
	// allowed. Positive for RuleMinAge, zero for every other type.
	MinAge Duration `yaml:"min_age,omitempty"`
	// OnError is FailOpen or FailClosed. Default FailClosed.
	OnError string `yaml:"on_error"`
	// DryRun records the rule's verdict in the audit log and metrics but
	// always allows.
	DryRun bool `yaml:"dry_run"`
	// Stages, when set, are the only stages the rule applies at
	// (RuleStages, ADR 0113), each one its type is judged at. Not empty:
	// nil (omitted) means every stage of the type.
	Stages []string `yaml:"stages,omitempty"`
	// Packages, when set, are the only packages the rule applies to: name
	// patterns (MatchPathPattern syntax), matched as a deny entry of a
	// PackageList is, in the ecosystem's normalized form and with letter
	// case ignored. Not empty: nil (omitted) means every package.
	Packages []string `yaml:"packages,omitempty"`
	// Params is the type's parameter sub-block (RuleType.Block), a pointer
	// to the struct its RuleType.NewParams returns, or nil for a type
	// without one. Copies of the rule share it, so it must not be modified
	// once the rule is in use.
	Params any `yaml:"-"`
}

// OSV configures the background sync of OSV data: the malicious-package
// records and, with Vulnerabilities, the vulnerability records.
type OSV struct {
	// Enabled turns the sync on. Default true. It must be true when any
	// repository uses a RuleOSVMalicious or RuleOSVVulnerability rule.
	Enabled bool `yaml:"enabled"`
	// URL is the base URL of the OSV bulk data bucket; the sync fetches
	// <URL>/<ecosystem>/all.zip. Same syntax rules as Upstream.URL. Default
	// DefaultOSVURL.
	URL string `yaml:"url"`
	// Ecosystems are the OSV ecosystem names to sync, unique and free of '/'
	// and whitespace. Default: the OSV ecosystems of every configured
	// repository, in sorted order. Every repository that uses a
	// RuleOSVMalicious or RuleOSVVulnerability rule must have its ecosystem
	// listed.
	Ecosystems []string `yaml:"ecosystems"`
	// Vulnerabilities also keeps the vulnerability records of each export
	// (ADR 0072). Default false. It must be true when any repository uses
	// a RuleOSVVulnerability rule.
	Vulnerabilities bool `yaml:"vulnerabilities"`
	// SyncInterval is the positive time between syncs. Default 1h.
	SyncInterval Duration `yaml:"sync_interval"`
	// Timeout bounds one ecosystem download. Positive. Default 10m.
	Timeout Duration `yaml:"timeout"`
	// MaxDownloadBytes bounds one ecosystem's bulk export download, which
	// is spooled to a temporary file. Positive. Default 4 GiB.
	MaxDownloadBytes int64 `yaml:"max_download_bytes"`
	// ReadinessGrace bounds how long after start a node reports ready
	// (/readyz) while an ecosystem that a fail-closed osv-malicious or
	// osv-vulnerability rule depends on has never synced in the cluster.
	// Zero, the default, means the node is not ready until that first sync
	// succeeds, because until then the rule refuses every version. A
	// positive grace lets the node take traffic after that long anyway,
	// each such rule then answering with its on_error behaviour. It is not
	// negative.
	ReadinessGrace Duration `yaml:"readiness_grace"`
}

// DefaultOSVURL is the public OSV bulk data bucket.
const DefaultOSVURL = "https://osv-vulnerabilities.storage.googleapis.com"

// Audit configures the audit log. Every policy decision and artifact serve is
// recorded both as a JSON log line here and as a row in the metadata store.
type Audit struct {
	// Output is AuditStderr, AuditStdout or an absolute file path the log is
	// appended to. Default AuditStderr.
	Output string `yaml:"output"`
	// Retention is how long rows of the audit_log table are kept (ADR
	// 0077); at least MinAuditRetention. The log lines are not affected.
	// Default 0: nothing is ever deleted.
	Retention Duration `yaml:"retention"`
	// Forward lists receivers the table's rows are sent to; at most
	// MaxAuditSinks. Default none.
	Forward []AuditSink `yaml:"forward,omitempty"`
	// Chain makes the table's rows a signed hash chain (ADR 0146). Off by
	// default.
	Chain AuditChain `yaml:"chain"`
}

// AuditChain configures the audit log's hash chain (ADR 0146).
type AuditChain struct {
	// Enabled chains the rows of the audit_log table: every row gets a
	// hash over itself and the row before, and `stowhouse audit verify`
	// finds the first row that was changed, removed or put in. Default
	// false.
	Enabled bool `yaml:"enabled"`
	// SigningKeyEnvs names environment variables, each holding a PKCS#8
	// PEM Ed25519 private key (as replication.signing_key_envs). The first
	// signs the checkpoints; checkpoints signed by any of them verify. At
	// least one while Enabled; at most MaxReplicationKeys.
	SigningKeyEnvs []string `yaml:"signing_key_envs,omitempty"`
	// TrustedKeys are files, each holding one PKIX PEM Ed25519 public key
	// that checkpoints may also be signed by: a retired key's, or every
	// key for a host that verifies and never signs.
	TrustedKeys []string `yaml:"trusted_keys,omitempty"`
	// CheckpointInterval is the time between signed checkpoints; from
	// MinAuditCheckpointInterval to MaxAuditCheckpointInterval. Default
	// 10m.
	CheckpointInterval Duration `yaml:"checkpoint_interval"`
}

// Metrics configures the Prometheus text endpoint on the main listener.
type Metrics struct {
	// Enabled serves the endpoint. Default true.
	Enabled bool `yaml:"enabled"`
	// Path starts with '/', and is not under /repository/ or equal to
	// /healthz, /readyz or /version. Default "/metrics".
	Path string `yaml:"path"`
	// RequireToken makes the endpoint require a token whose repositories
	// are ["*"]. Default false: the endpoint is unauthenticated, and is
	// meant to be protected by the network (a NetworkPolicy, or a proxy
	// that does not route it). When true, auth must declare tokens or a
	// tokens_file.
	RequireToken bool `yaml:"require_token"`
}

// MCP configures the Model Context Protocol endpoint, /mcp on the main
// listener, which agents ask whether versions are allowed (ADR 0133).
type MCP struct {
	// Enabled serves the endpoint. Default false. Its tools for searching,
	// licences, vulnerabilities and client configuration ask the admin API,
	// which ui.enabled serves.
	Enabled bool `yaml:"enabled"`
}

// Token scopes. Read grants the repositories a token names; write grants
// publishing to the hosted repositories among them (new versions and
// files, redeploys their deployment policy allows, npm dist-tags and
// deprecation); delete grants unpublishing and deleting from them; admin
// grants the admin API (ADR 0015) and needs repositories ["*"], because
// the admin API manages every repository. viewer grants the admin API's
// reads only, the web UI's viewer role (ADR 0046), and needs repositories
// ["*"] for the same reason: those reads show every repository.
const (
	ScopeRead   = "read"
	ScopeWrite  = "write"
	ScopeDelete = "delete"
	ScopeAdmin  = "admin"
	ScopeViewer = "viewer"
	// ScopeReplicate grants reading a hosted repository's replication
	// feed and the blobs it references (ADR 0045), which bypasses the
	// repository's read-time policy; read does not imply it. A token
	// with it may have no path patterns.
	ScopeReplicate = "replicate"
	// ScopeSCIM grants the SCIM endpoint, /scim/v2 (ADR 0141), to the
	// token a scim.clients entry names, and nothing else: it is a token's
	// only scope, its repositories are ["*"] and it has no paths. No role
	// gives it, so it is never a personal token's.
	ScopeSCIM = "scim"
)

// WildcardRepositories is the Token.Repositories entry that grants every
// repository, including ones added later.
const WildcardRepositories = "*"

// Auth configures authentication. A request to a repository is allowed
// when it carries a valid token whose repositories include that one, or,
// when the repository is open to anonymous reads (AnonymousRead, or its own
// anonymous_read), when it carries no credentials at all.
// Credentials that are presented but invalid are refused (401) even with
// AnonymousRead, so a misconfigured client fails loudly instead of being
// served as anonymous.
type Auth struct {
	// AnonymousRead lets requests without credentials read every
	// repository that does not set its own anonymous_read
	// (Repository.AnonymousRead). Default false: stowhouse is closed unless the file says
	// otherwise, and then Tokens or TokensFile must be set so that some
	// client can authenticate.
	AnonymousRead bool `yaml:"anonymous_read"`
	// Tokens are static tokens declared inline. Names are unique across
	// Tokens and the tokens file, and so are digests.
	Tokens []Token `yaml:"tokens"`
	// TokensFile, when set, is the absolute path of a YAML file holding
	// more tokens as a document {tokens: [...]} with the same schema as
	// Tokens, so that tokens can come from a Kubernetes Secret rather than
	// the ConfigMap holding this file. It is read at startup (an unreadable
	// or invalid file fails startup) and re-read every
	// TokensFileCheckInterval; a changed content replaces the file's tokens
	// atomically. A reload that fails keeps the last good set and logs the
	// error. There is no SIGHUP reload: Kubernetes updates a mounted Secret
	// without signalling the process.
	TokensFile string `yaml:"tokens_file"`
	// TokensFileCheckInterval is how often TokensFile is re-read.
	// Positive. Default 30s.
	TokensFileCheckInterval Duration `yaml:"tokens_file_check_interval"`
	// Federation trusts OIDC tokens that CI platforms and Kubernetes
	// issue to workloads, presented wherever a token is accepted (ADR
	// 0023). See FederationRule.
	Federation []FederationRule `yaml:"federation,omitempty"`
	// ClientCertificates grants clients that present a TLS client
	// certificate what a token would hold (ADR 0142). It needs
	// server.tls.client_auth. See CertificateRule.
	ClientCertificates []CertificateRule `yaml:"client_certificates,omitempty"`
	// TokenExchange lets a workload trade its platform token for a short
	// stowhouse token (ADR 0023). Off unless its KeyFile is set.
	TokenExchange TokenExchange `yaml:"token_exchange,omitempty"`
	// AgentRuns lets the holder of a token make short tokens for single runs
	// of an agent (ADR 0134). Off by default.
	AgentRuns AgentRuns `yaml:"agent_runs,omitempty"`
	// DownloadLinks signs the download links of clients that send no
	// credentials for a file (ADR 0097). Off unless its KeyFile is set.
	DownloadLinks DownloadLinks `yaml:"download_links,omitempty"`
	// PersonalTokenOwnerIdleTimeout suspends a personal token (a robot
	// token a user owns, ADR 0062) while its owner has not signed in to
	// the web UI, locally or through OIDC, for this long: the token is
	// refused as an expired one is, until the owner signs in again. An
	// owner who never signed in counts from the user's creation. Robot
	// tokens without an owner, Tokens, TokensFile and Federation are
	// unaffected. 0, the default, is off; otherwise at least
	// MinPersonalTokenOwnerIdleTimeout and UI.SessionTTL, and UI.Enabled
	// is required, as nobody can sign in without it. 30d is recommended.
	PersonalTokenOwnerIdleTimeout Duration `yaml:"personal_token_owner_idle_timeout,omitempty"`
	// MaxTokenLifetime is the longest a robot token may be given to live,
	// from when it is created or rotated (ADR 0083): a longer expiry, or
	// none, is refused when one is asked for, and it is what a token gets
	// that asks for nothing and has no shorter default. It holds for every
	// robot token, whoever creates it. Those that exist when it is set keep
	// working until their own expiry. Tokens, TokensFile and Federation are
	// unaffected: whoever writes this file writes those. 0, the default, is
	// no limit; otherwise at least MinTokenLifetime. Set it once every
	// replica runs a release that knows the key.
	MaxTokenLifetime Duration `yaml:"max_token_lifetime,omitempty"`
	// DefaultTokenLifetime is how long a robot token lives when it is
	// created without saying. 0, the default, is MaxTokenLifetime, and with
	// that off for ever; otherwise at least MinTokenLifetime and at most
	// MaxTokenLifetime.
	DefaultTokenLifetime Duration `yaml:"default_token_lifetime,omitempty"`
	// RepositoryRoles turns on roles for users on single repositories.
	RepositoryRoles RepositoryRoles `yaml:"repository_roles,omitempty"`
}

// TokenLifetime returns how long a robot token lives that nobody chose a
// lifetime for: DefaultTokenLifetime, else suggested, and at most
// MaxTokenLifetime. A suggested of 0 is for ever, and so is a result of 0.
func (a Auth) TokenLifetime(suggested time.Duration) time.Duration {
	d, limit := suggested, a.MaxTokenLifetime.Std()
	if a.DefaultTokenLifetime > 0 {
		d = a.DefaultTokenLifetime.Std()
	}
	if limit > 0 && (d == 0 || d > limit) {
		return limit
	}
	return d
}

// RepositoryRoles configures per-repository roles (ADR 0063): bindings,
// kept in the metadata store, that give a user or a claim value a role on
// one repository.
type RepositoryRoles struct {
	// Enabled makes bindings count. Default false: they are then ignored,
	// and a person whose only access is a binding is refused at sign-in,
	// without being disabled. Set it once every replica runs a release
	// that knows the key; an older one refuses the file. UI.Enabled is
	// required, as only people who sign in there have roles.
	Enabled bool `yaml:"enabled"`
}

// MinPersonalTokenOwnerIdleTimeout is the least
// Auth.PersonalTokenOwnerIdleTimeout that is not 0: people sign in about
// once a working day at most, and "30m" is likely meant as 30 days.
const MinPersonalTokenOwnerIdleTimeout = 24 * time.Hour

// MinTokenLifetime is the least Auth.MaxTokenLifetime and
// Auth.DefaultTokenLifetime that is not 0. An exchanged token never lives
// longer than this (MaxExchangeTokenLifetime), so the maximum holds for those
// too.
const MinTokenLifetime = time.Hour

// Bounds of TokenExchange.TokenLifetime.
const (
	MinExchangeTokenLifetime = time.Minute
	MaxExchangeTokenLifetime = time.Hour
)

// MinExchangeKeyLength is the least number of bytes a TokenExchange key
// file must hold.
const MinExchangeKeyLength = 32

// TokenExchange configures the workload token exchange endpoint
// (POST /auth/workload-token, ADR 0023): a workload presents the OIDC token
// its platform issued it, verified exactly as when it is used as a
// credential, and receives a stowhouse token with the grants of the
// federation rule it matched, for clients whose platform token expires
// before a long job ends.
type TokenExchange struct {
	// KeyFile, when set, turns the endpoint on. It is the absolute path of
	// a file holding the secret the exchanged tokens are signed with
	// (HMAC-SHA256): at least MinExchangeKeyLength bytes after surrounding
	// whitespace is trimmed, for example the output of `openssl rand
	// -base64 48`, mounted from a Kubernetes Secret. Every replica must be
	// given the same key. It is read at startup (an unreadable or short
	// file fails startup); replacing it and restarting ends every
	// exchanged token signed with the old key.
	KeyFile string `yaml:"key_file,omitempty"`
	// TokenLifetime is how long an exchanged token works, whatever the
	// platform token's own expiry: MinExchangeTokenLifetime to
	// MaxExchangeTokenLifetime. Default 15m.
	TokenLifetime Duration `yaml:"token_lifetime,omitempty"`
}

// Bounds and defaults of AgentRuns.
const (
	MinAgentRunLifetime     = time.Minute
	MaxAgentRunLifetime     = 7 * 24 * time.Hour
	MaxAgentRunsActive      = 1000
	DefaultAgentRunLifetime = time.Hour
	defaultAgentRunMax      = 24 * time.Hour
	defaultAgentRunsActive  = 100
)

// AgentRuns configures the tokens of agent runs (POST /api/v1/agent-runs, ADR
// 0134): from a token of its own a caller makes one for a single run of an
// agent. That token may do no more, ends soon and can be revoked by itself.
// The audit log and the access log label its requests with the name of the
// agent and the ID of the run.
type AgentRuns struct {
	// Enabled turns them on. While it is false none is made and those that
	// exist are refused. Default false. Set it once every replica runs a
	// release that knows the key: the others refuse the tokens.
	Enabled bool `yaml:"enabled,omitempty"`
	// DefaultLifetime is how long a run's token works when the caller does
	// not say, and MaxLifetime the longest they may ask for: from
	// MinAgentRunLifetime to MaxAgentRunLifetime. Neither goes past
	// Auth.MaxTokenLifetime or the end of the caller's own token. Defaults 1h
	// and 24h.
	DefaultLifetime Duration `yaml:"default_lifetime,omitempty"`
	MaxLifetime     Duration `yaml:"max_lifetime,omitempty"`
	// MaxActive is how many runs one token or workload may have at a time
	// that are neither revoked nor expired: 1 to MaxAgentRunsActive. Default
	// 100.
	MaxActive int `yaml:"max_active,omitempty"`
}

// DownloadLinks configures signed download links. Terraform and OpenTofu
// fetch a provider or module from the URL the registry gave them without
// the credentials they sent the registry, so in a repository that needs
// credentials that URL has to carry the permission itself. Links are given
// only to who may read the file, and each is good for one file, for a few
// minutes.
type DownloadLinks struct {
	// KeyFile, when set, turns the links on. It is the absolute path of a
	// file holding the secret they are signed with (HMAC-SHA256), as
	// TokenExchange.KeyFile: at least MinExchangeKeyLength bytes, the same
	// for every replica, read at startup. Use another key than
	// TokenExchange's.
	KeyFile string `yaml:"key_file,omitempty"`
}

// Token is one static access token. The token itself never appears in
// configuration: SHA256 is the hex SHA-256 digest of it, as printed by
// `stowhouse token hash` or `stowhouse token new`.
type Token struct {
	// Name identifies the token in the audit log (the principal) and in
	// operational logs; it is not secret. Same syntax as Repository.Name.
	Name string `yaml:"name"`
	// SHA256 is the lowercase hex SHA-256 of the token: 64 characters.
	SHA256 string `yaml:"sha256"`
	// Repositories are the names of the repositories the token may read,
	// or the single entry WildcardRepositories for all of them, including
	// runtime repositories. Required; each name appears once and must be a
	// repository in the file, except that with RuntimeRepositories.Enabled
	// it may be any valid repository name: a name that does not exist yet
	// grants nothing until a runtime repository of that name is created.
	Repositories []string `yaml:"repositories"`
	// Scopes are what the token may do: ScopeRead, ScopeWrite,
	// ScopeDelete, ScopeAdmin, ScopeViewer, ScopeReplicate and ScopeSCIM,
	// each at most once. ScopeAdmin and ScopeViewer need Repositories
	// ["*"]; ScopeReplicate needs no Paths; ScopeSCIM stands alone, with
	// Repositories ["*"] and no Paths. Default [read].
	Scopes []string `yaml:"scopes"`
	// Paths, when not empty, limit the token to the packages and files
	// whose repository-relative name matches one of these patterns (see
	// MatchPathPattern): an npm package name with its scope, a PyPI
	// normalized project name, a generic file path. Each is a valid
	// pattern and appears once. Empty: every name.
	Paths []string `yaml:"paths,omitempty"`
	// AllowedCIDRs, when set, are the address ranges the token is accepted
	// from ("10.0.0.0/8", "2001:db8::/32"), each without host bits; from any
	// other address it is refused as an unknown token is. The client's
	// address is what the audit log records, so behind a proxy it needs
	// Server.TrustedProxies. At most MaxAllowedCIDRs, and not an empty list.
	// Omitted: every address (ADR 0130).
	AllowedCIDRs []string `yaml:"allowed_cidrs,omitempty"`
}

// AllRepositories reports whether the token grants every repository.
func (t Token) AllRepositories() bool {
	return len(t.Repositories) == 1 && t.Repositories[0] == WildcardRepositories
}

// UI configures the admin API under /api/v1 and the server-rendered web UI
// under /ui/ (ADR 0015), which people sign in to through OIDC (ADR 0016).
// When Enabled is false neither is mounted.
type UI struct {
	// Enabled mounts the admin API and the web UI and makes / redirect to
	// /ui/. Default false. When true, OIDC, OIDCProviders, SAMLProviders, LDAP, ProxySignIn or LocalUsers.Enabled and
	// Server.BaseURL must be set (https unless loopback).
	Enabled bool `yaml:"enabled"`
	// SessionTTL is the absolute lifetime of a signed-in session, however
	// active it is. Positive. Default 12h.
	SessionTTL Duration `yaml:"session_ttl"`
	// SessionIdleTimeout ends a session that has made no request for this
	// long. Positive and at most SessionTTL. Default 1h.
	SessionIdleTimeout Duration `yaml:"session_idle_timeout"`
	// Title names this installation in the UI's header and page titles, in
	// place of "stowhouse" (ADR 0096): plain text on one line, at most 40
	// characters. Empty, the default, keeps "stowhouse". Anyone who reaches
	// the sign-in page can read it.
	Title string `yaml:"title"`
	// Banner is a notice above every page of the UI, the sign-in pages
	// included (ADR 0096). None when the block is left out.
	Banner *Banner `yaml:"banner"`
	// OIDC configures single sign-on; when the block is
	// present it is validated and defaulted even if Enabled is false.
	OIDC *OIDC `yaml:"oidc"`
	// OIDCProviders are more identity providers people may choose from at
	// sign-in, beside OIDC or in place of it (ADR 0114). At most
	// MaxOIDCProviders. Validated and defaulted even if Enabled is false.
	// Default none.
	OIDCProviders []OIDCProvider `yaml:"oidc_providers"`
	// SAMLProviders are SAML 2.0 identity providers people may sign in with
	// (ADR 0138), beside the OpenID Connect ones or in place of them. At
	// most MaxSAMLProviders. Validated and defaulted even if Enabled is
	// false. Default none.
	SAMLProviders []SAMLProvider `yaml:"saml_providers,omitempty"`
	// LocalUsers configures sign-in with a username and a password
	// (ADR 0062). Off by default.
	LocalUsers LocalUsers `yaml:"local_users"`
	// LDAP configures sign-in with a username and a password checked by an
	// LDAP directory (ADR 0087). Off when the block is left out; when it is
	// present it is validated and defaulted even if Enabled is false.
	LDAP *LDAP `yaml:"ldap"`
	// ProxySignIn configures sign-in by headers that an authenticating
	// reverse proxy sets (ADR 0136). Off when the block is left out; when it
	// is present it is validated and defaulted even if Enabled is false.
	ProxySignIn *ProxySignIn `yaml:"proxy_sign_in,omitempty"`
	// CertificateSignIn signs people in with the TLS client certificate
	// their browser presents (ADR 0142). It needs server.tls.client_auth.
	// Default nil.
	CertificateSignIn *CertificateSignIn `yaml:"certificate_sign_in,omitempty"`
}

// BannerLevel is how urgent a Banner is.
type BannerLevel string

// The levels of a Banner.
const (
	BannerInfo    BannerLevel = "info"
	BannerWarning BannerLevel = "warning"
)

// Banner is a notice the web UI shows above every page (ADR 0096). It is
// public: the sign-in pages show it to anyone.
type Banner struct {
	// Text is plain text on one line, at most 300 characters. Required.
	Text string `yaml:"text"`
	// Level is BannerInfo or BannerWarning. Default BannerInfo.
	Level BannerLevel `yaml:"level"`
	// URL, when set, is an absolute https URL the notice links to as "More
	// information". It holds no user info.
	URL string `yaml:"url"`
}

// LDAP configures sign-in to the web UI against an LDAP directory such as
// OpenLDAP or Active Directory (ADR 0087). A service account finds a person's
// entry, the person's password is checked by binding as it, and their role
// comes from their groups, at sign-in only. The defaults suit OpenLDAP with
// inetOrgPerson entries; docs/ui.md has the block for Active Directory.
type LDAP struct {
	// Name is part of what identifies a user, "ldap:<name>" with the value
	// of IDAttribute: changing it makes everybody a new user. A lower-case
	// name as a repository's. Default "directory".
	Name string `yaml:"name"`
	// URLs are servers with the same content, tried in order: ldaps://host
	// (port 636), or ldap://host (port 389), where StartTLS is required.
	// Required, at most 10.
	URLs []string `yaml:"urls"`
	// CAFile is the absolute path of a PEM bundle of the only certificate
	// authorities trusted for these servers. Default: the system's.
	CAFile string `yaml:"ca_file"`
	// InsecurePlaintext uses ldap:// without StartTLS: every password
	// crosses the network in the clear. Default false.
	InsecurePlaintext bool `yaml:"insecure_plaintext"`
	// Timeout bounds each step with a server: connecting, a bind, a search.
	// 100ms to 10s. Default 5s.
	Timeout Duration `yaml:"timeout"`
	// BindDN is the service account that searches. Required. Its password
	// is in the environment variable BindPasswordEnv names (default
	// "STOWHOUSE_LDAP_BIND_PASSWORD") or, when it is set, in the file
	// BindPasswordFile, an absolute path, read at each sign-in.
	BindDN           string `yaml:"bind_dn"`
	BindPasswordEnv  string `yaml:"bind_password_env"`
	BindPasswordFile string `yaml:"bind_password_file"`
	// UserBaseDN and UserFilter find a person's entry. The filter must use
	// {username}, what the person typed. One entry has to match: with more
	// the sign-in is refused. Default
	// "(&(objectClass=inetOrgPerson)(uid={username}))".
	UserBaseDN string `yaml:"user_base_dn"`
	UserFilter string `yaml:"user_filter"`
	// IDAttribute has one value that stays with an entry and is never given
	// to another: entryUUID (the default), or objectGUID in Active
	// Directory. UsernameAttribute (default "uid"), NameAttribute (default
	// "cn") and EmailAttribute (default "mail") are for display, and the
	// first also for {username} in GroupFilter.
	IDAttribute       string `yaml:"id_attribute"`
	UsernameAttribute string `yaml:"username_attribute"`
	NameAttribute     string `yaml:"name_attribute"`
	EmailAttribute    string `yaml:"email_attribute"`
	// GroupAttribute lists the DNs of a person's groups in their entry.
	// Default "memberOf". With GroupBaseDN set, groups are searched for
	// under it with GroupFilter instead, which must use {dn}, the person's
	// entry, or {username}. Default "(member={dn})".
	GroupAttribute string `yaml:"group_attribute"`
	GroupBaseDN    string `yaml:"group_base_dn"`
	GroupFilter    string `yaml:"group_filter"`
	// AdminGroups and ViewerGroups are the DNs of groups that make a person
	// an admin or a viewer, as OIDC's are. Letter case and spaces around
	// the separators do not matter. At least one is set.
	AdminGroups  []string `yaml:"admin_groups"`
	ViewerGroups []string `yaml:"viewer_groups"`
	// MaxFailures is how many wrong passwords for one person each replica
	// passes on to the directory, so that strangers cannot make it lock the
	// account. Further sign-ins of that person are refused unasked until
	// FailureWindow has passed since the last one passed on. 1 to 100,
	// default 3, and 1m to 24h, default 15m.
	MaxFailures   int      `yaml:"max_failures"`
	FailureWindow Duration `yaml:"failure_window"`
}

// Issuer is the issuer of the directory's users and of role bindings on its
// groups.
func (l *LDAP) Issuer() string { return DirectoryIssuerPrefix + l.Name }

// DirectoryIssuerPrefix starts the issuer of an LDAP directory's users. An
// identity provider's is an http or https URL, so neither can be taken for
// the other.
const DirectoryIssuerPrefix = "ldap:"

// LocalUsers configures local users: people who sign in to the web UI with
// a username and a password stored as an argon2id hash, for a break-glass
// admin and for when the identity provider is down (ADR 0062).
type LocalUsers struct {
	// Enabled mounts the local sign-in and password change pages and runs
	// the bootstrap at startup. Default false. Needs ui.enabled.
	Enabled bool `yaml:"enabled"`
	// MaxConcurrentHashes bounds the password hashes computed at once per
	// replica; each costs about 19 MiB. 1 to 64. Default 2.
	MaxConcurrentHashes int `yaml:"max_concurrent_hashes"`
	// BootstrapAdminEnv names the environment variable that may hold
	// "username:<argon2id hash>" for the first local admin. Read at
	// startup; unset means no bootstrap. Default
	// "STOWHOUSE_BOOTSTRAP_ADMIN".
	BootstrapAdminEnv string `yaml:"bootstrap_admin_env"`
	// PasswordMaxAge is how old a password may get: a local user whose
	// password is older has to choose a new one before anything else, at
	// the sign-in or in an open session. Nobody is refused or disabled, and
	// tokens keep working. Passwords from before the release that brought
	// this key count from the upgrade to it. 0, the default, is off, and
	// right unless a rule demands otherwise: NIST SP 800-63B says not to
	// ask for periodic changes (ADR 0122). Otherwise at least
	// MinPasswordMaxAge. Set it once every replica runs a release that
	// knows the key; an older one refuses the file.
	PasswordMaxAge Duration `yaml:"password_max_age,omitempty"`
	// MFA configures their second factor.
	MFA LocalMFA `yaml:"mfa"`
}

// MinPasswordMaxAge is the least LocalUsers.PasswordMaxAge that is not 0:
// "90m" is likely meant as 90 days.
const MinPasswordMaxAge = 24 * time.Hour

// PasswordExpiresAt is when a password set at a time has to be changed, or
// zero for never.
func (l LocalUsers) PasswordExpiresAt(set time.Time) time.Time {
	if l.PasswordMaxAge == 0 || set.IsZero() {
		return time.Time{}
	}
	return set.Add(l.PasswordMaxAge.Std())
}

// Values of ui.local_users.mfa.required_for.
const (
	MFARequiredNone   = "none"
	MFARequiredAdmins = "admins"
	MFARequiredAll    = "all"
)

// MaxMFAKeys bounds ui.local_users.mfa.key_envs: the key in use and the one
// it replaces or that replaces it.
const MaxMFAKeys = 2

// LocalMFA configures the second factor of local users (ADR 0120): a
// one-time code of an authenticator app after the password. SSO users have
// that of their identity provider.
type LocalMFA struct {
	// KeyEnvs name the environment variables that hold the keys the
	// authenticator secrets are encrypted with in the database, each the
	// base64 of 32 random bytes. The first encrypts, and all decrypt, so a
	// second one is for replacing a key. Without one nobody can enrol, and
	// who has enrolled can sign in with a recovery code only.
	KeyEnvs []string `yaml:"key_envs"`
	// RequiredFor is who must have a second factor: "none" (the default),
	// "admins" (local users with the admin role) or "all" local users. Who
	// has none yet can sign in only to enrol. Needs key_envs.
	RequiredFor string `yaml:"required_for"`
	// SecurityKeys lets a user who has an authenticator app add security
	// keys and passkeys (WebAuthn), and sign in with one in place of the
	// app's code (ADR 0142).
	SecurityKeys SecurityKeys `yaml:"security_keys"`
}

// User verification settings of SecurityKeys.
const (
	UserVerificationPreferred   = "preferred"
	UserVerificationRequired    = "required"
	UserVerificationDiscouraged = "discouraged"
)

// SecurityKeys configures WebAuthn as a second factor of local users
// (ADR 0142). The keys answer only for the host name of server.base_url, so
// changing that name makes all of them useless.
type SecurityKeys struct {
	// Enabled offers them. Needs key_envs, as the authenticator app does,
	// and a host name, not an IP address, in server.base_url.
	Enabled bool `yaml:"enabled"`
	// UserVerification is whether the key itself must check who uses it
	// (PIN, fingerprint): "preferred" (the default) asks for it where the
	// key can, "required" refuses a key that did not, "discouraged" does
	// not ask. The password was checked before in every case.
	UserVerification string `yaml:"user_verification"`
}

// Requires reports whether a local user with the global role must have a
// second factor.
func (m LocalMFA) Requires(role string) bool {
	return m.RequiredFor == MFARequiredAll || m.RequiredFor == MFARequiredAdmins && role == "admin"
}

// OIDC configures sign-in to the web UI with the OpenID Connect
// authorization code flow (ADR 0016). stowhouse is a confidential client:
// the client secret is read from the environment variable ClientSecretEnv,
// never from the file. A person's role comes from the values of the
// GroupsClaim claim in their ID token, and is re-derived only at sign-in.
type OIDC struct {
	// DisplayName is what the sign-in page calls the provider where there
	// are several. Default: an OIDCProvider's name, or the issuer's host.
	DisplayName string `yaml:"display_name"`
	// Issuer is the issuer URL, which must equal the ID token's iss claim
	// exactly (including any trailing slash). Discovery is read from
	// <issuer>/.well-known/openid-configuration. Required; https, except
	// http for a loopback host (tests).
	Issuer string `yaml:"issuer"`
	// ClientID is the client ID registered with the issuer. Required.
	ClientID string `yaml:"client_id"`
	// ClientSecretEnv names the environment variable holding the client
	// secret. Default "STOWHOUSE_OIDC_CLIENT_SECRET" in ui.oidc; required
	// in ui.oidc_providers, where no two providers may share one.
	ClientSecretEnv string `yaml:"client_secret_env"`
	// Scopes are requested at sign-in. Each appears once, and "openid" is
	// required. Default [openid, profile, email].
	Scopes []string `yaml:"scopes"`
	// GroupsClaim is the ID token claim whose values (a string or an array
	// of strings) are matched against AdminGroups and ViewerGroups. Default
	// "groups"; Microsoft Entra ID deployments that map app roles set
	// "roles".
	GroupsClaim string `yaml:"groups_claim"`
	// AdminGroups are claim values that make a person an admin, who may
	// change runtime repositories. ViewerGroups are claim values that make
	// a person a viewer, who may only read. Admin wins when both match; a
	// person matching neither is refused sign-in. At least one list is
	// non-empty; each value is non-empty, has no leading or trailing
	// whitespace or control characters, and appears once in its list.
	AdminGroups  []string `yaml:"admin_groups"`
	ViewerGroups []string `yaml:"viewer_groups"`
}

// RuntimeRepositories configures repositories created through the admin
// API and stored in the metadata store (ADR 0014). The file stays the source
// of every other setting, and of the repositories it declares.
type RuntimeRepositories struct {
	// Enabled loads runtime repositories on every replica and lets admins
	// create them. Default false. It also relaxes token validation: a
	// token's repositories may name a runtime repository that does not
	// exist yet.
	Enabled bool `yaml:"enabled"`
	// PollInterval is how often each replica checks the store for changes
	// made by another replica. Positive. Default 5s.
	PollInterval Duration `yaml:"poll_interval"`
	// AllowPrivateUpstreams lets a runtime repository's upstream (and go
	// checksum database) resolve to loopback, private, link-local,
	// unique-local, unspecified, multicast or shared (100.64.0.0/10)
	// addresses. Default false, so that an admin account cannot steer the
	// server at internal services or a cloud metadata endpoint.
	// Repositories in the file are not restricted: the operator owns it.
	AllowPrivateUpstreams bool `yaml:"allow_private_upstreams"`
	// CredentialEnv lists the environment variables a runtime repository's
	// upstream.credentials may name (ADR 0022). Default none: a runtime
	// repository then cannot authenticate to its upstream. A name not on
	// the list is refused without the variable being read, so an admin
	// account cannot have the server send any other variable of its
	// environment to an upstream. Every admin may point any listed
	// variable at an upstream of their choosing, so list only credentials
	// meant for that. A variable the file reads another secret from
	// (the Postgres connection string, a blob store key, the OIDC client secret, a
	// signing key, a replication token) may not be listed.
	CredentialEnv []string `yaml:"credential_env"`
}

// AllowsCredentialEnv reports whether a runtime repository's upstream
// credentials may name the environment variable name: whether it is in
// CredentialEnv, compared exactly.
func (r RuntimeRepositories) AllowsCredentialEnv(name string) bool {
	return name != "" && slices.Contains(r.CredentialEnv, name)
}

// CredentialsDir configures the directory of upstream credentials (ADR
// 0088): files that hold one credential each, with the hosts it may be sent
// to, re-read while the server runs.
type CredentialsDir struct {
	// Dir is the absolute path of the directory, a mounted Kubernetes
	// Secret for one. The credential NAME is its file NAME.yaml. It must
	// exist when the server starts; it may be empty. Default none.
	Dir string `yaml:"dir"`
	// CheckInterval is how often the directory is read again. Positive.
	// Default 30s.
	CheckInterval Duration `yaml:"check_interval"`
}

const (
	defaultUpstreamTimeout    = 60 * time.Second
	defaultMetadataTTL        = 5 * time.Minute
	defaultMaxStale           = 24 * time.Hour
	defaultNegativeTTL        = 5 * time.Minute
	defaultFailureThreshold   = 5
	defaultBreakerOpenFor     = 30 * time.Second
	defaultDecisionCacheTTL   = time.Hour
	defaultOSVSyncInterval    = time.Hour
	defaultOSVTimeout         = 10 * time.Minute
	defaultOSVMaxDownload     = 4 << 30
	defaultPolicyGCInterval   = 15 * time.Minute
	defaultShutdownDrainDelay = 5 * time.Second
	defaultPostgresDSNEnv     = "STOWHOUSE_POSTGRES_DSN"
	defaultPostgresMaxConns   = 16
	defaultConnMaxLifetime    = time.Hour
	defaultPostgresSchema     = "public"
	defaultTokensFileInterval = 30 * time.Second
	defaultCredentialsCheck   = 30 * time.Second
	// DefaultExchangeTokenLifetime is the default of
	// auth.token_exchange.token_lifetime.
	DefaultExchangeTokenLifetime = 15 * time.Minute
	defaultSessionTTL            = 12 * time.Hour
	defaultSessionIdleTimeout    = time.Hour
	defaultOIDCSecretEnv         = "STOWHOUSE_OIDC_CLIENT_SECRET" //nolint:gosec // An environment variable name, not a credential.
	defaultOIDCGroupsClaim       = "groups"
	defaultMaxConcurrentHashes   = 2
	defaultBootstrapAdminEnv     = "STOWHOUSE_BOOTSTRAP_ADMIN" //nolint:gosec // An environment variable name, not a credential.
	defaultRuntimePoll           = 5 * time.Second
)

// DefaultOIDCScopes is the oidc.scopes default.
var DefaultOIDCScopes = []string{"openid", "profile", "email"}

// Default returns the configuration every file is decoded on top of. It is
// not valid by itself: storage and repositories have no defaults, because a
// node's data location and what it serves must be stated explicitly.
func Default() *Config {
	return &Config{
		Server: Server{Listen: ":8080", ShutdownDrainDelay: Duration(defaultShutdownDrainDelay), AccessLog: true,
			GroupMergeMemory: DefaultGroupMergeMemory, MetadataCacheMemory: DefaultMetadataCacheMemory,
			DecompressMemory: DefaultDecompressMemory},
		Storage: Storage{
			Metadata: Metadata{Type: MetadataPostgres},
		},
		Policy: Policy{
			DecisionCacheTTL: Duration(defaultDecisionCacheTTL),
			GCInterval:       Duration(defaultPolicyGCInterval),
		},
		OSV: OSV{
			Enabled:          true,
			URL:              DefaultOSVURL,
			SyncInterval:     Duration(defaultOSVSyncInterval),
			Timeout:          Duration(defaultOSVTimeout),
			MaxDownloadBytes: defaultOSVMaxDownload,
		},
		ExploitFeeds: defaultExploitFeeds(),
		Audit:        Audit{Output: AuditStderr, Chain: AuditChain{CheckpointInterval: Duration(defaultAuditCheckpointInterval)}},
		Metrics:      Metrics{Enabled: true, Path: "/metrics"},
		Auth: Auth{TokensFileCheckInterval: Duration(defaultTokensFileInterval),
			TokenExchange: TokenExchange{TokenLifetime: Duration(DefaultExchangeTokenLifetime)},
			AgentRuns:     AgentRuns{DefaultLifetime: Duration(DefaultAgentRunLifetime), MaxLifetime: Duration(defaultAgentRunMax), MaxActive: defaultAgentRunsActive}},
		UI: UI{
			SessionTTL:         Duration(defaultSessionTTL),
			SessionIdleTimeout: Duration(defaultSessionIdleTimeout),
			LocalUsers:         LocalUsers{MaxConcurrentHashes: defaultMaxConcurrentHashes, BootstrapAdminEnv: defaultBootstrapAdminEnv, MFA: LocalMFA{RequiredFor: MFARequiredNone, SecurityKeys: SecurityKeys{UserVerification: UserVerificationPreferred}}},
		},
		RuntimeRepositories: RuntimeRepositories{PollInterval: Duration(defaultRuntimePoll)},
		UpstreamCredentials: CredentialsDir{CheckInterval: Duration(defaultCredentialsCheck)},
		SupplyChain:         defaultSupplyChain(),
		GC:                  defaultGC(),
		Retention:           defaultRetention(),
		Trash:               defaultTrash(),
		OCI:                 OCIRegistry{TokenAuth: OCITokenAuth{TokenLifetime: Duration(DefaultOCITokenLifetime), Challenge: OCIChallengeBasic}},
		Query:               defaultQuery(),
		Access:              defaultAccess(),
		Usage:               defaultUsage(),
		Scan:                defaultScan(),
		Inspect:             defaultInspect(),
		Webhooks:            defaultWebhooks(),
		Notifications:       defaultNotifications(),
		Log:                 Log{Level: LogInfo},
	}
}

// Load reads, decodes, defaults and validates the configuration file at
// path.
func Load(path string) (*Config, error) {
	f, err := os.Open(path) //nolint:gosec // The operator names the config file.
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	defer f.Close()
	cfg, err := Parse(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

// Parse decodes one YAML document from r strictly, applies defaults and
// validates the result. A decode error is reported with its YAML line; a
// validation error wraps ErrInvalid and lists every problem found, each as a
// *FieldError.
func Parse(r io.Reader) (*Config, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("config: read: %w", err)
	}
	if len(data) > MaxFileSize {
		return nil, fmt.Errorf("config: file is larger than %d bytes", MaxFileSize)
	}

	cfg := Default()
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("config: file is empty")
		}
		return nil, fmt.Errorf("config: %w", err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err != nil {
			return nil, fmt.Errorf("config: %w", err)
		}
		return nil, errors.New("config: file contains more than one YAML document")
	}

	cfg.applyDefaults()
	v := &validator{}
	if !cfg.FileDefinitionsEnabled {
		if len(cfg.Repositories) > 0 {
			v.add("repositories", "file definitions require file_definitions_enabled: true")
		}
		if len(cfg.Policy.Rules) > 0 {
			v.add("policy.rules", "file definitions require file_definitions_enabled: true")
		}
	}
	if err := cfg.validate(v); err != nil {
		return nil, err
	}
	return cfg, nil
}

// applyDefaults fills defaults that depend on other fields or live inside
// optional blocks, which Default cannot pre-populate.
func (c *Config) applyDefaults() {
	if m := &c.Storage.Metadata; m.Type == MetadataPostgres {
		if m.Postgres == nil {
			m.Postgres = &PostgresMetadata{}
		}
		pg := m.Postgres
		if pg.DSNEnv == "" {
			pg.DSNEnv = defaultPostgresDSNEnv
		}
		if pg.MaxConns == 0 {
			pg.MaxConns = defaultPostgresMaxConns
		}
		if pg.ConnMaxLifetime == 0 {
			pg.ConnMaxLifetime = Duration(defaultConnMaxLifetime)
		}
		if pg.Schema == "" {
			pg.Schema = defaultPostgresSchema
		}
	}
	for _, b := range c.Storage.Blobs() {
		b.applyDefaults()
	}
	c.Storage.Metadata.BlobStore = c.Storage.blobStoreUse()
	for i := range c.Repositories {
		applyRepositoryDefaults(&c.Repositories[i])
	}
	defaultTokenScopes(c.Auth.Tokens)
	defaultFederation(c.Auth.Federation)
	if o := c.UI.OIDC; o != nil {
		if o.ClientSecretEnv == "" {
			o.ClientSecretEnv = defaultOIDCSecretEnv
		}
		applyOIDCDefaults(o)
	}
	for i := range c.UI.OIDCProviders {
		applyOIDCDefaults(&c.UI.OIDCProviders[i].OIDC)
	}
	for i := range c.UI.SAMLProviders {
		applySAMLDefaults(&c.UI.SAMLProviders[i])
	}
	if l := c.UI.LDAP; l != nil {
		applyLDAPDefaults(l)
	}
	if p := c.UI.ProxySignIn; p != nil {
		applyProxySignInDefaults(p)
	}
	applyClientCertificateDefaults(c)
	if b := c.UI.Banner; b != nil && b.Level == "" {
		b.Level = BannerInfo
	}
	for i := range c.Policy.Rules {
		if c.Policy.Rules[i].OnError == "" {
			c.Policy.Rules[i].OnError = FailClosed
		}
	}
	if c.OSV.Ecosystems == nil {
		c.OSV.Ecosystems = []string{}
		for _, r := range c.Repositories {
			if eco := r.OSVEcosystem(); eco != "" && !slices.Contains(c.OSV.Ecosystems, eco) {
				c.OSV.Ecosystems = append(c.OSV.Ecosystems, eco)
			}
		}
		slices.Sort(c.OSV.Ecosystems)
	}
}

// applyRepositoryDefaults fills the defaults of one repository that depend
// on its type or format or live in optional blocks. Runtime repositories get
// the same through MergeRuntimeRepository. A hosted or group repository
// gets no upstream or go defaults: it has neither, and Validate refuses
// one that is set.
func applyRepositoryDefaults(r *Repository) {
	switch r.Type {
	case TypeHosted:
		omitted := r.Hosted == nil || r.Hosted.maxUploadOmitted
		deployOmitted := r.Hosted == nil || r.Hosted.deploymentOmitted
		if r.Hosted == nil {
			h := DefaultHosted()
			r.Hosted = &h
		}
		if omitted && r.Format == FormatOCI {
			r.Hosted.MaxUploadBytes = DefaultOCIMaxUploadBytes
		}
		if omitted && (r.Format == FormatHuggingFace || r.Format == FormatGitLFS) {
			r.Hosted.MaxUploadBytes = DefaultLargeFileMaxUploadBytes
		}
		if deployOmitted && r.Replication != nil {
			r.Hosted.Deployment = DeployReadOnly
		}
		r.Hosted.maxUploadOmitted, r.Hosted.deploymentOmitted = false, false
		return
	case TypeGroup:
		return
	}
	u := &r.Upstream
	if u.IsZero() {
		// The upstream block was omitted, so its UnmarshalYAML never ran.
		*u = defaultUpstream()
	}
	if u.ArtifactHosts == nil && r.Format == FormatPyPI {
		u.ArtifactHosts = []string{DefaultPyPIArtifactHost}
	}
	if u.ArtifactHosts == nil && r.Format == FormatOCI && isDockerHubURL(u.URL) {
		u.ArtifactHosts = slices.Clone(DefaultDockerHubArtifactHosts)
	}
	if u.ArtifactHosts == nil && r.Format == FormatOCI && u.Credentials != nil && u.Credentials.AWSECR != nil {
		if reg, err := ParseECRURL(u.URL); err == nil {
			u.ArtifactHosts = []string{reg.LayerHost()}
		}
	}
	if r.Format == FormatCargo {
		if u.URL == "" {
			u.URL = DefaultCargoIndexURL
		}
		if u.ArtifactHosts == nil {
			u.ArtifactHosts = []string{DefaultCargoArtifactHost}
		}
		if u.MaxArtifactBytes == 0 {
			u.MaxArtifactBytes = DefaultCargoMaxArtifactBytes
		}
	}
	if r.Format == FormatRubyGems && u.URL == "" {
		u.URL = DefaultRubyGemsURL
	}
	if r.Format == FormatPub && u.URL == "" {
		u.URL = DefaultPubURL
	}
	if r.Format == FormatNuGet && u.URL == "" {
		u.URL = DefaultNuGetURL
	}
	if r.Format == FormatApt && r.Apt == nil {
		a := DefaultApt()
		r.Apt = &a
	}
	if r.Format == FormatRPM && r.RPM == nil {
		s := DefaultRPM()
		r.RPM = &s
	}
	if r.Format == FormatAPK && r.APK == nil {
		s := DefaultAPK()
		r.APK = &s
	}
	if r.Format == FormatMaven {
		if u.URL == "" {
			u.URL = DefaultMavenCentralURL
		}
		if u.MaxArtifactBytes == 0 {
			u.MaxArtifactBytes = DefaultMavenMaxArtifactBytes
		}
		if r.Maven == nil {
			m := DefaultMaven()
			r.Maven = &m
		}
		r.Maven.checksumsOmitted = false
	}
	if r.Format == FormatConan {
		if u.URL == "" {
			u.URL = DefaultConanCenterURL
		}
		if u.MaxArtifactBytes == 0 {
			u.MaxArtifactBytes = DefaultConanMaxArtifactBytes
		}
	}
	if r.Format == FormatComposer {
		if u.URL == "" {
			u.URL = DefaultPackagistURL
		}
		if u.ArtifactHosts == nil && isPackagistURL(u.URL) {
			u.ArtifactHosts = slices.Clone(DefaultPackagistArtifactHosts)
		}
		if u.MaxArtifactBytes == 0 {
			u.MaxArtifactBytes = DefaultComposerMaxArtifactBytes
		}
	}
	if r.Format == FormatGeneric && u.MaxArtifactBytes == 0 {
		u.MaxArtifactBytes = DefaultGenericMaxArtifactBytes
	}
	if r.Format == FormatHuggingFace {
		if u.URL == "" {
			u.URL = DefaultHuggingFaceURL
		}
		if u.ArtifactHosts == nil && isHuggingFaceURL(u.URL) {
			u.ArtifactHosts = slices.Clone(DefaultHuggingFaceArtifactHosts)
		}
		if u.MaxArtifactBytes == 0 {
			u.MaxArtifactBytes = DefaultHuggingFaceMaxArtifactBytes
		}
	}
	if r.Format == FormatCRAN && u.URL == "" {
		u.URL = DefaultCRANURL
	}
	if r.Format == FormatHex && u.URL == "" {
		u.URL = DefaultHexURL
	}
	if r.Format == FormatAnsible {
		if u.URL == "" {
			u.URL = DefaultAnsibleURL
		}
		if u.ArtifactHosts == nil && isAnsibleGalaxyURL(u.URL) {
			u.ArtifactHosts = slices.Clone(DefaultAnsibleArtifactHosts)
		}
	}
	if r.Format == FormatGo {
		if u.URL == "" {
			u.URL = DefaultGoProxyURL
		}
		if u.ArtifactHosts == nil && isGoMirrorURL(u.URL) {
			u.ArtifactHosts = []string{DefaultGoArtifactHost}
		}
		if r.Go == nil {
			r.Go = &GoSettings{}
		}
		defaultGoSumDB(&r.Go.SumDB)
	}
}

// defaultGoSumDB fills an omitted sumdb block with sum.golang.org, and the
// url and key of sum.golang.org when only its name is given.
func defaultGoSumDB(s *GoSumDB) {
	if s.Name == "" && s.URL == "" && s.PublicKey == "" {
		*s = GoSumDB{Name: DefaultGoSumDBName, URL: DefaultGoSumDBURL, PublicKey: DefaultGoSumDBKey}
		return
	}
	if s.Name == DefaultGoSumDBName {
		if s.URL == "" {
			s.URL = DefaultGoSumDBURL
		}
		if s.PublicKey == "" {
			s.PublicKey = DefaultGoSumDBKey
		}
	}
}

// defaultTokenScopes gives every token without scopes the default [read].
func defaultTokenScopes(tokens []Token) {
	for i := range tokens {
		if tokens[i].Scopes == nil {
			tokens[i].Scopes = []string{ScopeRead}
		}
	}
}

// TokensFile is the document a tokens file (Auth.TokensFile) holds.
type TokensFile struct {
	Tokens []Token `yaml:"tokens"`
}

// ParseTokens decodes a tokens file strictly, as Parse does a
// configuration, applies the default scopes and validates every token
// against c: names and digests unique within the file and not used by an
// inline token in c.Auth.Tokens, repositories configured in c (or, with
// c.RuntimeRepositories.Enabled, valid repository names). The file may
// hold no tokens. The error wraps ErrInvalid for a validation problem.
func ParseTokens(r io.Reader, c *Config) ([]Token, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("tokens file: read: %w", err)
	}
	if len(data) > MaxFileSize {
		return nil, fmt.Errorf("tokens file: larger than %d bytes", MaxFileSize)
	}
	var f TokensFile
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("tokens file: %w", err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err != nil {
			return nil, fmt.Errorf("tokens file: %w", err)
		}
		return nil, errors.New("tokens file: contains more than one YAML document")
	}
	defaultTokenScopes(f.Tokens)
	v := &validator{}
	v.tokens("tokens", f.Tokens, c)
	taken := make(map[string]bool, 2*len(c.Auth.Tokens))
	for _, t := range c.Auth.Tokens {
		taken["n"+t.Name], taken["d"+t.SHA256] = true, true
	}
	for i, t := range f.Tokens {
		path := fmt.Sprintf("tokens[%d]", i)
		if taken["n"+t.Name] {
			v.add(path+".name", "%q is already used by a token in auth.tokens", t.Name)
		}
		if taken["d"+t.SHA256] {
			v.add(path+".sha256", "digest is already used by a token in auth.tokens")
		}
	}
	if err := errors.Join(v.errs...); err != nil {
		return nil, err
	}
	if f.Tokens == nil {
		f.Tokens = []Token{}
	}
	return f.Tokens, nil
}

// Repository returns the repository with the given name.
func (c *Config) Repository(name string) (Repository, bool) {
	for _, r := range c.Repositories {
		if r.Name == name {
			return r, true
		}
	}
	return Repository{}, false
}

// DeclaresRepository reports whether c has a repository of that name. On
// the configuration file's Config (not one WithRuntimeRepositories made) it
// tells a file repository from a runtime one, which is what
// meta.BoundRoles.Resolve asks for.
func (c *Config) DeclaresRepository(name string) bool {
	_, ok := c.Repository(name)
	return ok
}

// Rule returns the policy rule with the given name.
func (c *Config) Rule(name string) (Rule, bool) {
	for _, r := range c.Policy.Rules {
		if r.Name == name {
			return r, true
		}
	}
	return Rule{}, false
}

// DryRunFor reports whether repo runs its policy in dry-run mode: its own
// dry_run when set, otherwise policy.dry_run. A repository in dry-run
// never refuses a version.
func (c *Config) DryRunFor(repo Repository) bool {
	if repo.DryRun != nil {
		return *repo.DryRun
	}
	return c.Policy.DryRun
}

// AnonymousReadFor reports whether repo may be read without credentials:
// its own anonymous_read when set, otherwise auth.anonymous_read. A group
// also needs every member to be open: a read of the group is a read of its
// members, so one closed member closes the group to anonymous readers
// (ADR 0070), as does a member c does not know. c must know a runtime
// group's runtime members (WithRuntimeRepositories).
func (c *Config) AnonymousReadFor(repo Repository) bool {
	open := func(r Repository) bool {
		if r.AnonymousRead != nil {
			return *r.AnonymousRead
		}
		return c.Auth.AnonymousRead
	}
	if !open(repo) {
		return false
	}
	if repo.Type != TypeGroup {
		return true
	}
	if repo.Group == nil {
		return false
	}
	for _, name := range repo.Group.Members {
		if m, ok := c.memberRepository(name); !ok || !open(m) {
			return false
		}
	}
	return true
}

// RulesFor returns the rules repo applies, in evaluation order. On a
// validated Config every name resolves.
func (c *Config) RulesFor(repo Repository) []Rule {
	rules := make([]Rule, 0, len(repo.Policy))
	for _, name := range repo.Policy {
		if r, ok := c.Rule(name); ok {
			rules = append(rules, r)
		}
	}
	return rules
}

// DockerHubProxy reports whether r is an oci proxy whose upstream is
// Docker Hub: the proxy that prefixes one-component image names with
// "library/" (ADR 0030).
func (r Repository) DockerHubProxy() bool {
	return r.Format == FormatOCI && r.Type == TypeProxy && isDockerHubURL(r.Upstream.URL)
}

// isDockerHubURL reports whether raw is an URL on one of Docker Hub's
// registry hosts.
func isDockerHubURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && slices.Contains(DockerHubRegistryHosts, strings.ToLower(u.Hostname()))
}
