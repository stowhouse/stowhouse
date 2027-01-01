package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	pathpkg "path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/mod/sumdb/note"

	"github.com/stowhouse/stowhouse/internal/netguard"
)

// ErrInvalid is wrapped by every *FieldError, and so by every error Validate
// returns.
var ErrInvalid = errors.New("invalid configuration")

// FieldError is one validation problem, located by the YAML path of the
// offending field, for example "repositories[1].upstream.url".
type FieldError struct {
	Path string
	Msg  string
}

func (e *FieldError) Error() string { return "config: " + e.Path + ": " + e.Msg }

// Unwrap returns ErrInvalid.
func (e *FieldError) Unwrap() error { return ErrInvalid }

// validator collects every problem rather than stopping at the first, so an
// operator fixes a file in one pass.
type validator struct {
	errs []error
	// runtimeRule is the path of the rule MergeRuntimeRule is checking
	// ("policy.rules[n]"), or "": its type list leaves out the types only
	// the file may use.
	runtimeRule string
	// accessEnabled is the configuration's access.enabled.
	accessEnabled bool
	// credentialsDir is whether the configuration sets
	// upstream_credentials.dir.
	credentialsDir bool
	// signingKeyList is signing_keys, which apt, rpm and apk repositories name.
	signingKeyList SigningKeys
}

func (v *validator) add(path, format string, args ...any) {
	v.errs = append(v.errs, &FieldError{Path: path, Msg: fmt.Sprintf(format, args...)})
}

// Validate reports whether c satisfies the invariants documented on its
// types. The error joins one *FieldError per problem found. Parse and Load
// call Validate; code that builds a Config directly should too.
func (c *Config) Validate() error { return c.validate(&validator{}) }

// validate runs every check into v.
func (c *Config) validate(v *validator) error {
	if c.Version != SchemaVersion {
		v.add("version", "must be %d, got %d", SchemaVersion, c.Version)
	}
	v.accessEnabled = c.Access.Enabled
	v.credentialsDir = c.UpstreamCredentials.Dir != ""
	v.signingKeyList = c.SigningKeys
	v.server(&c.Server)
	v.storage(&c.Storage)
	for _, b := range c.Storage.Blobs() {
		v.signedURLs(b.Setting+".signed_urls", b.Blob, c.Server.BaseURL)
	}
	v.redirects(c)
	v.policy(&c.Policy)
	v.approvals(c)
	v.osv(&c.OSV)
	v.exploitFeeds(&c.ExploitFeeds)
	v.repositories(c)
	v.audit(&c.Audit)
	v.metrics(&c.Metrics)
	v.auth(c)
	v.ui(c)
	v.scim(c)
	v.projects(c)
	v.runtimeRepositories(&c.RuntimeRepositories, c)
	v.upstreamCredentials(&c.UpstreamCredentials)
	v.signingKeys(c)
	v.profiles(c)
	v.supplyChain(&c.SupplyChain)
	v.gc(&c.GC)
	v.replicationSource(c.Replication)
	v.configReplication(c)
	v.releases(c.Releases)
	v.webhooks(&c.Webhooks)
	v.notifications(&c.Notifications, c.Server.BaseURL)
	v.observability(c)
	v.retention(c)
	v.trash(&c.Trash)
	v.ociRegistry(c)
	v.query(&c.Query)
	v.usage(&c.Usage)
	v.scan(&c.Scan)
	v.inspect(c)
	return errors.Join(v.errs...)
}

func (v *validator) server(s *Server) {
	if s.Listen == "" {
		v.add("server.listen", "required")
	} else if _, port, err := net.SplitHostPort(s.Listen); err != nil {
		v.add("server.listen", "must be host:port: %v", err)
	} else if n, err := strconv.ParseUint(port, 10, 16); err != nil || port != strconv.FormatUint(n, 10) {
		v.add("server.listen", "port %q must be a number from 0 to 65535", port)
	}
	if s.BaseURL != "" {
		if msg := checkURL(s.BaseURL, true); msg != "" {
			v.add("server.base_url", "%s", msg)
		} else if hasDotSegment(s.BaseURL) {
			v.add("server.base_url", "%q must not contain a \".\" or \"..\" path segment, percent-encoded or not: clients resolve them before they send a request, so they would ask for another path than this one", s.BaseURL)
		}
	}
	if s.TLS != nil {
		v.tls(s)
	}
	if s.ShutdownDrainDelay < 0 {
		v.add("server.shutdown_drain_delay", "must not be negative")
	}
	if s.GroupMergeMemory <= 0 {
		v.add("server.group_merge_memory", "must be positive; omit it for the default %d (1 GiB)", int64(DefaultGroupMergeMemory))
	}
	if s.MetadataCacheMemory < 0 {
		v.add("server.metadata_cache_memory", "must not be negative; 0 keeps nothing, omit it for the default %d (64 MiB)", int64(DefaultMetadataCacheMemory))
	}
	if n := s.TerraformRepository; n != "" {
		// Not that it exists: it may be a runtime repository.
		if msg := checkName(n); msg != "" {
			v.add("server.terraform_repository", "%s", msg)
		}
	}
	v.rateLimits(s.RateLimits)
	if s.DecompressMemory < MinDecompressMemory {
		v.add("server.decompress_memory", "must be at least %d (64 MiB); omit it for the default %d (256 MiB)", int64(MinDecompressMemory), int64(DefaultDecompressMemory))
	}
	for i, p := range s.TrustedProxies {
		v.prefix(fmt.Sprintf("server.trusted_proxies[%d]", i), p)
	}
}

func (v *validator) tls(s *Server) {
	for _, f := range []struct{ key, val string }{{"cert_file", s.TLS.CertFile}, {"key_file", s.TLS.KeyFile}} {
		p := "server.tls." + f.key
		switch {
		case f.val == "":
			v.add(p, "required")
		case !filepath.IsAbs(f.val) || strings.ContainsFunc(f.val, unicode.IsControl):
			v.add(p, "%q must be an absolute path without control characters", f.val)
		}
	}
	v.clientAuth(s.TLS.ClientAuth)
	if u, err := url.Parse(s.BaseURL); err == nil && u.Scheme == "http" {
		v.add("server.base_url", "%q must be https with server.tls: the listener does not answer plain http", s.BaseURL)
	}
}

func (v *validator) storage(s *Storage) {
	for _, b := range s.Blobs() {
		v.blob(b.Setting, b.Blob)
	}
	v.blobMove(s)

	m := &s.Metadata
	if m.Type != MetadataPostgres {
		v.add("storage.metadata.type", "must be %s, got %q", MetadataPostgres, m.Type)
	}
	switch {
	case m.Type == MetadataPostgres && m.Postgres == nil:
		v.add("storage.metadata.postgres", "required when type is %s", MetadataPostgres)
	case m.Type != MetadataPostgres && m.Postgres != nil:
		v.add("storage.metadata.postgres", "set only when type is %s", MetadataPostgres)
	case m.Postgres != nil:
		v.postgres(m.Postgres)
	}
}

// blob checks the blob store block at path p.
func (v *validator) blob(p string, b *Blob) {
	switch b.Type {
	case "":
		v.add(p+".type", "required; one of %s, %s, %s, %s", BlobFS, BlobS3, BlobAzure, BlobGCS)
	case BlobFS, BlobS3, BlobAzure, BlobGCS:
	default:
		v.add(p+".type", "must be %s, %s, %s or %s, got %q", BlobFS, BlobS3, BlobAzure, BlobGCS, b.Type)
	}
	switch {
	case b.Type == BlobFS && b.FS == nil:
		v.add(p+".fs", "required when type is %s", BlobFS)
	case b.Type != BlobFS && b.FS != nil:
		v.add(p+".fs", "set only when type is %s", BlobFS)
	case b.FS != nil && b.FS.Path == "":
		v.add(p+".fs.path", "required")
	}
	switch {
	case b.Type == BlobS3 && b.S3 == nil:
		v.add(p+".s3", "required when type is %s", BlobS3)
	case b.Type != BlobS3 && b.S3 != nil:
		v.add(p+".s3", "set only when type is %s", BlobS3)
	case b.S3 != nil:
		v.s3(p+".s3.", b.S3)
	}
	switch {
	case b.Type == BlobAzure && b.Azure == nil:
		v.add(p+".azure", "required when type is %s", BlobAzure)
	case b.Type != BlobAzure && b.Azure != nil:
		v.add(p+".azure", "set only when type is %s", BlobAzure)
	case b.Azure != nil:
		v.azureBlob(p+".azure.", b.Azure)
	}
	switch {
	case b.Type == BlobGCS && b.GCS == nil:
		v.add(p+".gcs", "required when type is %s", BlobGCS)
	case b.Type != BlobGCS && b.GCS != nil:
		v.add(p+".gcs", "set only when type is %s", BlobGCS)
	case b.GCS != nil:
		v.gcsBlob(p+".gcs.", b.GCS)
	}
}

// MaxPostgresConns bounds storage.metadata.postgres.max_conns. It is a
// sanity check against typos, far above what one node can use.
const MaxPostgresConns = 1000

func (v *validator) postgres(pg *PostgresMetadata) {
	const p = "storage.metadata.postgres."
	if !isEnvName(pg.DSNEnv) {
		v.add(p+"dsn_env", "%q is not an environment variable name", pg.DSNEnv)
	}
	if pg.MaxConns < 2 || pg.MaxConns > MaxPostgresConns {
		v.add(p+"max_conns", "must be from 2 to %d, got %d", MaxPostgresConns, pg.MaxConns)
	}
	if pg.MinConns < 0 || pg.MinConns > pg.MaxConns {
		v.add(p+"min_conns", "must be from 0 to max_conns (%d), got %d", pg.MaxConns, pg.MinConns)
	}
	if pg.ConnMaxLifetime <= 0 {
		v.add(p+"conn_max_lifetime", "must be positive")
	}
	if !IsPostgresSchemaName(pg.Schema) {
		v.add(p+"schema", "%q must be 1 to 63 lowercase letters, digits and '_', starting with a letter or '_' and not with \"pg_\"", pg.Schema)
	}
}

// IsPostgresSchemaName reports whether s is a schema name the metadata store
// accepts: 1 to 63 lowercase ASCII letters, digits and '_', starting with a
// letter or '_', and not starting with "pg_", which Postgres reserves. Such a
// name needs no quoting and cannot be folded or truncated by the server.
func IsPostgresSchemaName(s string) bool {
	if s == "" || len(s) > 63 || strings.HasPrefix(s, "pg_") {
		return false
	}
	for i, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r == '_':
		case r >= '0' && r <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}

func (v *validator) s3(p string, s *S3Blob) {
	if s.Endpoint != "" {
		if msg := checkURL(s.Endpoint, false); msg != "" {
			v.add(p+"endpoint", "%s", msg)
		}
	}
	if s.Region == "" {
		v.add(p+"region", "required")
	} else if !isToken(s.Region) {
		v.add(p+"region", "%q contains whitespace or control characters", s.Region)
	}
	if s.Bucket == "" {
		v.add(p+"bucket", "required")
	} else if !isBucketName(s.Bucket) {
		v.add(p+"bucket", "%q must be 3 to 63 lowercase letters, digits, '.' and '-', starting and ending with a letter or digit", s.Bucket)
	}
	if strings.HasPrefix(s.Prefix, "/") {
		v.add(p+"prefix", "must not start with '/'")
	} else if s.Prefix != "" && !isToken(s.Prefix) {
		v.add(p+"prefix", "%q contains whitespace or control characters", s.Prefix)
	}
	for _, f := range []struct{ name, val string }{
		{"access_key_id_env", s.AccessKeyIDEnv},
		{"secret_access_key_env", s.SecretAccessKeyEnv},
		{"session_token_env", s.SessionTokenEnv},
	} {
		if !isEnvName(f.val) {
			v.add(p+f.name, "%q is not an environment variable name", f.val)
		}
	}
	if s.TempDir != "" && !filepath.IsAbs(s.TempDir) {
		v.add(p+"temp_dir", "%q must be an absolute path", s.TempDir)
	}
	v.s3SSE(p+"sse.", s.SSE)
	v.s3Credentials(p, s)
}

// s3Credentials checks the credential source and the settings of the
// sources.
func (v *validator) s3Credentials(p string, s *S3Blob) {
	source := s.Credentials
	if source == "" {
		source = S3CredentialsEnv
	}
	v.awsSource(p, "credentials", source, &s.WebIdentity, &s.PodIdentity, &s.InstanceMetadata)
}

// awsSource checks source, the AWS credential source field of the block at
// prefix p names, and the settings of the sources. Settings of a source
// that is not selected are refused, so a file never names a role or an
// endpoint that is silently unused.
func (v *validator) awsSource(p, field, source string, w *S3WebIdentity, pod *S3PodIdentity, imds *S3InstanceMetadata) {
	switch source {
	case S3CredentialsEnv, S3CredentialsWebIdentity, S3CredentialsPodIdentity, S3CredentialsInstanceMetadata:
	default:
		v.add(p+field, "%q must be one of %q, %q, %q or %q", source,
			S3CredentialsEnv, S3CredentialsWebIdentity, S3CredentialsPodIdentity, S3CredentialsInstanceMetadata)
		return
	}
	unused := func(block, want string, set bool) {
		if set && source != want {
			v.add(p+block, "is only used with %s: %s, but %s is %q", field, want, field, source)
		}
	}
	unused("web_identity", S3CredentialsWebIdentity, *w != S3WebIdentity{})
	unused("pod_identity", S3CredentialsPodIdentity, *pod != S3PodIdentity{})
	unused("instance_metadata", S3CredentialsInstanceMetadata, *imds != S3InstanceMetadata{})
	switch source {
	case S3CredentialsWebIdentity:
		if w.RoleARN != "" && (!isToken(w.RoleARN) || !strings.HasPrefix(w.RoleARN, "arn:")) {
			v.add(p+"web_identity.role_arn", "%q is not a role ARN", w.RoleARN)
		}
		v.absTokenFile(p+"web_identity.token_file", w.TokenFile)
		if w.SessionName != "" && !IsRoleSessionName(w.SessionName) {
			v.add(p+"web_identity.session_name", "%q must be 2 to 64 letters, digits and any of +=,.@-_", w.SessionName)
		}
		if w.STSEndpoint != "" {
			// The value is not repeated in these messages: a rejected URL
			// may be one that carries user info or a token in its query.
			if checkURL(w.STSEndpoint, false) != "" {
				v.add(p+"web_identity.sts_endpoint", "must be an https URL with only a scheme and host")
			} else if !strings.HasPrefix(w.STSEndpoint, "https://") {
				v.add(p+"web_identity.sts_endpoint", "must be an https URL: the request carries the service account token")
			}
		}
	case S3CredentialsPodIdentity:
		if u := pod.CredentialsURL; u != "" {
			if msg := checkMetadataURL(u); msg != "" {
				v.add(p+"pod_identity.credentials_url", "%s", msg)
			}
		}
		v.absTokenFile(p+"pod_identity.token_file", pod.TokenFile)
	case S3CredentialsInstanceMetadata:
		if u := imds.Endpoint; u != "" {
			if msg := checkMetadataOrigin(u); msg != "" {
				v.add(p+"instance_metadata.endpoint", "%s", msg)
			}
		}
	}
}

// absTokenFile checks the path of a token file, "" for none.
func (v *validator) absTokenFile(path, val string) {
	if val != "" && !filepath.IsAbs(val) {
		v.add(path, "%q must be an absolute path", val)
	}
}

// checkMetadataOrigin is checkMetadataURL for a URL that has no path.
func checkMetadataOrigin(s string) string {
	msg := checkMetadataURL(s)
	if u, err := url.Parse(s); msg == "" && err == nil && u.Path != "" && u.Path != "/" {
		msg = "must not have a path"
	}
	return msg
}

// IsRoleSessionName reports whether s is a valid STS role session name.
func IsRoleSessionName(s string) bool {
	if len(s) < 2 || len(s) > 64 {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', strings.ContainsRune("+=,.@-_", r):
		default:
			return false
		}
	}
	return true
}

// checkMetadataURL returns why s is not the URL of a credential endpoint
// on the instance or node, or "". Such an endpoint is plain http on an IP
// literal that netguard.MetadataAllowed accepts; anything else could send
// the pod's token, and take credentials from, somewhere else.
func checkMetadataURL(s string) string {
	u, err := url.Parse(s)
	switch {
	case err != nil:
		return "is not a URL"
	case u.Scheme != "http" || u.Host == "" || u.Opaque != "":
		return "must be an http URL with a host"
	case u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "":
		return "must not contain user info, a query or a fragment"
	}
	ip, err := netip.ParseAddr(u.Hostname())
	if err != nil {
		return "must name an IP address, not a host name"
	}
	if !netguard.MetadataAllowed(ip) {
		return "must be a link-local, fd00:ec2::/32 or loopback address"
	}
	return ""
}

func (v *validator) policy(p *Policy) {
	seen := make(map[string]int, len(p.Rules))
	for i, r := range p.Rules {
		path := fmt.Sprintf("policy.rules[%d]", i)
		if msg := checkName(r.Name); msg != "" {
			v.add(path+".name", "%s", msg)
		} else if IsReservedRuleName(r.Name) {
			v.add(path+".name", "%q is reserved: format handlers audit their built-in integrity checks under it", r.Name)
		} else if j, dup := seen[r.Name]; dup {
			v.add(path+".name", "%q is already used by policy.rules[%d]", r.Name, j)
		} else {
			seen[r.Name] = i
		}
		v.rule(path, r)
		if r.OnError != FailOpen && r.OnError != FailClosed {
			v.add(path+".on_error", "must be %s or %s, got %q", FailOpen, FailClosed, r.OnError)
		}
	}
	if p.DecisionCacheTTL < 0 {
		v.add("policy.decision_cache_ttl", "must not be negative")
	}
	if p.GCInterval <= 0 {
		v.add("policy.gc_interval", "must be positive")
	}
}

// approvals checks policy.approvals. Rule names are not checked against
// policy.rules, nor repositories against the configured ones: an approval
// may name a runtime rule or repository (ADR 0014, ADR 0017), and one that
// names neither matches nothing.
func (v *validator) approvals(c *Config) {
	seen := make(map[string]int, len(c.Policy.Approvals))
	for i, a := range c.Policy.Approvals {
		path := fmt.Sprintf("policy.approvals[%d]", i)
		if j, dup := seen[a.ID]; dup && checkName(a.ID) == "" {
			v.add(path+".id", "%q is already used by policy.approvals[%d]", a.ID, j)
		} else if !dup {
			seen[a.ID] = i
		}
		v.approval(path+".", a)
	}
}

// ValidateApproval checks one approval alone, with paths relative to it
// ("id", "versions[0]"): for an approval of the runtime store (ADR 0052
// decision 6), which obeys the rules of one in the file. The error joins
// one *FieldError per problem.
func ValidateApproval(a Approval) error {
	v := &validator{}
	v.approval("", a)
	return errors.Join(v.errs...)
}

// approval checks a, whose fields' paths start with prefix.
func (v *validator) approval(prefix string, a Approval) {
	if msg := checkName(a.ID); msg != "" {
		v.add(prefix+"id", "%s", msg)
	}
	if a.Repository != AllRepositories {
		if msg := checkName(a.Repository); msg != "" {
			v.add(prefix+"repository", "%s (or %q for every repository)", msg, AllRepositories)
		}
	}
	switch a.Ecosystem {
	case "", FormatNPM, FormatPyPI, FormatGo, FormatCargo, FormatApt, FormatRPM, FormatMaven, FormatGeneric, FormatOCI, FormatHelm, FormatNuGet, FormatConda, FormatRubyGems, FormatTerraform, FormatComposer, FormatConan, FormatAPK, FormatHuggingFace, FormatGitLFS, FormatPub, FormatSwift, FormatAnsible, FormatCRAN, FormatHex:
	default:
		// Formats, unlike rules and repositories, are never defined
		// at runtime, and a coordinate's ecosystem is its format.
		v.add(prefix+"ecosystem", "%q is not a format; one of %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s", a.Ecosystem,
			FormatNPM, FormatPyPI, FormatGo, FormatCargo, FormatApt, FormatRPM, FormatMaven, FormatGeneric, FormatOCI, FormatHelm, FormatNuGet, FormatConda, FormatRubyGems, FormatTerraform, FormatComposer, FormatConan, FormatAPK, FormatHuggingFace, FormatGitLFS, FormatPub, FormatSwift, FormatAnsible, FormatCRAN, FormatHex)
	}
	if msg := checkPathPattern(a.Package); msg != "" {
		v.add(prefix+"package", "%s", msg)
	}
	for j, ver := range a.Versions {
		if !isToken(ver) {
			v.add(fmt.Sprintf("%sversions[%d]", prefix, j), "%q must be non-empty with no whitespace or control characters", ver)
		}
	}
	switch {
	case a.Advisory == "" && len(a.Rules) == 0:
		v.add(prefix+"rules", "must name at least one rule")
	case a.Advisory == "" && a.KnownExploited:
		v.add(prefix+"known_exploited", "applies only with advisory: it is what a waiver of one accepts")
	case a.Advisory != "":
		if len(a.Advisory) > maxAdvisoryID || !isToken(a.Advisory) {
			v.add(prefix+"advisory", "%q must be an advisory identifier of 1 to %d characters without spaces", a.Advisory, maxAdvisoryID)
		}
		if len(a.Rules) > 0 {
			v.add(prefix+"rules", "must be empty with advisory: a waiver applies to every rule that judges vulnerabilities, and lets a version past no other")
		}
	}
	for j, r := range a.Rules {
		if msg := checkName(r); msg != "" {
			v.add(fmt.Sprintf("%srules[%d]", prefix, j), "%s", msg)
		}
	}
	if strings.TrimSpace(a.Reason) == "" {
		v.add(prefix+"reason", "is required")
	} else if strings.ContainsRune(a.Reason, 0) {
		v.add(prefix+"reason", "must not contain NUL: the reason is stored with each decision")
	}
	if a.Expires.IsZero() {
		v.add(prefix+"expires", "is required: an approval always ends")
	}
}

func (v *validator) osv(o *OSV) {
	if o.Enabled {
		if msg := checkURL(o.URL, true); msg != "" {
			v.add("osv.url", "%s", msg)
		}
		if o.SyncInterval <= 0 {
			v.add("osv.sync_interval", "must be positive")
		}
		if o.Timeout <= 0 {
			v.add("osv.timeout", "must be positive")
		}
		if o.MaxDownloadBytes <= 0 {
			v.add("osv.max_download_bytes", "must be positive")
		}
	}
	if o.ReadinessGrace < 0 {
		v.add("osv.readiness_grace", "must not be negative")
	}
	for i, eco := range o.Ecosystems {
		path := fmt.Sprintf("osv.ecosystems[%d]", i)
		switch {
		case !isToken(eco) || strings.ContainsAny(eco, `/\`):
			v.add(path, "%q must be non-empty with no '/', '\\', whitespace or control characters", eco)
		case slices.Index(o.Ecosystems, eco) < i:
			v.add(path, "%q is listed twice", eco)
		}
	}
}

func (v *validator) repositories(c *Config) {
	if len(c.Repositories) == 0 && !c.RuntimeRepositories.Enabled {
		v.add("repositories", "at least one repository is required")
	}
	seen := make(map[string]int, len(c.Repositories))
	for i := range c.Repositories {
		r := &c.Repositories[i]
		path := fmt.Sprintf("repositories[%d]", i)
		if msg := checkName(r.Name); msg != "" {
			v.add(path+".name", "%s", msg)
		} else if j, dup := seen[r.Name]; dup {
			v.add(path+".name", "%q is already used by repositories[%d]", r.Name, j)
		} else {
			seen[r.Name] = i
		}
		switch r.Format {
		case FormatNPM, FormatPyPI, FormatGo, FormatCargo, FormatMaven, FormatGeneric, FormatHelm, FormatNuGet, FormatConda, FormatRubyGems, FormatComposer, FormatConan, FormatHuggingFace, FormatGitLFS, FormatPub, FormatSwift, FormatAnsible, FormatCRAN:
		case FormatHex:
			v.hexRepository(path, r)
		case FormatOCI:
			v.oci(path, r)
		case FormatApt:
			v.aptRepository(path, r)
		case FormatRPM:
			v.rpmRepository(path, r)
		case FormatAPK:
			v.apkRepository(path, r)
		case FormatTerraform:
			v.terraformRepository(path, r)
		case "":
			v.add(path+".format", "required; one of %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s", FormatNPM, FormatPyPI, FormatGo, FormatCargo, FormatApt, FormatRPM, FormatMaven, FormatGeneric, FormatOCI, FormatHelm, FormatNuGet, FormatConda, FormatRubyGems, FormatTerraform, FormatComposer, FormatConan, FormatAPK, FormatHuggingFace, FormatGitLFS, FormatPub, FormatSwift, FormatAnsible, FormatCRAN, FormatHex)
		default:
			v.add(path+".format", "must be %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s or %s, got %q", FormatNPM, FormatPyPI, FormatGo, FormatCargo, FormatApt, FormatRPM, FormatMaven, FormatGeneric, FormatOCI, FormatHelm, FormatNuGet, FormatConda, FormatRubyGems, FormatTerraform, FormatComposer, FormatConan, FormatAPK, FormatHuggingFace, FormatGitLFS, FormatPub, FormatSwift, FormatAnsible, FormatCRAN, FormatHex, r.Format)
		}
		switch {
		case r.Go != nil && r.Format != FormatGo:
			v.add(path+".go", "set only when format is %s", FormatGo)
		case r.Go != nil && (r.Type == TypeHosted || r.Type == TypeGroup):
			v.add(path+".go", "set only when type is %s", TypeProxy)
		case r.Go != nil:
			v.goSettings(path+".go", r.Go)
		}
		if r.Apt != nil && r.Format != FormatApt {
			v.add(path+".apt", "set only when format is %s", FormatApt)
		}
		if r.RPM != nil && r.Format != FormatRPM {
			v.add(path+".rpm", "set only when format is %s", FormatRPM)
		}
		if r.APK != nil && r.Format != FormatAPK {
			v.add(path+".apk", "set only when format is %s", FormatAPK)
		}
		if r.Hex != nil && r.Format != FormatHex {
			v.add(path+".hex", "set only when format is %s", FormatHex)
		}
		switch {
		case r.Maven != nil && r.Format != FormatMaven:
			v.add(path+".maven", "set only when format is %s", FormatMaven)
		case r.Maven != nil:
			v.mavenSettings(path+".maven", r)
		}
		v.genericSettings(path, r)
		v.pypiSettings(path, r)
		v.huggingFaceSettings(path, r)
		if r.Terraform != nil && r.Format != FormatTerraform {
			v.add(path+".terraform", "set only when format is %s", FormatTerraform)
		}
		if r.OCI != nil && r.Format != FormatOCI {
			v.add(path+".oci", "set only when format is %s", FormatOCI)
		}
		if r.Hosted != nil && r.Type != TypeHosted {
			v.add(path+".hosted", "set only when type is %s", TypeHosted)
		}
		if r.Group != nil && r.Type != TypeGroup {
			v.add(path+".group", "set only when type is %s", TypeGroup)
		}
		v.repositoryRetention(path, r)
		v.replication(path, r)
		v.repositoryQuota(path, r)
		v.repositoryTrash(path, r)
		switch r.Type {
		case TypeProxy:
			v.upstream(path+".upstream", r.Format, &r.Upstream)
		case TypeHosted, TypeGroup:
			if !r.Upstream.IsZero() {
				v.add(path+".upstream", "set only when type is %s", TypeProxy)
			}
			if r.Type == TypeHosted {
				v.hosted(path+".hosted", r.Hosted)
			} else {
				v.group(c, path, r)
			}
		case "":
			v.add(path+".type", "required; one of %s, %s, %s", TypeProxy, TypeHosted, TypeGroup)
		default:
			v.add(path+".type", "must be %s, %s or %s, got %q", TypeProxy, TypeHosted, TypeGroup, r.Type)
		}
		if r.Type == TypeGroup && len(r.Policy) > 0 {
			v.add(path+".policy", "a group applies no policy of its own: each member applies its own rules; set them on the members")
			continue
		}
		if r.Format == FormatGitLFS {
			if r.Type != TypeHosted && r.Type != "" {
				v.add(path+".type", "%s repositories can only be %s", FormatGitLFS, TypeHosted)
			}
			if len(r.Policy) > 0 {
				v.add(path+".policy", "%s", gitLFSPolicyMsg)
				continue
			}
		}
		if r.Type == TypeProxy && r.Format == FormatGeneric && len(r.Policy) > 0 {
			v.add(path+".policy", "%s", genericProxyPolicyMsg)
			continue
		}
		v.repositoryPolicy(c, path, r)
	}
}

// mavenSettings validates the maven block of the maven repository r at
// path.
func (v *validator) mavenSettings(path string, r *Repository) {
	if r.Type != TypeProxy && !r.Maven.checksumsOmitted {
		v.add(path+".require_checksums", "set only when type is %s", TypeProxy)
	}
	switch r.Maven.VersionPolicy {
	case "", MavenRelease, MavenSnapshot, MavenMixed:
	default:
		v.add(path+".version_policy", "must be %s, %s or %s, got %q", MavenRelease, MavenSnapshot, MavenMixed, r.Maven.VersionPolicy)
	}
}

// hosted validates a hosted repository's settings at path. Parse and
// MergeRuntimeRepository fill an omitted block, so nil is a Config built
// in code without DefaultHosted.
func (v *validator) hosted(path string, h *Hosted) {
	if h == nil {
		v.add(path, "required when type is %s", TypeHosted)
		return
	}
	switch h.Deployment {
	case DeployAllowRedeploy, DeployDisableRedeploy, DeployReadOnly:
	default:
		v.add(path+".deployment", "must be %s, %s or %s, got %q", DeployAllowRedeploy, DeployDisableRedeploy, DeployReadOnly, h.Deployment)
	}
	if h.MaxUploadBytes <= 0 {
		v.add(path+".max_upload_bytes", "must be positive; omit it for the default %d (512 MiB)", int64(DefaultMaxUploadBytes))
	}
}

// group validates group repository r at path against the repositories its
// members may name (see Config.memberRepository).
func (v *validator) group(c *Config, path string, r *Repository) {
	g := r.Group
	if g == nil {
		v.add(path+".group", "required when type is %s: members lists the repositories the group serves", TypeGroup)
		return
	}
	p := path + ".group"
	if len(g.Members) == 0 {
		v.add(p+".members", "at least one member is required")
	}
	for i, name := range g.Members {
		mp := fmt.Sprintf("%s.members[%d]", p, i)
		if slices.Index(g.Members, name) < i {
			v.add(mp, "%q is listed twice", name)
			continue
		}
		if name == r.Name {
			v.add(mp, "a group cannot be its own member")
			continue
		}
		m, ok := c.memberRepository(name)
		switch {
		case !ok:
			v.add(mp, "no repository named %q", name)
		case m.Type == TypeGroup:
			v.add(mp, "%q is a group; groups cannot be members of a group", name)
		case m.Type != TypeProxy && m.Type != TypeHosted:
			v.add(mp, "%q is not a %s or %s repository", name, TypeProxy, TypeHosted)
		case m.Format != r.Format:
			v.add(mp, "%q is a %s repository; members of a %s group must be %s repositories", name, m.Format, r.Format, r.Format)
		case r.Format == FormatRPM && m.RPM != nil && slices.ContainsFunc(m.RPM.Paths, RPMPathHasVariable):
			v.add(mp, "%q uses $releasever or $basearch in rpm.paths: a group lists the packages of all its members in one repodata/, "+
				"so each path of a member must be written out", name)
		}
	}
	for i, pat := range g.Exclusive {
		ep := fmt.Sprintf("%s.exclusive[%d]", p, i)
		msg := checkPathPattern(pat)
		switch {
		case msg != "":
			v.add(ep, "%s", msg)
		case slices.Index(g.Exclusive, pat) < i:
			v.add(ep, "%q is listed twice", pat)
		case r.Format == FormatPyPI && (strings.ToLower(pat) != pat || strings.ContainsAny(pat, "_.")):
			v.add(ep, "%q: PyPI names match normalized (PEP 503): lowercase, with '-' for runs of '-', '_' and '.'", pat)
		case r.Format == FormatApt && strings.ToLower(pat) != pat:
			v.add(ep, "%q: Debian package names are lowercase, so a pattern with capitals matches nothing", pat)
		case r.Format == FormatOCI && strings.ToLower(pat) != pat:
			v.add(ep, "%q: OCI image names are lowercase, so a pattern with capitals matches nothing", pat)
		case r.Format == FormatConda && strings.ToLower(pat) != pat:
			v.add(ep, "%q: conda package names are lowercase, so a pattern with capitals matches nothing", pat)
		case r.Format == FormatTerraform && strings.ToLower(pat) != pat:
			v.add(ep, "%q: provider and module names match in lowercase, so a pattern with capitals matches nothing", pat)
		case r.Format == FormatTerraform && !strings.Contains(pat, "/") && pat != AnySegments:
			v.add(ep, "%q matches nothing: names are \"namespace/type\" and \"namespace/name/system\"; write \"%s/**\" for a namespace", pat, pat)
		case (r.Format == FormatComposer || r.Format == FormatConan || r.Format == FormatAPK || r.Format == FormatAnsible) && unmatchablePattern(r.Format, pat) != "":
			v.add(ep, "%s", unmatchablePattern(r.Format, pat))
		case r.Format == FormatNuGet && strings.ToLower(pat) != pat:
			v.add(ep, "%q: NuGet package ids match in lowercase, so a pattern with capitals matches nothing", pat)
		}
	}
	if w := g.WritableMember; w != "" {
		m, ok := c.memberRepository(w)
		switch {
		case !slices.Contains(g.Members, w):
			v.add(p+".writable_member", "%q is not one of members", w)
		case ok && m.Type != TypeHosted:
			v.add(p+".writable_member", "%q is a %s repository; only a %s member can be written to", w, m.Type, TypeHosted)
		}
	}
}

func (v *validator) upstream(path, format string, u *Upstream) {
	if u.URL == "" {
		v.add(path+".url", "required")
	} else if msg := checkURL(u.URL, true); msg != "" {
		v.add(path+".url", "%s", msg)
	}
	if u.Timeout <= 0 {
		v.add(path+".timeout", "must be positive")
	}
	for _, f := range []struct {
		name string
		val  Duration
	}{{"metadata_ttl", u.MetadataTTL}, {"max_stale", u.MaxStale}, {"negative_ttl", u.NegativeTTL}} {
		if f.val < 0 {
			v.add(path+"."+f.name, "must not be negative")
		}
	}
	if u.MaxMetadataBytes < 0 {
		v.add(path+".max_metadata_bytes", "must not be negative")
	}
	if u.MaxArtifactBytes < 0 {
		v.add(path+".max_artifact_bytes", "must not be negative")
	}
	if u.Breaker.FailureThreshold < 1 {
		v.add(path+".breaker.failure_threshold", "must be at least 1")
	}
	if u.Breaker.OpenFor <= 0 {
		v.add(path+".breaker.open_for", "must be positive")
	}
	for i, h := range u.ArtifactHosts {
		p := fmt.Sprintf("%s.artifact_hosts[%d]", path, i)
		switch {
		case !IsHostname(h):
			v.add(p, "%q must be a bare lowercase hostname such as files.pythonhosted.org (no scheme, port or path; artifacts are fetched from it over https)", h)
		case slices.Index(u.ArtifactHosts, h) < i:
			v.add(p, "%q is listed twice", h)
		}
	}
	for _, l := range []struct {
		field    string
		patterns []string
	}{{"include", u.Include}, {"exclude", u.Exclude}} {
		for i, pat := range l.patterns {
			p := fmt.Sprintf("%s.%s[%d]", path, l.field, i)
			if msg := checkPackagePattern(format, pat); msg != "" {
				v.add(p, "%s", msg)
			} else if slices.Index(l.patterns, pat) < i {
				v.add(p, "%q is listed twice", pat)
			}
		}
	}
	v.upstreamAuth(path, format, u)
	v.upstreamNetwork(path, u)
}

func (v *validator) goSettings(path string, g *GoSettings) {
	s := g.SumDB
	switch {
	case s.Name == "":
		v.add(path+".sumdb.name", "required when sumdb is set")
	case !isToken(s.Name) || strings.ContainsAny(s.Name, "/+"):
		v.add(path+".sumdb.name", "%q must be a checksum database name such as %s", s.Name, DefaultGoSumDBName)
	}
	if s.URL == "" {
		v.add(path+".sumdb.url", "required for a checksum database other than %s", DefaultGoSumDBName)
	} else if msg := checkURL(s.URL, true); msg != "" {
		v.add(path+".sumdb.url", "%s", msg)
	}
	if s.PublicKey == "" {
		v.add(path+".sumdb.public_key", "required for a checksum database other than %s", DefaultGoSumDBName)
	} else if vr, err := note.NewVerifier(s.PublicKey); err != nil {
		v.add(path+".sumdb.public_key", "not a checksum database verifier key (<name>+<hash>+<key>): %v", err)
	} else if s.Name != "" && vr.Name() != s.Name {
		v.add(path+".sumdb.public_key", "is the key of %q, not of %q", vr.Name(), s.Name)
	}
	for i, p := range g.PrivatePatterns {
		pp := fmt.Sprintf("%s.private_patterns[%d]", path, i)
		_, err := pathpkg.Match(p, "")
		switch {
		case !isToken(p) || strings.Contains(p, ","):
			v.add(pp, "%q must be non-empty with no comma, whitespace or control characters", p)
		case err != nil:
			v.add(pp, "%q is not a valid pattern: %v", p, err)
		case slices.Index(g.PrivatePatterns, p) < i:
			v.add(pp, "%q is listed twice", p)
		}
	}
}

// IsHostname reports whether s is a lowercase DNS hostname: 1 to 253 bytes
// of dot-separated labels, each 1 to 63 lowercase letters, digits and '-',
// not starting or ending with '-'.
func IsHostname(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for label := range strings.SplitSeq(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

func (v *validator) repositoryPolicy(c *Config, path string, r *Repository) {
	for j, name := range r.Policy {
		p := fmt.Sprintf("%s.policy[%d]", path, j)
		rule, ok := c.Rule(name)
		switch {
		case !ok:
			v.add(p, "no rule named %q in policy.rules", name)
			continue
		case slices.Index(r.Policy, name) < j:
			v.add(p, "rule %q is listed twice", name)
			continue
		}
		// An apt proxy's min-age counts from the first-seen time (ADR 0037
		// as amended); a hosted publish supplies no time to count from.
		if r.Format == FormatApt && r.Type == TypeHosted && rule.Type == RuleMinAge {
			v.add(p, "rule %q needs a publish time, which apt hosted repositories do not record", name)
			continue
		}
		if t, ok := LookupRuleType(rule.Type); ok && t.CheckRepository != nil {
			t.CheckRepository(rule, *r, func(msg string) { v.add(p, "rule %q: %s", name, msg) })
		}
		v.ruleScopeRepository(p, rule, r)
		if rule.Type == RuleVulnerability {
			v.scanRepositoryPolicy(c, p, name, r)
		}
		v.exploitRepositoryPolicy(c, p, rule)
		if rule.Type != RuleOSVMalicious && rule.Type != RuleOSVVulnerability {
			continue
		}
		eco := r.OSVEcosystem()
		switch {
		case r.Format == FormatGeneric || r.Format == FormatOCI || r.Format == FormatApt || r.Format == FormatRPM || r.Format == FormatHelm || r.Format == FormatConda || r.Format == FormatTerraform || r.Format == FormatConan || r.Format == FormatAPK || r.Format == FormatHuggingFace || r.Format == FormatGitLFS || r.Format == FormatSwift || r.Format == FormatAnsible:
			v.add(p, "rule %q checks OSV, which has no data for %s repositories", name, r.Format)
		case !c.OSV.Enabled:
			v.add(p, "rule %q needs osv.enabled: true", name)
		case rule.Type == RuleOSVVulnerability && !c.OSV.Vulnerabilities:
			v.add(p, "rule %q needs osv.vulnerabilities: true", name)
		case eco != "" && !slices.Contains(c.OSV.Ecosystems, eco):
			v.add(p, "rule %q needs %q in osv.ecosystems", name, eco)
		}
	}
}

func (v *validator) metrics(m *Metrics) {
	switch {
	case !strings.HasPrefix(m.Path, "/"):
		v.add("metrics.path", "%q must start with '/'", m.Path)
	case !isToken(m.Path) || strings.ContainsAny(m.Path, "?#"):
		v.add("metrics.path", "%q must be a plain URL path", m.Path)
	case m.Path == "/healthz", m.Path == "/readyz", m.Path == "/version",
		m.Path == "/repository", strings.HasPrefix(m.Path, "/repository/"),
		m.Path == OCIPrefix[:len(OCIPrefix)-1], strings.HasPrefix(m.Path, OCIPrefix):
		v.add("metrics.path", "%q collides with a built-in route", m.Path)
	}
}

func (v *validator) auth(c *Config) {
	a := &c.Auth
	if !a.AnonymousRead && len(a.Tokens) == 0 && a.TokensFile == "" && len(a.Federation) == 0 && len(a.ClientCertificates) == 0 {
		v.add("auth", "anonymous_read is false (the default), so tokens, tokens_file, federation or client_certificates must be set; "+
			"set anonymous_read: true to serve without authentication")
	}
	if c.Metrics.RequireToken && len(a.Tokens) == 0 && a.TokensFile == "" && len(a.Federation) == 0 && len(a.ClientCertificates) == 0 {
		v.add("metrics.require_token", "needs auth.tokens, auth.tokens_file, auth.federation or auth.client_certificates")
	}
	if a.TokensFile != "" && !filepath.IsAbs(a.TokensFile) {
		v.add("auth.tokens_file", "%q must be an absolute path", a.TokensFile)
	}
	if a.TokensFileCheckInterval <= 0 {
		v.add("auth.tokens_file_check_interval", "must be positive")
	}
	v.tokens("auth.tokens", a.Tokens, c)
	v.federation(c)
	v.certificateRules(c)
	x := &a.TokenExchange
	if x.KeyFile != "" && !filepath.IsAbs(x.KeyFile) {
		v.add("auth.token_exchange.key_file", "%q must be an absolute path", x.KeyFile)
	}
	if f := a.DownloadLinks.KeyFile; f != "" && !filepath.IsAbs(f) {
		v.add("auth.download_links.key_file", "%q must be an absolute path", f)
	}
	if d := x.TokenLifetime.Std(); d < MinExchangeTokenLifetime || d > MaxExchangeTokenLifetime {
		v.add("auth.token_exchange.token_lifetime", "must be between %s and %s", MinExchangeTokenLifetime, MaxExchangeTokenLifetime)
	}
	if d := a.AgentRuns.MaxLifetime.Std(); d < MinAgentRunLifetime || d > MaxAgentRunLifetime {
		v.add("auth.agent_runs.max_lifetime", "must be between %s and %s", MinAgentRunLifetime, MaxAgentRunLifetime)
	}
	if d := a.AgentRuns.DefaultLifetime; d.Std() < MinAgentRunLifetime || d > a.AgentRuns.MaxLifetime {
		v.add("auth.agent_runs.default_lifetime", "must be between %s and auth.agent_runs.max_lifetime (%s)", MinAgentRunLifetime, a.AgentRuns.MaxLifetime)
	}
	if n := a.AgentRuns.MaxActive; n < 1 || n > MaxAgentRunsActive {
		v.add("auth.agent_runs.max_active", "must be from 1 to %d, got %d", MaxAgentRunsActive, n)
	}
	if d := a.PersonalTokenOwnerIdleTimeout; d != 0 {
		const p = "auth.personal_token_owner_idle_timeout"
		switch {
		case d.Std() < MinPersonalTokenOwnerIdleTimeout:
			v.add(p, "must be 0 (off) or at least %s", MinPersonalTokenOwnerIdleTimeout)
		case d < c.UI.SessionTTL:
			v.add(p, "must not be shorter than ui.session_ttl (%s): it would suspend the tokens of people still signed in", c.UI.SessionTTL)
		case !c.UI.Enabled:
			v.add(p, "needs ui.enabled: true: without the web UI no owner can sign in, so every personal token would end up suspended")
		}
	}
	if d := a.MaxTokenLifetime; d != 0 && d.Std() < MinTokenLifetime {
		v.add("auth.max_token_lifetime", "must be 0 (off) or at least %s", MinTokenLifetime)
	}
	if d := a.DefaultTokenLifetime; d != 0 && d.Std() < MinTokenLifetime {
		v.add("auth.default_token_lifetime", "must be 0 (off) or at least %s", MinTokenLifetime)
	}
	if a.MaxTokenLifetime > 0 && a.DefaultTokenLifetime > a.MaxTokenLifetime {
		v.add("auth.default_token_lifetime", "must not be longer than auth.max_token_lifetime (%s)", a.MaxTokenLifetime)
	}
	if a.RepositoryRoles.Enabled && !c.UI.Enabled {
		v.add("auth.repository_roles.enabled", "needs ui.enabled: true: roles on repositories are for people who sign in to the web UI")
	}
}

// tokens validates a token list (auth.tokens or a tokens file) at path
// against c's repositories.
func (v *validator) tokens(path string, tokens []Token, c *Config) {
	names := make(map[string]int, len(tokens))
	digests := make(map[string]int, len(tokens))
	for i, t := range tokens {
		p := fmt.Sprintf("%s[%d]", path, i)
		if msg := checkName(t.Name); msg != "" {
			v.add(p+".name", "%s", msg)
		} else if j, dup := names[t.Name]; dup {
			v.add(p+".name", "%q is already used by %s[%d]", t.Name, path, j)
		} else {
			names[t.Name] = i
		}
		switch {
		case strings.HasPrefix(t.SHA256, "stw_"):
			v.add(p+".sha256", "looks like a token, not its digest; never put a token in configuration, put the output of `stowhouse token hash`")
		case !IsSHA256Hex(t.SHA256):
			v.add(p+".sha256", "must be the 64-character lowercase hex SHA-256 of the token")
		default:
			if j, dup := digests[t.SHA256]; dup {
				v.add(p+".sha256", "digest is already used by %s[%d]", path, j)
			} else {
				digests[t.SHA256] = i
			}
		}
		v.grants(p, t, c)
	}
}

// grants validates the repositories, scopes and path patterns of token t
// (or of a federation rule, as a Token) at path p against c's
// repositories.
func (v *validator) grants(p string, t Token, c *Config) {
	switch {
	case len(t.Repositories) == 0:
		v.add(p+".repositories", "required; repository names, or [\"*\"] for all")
	case slices.Contains(t.Repositories, WildcardRepositories) && len(t.Repositories) > 1:
		v.add(p+".repositories", "\"*\" grants every repository and must be the only entry")
	}
	twice := repeated(t.Repositories)
	for j, r := range t.Repositories {
		rp := fmt.Sprintf("%s.repositories[%d]", p, j)
		_, ok := c.Repository(r)
		switch {
		case r == WildcardRepositories:
		case !ok && !c.RuntimeRepositories.Enabled:
			v.add(rp, "no repository named %q", r)
		case !ok && checkName(r) != "":
			// With runtime repositories a name may not exist yet, but
			// it must be one a repository could be created under.
			v.add(rp, "%s", checkName(r))
		case twice[j]:
			v.add(rp, "%q is listed twice", r)
		}
	}
	if len(t.Scopes) == 0 {
		v.add(p+".scopes", "must not be empty; omit it for the default [%s]", ScopeRead)
	}
	for j, s := range t.Scopes {
		sp := fmt.Sprintf("%s.scopes[%d]", p, j)
		switch {
		case s != ScopeRead && s != ScopeWrite && s != ScopeDelete && s != ScopeAdmin && s != ScopeViewer && s != ScopeReplicate && s != ScopeSCIM:
			v.add(sp, "must be %q, %q, %q, %q, %q, %q or %q, got %q", ScopeRead, ScopeWrite, ScopeDelete, ScopeAdmin, ScopeViewer, ScopeReplicate, ScopeSCIM, s)
		case slices.Index(t.Scopes, s) < j:
			v.add(sp, "%q is listed twice", s)
		case s == ScopeAdmin && !t.AllRepositories():
			v.add(sp, "%q manages every repository through the admin API, so repositories must be [\"*\"]", s)
		case s == ScopeViewer && !t.AllRepositories():
			v.add(sp, "%q reads every repository through the admin API, so repositories must be [\"*\"]", s)
		case s == ScopeReplicate && len(t.Paths) > 0:
			v.add(sp, "%q copies whole repositories, so the token may have no paths", s)
		case s == ScopeSCIM && (len(t.Scopes) > 1 || !t.AllRepositories() || len(t.Paths) > 0):
			v.add(sp, "%q is for an identity provider's provisioning client alone: it must be the token's only scope, with repositories [\"*\"] and no paths", s)
		}
	}
	// The admin API ignores path patterns, so on an admin or viewer token
	// they would look like a limit and be none.
	if len(t.Paths) > 0 && (slices.Contains(t.Scopes, ScopeAdmin) || slices.Contains(t.Scopes, ScopeViewer)) {
		v.add(p+".paths", "must be empty with the %q or %q scope: the admin API reads and manages every path, so patterns would limit nothing", ScopeAdmin, ScopeViewer)
	}
	v.allowedCIDRs(p+".allowed_cidrs", t.AllowedCIDRs)
	twice = repeated(t.Paths)
	for j, pat := range t.Paths {
		pp := fmt.Sprintf("%s.paths[%d]", p, j)
		if msg := checkPathPattern(pat); msg != "" {
			v.add(pp, "%s", msg)
		} else if twice[j] {
			v.add(pp, "%q is listed twice", pat)
		}
	}
}

// repeated returns, by index, which elements of list an earlier one equals:
// a request may hold thousands.
func repeated(list []string) map[int]bool {
	seen, out := make(map[string]bool, len(list)), map[int]bool{}
	for i, s := range list {
		if seen[s] {
			out[i] = true
		}
		seen[s] = true
	}
	return out
}

func (v *validator) ui(c *Config) {
	u := &c.UI
	if u.SessionTTL <= 0 {
		v.add("ui.session_ttl", "must be positive")
	}
	switch {
	case u.SessionIdleTimeout <= 0:
		v.add("ui.session_idle_timeout", "must be positive")
	case u.SessionTTL > 0 && u.SessionIdleTimeout > u.SessionTTL:
		v.add("ui.session_idle_timeout", "must not be longer than session_ttl (%s)", u.SessionTTL)
	}
	if u.Title != "" {
		v.plainText("ui.title", u.Title, maxUITitle)
	}
	if u.Banner != nil {
		v.banner(u.Banner)
	}
	if u.OIDC != nil {
		v.oidc("ui.oidc.", u.OIDC)
	}
	v.oidcProviders(u)
	v.samlProviders(c)
	if u.LDAP != nil {
		v.ldap(u.LDAP)
	}
	if u.ProxySignIn != nil {
		v.proxySignIn(c)
	}
	if u.CertificateSignIn != nil {
		v.certificateSignIn(c)
	}
	v.localUsers(u, c.Server.BaseURL)
	if !u.Enabled {
		return
	}
	if len(u.SSO()) == 0 && len(u.SAMLProviders) == 0 && u.LDAP == nil && u.ProxySignIn == nil && u.CertificateSignIn == nil && !u.LocalUsers.Enabled {
		v.add("ui.oidc", "required when ui.enabled is true, unless ui.oidc_providers, ui.saml_providers, ui.ldap or ui.proxy_sign_in is set or ui.local_users.enabled is true (local sign-in only)")
	}
	switch base := c.Server.BaseURL; {
	case base == "":
		v.add("server.base_url", "required when ui.enabled is true: the OIDC redirect URI and the CSRF origin check are built from it")
	case checkURL(base, true) != "":
		// Reported by server().
	case !httpsOrLoopback(base):
		v.add("server.base_url", "%q must be https when ui.enabled is true (http only for a loopback host)", base)
	}
	if p := c.Metrics.Path; p == "/ui" || p == "/api" || strings.HasPrefix(p, "/ui/") || strings.HasPrefix(p, "/api/") {
		v.add("metrics.path", "%q collides with the web UI or admin API", p)
	}
}

// Bounds of the text the UI shows on every page, in characters: a title fits
// the header beside the mark, a banner a few lines of a phone.
const (
	maxUITitle    = 40
	maxBannerText = 300
)

func (v *validator) banner(b *Banner) {
	if b.Text == "" {
		v.add("ui.banner.text", "required when ui.banner is set")
	} else {
		v.plainText("ui.banner.text", b.Text, maxBannerText)
	}
	if b.Level != BannerInfo && b.Level != BannerWarning {
		v.add("ui.banner.level", "%q must be %s or %s", b.Level, BannerInfo, BannerWarning)
	}
	if b.URL == "" {
		return
	}
	switch u, err := url.Parse(b.URL); {
	case err != nil:
		v.add("ui.banner.url", "invalid URL: %v", err)
	case u.Scheme != "https" || u.Hostname() == "":
		v.add("ui.banner.url", "%q must be an absolute https URL", b.URL)
	case u.User != nil:
		v.add("ui.banner.url", "must not contain user info: everyone who opens the web UI can read it")
	}
}

// hiddenRune reports whether r ends a line, or changes a text without being
// seen: a control or format character (a bidi override shows the text in
// another order than it is written). The two joiners are format characters
// that Persian, Indic scripts and emoji are spelt with.
func hiddenRune(r rune) bool {
	const zwnj, zwj = '\u200c', '\u200d'
	return unicode.IsControl(r) || r == '\u2028' || r == '\u2029' || unicode.Is(unicode.Cf, r) && r != zwnj && r != zwj
}

// plainText checks a line of text shown to people: at most limit characters.
func (v *validator) plainText(path, s string, limit int) {
	switch {
	case !utf8.ValidString(s) || strings.ContainsFunc(s, hiddenRune):
		v.add(path, "must be one line without control characters or invisible ones, such as bidi overrides and zero-width spaces (a folded YAML string ends in a line break unless it starts with >-)")
	case strings.TrimSpace(s) != s:
		v.add(path, "must not start or end with whitespace")
	case utf8.RuneCountInString(s) > limit:
		v.add(path, "has %d characters, more than %d", utf8.RuneCountInString(s), limit)
	}
}

// maxConcurrentHashes bounds ui.local_users.max_concurrent_hashes: each
// hash costs about 19 MiB, so 64 is already more than a pod's memory limit
// allows for.
const maxConcurrentHashes = 64

func (v *validator) localUsers(u *UI, baseURL string) {
	const p = "ui.local_users."
	l := u.LocalUsers
	if l.Enabled && !u.Enabled {
		v.add(p+"enabled", "needs ui.enabled: true")
	}
	if l.MaxConcurrentHashes < 1 || l.MaxConcurrentHashes > maxConcurrentHashes {
		v.add(p+"max_concurrent_hashes", "%d must be 1 to %d", l.MaxConcurrentHashes, maxConcurrentHashes)
	}
	if !isEnvName(l.BootstrapAdminEnv) {
		v.add(p+"bootstrap_admin_env", "%q is not an environment variable name", l.BootstrapAdminEnv)
	}
	if d := l.PasswordMaxAge; d != 0 && d.Std() < MinPasswordMaxAge {
		v.add(p+"password_max_age", "must be 0 (off) or at least %s", MinPasswordMaxAge)
	}
	if n := len(l.MFA.KeyEnvs); n > MaxMFAKeys {
		v.add(p+"mfa.key_envs", "lists %d variables, at most %d", n, MaxMFAKeys)
	}
	for i, name := range l.MFA.KeyEnvs {
		switch at := fmt.Sprintf("%smfa.key_envs[%d]", p, i); {
		case !isEnvName(name):
			v.add(at, "%q is not an environment variable name", name)
		case slices.Contains(l.MFA.KeyEnvs[:i], name):
			v.add(at, "%q is listed twice", name)
		}
	}
	switch l.MFA.RequiredFor {
	case MFARequiredNone:
	case MFARequiredAdmins, MFARequiredAll:
		if len(l.MFA.KeyEnvs) == 0 {
			v.add(p+"mfa.required_for", "needs ui.local_users.mfa.key_envs: nobody can enrol without a key")
		}
	default:
		v.add(p+"mfa.required_for", "%q must be %q, %q or %q", l.MFA.RequiredFor, MFARequiredNone, MFARequiredAdmins, MFARequiredAll)
	}
	v.securityKeys(p+"mfa.security_keys", l.MFA, baseURL)
}

// securityKeys checks ui.local_users.mfa.security_keys.
func (v *validator) securityKeys(p string, m LocalMFA, baseURL string) {
	k := m.SecurityKeys
	switch k.UserVerification {
	case UserVerificationPreferred, UserVerificationRequired, UserVerificationDiscouraged:
	default:
		v.add(p+".user_verification", "%q must be %q, %q or %q", k.UserVerification, UserVerificationPreferred, UserVerificationRequired, UserVerificationDiscouraged)
	}
	if !k.Enabled {
		return
	}
	if len(m.KeyEnvs) == 0 {
		v.add(p+".enabled", "needs ui.local_users.mfa.key_envs: a key is added beside an authenticator app, which nobody can set up without")
	}
	// A browser takes only a host name for the site a key belongs to.
	if u, err := url.Parse(baseURL); err == nil && u.Hostname() != "" {
		if _, err := netip.ParseAddr(u.Hostname()); err == nil {
			v.add(p+".enabled", "needs a host name in server.base_url, not the address %s: browsers register a key for a name only", u.Hostname())
		}
	}
}

// oidc checks the settings of an identity provider under the path p.
func (v *validator) oidc(p string, o *OIDC) {
	v.displayName(p+"display_name", o.DisplayName)
	switch {
	case o.Issuer == "":
		v.add(p+"issuer", "required")
	case checkURL(o.Issuer, true) != "":
		v.add(p+"issuer", "%s", checkURL(o.Issuer, true))
	case !httpsOrLoopback(o.Issuer):
		v.add(p+"issuer", "%q must be https (http only for a loopback host)", o.Issuer)
	}
	if o.ClientID == "" {
		v.add(p+"client_id", "required")
	} else if !isToken(o.ClientID) {
		v.add(p+"client_id", "%q contains whitespace or control characters", o.ClientID)
	}
	if !isEnvName(o.ClientSecretEnv) {
		v.add(p+"client_secret_env", "%q is not an environment variable name", o.ClientSecretEnv)
	}
	if !slices.Contains(o.Scopes, "openid") {
		v.add(p+"scopes", "must include openid; omit it for the default %v", DefaultOIDCScopes)
	}
	for i, s := range o.Scopes {
		sp := fmt.Sprintf("%sscopes[%d]", p, i)
		switch {
		case !isToken(s):
			v.add(sp, "%q must be non-empty with no whitespace or control characters", s)
		case slices.Index(o.Scopes, s) < i:
			v.add(sp, "%q is listed twice", s)
		}
	}
	if !isToken(o.GroupsClaim) {
		v.add(p+"groups_claim", "%q must be a claim name such as groups or roles", o.GroupsClaim)
	}
	if len(o.AdminGroups) == 0 && len(o.ViewerGroups) == 0 {
		v.add(p+"admin_groups", "admin_groups or viewer_groups must list at least one %s value; nobody could sign in otherwise", o.GroupsClaim)
	}
	v.groupValues(p+"admin_groups", o.AdminGroups)
	v.groupValues(p+"viewer_groups", o.ViewerGroups)
}

// groupValues checks a list of groups-claim values at path.
func (v *validator) groupValues(path string, values []string) {
	for i, g := range values {
		gp := fmt.Sprintf("%s[%d]", path, i)
		switch {
		case g == "" || strings.TrimSpace(g) != g || !utf8.ValidString(g) || strings.ContainsFunc(g, unicode.IsControl):
			v.add(gp, "%q must be non-empty with no leading or trailing whitespace or control characters", g)
		case slices.Index(values, g) < i:
			v.add(gp, "%q is listed twice", g)
		}
	}
}

func (v *validator) runtimeRepositories(r *RuntimeRepositories, c *Config) {
	if r.PollInterval <= 0 {
		v.add("runtime_repositories.poll_interval", "must be positive")
	}
	if len(r.CredentialEnv) == 0 {
		return
	}
	reserved := c.reservedSecretEnv()
	seen := make(map[string]bool, len(r.CredentialEnv))
	for i, name := range r.CredentialEnv {
		p := fmt.Sprintf("runtime_repositories.credential_env[%d]", i)
		switch what, taken := reserved[name]; {
		case !isEnvName(name):
			v.add(p, "%q is not an environment variable name", name)
		case seen[name]:
			v.add(p, "%q is listed twice", name)
		case taken:
			v.add(p, "%q holds the %s: a runtime repository's admin could send it to an upstream of their choosing; list only variables that hold upstream credentials", name, what)
		}
		seen[name] = true

	}
}

// reservedSecretEnv returns the environment variables c reads a secret
// other than an upstream credential from, each with what it holds. None of
// them may be in runtime_repositories.credential_env.
func (c *Config) reservedSecretEnv() map[string]string {
	out := map[string]string{}
	add := func(name, what string) {
		if name != "" {
			out[name] = what
		}
	}
	if pg := c.Storage.Metadata.Postgres; pg != nil {
		add(pg.DSNEnv, "Postgres connection string (storage.metadata.postgres.dsn_env)")
	}
	for _, b := range c.Storage.Blobs() {
		if s3 := b.S3; s3 != nil {
			add(s3.AccessKeyIDEnv, "S3 access key ID ("+b.Setting+".s3.access_key_id_env)")
			add(s3.SecretAccessKeyEnv, "S3 secret access key ("+b.Setting+".s3.secret_access_key_env)")
			add(s3.SessionTokenEnv, "S3 session token ("+b.Setting+".s3.session_token_env)")
		}
		if a := b.Azure; a != nil {
			add(a.AccountKeyEnv, "Azure storage account key ("+b.Setting+".azure.account_key_env)")
		}
	}
	for _, o := range c.UI.SSO() {
		add(o.ClientSecretEnv, "OIDC client secret ("+o.Key()+".client_secret_env)")
	}
	for _, sp := range c.UI.SAMLProviders {
		add(sp.RequestSigningKeyEnv, "SAML request signing key ("+sp.Key()+".request_signing_key_env)")
	}
	if l := c.UI.LDAP; l != nil {
		add(l.BindPasswordEnv, "LDAP service account's password (ui.ldap.bind_password_env)")
	}
	if p := c.UI.ProxySignIn; p != nil {
		add(p.SecretEnv, "secret of the reverse proxy that signs people in (ui.proxy_sign_in.secret_env)")
	}
	if c.UI.LocalUsers.Enabled {
		add(c.UI.LocalUsers.BootstrapAdminEnv, "local admin bootstrap value (ui.local_users.bootstrap_admin_env)")
	}
	for _, name := range c.UI.LocalUsers.MFA.KeyEnvs {
		add(name, "key of the authenticator secrets (ui.local_users.mfa.key_envs)")
	}
	for _, name := range c.Replication.SigningKeyEnvs {
		add(name, "feed signing key (replication.signing_key_envs)")
	}
	for _, name := range c.Releases.SigningKeyEnvs {
		add(name, "release signing key (releases.signing_key_envs)")
	}
	for _, n := range c.Replication.Notify {
		add(n.SecretEnv, fmt.Sprintf("signing secret of replication target %q (replication.notify[].secret_env)", n.Name))
	}
	if rc := c.Replication.Config; rc != nil {
		add(rc.TokenEnv, "configuration replication token (replication.config.token_env)")
	}
	for _, k := range c.SigningKeys {
		for _, name := range k.KeyEnvs {
			add(name, fmt.Sprintf("signing key %q (signing_keys[].key_envs)", k.Name))
		}
		if k.Vault != nil {
			add(k.Vault.TokenEnv, fmt.Sprintf("Vault token of signing key %q (signing_keys[].vault.token_env)", k.Name))
		}
	}
	for _, w := range c.Webhooks.Endpoints {
		add(w.SecretEnv, fmt.Sprintf("signing secret of webhook %q (webhooks.endpoints[].secret_env)", w.Name))
	}
	for _, name := range c.Webhooks.Runtime.KeyEnvs {
		add(name, "key of the runtime webhooks' signing secrets (webhooks.runtime.key_envs)")
	}
	add(c.Notifications.SMTP.PasswordEnv, "mail server password (notifications.smtp.password_env)")
	for _, name := range c.Audit.Chain.SigningKeyEnvs {
		add(name, "audit chain signing key (audit.chain.signing_key_envs)")
	}
	for _, s := range c.Audit.Forward {
		add(s.AuthorizationEnv, fmt.Sprintf("credential of audit sink %q (audit.forward[].authorization_env)", s.Name))
	}
	for _, r := range c.Repositories {
		if cr := r.Upstream.Credentials; cr != nil && cr.AWSECR != nil && cr.AWSECR.Source == S3CredentialsEnv {
			id, secret, session := cr.AWSECR.KeyEnvs()
			add(id, fmt.Sprintf("AWS access key ID of repository %q (upstream.credentials.aws_ecr)", r.Name))
			add(secret, fmt.Sprintf("AWS secret access key of repository %q (upstream.credentials.aws_ecr)", r.Name))
			add(session, fmt.Sprintf("AWS session token of repository %q (upstream.credentials.aws_ecr)", r.Name))
		}
		add(r.Upstream.ProxyUsernameEnv, fmt.Sprintf("proxy username of repository %q (upstream.proxy_username_env)", r.Name))
		add(r.Upstream.ProxyPasswordEnv, fmt.Sprintf("proxy password of repository %q (upstream.proxy_password_env)", r.Name))
		if r.Apt != nil {
			add(r.Apt.SigningKeyEnv, fmt.Sprintf("signing key of repository %q (apt.signing_key_env)", r.Name))
			for _, name := range r.Apt.SigningKeyEnvs {
				add(name, fmt.Sprintf("signing key of repository %q (apt.signing_key_envs)", r.Name))
			}
		}
		if r.RPM != nil {
			add(r.RPM.SigningKeyEnv, fmt.Sprintf("signing key of repository %q (rpm.signing_key_env)", r.Name))
			for _, name := range r.RPM.SigningKeyEnvs {
				add(name, fmt.Sprintf("signing key of repository %q (rpm.signing_key_envs)", r.Name))
			}
		}
		if r.APK != nil {
			add(r.APK.SigningKeyEnv, fmt.Sprintf("signing key of repository %q (apk.signing_key_env)", r.Name))
			for _, name := range r.APK.SigningKeyEnvs {
				add(name, fmt.Sprintf("signing key of repository %q (apk.signing_key_envs)", r.Name))
			}
		}
		if r.Hex != nil {
			add(r.Hex.SigningKeyEnv, fmt.Sprintf("signing key of repository %q (hex.signing_key_env)", r.Name))
		}
		if r.Terraform != nil {
			add(r.Terraform.SigningKeyEnv, fmt.Sprintf("signing key of repository %q (terraform.signing_key_env)", r.Name))
		}
		if r.Replication != nil {
			add(r.Replication.TokenEnv, fmt.Sprintf("replication token of repository %q (replication.token_env)", r.Name))
			add(r.Replication.NotifySecretEnv, fmt.Sprintf("notification secret of repository %q (replication.notify_secret_env)", r.Name))
		}
	}
	return out
}

// httpsOrLoopback reports whether the URL s (which passed checkURL) is https,
// or http on a loopback host, which only tests use.
func httpsOrLoopback(s string) bool {
	u, err := url.Parse(s)
	if err != nil {
		return false
	}
	return u.Scheme == "https" || u.Scheme == "http" && IsLoopbackHost(u.Hostname())
}

// IsLoopbackHost reports whether host (a hostname or IP address without
// port or brackets) is "localhost" or a loopback IP address. The web UI
// accepts plain http and drops the Secure cookie attribute only for such a
// host, so that tests can run without TLS while a real deployment cannot.
func IsLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().IsLoopback()
}

// IsSHA256Hex reports whether s is 64 lowercase hexadecimal characters, the
// form `stowhouse token hash` prints.
func IsSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// checkURL returns "" if s is an absolute http or https URL with a host and no
// user info, query or fragment, and a message saying what is wrong otherwise.
// Unless allowPath is set, the path must be empty or "/".
func checkURL(s string, allowPath bool) string {
	u, err := url.Parse(s)
	switch {
	case err != nil:
		return fmt.Sprintf("invalid URL: %v", err)
	case u.Scheme != "http" && u.Scheme != "https":
		return fmt.Sprintf("%q must be an http or https URL", s)
	case u.Host == "" || u.Opaque != "":
		return fmt.Sprintf("%q has no host", s)
	case u.User != nil:
		return fmt.Sprintf("%q must not contain user info; reference credentials through an _env field", s)
	case u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(s, "#"):
		return fmt.Sprintf("%q must not contain a query or fragment", s)
	case !allowPath && u.Path != "" && u.Path != "/":
		return fmt.Sprintf("%q must not contain a path", s)
	}
	return ""
}

// hasDotSegment reports whether the path of the URL s has a "." or ".."
// segment once it is decoded, so "%2e%2e" and a ".." behind "%2F" count. A
// client removes such segments before it sends a request (RFC 3986, section
// 5.2.4; the WHATWG URL parser also treats the encoded forms as dots), so a
// URL the server builds from s would name a path that no client asks for.
func hasDotSegment(s string) bool {
	u, err := url.Parse(s)
	if err != nil {
		return false
	}
	for seg := range strings.SplitSeq(u.Path, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

// checkName returns "" if s is a valid repository or rule name, and a message
// otherwise. See Repository.Name.
func checkName(s string) string {
	if s == "" {
		return "required"
	}
	if len(s) > 64 {
		return fmt.Sprintf("%q is longer than 64 characters", s)
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case (c == '.' || c == '_' || c == '-') && i > 0:
		default:
			return fmt.Sprintf("%q must be lowercase letters, digits, '.', '_' and '-', starting with a letter or digit", s)
		}
	}
	return ""
}

func isBucketName(s string) bool {
	if len(s) < 3 || len(s) > 63 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		alnum := c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
		if !alnum && (c != '.' && c != '-' || i == 0 || i == len(s)-1) {
			return false
		}
	}
	return true
}

func isEnvName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '_', c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z':
		case c >= '0' && c <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}

// isToken reports whether s is non-empty, valid UTF-8 and free of whitespace
// and control characters.
func isToken(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		if r == unicode.ReplacementChar && !strings.HasPrefix(s[i:], "�") {
			return false
		}
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return false
		}
	}
	return true
}
