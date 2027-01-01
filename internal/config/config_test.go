package config

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

const minimal = `file_definitions_enabled: true
version: 1
auth: {anonymous_read: true}
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
  - name: npm
    format: npm
    type: proxy
    upstream: {url: "https://registry.npmjs.org"}
`

func mustParse(t testing.TB, s string) *Config {
	t.Helper()
	cfg, err := Parse(strings.NewReader(s))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return cfg
}

func TestFileDefinitionsOptIn(t *testing.T) {
	bootstrap, _, _ := strings.Cut(minimal, "repositories:")
	bootstrap = strings.Replace(bootstrap, "file_definitions_enabled: true\n", "", 1)
	bootstrap += "runtime_repositories: {enabled: true}\n"
	cfg := mustParse(t, bootstrap)
	if cfg.FileDefinitionsEnabled || len(cfg.Repositories) != 0 || len(cfg.Policy.Rules) != 0 {
		t.Fatal("expected an empty API-managed configuration")
	}

	for _, tc := range []struct {
		path       string
		definition string
	}{
		{"repositories", "repositories: [{name: npm, format: npm, type: hosted}]\n"},
		{"policy.rules", "policy: {rules: [{name: age, type: min-age, min_age: 7d}]}\n"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			src := bootstrap + tc.definition
			_, err := Parse(strings.NewReader(src))
			var field *FieldError
			if !errors.As(err, &field) || field.Path != tc.path || !strings.Contains(err.Error(), "file_definitions_enabled: true") {
				t.Fatalf("expected an opt-in error for %s, got %v", tc.path, err)
			}
			mustParse(t, src+"file_definitions_enabled: true\n")
		})
	}
}

func TestLoadExample(t *testing.T) {
	cfg, err := Load(filepath.Join("..", "..", "examples", "stowhouse.yaml"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.Repositories) != 20 {
		t.Fatalf("got %d repositories, want 20", len(cfg.Repositories))
	}
	if r, ok := cfg.Repository("huggingface"); !ok || r.Format != FormatHuggingFace || r.Upstream.MaxArtifactBytes != DefaultHuggingFaceMaxArtifactBytes ||
		!slices.Contains(r.Upstream.ArtifactHosts, "cdn-lfs.hf.co") || r.HuggingFace == nil || len(r.HuggingFace.RefuseFiles) != 5 {
		t.Fatalf(`Repository("huggingface") = %+v`, r)
	}
	if _, refused := r0(cfg, "huggingface").HuggingFace.RefusesFile("pytorch_model.bin"); !refused {
		t.Error("the example's refuse_files lets pytorch_model.bin through")
	}
	if _, refused := r0(cfg, "huggingface").HuggingFace.RefusesFile("onnx/model.safetensors"); refused {
		t.Error("the example's refuse_files refuses a safetensors file")
	}
	if r, ok := cfg.Repository("lfs"); !ok || r.Format != FormatGitLFS || r.Type != TypeHosted || r.Hosted.MaxUploadBytes != DefaultLargeFileMaxUploadBytes {
		t.Fatalf(`Repository("lfs") = %+v`, r)
	}
	if r, ok := cfg.Repository("github-tool"); !ok || r.Format != FormatGeneric || r.Type != TypeProxy || r.Generic == nil || len(r.Generic.Immutable) != 1 {
		t.Fatalf(`Repository("github-tool") = %+v`, r)
	}
	for name, format := range map[string]string{"go-internal": FormatGo, "cargo-internal": FormatCargo} {
		if r, ok := cfg.Repository(name); !ok || r.Format != format || r.Type != TypeHosted || r.Hosted == nil ||
			r.Hosted.Deployment != DeployDisableRedeploy {
			t.Fatalf("Repository(%q) = %+v", name, r)
		}
	}
	if rpms, ok := cfg.Repository("rpms"); !ok || rpms.RPM == nil || rpms.RPM.SigningKeyEnv != "STOWHOUSE_RPM_SIGNING_KEY" {
		t.Fatalf(`Repository("rpms") = %+v`, rpms)
	}
	if debs, ok := cfg.Repository("debs"); !ok || debs.Apt == nil || debs.Apt.SigningKeyEnv != "STOWHOUSE_APT_SIGNING_KEY" {
		t.Fatalf(`Repository("debs") = %+v`, debs)
	}
	if deb, ok := cfg.Repository("debian"); !ok || deb.Apt == nil || !deb.Apt.CheckValidUntil ||
		!slices.Equal(deb.Apt.Architectures, DefaultAptArchitectures) {
		t.Fatalf(`Repository("debian") = %+v`, deb)
	}
	if r, ok := cfg.Repository("rocky9-baseos"); !ok || r.RPM == nil || !r.RPM.FilterMetadata || len(r.RPM.KeyringFiles) != 1 {
		t.Fatalf(`Repository("rocky9-baseos") = %+v`, r)
	}
	if mvn, ok := cfg.Repository("maven"); !ok || mvn.Upstream.URL != DefaultMavenCentralURL {
		t.Fatalf(`Repository("maven") = %+v`, mvn)
	}
	if img, ok := cfg.Repository("images"); !ok || img.Hosted.MaxUploadBytes != DefaultOCIMaxUploadBytes || img.OCI == nil ||
		!slices.Equal(img.OCI.ImmutableTags, []string{"v*"}) {
		t.Fatalf(`Repository("images") = %+v`, img)
	}
	if npmInt, ok := cfg.Repository("npm-internal"); !ok || npmInt.Hosted == nil || npmInt.Hosted.Deployment != DeployDisableRedeploy ||
		npmInt.Hosted.MaxUploadBytes != DefaultMaxUploadBytes {
		t.Fatalf(`Repository("npm-internal") = %+v`, npmInt)
	}
	if all, ok := cfg.Repository("npm-all"); !ok || all.Group == nil || !slices.Equal(all.Group.Members, []string{"npm-internal", "npm"}) ||
		all.Group.WritableMember != "npm-internal" {
		t.Fatalf(`Repository("npm-all") = %+v`, all)
	}
	cargoRepo, ok := cfg.Repository("cargo")
	if !ok || cargoRepo.Upstream.URL != DefaultCargoIndexURL ||
		!slices.Equal(cargoRepo.Upstream.ArtifactHosts, []string{DefaultCargoArtifactHost}) {
		t.Fatalf(`Repository("cargo") = %+v`, cargoRepo)
	}
	goRepo, ok := cfg.Repository("go")
	if !ok || goRepo.Go == nil || goRepo.Go.SumDB.PublicKey != DefaultGoSumDBKey ||
		!slices.Equal(goRepo.Go.PrivatePatterns, []string{"*.corp.example.com"}) {
		t.Fatalf(`Repository("go") = %+v`, goRepo)
	}
	pypi, ok := cfg.Repository("pypi")
	if !ok {
		t.Fatal(`Repository("pypi") not found`)
	}
	if got, want := pypi.Upstream.MaxStale.Std(), 72*time.Hour; got != want {
		t.Errorf("pypi max_stale = %v, want %v", got, want)
	}
	if got, want := pypi.Upstream.Timeout.Std(), defaultUpstreamTimeout; got != want {
		t.Errorf("pypi timeout = %v, want default %v", got, want)
	}
	rules := cfg.RulesFor(pypi)
	if len(rules) != 2 || rules[0].Type != RuleOSVMalicious || rules[1].Type != RuleMinAge {
		t.Fatalf("RulesFor(pypi) = %+v", rules)
	}
	if got, want := rules[1].MinAge.Std(), 7*24*time.Hour; got != want {
		t.Errorf("min_age = %v, want %v", got, want)
	}
	if rules[1].OnError != FailOpen || rules[0].OnError != FailClosed {
		t.Errorf("on_error = %q, %q", rules[0].OnError, rules[1].OnError)
	}
}

func TestLoadMissingFile(t *testing.T) {
	_, err := Load(filepath.Join(t.TempDir(), "absent.yaml"))
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Load error = %v, want os.ErrNotExist", err)
	}
}

func TestParseDefaults(t *testing.T) {
	cfg := mustParse(t, minimal+`
policy:
  rules:
    - {name: mal, type: osv-malicious}
`)
	if cfg.Server.Listen != ":8080" {
		t.Errorf("listen = %q", cfg.Server.Listen)
	}
	if cfg.Server.ShutdownDrainDelay != Duration(5*time.Second) {
		t.Errorf("shutdown_drain_delay = %v, want 5s", cfg.Server.ShutdownDrainDelay)
	}
	if cfg.Server.MetadataCacheMemory != 64<<20 {
		t.Errorf("metadata_cache_memory = %d, want 64 MiB", cfg.Server.MetadataCacheMemory)
	}
	if cfg.Server.GroupMergeMemory != 1<<30 {
		t.Errorf("group_merge_memory = %d, want 1 GiB", cfg.Server.GroupMergeMemory)
	}
	if cfg.Server.DecompressMemory != 256<<20 {
		t.Errorf("decompress_memory = %d, want 256 MiB", cfg.Server.DecompressMemory)
	}
	if !cfg.Server.AccessLog || cfg.Server.AccessLogProbes {
		t.Errorf("access_log = %t, access_log_probes = %t; want true, false", cfg.Server.AccessLog, cfg.Server.AccessLogProbes)
	}
	wantPG := PostgresMetadata{DSNEnv: "STOWHOUSE_POSTGRES_DSN", MaxConns: 16, ConnMaxLifetime: Duration(time.Hour), Schema: "public"}
	if m := cfg.Storage.Metadata; m.Type != MetadataPostgres || m.Postgres == nil || *m.Postgres != wantPG {
		t.Errorf("metadata = %+v, postgres %+v; want %+v", m, m.Postgres, wantPG)
	}
	want := defaultUpstream()
	want.URL = "https://registry.npmjs.org"
	if got := cfg.Repositories[0].Upstream; !reflect.DeepEqual(got, want) {
		t.Errorf("upstream = %+v, want %+v", got, want)
	}
	if got := cfg.Policy.Rules[0].OnError; got != FailClosed {
		t.Errorf("on_error = %q, want %q", got, FailClosed)
	}
	if got := cfg.Policy.DecisionCacheTTL.Std(); got != defaultDecisionCacheTTL {
		t.Errorf("decision_cache_ttl = %v", got)
	}
	if got := cfg.Policy.GCInterval.Std(); got != 15*time.Minute {
		t.Errorf("gc_interval = %v", got)
	}
	if got := cfg.OSV.MaxDownloadBytes; got != 4<<30 {
		t.Errorf("osv.max_download_bytes = %d", got)
	}
	if !cfg.OSV.Enabled || cfg.OSV.URL != DefaultOSVURL || !slices.Equal(cfg.OSV.Ecosystems, []string{"npm"}) {
		t.Errorf("osv = %+v", cfg.OSV)
	}
	if cfg.Audit.Output != AuditStderr {
		t.Errorf("audit output = %q", cfg.Audit.Output)
	}
	if !cfg.Metrics.Enabled || cfg.Metrics.Path != "/metrics" {
		t.Errorf("metrics = %+v", cfg.Metrics)
	}
}

func TestParseOverrides(t *testing.T) {
	tests := []struct {
		name  string
		extra string
		check func(*Config) bool
	}{
		{
			name: "explicit zero durations are kept",
			extra: `    upstream: {url: "https://r.example", max_stale: 0, negative_ttl: 0s, metadata_ttl: "0"}
`,
			check: func(c *Config) bool {
				u := c.Repositories[1].Upstream
				return u.MaxStale == 0 && u.NegativeTTL == 0 && u.MetadataTTL == 0 &&
					u.Timeout == Duration(defaultUpstreamTimeout) && u.Breaker.FailureThreshold == defaultFailureThreshold
			},
		},
		{
			name: "breaker partially set",
			extra: `    upstream: {url: "https://r.example", breaker: {open_for: 1m}}
`,
			check: func(c *Config) bool {
				b := c.Repositories[1].Upstream.Breaker
				return b.OpenFor == Duration(time.Minute) && b.FailureThreshold == defaultFailureThreshold
			},
		},
		{
			name: "merge key in upstream",
			extra: `    upstream:
      <<: {timeout: 5s}
      url: "https://r.example"
`,
			check: func(c *Config) bool { return c.Repositories[1].Upstream.Timeout == Duration(5*time.Second) },
		},
		{
			name: "pypi artifact_hosts default; npm none",
			extra: `    upstream: {url: "https://pypi.org"}
`,
			check: func(c *Config) bool {
				return c.Repositories[0].Upstream.ArtifactHosts == nil &&
					slices.Equal(c.Repositories[1].Upstream.ArtifactHosts, []string{DefaultPyPIArtifactHost})
			},
		},
		{
			name: "explicit empty artifact_hosts is kept",
			extra: `    upstream: {url: "https://mirror.example", artifact_hosts: []}
`,
			check: func(c *Config) bool {
				h := c.Repositories[1].Upstream.ArtifactHosts
				return h != nil && len(h) == 0
			},
		},
		{
			name: "explicit artifact_hosts replace the default",
			extra: `    upstream: {url: "https://mirror.example", artifact_hosts: [files.example, cdn.files.example]}
`,
			check: func(c *Config) bool {
				return slices.Equal(c.Repositories[1].Upstream.ArtifactHosts, []string{"files.example", "cdn.files.example"})
			},
		},
		{
			name: "omitted upstream block on a second repo gets defaults before validation",
			extra: `    upstream: {url: "https://r.example"}
osv: {enabled: false}
metrics: {enabled: false}
`,
			check: func(c *Config) bool {
				return !c.OSV.Enabled && !c.Metrics.Enabled && slices.Equal(c.OSV.Ecosystems, []string{"PyPI", "npm"})
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := mustParse(t, minimal+`  - name: py
    format: pypi
    type: proxy
`+tt.extra)
			if !tt.check(cfg) {
				t.Errorf("check failed: %+v", cfg)
			}
		})
	}
}

func TestParseS3Defaults(t *testing.T) {
	cfg := mustParse(t, strings.Replace(minimal, "{type: fs, fs: {path: /data/blobs}}",
		"{type: s3, s3: {region: us-east-1, bucket: blobs, path_style: true, endpoint: 'http://minio:9000'}}", 1))
	s3 := cfg.Storage.Blob.S3
	if s3 == nil || s3.AccessKeyIDEnv != "AWS_ACCESS_KEY_ID" || s3.SecretAccessKeyEnv != "AWS_SECRET_ACCESS_KEY" ||
		s3.SessionTokenEnv != "AWS_SESSION_TOKEN" || !s3.PathStyle || s3.Credentials != S3CredentialsEnv {
		t.Fatalf("s3 = %+v", s3)
	}
}

func TestParseDecodeErrors(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"empty", "", "file is empty"},
		{"comment only", "# nothing\n", "file is empty"},
		{"unknown top-level field", minimal + "extra: 1\n", "field extra not found"},
		{"unknown repository field", minimal + "    formt: npm\n", "field formt not found"},
		{"unknown upstream field", strings.Replace(minimal, `upstream: {url:`, `upstream: {timeuot: 5s, url:`, 1), "field timeuot not found in type config.upstream"},
		{"unknown breaker field", strings.Replace(minimal, `upstream: {url:`, `upstream: {breaker: {treshold: 1}, url:`, 1), "field treshold not found in type config.Breaker"},
		{"unknown field through merge key", strings.Replace(minimal, `upstream: {url:`, `upstream: {<<: {bogus: 1}, url:`, 1), "field bogus not found"},
		{"duplicate key", minimal + "version: 1\n", `mapping key "version" already defined`},
		{"wrong type", strings.Replace(minimal, "version: 1", "version: one", 1), "cannot unmarshal"},
		{"two documents", minimal + "---\nversion: 1\n", "more than one YAML document"},
		{"bad duration", strings.Replace(minimal, `upstream: {url:`, `upstream: {timeout: 5 minutes, url:`, 1), `invalid duration "5 minutes"`},
		{"duration not a scalar", strings.Replace(minimal, `upstream: {url:`, `upstream: {timeout: [1], url:`, 1), "duration must be a string"},
		{"not a mapping", "- 1\n", "cannot unmarshal"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(tt.in))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Parse error = %v, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestParseTooLarge(t *testing.T) {
	in := minimal + "#" + strings.Repeat("x", MaxFileSize) + "\n"
	_, err := Parse(strings.NewReader(in))
	if err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("Parse error = %v", err)
	}
}

// fieldPaths returns the Path of every *FieldError joined into err.
func fieldPaths(err error) []string {
	var paths []string
	var walk func(error)
	walk = func(e error) {
		if j, ok := e.(interface{ Unwrap() []error }); ok {
			for _, x := range j.Unwrap() {
				walk(x)
			}
			return
		}
		if fe, ok := errors.AsType[*FieldError](e); ok {
			paths = append(paths, fe.Path)
		}
	}
	if err != nil {
		walk(err)
	}
	return paths
}

func TestValidate(t *testing.T) {
	base := `
policy:
  rules:
    - {name: mal, type: osv-malicious}
    - {name: age, type: min-age, min_age: 3d}
`
	tests := []struct {
		name   string
		mutate func(*Config)
		want   []string
	}{
		{"valid", func(*Config) {}, nil},
		{"version", func(c *Config) { c.Version = 2 }, []string{"version"}},
		{"listen empty", func(c *Config) { c.Server.Listen = "" }, []string{"server.listen"}},
		{"listen no port", func(c *Config) { c.Server.Listen = "localhost" }, []string{"server.listen"}},
		{"listen bad port", func(c *Config) { c.Server.Listen = ":99999" }, []string{"server.listen"}},
		{"listen named port", func(c *Config) { c.Server.Listen = ":http" }, []string{"server.listen"}},
		{"listen ok", func(c *Config) { c.Server.Listen = "127.0.0.1:0" }, nil},
		{"shutdown_drain_delay negative", func(c *Config) { c.Server.ShutdownDrainDelay = Duration(-time.Second) }, []string{"server.shutdown_drain_delay"}},
		{"shutdown_drain_delay zero", func(c *Config) { c.Server.ShutdownDrainDelay = 0 }, nil},
		{"group_merge_memory zero", func(c *Config) { c.Server.GroupMergeMemory = 0 }, []string{"server.group_merge_memory"}},
		{"decompress_memory zero", func(c *Config) { c.Server.DecompressMemory = 0 }, []string{"server.decompress_memory"}},
		{"decompress_memory below one window", func(c *Config) { c.Server.DecompressMemory = MinDecompressMemory - 1 }, []string{"server.decompress_memory"}},
		{"metadata_cache_memory negative", func(c *Config) { c.Server.MetadataCacheMemory = -1 }, []string{"server.metadata_cache_memory"}},
		{"group_merge_memory negative", func(c *Config) { c.Server.GroupMergeMemory = -1 }, []string{"server.group_merge_memory"}},
		{"tls ok", func(c *Config) { c.Server.TLS = &TLS{CertFile: "/tls/tls.crt", KeyFile: "/tls/tls.key"} }, nil},
		{"tls ok with https base_url", func(c *Config) {
			c.Server.TLS, c.Server.BaseURL = &TLS{CertFile: "/tls/both.pem", KeyFile: "/tls/both.pem"}, "https://h.example:8443"
		}, nil},
		{"tls empty", func(c *Config) { c.Server.TLS = &TLS{} }, []string{"server.tls.cert_file", "server.tls.key_file"}},
		{"tls relative", func(c *Config) { c.Server.TLS = &TLS{CertFile: "tls.crt", KeyFile: "/tls/tls.key\n"} }, []string{"server.tls.cert_file", "server.tls.key_file"}},
		{"tls with http base_url", func(c *Config) {
			c.Server.TLS, c.Server.BaseURL = &TLS{CertFile: "/tls/tls.crt", KeyFile: "/tls/tls.key"}, "http://localhost:8080"
		}, []string{"server.base_url"}},
		{"base_url relative", func(c *Config) { c.Server.BaseURL = "/x" }, []string{"server.base_url"}},
		{"base_url userinfo", func(c *Config) { c.Server.BaseURL = "https://u:p@h" }, []string{"server.base_url"}},
		{"base_url query", func(c *Config) { c.Server.BaseURL = "https://h/?a=1" }, []string{"server.base_url"}},
		{"base_url empty fragment", func(c *Config) { c.Server.BaseURL = "https://h/#" }, []string{"server.base_url"}},
		{"base_url ok with path", func(c *Config) { c.Server.BaseURL = "https://h.example/stow" }, nil},
		{"base_url ok with dots in a segment", func(c *Config) { c.Server.BaseURL = "https://h.example/v1.2/.well/a..b" }, nil},
		{"base_url ok with repeated slash", func(c *Config) { c.Server.BaseURL = "https://h.example/stow//" }, nil},
		{"base_url dot-dot segment", func(c *Config) { c.Server.BaseURL = "https://h.example/stow/../packages" }, []string{"server.base_url"}},
		{"base_url dot segment", func(c *Config) { c.Server.BaseURL = "https://h.example/./stow" }, []string{"server.base_url"}},
		{"base_url trailing dot-dot", func(c *Config) { c.Server.BaseURL = "https://h.example/stow/.." }, []string{"server.base_url"}},
		{"base_url encoded dot-dot", func(c *Config) { c.Server.BaseURL = "https://h.example/stow/%2e%2E/packages" }, []string{"server.base_url"}},
		{"base_url half-encoded dot-dot", func(c *Config) { c.Server.BaseURL = "https://h.example/stow/.%2e/packages" }, []string{"server.base_url"}},
		{"base_url encoded dot", func(c *Config) { c.Server.BaseURL = "https://h.example/%2E/stow" }, []string{"server.base_url"}},
		{"base_url dot-dot behind an encoded slash", func(c *Config) { c.Server.BaseURL = "https://h.example/stow%2F..%2Fpackages" }, []string{"server.base_url"}},
		{"trusted_proxies ok", func(c *Config) { c.Server.TrustedProxies = []string{"10.0.0.0/8", "::1/128", "192.0.2.7/32"} }, nil},
		{"trusted_proxies bare ip", func(c *Config) { c.Server.TrustedProxies = []string{"10.0.0.1"} }, []string{"server.trusted_proxies[0]"}},
		{"trusted_proxies host bits", func(c *Config) { c.Server.TrustedProxies = []string{"10.0.0.0/8", "10.1.2.3/16"} }, []string{"server.trusted_proxies[1]"}},
		{"trusted_proxies garbage", func(c *Config) { c.Server.TrustedProxies = []string{"proxy"} }, []string{"server.trusted_proxies[0]"}},
		{"blob type missing", func(c *Config) { c.Storage.Blob.Type = "" }, []string{"storage.blob.type", "storage.blob.fs"}},
		{"blob type unknown", func(c *Config) { c.Storage.Blob.Type = "swift" }, []string{"storage.blob.type", "storage.blob.fs"}},
		{"fs path empty", func(c *Config) { c.Storage.Blob.FS.Path = "" }, []string{"storage.blob.fs.path"}},
		{"s3 without block", func(c *Config) { c.Storage.Blob = Blob{Type: BlobS3} }, []string{"storage.blob.s3"}},
		{"s3 block with fs type", func(c *Config) { c.Storage.Blob.S3 = validS3() }, []string{"storage.blob.s3"}},
		{"s3 ok", func(c *Config) { c.Storage.Blob = Blob{Type: BlobS3, S3: validS3()} }, nil},
		{"s3 temp_dir absolute", func(c *Config) {
			s3 := validS3()
			s3.TempDir = "/var/tmp/stowhouse"
			c.Storage.Blob = Blob{Type: BlobS3, S3: s3}
		}, nil},
		{"s3 temp_dir relative", func(c *Config) {
			s3 := validS3()
			s3.TempDir = "tmp"
			c.Storage.Blob = Blob{Type: BlobS3, S3: s3}
		}, []string{"storage.blob.s3.temp_dir"}},
		{"s3 fields", func(c *Config) {
			c.Storage.Blob = Blob{Type: BlobS3, S3: &S3Blob{
				Endpoint: "https://s3.example/bucket", Bucket: "Bad_Bucket", Prefix: "/p",
				AccessKeyIDEnv: "1X", SecretAccessKeyEnv: "OK", SessionTokenEnv: "A-B",
			}}
		}, []string{
			"storage.blob.s3.endpoint", "storage.blob.s3.region", "storage.blob.s3.bucket", "storage.blob.s3.prefix",
			"storage.blob.s3.access_key_id_env", "storage.blob.s3.session_token_env",
		}},
		{"s3 credentials sources", func(c *Config) {
			s3 := validS3()
			s3.Credentials = S3CredentialsWebIdentity
			s3.WebIdentity = S3WebIdentity{ //nolint:gosec // A token file's path, not a credential.
				RoleARN: "arn:aws:iam::123456789012:role/stowhouse", TokenFile: "/var/run/secrets/eks.amazonaws.com/serviceaccount/token",
				SessionName: "stowhouse+prod=1,a.b@c-d_e", STSEndpoint: "https://sts.eu-west-1.amazonaws.com",
			}
			c.Storage.Blob = Blob{Type: BlobS3, S3: s3}
		}, nil},
		{"s3 credentials pod identity", func(c *Config) {
			s3 := validS3()
			s3.Credentials = S3CredentialsPodIdentity
			//nolint:gosec // A token file's path, not a credential.
			s3.PodIdentity = S3PodIdentity{CredentialsURL: "http://169.254.170.23/v1/credentials", TokenFile: "/var/run/secrets/pods.eks.amazonaws.com/serviceaccount/eks-pod-identity-token"}
			c.Storage.Blob = Blob{Type: BlobS3, S3: s3}
		}, nil},
		{"s3 credentials instance metadata", func(c *Config) {
			s3 := validS3()
			s3.Credentials = S3CredentialsInstanceMetadata
			s3.InstanceMetadata = S3InstanceMetadata{Endpoint: "http://[fd00:ec2::254]"}
			c.Storage.Blob = Blob{Type: BlobS3, S3: s3}
		}, nil},
		{"s3 credentials unknown", func(c *Config) {
			s3 := validS3()
			s3.Credentials = "chain"
			c.Storage.Blob = Blob{Type: BlobS3, S3: s3}
		}, []string{"storage.blob.s3.credentials"}},
		{"s3 credentials settings of another source", func(c *Config) {
			s3 := validS3()
			s3.WebIdentity.RoleARN = "arn:aws:iam::123456789012:role/stowhouse"
			s3.InstanceMetadata.Endpoint = "http://169.254.169.254"
			c.Storage.Blob = Blob{Type: BlobS3, S3: s3}
		}, []string{"storage.blob.s3.web_identity", "storage.blob.s3.instance_metadata"}},
		{"s3 web identity fields", func(c *Config) {
			s3 := validS3()
			s3.Credentials = S3CredentialsWebIdentity
			s3.WebIdentity = S3WebIdentity{RoleARN: "stowhouse", TokenFile: "token", SessionName: "a b", STSEndpoint: "http://sts.example"}
			c.Storage.Blob = Blob{Type: BlobS3, S3: s3}
		}, []string{
			"storage.blob.s3.web_identity.role_arn", "storage.blob.s3.web_identity.token_file",
			"storage.blob.s3.web_identity.session_name", "storage.blob.s3.web_identity.sts_endpoint",
		}},
		{"s3 pod identity url off the node", func(c *Config) {
			s3 := validS3()
			s3.Credentials = S3CredentialsPodIdentity
			s3.PodIdentity = S3PodIdentity{CredentialsURL: "http://10.0.0.5/v1/credentials", TokenFile: "token"} //nolint:gosec // A path.
			c.Storage.Blob = Blob{Type: BlobS3, S3: s3}
		}, []string{"storage.blob.s3.pod_identity.credentials_url", "storage.blob.s3.pod_identity.token_file"}},
		{"s3 instance metadata endpoint", func(c *Config) {
			s3 := validS3()
			s3.Credentials = S3CredentialsInstanceMetadata
			s3.InstanceMetadata.Endpoint = "http://metadata.example.com"
			c.Storage.Blob = Blob{Type: BlobS3, S3: s3}
		}, []string{"storage.blob.s3.instance_metadata.endpoint"}},
		{"s3 instance metadata endpoint path", func(c *Config) {
			s3 := validS3()
			s3.Credentials = S3CredentialsInstanceMetadata
			s3.InstanceMetadata.Endpoint = "http://169.254.169.254/latest"
			c.Storage.Blob = Blob{Type: BlobS3, S3: s3}
		}, []string{"storage.blob.s3.instance_metadata.endpoint"}},
		{"metadata type", func(c *Config) { c.Storage.Metadata.Type = "sqlite" }, []string{"storage.metadata.type", "storage.metadata.postgres"}},
		{"metadata block missing", func(c *Config) { c.Storage.Metadata.Postgres = nil }, []string{"storage.metadata.postgres"}},
		{"postgres fields", func(c *Config) {
			c.Storage.Metadata.Postgres = &PostgresMetadata{DSNEnv: "1DSN", MaxConns: 1, MinConns: 2, ConnMaxLifetime: -1, Schema: "Public"}
		}, []string{
			"storage.metadata.postgres.dsn_env", "storage.metadata.postgres.max_conns", "storage.metadata.postgres.min_conns",
			"storage.metadata.postgres.conn_max_lifetime", "storage.metadata.postgres.schema",
		}},
		{"postgres max_conns too large", func(c *Config) { c.Storage.Metadata.Postgres.MaxConns = MaxPostgresConns + 1 }, []string{"storage.metadata.postgres.max_conns"}},
		{"postgres min_conns negative", func(c *Config) { c.Storage.Metadata.Postgres.MinConns = -1 }, []string{"storage.metadata.postgres.min_conns"}},
		{"postgres reserved schema", func(c *Config) { c.Storage.Metadata.Postgres.Schema = "pg_stow" }, []string{"storage.metadata.postgres.schema"}},
		{"postgres ok", func(c *Config) {
			c.Storage.Metadata.Postgres = &PostgresMetadata{DSNEnv: "PG_DSN", MaxConns: 2, MinConns: 2, ConnMaxLifetime: Duration(time.Minute), Schema: "_stow2"}
		}, nil},
		{"no repositories", func(c *Config) { c.Repositories = nil }, []string{"repositories"}},
		{"repo name", func(c *Config) { c.Repositories[0].Name = "NPM" }, []string{"repositories[0].name"}},
		{"repo name leading dash", func(c *Config) { c.Repositories[0].Name = "-npm" }, []string{"repositories[0].name"}},
		{"repo name too long", func(c *Config) { c.Repositories[0].Name = strings.Repeat("a", 65) }, []string{"repositories[0].name"}},
		{"repo name duplicate", func(c *Config) {
			c.Repositories = append(c.Repositories, c.Repositories[0])
		}, []string{"repositories[1].name"}},
		{"repo format", func(c *Config) { c.Repositories[0].Format = "cocoapods" }, []string{"repositories[0].format"}},
		{"repo format missing", func(c *Config) { c.Repositories[0].Format = "" }, []string{"repositories[0].format"}},
		{"repo type", func(c *Config) { c.Repositories[0].Type = "virtual" }, []string{"repositories[0].type"}},
		{"repo type missing", func(c *Config) { c.Repositories[0].Type = "" }, []string{"repositories[0].type"}},
		{"upstream url missing", func(c *Config) { c.Repositories[0].Upstream.URL = "" }, []string{"repositories[0].upstream.url"}},
		{"upstream url scheme", func(c *Config) { c.Repositories[0].Upstream.URL = "ftp://h" }, []string{"repositories[0].upstream.url"}},
		{"upstream url no host", func(c *Config) { c.Repositories[0].Upstream.URL = "https:///x" }, []string{"repositories[0].upstream.url"}},
		{"upstream numbers", func(c *Config) {
			u := &c.Repositories[0].Upstream
			u.Timeout, u.MetadataTTL, u.MaxStale, u.NegativeTTL = 0, -1, -1, -1
			u.MaxMetadataBytes, u.MaxArtifactBytes = -1, -1
			u.Breaker = Breaker{}
		}, []string{
			"repositories[0].upstream.timeout", "repositories[0].upstream.metadata_ttl",
			"repositories[0].upstream.max_stale", "repositories[0].upstream.negative_ttl",
			"repositories[0].upstream.max_metadata_bytes", "repositories[0].upstream.max_artifact_bytes",
			"repositories[0].upstream.breaker.failure_threshold", "repositories[0].upstream.breaker.open_for",
		}},
		{"artifact_hosts ok", func(c *Config) {
			c.Repositories[0].Upstream.ArtifactHosts = []string{"files.pythonhosted.org", "a-1.example", "localhost"}
		}, nil},
		{"artifact_hosts invalid", func(c *Config) {
			c.Repositories[0].Upstream.ArtifactHosts = []string{
				"https://files.example", "files.example/path", "files.example:443", "Files.Example",
				"", "-a.example", "a..example", "a.example", "a.example",
			}
		}, []string{
			"repositories[0].upstream.artifact_hosts[0]", "repositories[0].upstream.artifact_hosts[1]",
			"repositories[0].upstream.artifact_hosts[2]", "repositories[0].upstream.artifact_hosts[3]",
			"repositories[0].upstream.artifact_hosts[4]", "repositories[0].upstream.artifact_hosts[5]",
			"repositories[0].upstream.artifact_hosts[6]", "repositories[0].upstream.artifact_hosts[8]",
		}},
		{"policy ref unknown", func(c *Config) { c.Repositories[0].Policy = []string{"age", "nope"} }, []string{"repositories[0].policy[1]"}},
		{"policy ref duplicate", func(c *Config) { c.Repositories[0].Policy = []string{"age", "age"} }, []string{"repositories[0].policy[1]"}},
		{"osv rule with osv disabled", func(c *Config) { c.OSV.Enabled = false }, []string{"repositories[0].policy[0]"}},
		{"osv rule ecosystem not synced", func(c *Config) { c.OSV.Ecosystems = []string{"PyPI"} }, []string{"repositories[0].policy[0]"}},
		{"osv disabled skips its settings", func(c *Config) {
			c.Repositories[0].Policy = []string{"age"}
			c.OSV = OSV{Ecosystems: []string{}}
		}, nil},
		{"osv settings", func(c *Config) {
			c.OSV.URL = "osv"
			c.OSV.SyncInterval = 0
			c.OSV.Timeout = -1
			c.OSV.MaxDownloadBytes = 0
			c.OSV.Ecosystems = []string{"npm", "a/b", "npm", ""}
		}, []string{"osv.url", "osv.sync_interval", "osv.timeout", "osv.max_download_bytes", "osv.ecosystems[1]", "osv.ecosystems[2]", "osv.ecosystems[3]"}},
		{"rule fields", func(c *Config) {
			c.Policy.Rules = append(c.Policy.Rules,
				Rule{Name: "mal", Type: RuleOSVMalicious, MinAge: 1, OnError: FailOpen},
				Rule{Name: "x", Type: "license", OnError: "ignore"},
				Rule{Name: "y", Type: RuleMinAge, OnError: FailClosed},
				Rule{Name: "", OnError: FailClosed},
			)
		}, []string{
			"policy.rules[2].name", "policy.rules[2].min_age",
			"policy.rules[3].type", "policy.rules[3].on_error",
			"policy.rules[4].min_age",
			"policy.rules[5].name", "policy.rules[5].type",
		}},
		{"decision cache ttl", func(c *Config) { c.Policy.DecisionCacheTTL = -1 }, []string{"policy.decision_cache_ttl"}},
		{"gc interval zero", func(c *Config) { c.Policy.GCInterval = 0 }, []string{"policy.gc_interval"}},
		{"gc interval negative", func(c *Config) { c.Policy.GCInterval = -1 }, []string{"policy.gc_interval"}},
		{"osv max download negative", func(c *Config) { c.OSV.MaxDownloadBytes = -1 }, []string{"osv.max_download_bytes"}},
		{"audit relative path", func(c *Config) { c.Audit.Output = "audit.log" }, []string{"audit.output"}},
		{"audit empty", func(c *Config) { c.Audit.Output = "" }, []string{"audit.output"}},
		{"audit file ok", func(c *Config) { c.Audit.Output = "/var/log/stowhouse/audit.log" }, nil},
		{"metrics path relative", func(c *Config) { c.Metrics.Path = "metrics" }, []string{"metrics.path"}},
		{"metrics path query", func(c *Config) { c.Metrics.Path = "/m?x" }, []string{"metrics.path"}},
		{"metrics path collides", func(c *Config) { c.Metrics.Path = "/repository/npm" }, []string{"metrics.path"}},
		{"metrics path healthz", func(c *Config) { c.Metrics.Path = "/healthz" }, []string{"metrics.path"}},
		{"metrics path readyz", func(c *Config) { c.Metrics.Path = "/readyz" }, []string{"metrics.path"}},
		{"negative readiness grace", func(c *Config) { c.OSV.ReadinessGrace = -1 }, []string{"osv.readiness_grace"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := mustParse(t, minimal+"    policy: [mal, age]\n"+base)
			tt.mutate(cfg)
			err := cfg.Validate()
			got := fieldPaths(err)
			if !slices.Equal(got, tt.want) {
				t.Fatalf("Validate paths = %q, want %q\nerror: %v", got, tt.want, err)
			}
			if err != nil && !errors.Is(err, ErrInvalid) {
				t.Errorf("error %v does not wrap ErrInvalid", err)
			}
		})
	}
}

func validS3() *S3Blob {
	return &S3Blob{ //nolint:gosec // Environment variable names, not credentials.
		Region: "us-east-1", Bucket: "stowhouse-blobs",
		AccessKeyIDEnv: "AWS_ACCESS_KEY_ID", SecretAccessKeyEnv: "AWS_SECRET_ACCESS_KEY", SessionTokenEnv: "AWS_SESSION_TOKEN",
	}
}

func TestParseValidationErrorMessage(t *testing.T) {
	_, err := Parse(strings.NewReader(strings.Replace(minimal, "name: npm", "name: Bad Name", 1)))
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("Parse error = %v, want ErrInvalid", err)
	}
	if want := `config: repositories[0].name: "Bad Name" must be lowercase`; !strings.Contains(err.Error(), want) {
		t.Errorf("error %q does not contain %q", err, want)
	}
}

func TestParseDuration(t *testing.T) {
	const day = 24 * time.Hour
	tests := []struct {
		in      string
		want    time.Duration
		wantErr bool
	}{
		{in: "0", want: 0},
		{in: "0s", want: 0},
		{in: "90s", want: 90 * time.Second},
		{in: "1h30m", want: 90 * time.Minute},
		{in: "7d", want: 7 * day},
		{in: "1d12h", want: 36 * time.Hour},
		{in: "0d", want: 0},
		{in: "-5m", want: -5 * time.Minute},
		{in: "", wantErr: true},
		{in: "5", wantErr: true},
		{in: "d", wantErr: true},
		{in: "1.5d", wantErr: true},
		{in: "+1d", wantErr: true},
		{in: "-1d", wantErr: true},
		{in: "1d-5h", wantErr: true},
		{in: "1d+5h", wantErr: true},
		{in: "1dd", wantErr: true},
		{in: "1d 5h", wantErr: true},
		{in: "106752d", wantErr: true},
		{in: "106751d23h59m59s", wantErr: true},
		{in: "106751d", want: 106751 * day},
		{in: "99999999999999999999d", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got, err := ParseDuration(tt.in)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ParseDuration(%q) error = %v, wantErr %v", tt.in, err, tt.wantErr)
			}
			if err == nil && got.Std() != tt.want {
				t.Errorf("ParseDuration(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

func TestRepositoryEcosystems(t *testing.T) {
	tests := []struct{ format, eco, osv string }{
		{FormatNPM, "npm", "npm"},
		{FormatPyPI, "pypi", "PyPI"},
		{FormatCargo, "cargo", "crates.io"},
		{FormatMaven, "maven", "Maven"},
		{FormatRubyGems, "rubygems", "RubyGems"},
		{"oci", "oci", ""},
	}
	for _, tt := range tests {
		r := Repository{Format: tt.format}
		if r.Ecosystem() != tt.eco || r.OSVEcosystem() != tt.osv {
			t.Errorf("%s: Ecosystem %q OSVEcosystem %q, want %q %q", tt.format, r.Ecosystem(), r.OSVEcosystem(), tt.eco, tt.osv)
		}
	}
}

func TestParsePostgresBlock(t *testing.T) {
	withMeta := func(meta string) string {
		return strings.Replace(minimal, "  blob: {type: fs, fs: {path: /data/blobs}}\n",
			"  blob: {type: fs, fs: {path: /data/blobs}}\n  metadata: "+meta+"\n", 1)
	}
	cfg := mustParse(t, withMeta("{type: postgres, postgres: {schema: stow, min_conns: 2}}"))
	want := PostgresMetadata{DSNEnv: "STOWHOUSE_POSTGRES_DSN", MaxConns: 16, MinConns: 2, ConnMaxLifetime: Duration(time.Hour), Schema: "stow"}
	if got := cfg.Storage.Metadata.Postgres; got == nil || *got != want {
		t.Fatalf("postgres = %+v, want %+v", got, want)
	}
	if _, err := Parse(strings.NewReader(withMeta(`{postgres: {dsn: "postgres://u:p@h/db"}}`))); err == nil {
		t.Fatal("a dsn field in the file was accepted; the DSN must come from the environment")
	}
}

func TestIsPostgresSchemaName(t *testing.T) {
	for _, tt := range []struct {
		s    string
		want bool
	}{
		{"public", true},
		{"_x", true},
		{"stow_2", true},
		{strings.Repeat("a", 63), true},
		{"", false},
		{strings.Repeat("a", 64), false},
		{"2stow", false},
		{"Stow", false},
		{"pg_stow", false},
		{"stow-house", false},
		{`a"b`, false},
		{"a b", false},
	} {
		if got := IsPostgresSchemaName(tt.s); got != tt.want {
			t.Errorf("IsPostgresSchemaName(%q) = %v, want %v", tt.s, got, tt.want)
		}
	}
}

func TestTrustedProxyPrefixes(t *testing.T) {
	s := Server{TrustedProxies: []string{"10.0.0.0/8", "::1/128"}}
	got := s.TrustedProxyPrefixes()
	want := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("::1/128")}
	if !slices.Equal(got, want) {
		t.Errorf("TrustedProxyPrefixes() = %v, want %v", got, want)
	}
	if got := (Server{}).TrustedProxyPrefixes(); len(got) != 0 {
		t.Errorf("default TrustedProxyPrefixes() = %v, want none", got)
	}
}

func TestParseShutdownDrainDelayZero(t *testing.T) {
	cfg := mustParse(t, minimal+"server: {shutdown_drain_delay: 0s}\n")
	if cfg.Server.ShutdownDrainDelay != 0 || cfg.Server.Listen != ":8080" {
		t.Errorf("server = %+v, want drain delay 0 and default listen", cfg.Server)
	}
}

func TestParseAccessLogOff(t *testing.T) {
	cfg := mustParse(t, minimal+"server: {access_log: false, access_log_probes: true}\n")
	if cfg.Server.AccessLog || !cfg.Server.AccessLogProbes {
		t.Errorf("server = %+v, want access_log off and probes on", cfg.Server)
	}
}

func TestDryRunFor(t *testing.T) {
	repos := `
  - {name: inherit, format: npm, type: proxy, upstream: {url: "https://r.example"}}
  - {name: dry, format: npm, type: proxy, upstream: {url: "https://r.example"}, dry_run: true}
  - {name: enforce, format: npm, type: proxy, upstream: {url: "https://r.example"}, dry_run: false}
`
	base := `
version: 1
file_definitions_enabled: true
auth: {anonymous_read: true}
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:` + repos
	tests := []struct {
		name   string
		policy string
		want   map[string]bool
	}{
		{"default", "", map[string]bool{"inherit": false, "dry": true, "enforce": false}},
		{"global off", "policy: {dry_run: false}\n", map[string]bool{"inherit": false, "dry": true, "enforce": false}},
		{"global on", "policy: {dry_run: true}\n", map[string]bool{"inherit": true, "dry": true, "enforce": false}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := mustParse(t, base+tt.policy)
			for name, want := range tt.want {
				repo, ok := cfg.Repository(name)
				if !ok {
					t.Fatalf("repository %q missing", name)
				}
				if got := cfg.DryRunFor(repo); got != want {
					t.Errorf("DryRunFor(%s) = %t, want %t", name, got, want)
				}
			}
		})
	}
	if _, err := Parse(strings.NewReader(minimal + "    dry_run: maybe\n")); err == nil {
		t.Error("non-boolean repository dry_run accepted")
	}
	if _, err := Parse(strings.NewReader(minimal + "policy: {dry_run: 1}\n")); err == nil {
		t.Error("non-boolean policy.dry_run accepted")
	}
}

// TestOverrideListen checks the listen override replaces server.listen and
// is recorded, also on the copy a runtime merge makes, and that an empty
// address changes nothing.
func TestOverrideListen(t *testing.T) {
	c := &Config{Server: Server{Listen: ":8080"}}
	c.OverrideListen("")
	if c.Server.Listen != ":8080" || c.ListenOverridden() {
		t.Errorf("empty override: %q, overridden %v", c.Server.Listen, c.ListenOverridden())
	}
	c.OverrideListen("127.0.0.1:9090")
	if c.Server.Listen != "127.0.0.1:9090" || !c.ListenOverridden() || !c.WithRuntimeRepositories(nil).ListenOverridden() {
		t.Errorf("override: %q, overridden %v", c.Server.Listen, c.ListenOverridden())
	}
}

// r0 is the repository name of cfg, which has it.
func r0(cfg *Config, name string) Repository {
	r, _ := cfg.Repository(name)
	return r
}
