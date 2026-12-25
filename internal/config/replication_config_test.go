package config

import (
	"errors"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// configReplBase is a target of configuration replication; %s stands for
// the fields of its replication.config block.
const configReplBase = `version: 1
file_definitions_enabled: true
auth: {anonymous_read: true}
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
osv: {enabled: false}
runtime_repositories: {enabled: true}
policy:
  rules:
    - {name: age, type: min-age, min_age: 3d}
    - {name: malicious, type: osv-malicious}
replication: {config: {source_url: "https://src.example.com", %s}}
`

func TestConfigReplicationSettings(t *testing.T) {
	cfg := mustParse(t, strings.Replace(configReplBase, "%s", `token_env: T, rules: ["*"], repositories: ["npm-*", exact], required_policy: [age], upstream_hosts: [a.example.com, "b.example.com:8443"]`, 1))
	rc := cfg.Replication.Config
	if rc.Interval.Std() != DefaultConfigReplicationInterval {
		t.Errorf("interval = %v", rc.Interval)
	}
	if !rc.FollowsRule("anything") || !rc.FollowsRepository("npm-x") || !rc.FollowsRepository("exact") || rc.FollowsRepository("exactly") || rc.FollowsRepository("pypi") {
		t.Error("name patterns do not select what they name")
	}
	var none *RuntimeReplication
	if none.FollowsRule("x") || none.FollowsRepository("x") {
		t.Error("an installation that replicates no configuration follows something")
	}

	for _, tt := range []struct {
		name, fields string
		want         []string
	}{
		{"rules alone", `rules: ["*"]`, nil},
		{"file token", `rules: ["*"], token_file: /run/t, interval: 5s, trusted_keys: [/k.pem]`, nil},
		{"every allowance", `repositories: ["*"], required_policy: [], allow: [anonymous_read, credentials, dry_run, signing_keys, unverified]`, nil},
		{"nothing taken", `token_env: T`, []string{"replication.config"}},
		{"required policy not stated", `repositories: ["*"]`, []string{"replication.config.required_policy"}},
		{"unknown rule", `repositories: ["*"], required_policy: [nope]`, []string{"replication.config.required_policy[0]"}},
		{"both tokens", `rules: ["*"], token_env: T, token_file: /t`, []string{"replication.config"}},
		{"interval", `rules: ["*"], interval: 0s`, []string{"replication.config.interval"}},
		{"bad pattern", `rules: ["["]`, []string{"replication.config.rules[0]"}},
		{"pattern twice", `rules: [a, a]`, []string{"replication.config.rules[1]"}},
		{"unknown allowance", `rules: ["*"], allow: [everything]`, []string{"replication.config.allow[0]"}},
		{"bad hosts", `rules: ["*"], upstream_hosts: ["*.example.com", "https://a", "A.example.com", "a.example.com:443", "a/b", "", "u@a.example.com", "a:"]`, []string{
			"replication.config.upstream_hosts[0]", "replication.config.upstream_hosts[1]", "replication.config.upstream_hosts[2]", "replication.config.upstream_hosts[3]",
			"replication.config.upstream_hosts[4]", "replication.config.upstream_hosts[5]", "replication.config.upstream_hosts[6]", "replication.config.upstream_hosts[7]"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(strings.Replace(configReplBase, "%s", tt.fields, 1)))
			got := fieldPaths(err)
			if !slices.Equal(got, tt.want) {
				t.Errorf("refused at %v, want %v (%v)", got, tt.want, err)
			}
		})
	}

	for name, src := range map[string]string{
		"token over http":          strings.Replace(strings.Replace(configReplBase, "https://src", "http://src", 1), "%s", `token_env: T, rules: ["*"]`, 1),
		"no runtime repositories":  strings.Replace(strings.Replace(configReplBase, "runtime_repositories: {enabled: true}\n", "", 1), "%s", `rules: ["*"]`, 1),
		"serve_config, no source":  strings.Replace(strings.Replace(configReplBase, "{config:", "{serve_config: true, config:", 1), "%s", `rules: ["*"]`, 1),
		"token of another purpose": strings.Replace(strings.Replace(configReplBase, "{enabled: true}\n", "{enabled: true, credential_env: [T]}\n", 1), "%s", `token_env: T, rules: ["*"]`, 1),
	} {
		if _, err := Parse(strings.NewReader(src)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
}

// TestReplicatedRepositoryCheck: whatever would widen access or weaken a
// check is refused, each until its own allowance or host is listed.
func TestReplicatedRepositoryCheck(t *testing.T) {
	yes, no := true, false
	proxy := func(format, url string, edit func(*Repository)) Repository {
		r := Repository{Name: "x", Format: format, Type: TypeProxy, Upstream: DefaultUpstream()}
		r.Upstream.URL = url
		r = r.WithDefaults()
		if edit != nil {
			edit(&r)
		}
		return r
	}
	const ok = "https://ok.example.com"
	for _, tt := range []struct {
		name  string
		repo  Repository
		paths []string
		allow string
	}{
		{"plain", proxy(FormatNPM, ok, nil), nil, ""},
		{"own port", proxy(FormatNPM, "https://OK.example.com:443/x", nil), nil, ""},
		{"closed and enforced", proxy(FormatNPM, ok, func(r *Repository) { r.AnonymousRead, r.DryRun = &no, &no }), nil, ""},
		{"other host", proxy(FormatNPM, "https://evil.example.com", nil), []string{"upstream.url"}, ""},
		{"other port", proxy(FormatNPM, "https://ok.example.com:8443", nil), []string{"upstream.url"}, ""},
		{"no host", proxy(FormatNPM, "https:///x", nil), []string{"upstream.url"}, ""},
		{"http", proxy(FormatNPM, "http://ok.example.com", nil), []string{"upstream.url"}, AllowUnverified},
		{"artifact host by default", proxy(FormatPyPI, ok, nil), []string{"upstream.artifact_hosts[0]"}, ""},
		{"token realm", proxy(FormatOCI, ok, func(r *Repository) { r.Upstream.TokenRealmHosts = []string{"evil.example.com"} }), []string{"upstream.token_realm_hosts[0]"}, ""},
		{"anonymous read", proxy(FormatNPM, ok, func(r *Repository) { r.AnonymousRead = &yes }), []string{"anonymous_read"}, AllowAnonymousRead},
		{"dry run", proxy(FormatNPM, ok, func(r *Repository) { r.DryRun = &yes }), []string{"dry_run"}, AllowDryRun},
		{"credentials", proxy(FormatNPM, ok, func(r *Repository) { r.Upstream.Credentials = &UpstreamCredentials{Name: "x"} }), []string{"upstream.credentials"}, AllowCredentials},
		{"apt expired", proxy(FormatApt, ok, func(r *Repository) { r.Apt = &AptSettings{} }), []string{"apt.check_valid_until"}, AllowUnverified},
		{"rpm unsigned", proxy(FormatRPM, ok, func(r *Repository) { r.RPM = &RPMSettings{AllowSHA1: true} }), []string{"rpm.verify_repomd", "rpm.allow_sha1"}, AllowUnverified},
		{"maven unchecked", proxy(FormatMaven, ok, func(r *Repository) { r.Maven = &MavenSettings{} }), []string{"maven.require_checksums"}, AllowUnverified},
		{"apk key", proxy(FormatAPK, ok, func(r *Repository) { r.APK = &APKSettings{SigningKey: "k"} }), []string{"apk.signing_key"}, AllowSigningKeys},
		{"hex key", proxy(FormatHex, ok, func(r *Repository) { r.Hex = &HexSettings{SigningKey: "k"} }), []string{"hex.signing_key"}, AllowSigningKeys},
		{"go checksum database", proxy(FormatGo, ok, func(r *Repository) {
			r.Upstream.ArtifactHosts = nil
			r.Go = &GoSettings{SumDB: GoSumDB{Name: "mine", URL: ok, PublicKey: "mine+x"}}
		}), []string{"go.sumdb"}, AllowUnverified},
		{"open group", Repository{Name: "g", Format: FormatNPM, Type: TypeGroup, AnonymousRead: &yes, Group: &Group{}}, []string{"anonymous_read"}, AllowAnonymousRead},
		{"signing group", Repository{Name: "g", Format: FormatApt, Type: TypeGroup, Apt: &AptSettings{SigningKey: "k"}, Group: &Group{}}, []string{"apt.signing_key"}, AllowSigningKeys},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rc := &RuntimeReplication{UpstreamHosts: []string{"ok.example.com"}}
			got := fieldPaths(rc.CheckRepository(tt.repo))
			if !slices.Equal(got, tt.paths) {
				t.Fatalf("refused at %v, want %v", got, tt.paths)
			}
			if tt.allow == "" {
				return
			}
			rc.Allow = slices.DeleteFunc(slices.Clone(configReplicationAllows), func(a string) bool { return a == tt.allow })
			if rc.CheckRepository(tt.repo) == nil {
				t.Errorf("let in by the allowances other than %s", tt.allow)
			}
			rc.Allow = []string{tt.allow}
			if err := rc.CheckRepository(tt.repo); err != nil {
				t.Errorf("refused although %s is allowed: %v", tt.allow, err)
			}
		})
	}
}

// TestReplicatedPolicy: the target's rules come first and cannot be moved or
// dropped by the source; one that can judge nothing in the format is left
// out, one that lacks its feed here is not.
func TestReplicatedPolicy(t *testing.T) {
	cfg := mustParse(t, strings.Replace(configReplBase, "%s", `repositories: ["*"], required_policy: [age, malicious]`, 1))
	for _, tt := range []struct {
		format string
		policy []string
		want   []string
	}{
		{FormatNPM, nil, []string{"age", "malicious"}},
		{FormatNPM, []string{"theirs", "age"}, []string{"age", "malicious", "theirs"}},
		{FormatConda, []string{"theirs"}, []string{"age", "theirs"}},
	} {
		if got := cfg.ReplicatedPolicy(Repository{Name: "x", Format: tt.format, Type: TypeProxy, Policy: tt.policy}); !slices.Equal(got, tt.want) {
			t.Errorf("%s %v: policy = %v, want %v", tt.format, tt.policy, got, tt.want)
		}
	}
}

// TestReplicatedRepositoryFields fails on a new field of a repository until
// somebody has decided whether a replication source may set it. Checked:
// RuntimeReplication.CheckRepository judges it. File: MergeRuntimeRepository
// refuses it in a runtime repository. The rest neither opens the repository
// nor weakens a check, or is only for hosted repositories, which are not
// taken.
func TestReplicatedRepositoryFields(t *testing.T) {
	const checked, file, harmless, reference = "checked", "file only", "harmless", "must exist here"
	for _, tt := range []struct {
		typ  reflect.Type
		want map[string]string
	}{
		{reflect.TypeFor[Repository](), map[string]string{
			"Name": harmless, "Format": harmless, "Type": harmless, "Upstream": checked, "Go": checked, "Apt": checked, "RPM": checked, "APK": checked, "Hex": checked,
			"Maven": checked, "Terraform": harmless, "PyPI": harmless, "Generic": harmless, "HuggingFace": harmless, "Hosted": harmless, "Group": reference, "OCI": harmless,
			"Policy": reference, "DryRun": checked, "AnonymousRead": checked, "Retention": harmless, "Replication": file, "Quota": harmless, "Cache": harmless, "Trash": harmless,
		}},
		{reflect.TypeFor[Upstream](), map[string]string{
			"URL": checked, "Timeout": harmless, "MetadataTTL": harmless, "MaxStale": harmless, "NegativeTTL": harmless, "MaxMetadataBytes": harmless,
			"MaxArtifactBytes": harmless, "Breaker": harmless, "ArtifactHosts": checked, "Credentials": checked, "TokenRealmHosts": checked,
			"Include": harmless, "Exclude": harmless, "Offline": harmless, "ProxyURL": file, "ProxyUsernameEnv": file, "ProxyPasswordEnv": file,
			"CAFile": file, "ClientCertFile": file, "ClientKeyFile": file, "ForwardTraceparent": file,
		}},
		{reflect.TypeFor[GoSettings](), map[string]string{"SumDB": checked, "PrivatePatterns": harmless}},
		{reflect.TypeFor[GoSumDB](), map[string]string{"Name": checked, "URL": checked, "PublicKey": checked}},
		{reflect.TypeFor[AptSettings](), map[string]string{
			"KeyringFiles": file, "Keys": harmless, "Distributions": harmless, "Flat": harmless, "Architectures": harmless, "CheckValidUntil": checked,
			"Component": harmless, "Components": harmless, "SigningKeyEnv": file, "SigningKeyEnvs": file, "SigningKey": checked, "Contents": harmless, "ValidUntil": harmless,
		}},
		{reflect.TypeFor[RPMSettings](), map[string]string{
			"KeyringFiles": file, "Keys": harmless, "VerifyRepomd": checked, "FilterMetadata": harmless, "Paths": harmless, "AllowSHA1": checked,
			"SigningKeyEnv": file, "SigningKeyEnvs": file, "SigningKey": checked,
		}},
		{reflect.TypeFor[APKSettings](), map[string]string{
			"KeyFiles": file, "Keys": harmless, "FilterIndex": harmless, "SigningKeyEnv": file, "SigningKeyEnvs": file, "SigningKey": checked,
		}},
		{reflect.TypeFor[HexSettings](), map[string]string{
			"KeyFiles": file, "Keys": harmless, "SigningKeyEnv": file, "SigningKey": checked,
		}},
		// RedirectDownloads needs signed_urls in the file here: without it
		// the repository is refused.
		{reflect.TypeFor[OCISettings](), map[string]string{"ImmutableTags": harmless, "RedirectDownloads": reference, "IndexUpstreamSBOMs": harmless}},
		{reflect.TypeFor[MavenSettings](), map[string]string{"RequireChecksums": checked, "VersionPolicy": harmless}},
	} {
		var fields []string
		for f := range tt.typ.Fields() {
			if f.IsExported() {
				fields = append(fields, f.Name)
			}
		}
		slices.Sort(fields)
		if want := slices.Sorted(maps.Keys(tt.want)); !slices.Equal(fields, want) {
			t.Errorf("%s has fields\n%v, decided are\n%v", tt.typ.Name(), fields, want)
		}
	}
}
