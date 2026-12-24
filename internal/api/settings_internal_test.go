package api

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
)

// secretConfig is a configuration with a marker in every place a secret,
// or the way to one, could stand.
func secretConfig() *config.Config {
	const m = "hunter2"
	return &config.Config{
		Version: 1,
		Server:  config.Server{Listen: ":8080", BaseURL: "https://ops:" + m + "@stow.example.com/", TrustedProxies: []string{"10.0.0.0/8"}},
		Storage: config.Storage{
			Blob: config.Blob{Type: config.BlobS3, S3: &config.S3Blob{Endpoint: "https://s3.example.com?X-Amz-Signature=" + m, Bucket: "stow",
				AccessKeyIDEnv: m + "_ID", SecretAccessKeyEnv: m + "_KEY", SessionTokenEnv: m + "_SESSION"}},
			Metadata: config.Metadata{Type: config.MetadataPostgres, Postgres: &config.PostgresMetadata{DSNEnv: m + "_DSN", Schema: "public", MaxConns: 8}},
		},
		Repositories: []config.Repository{{Name: m + "-repo"}},
		Policy:       config.Policy{Rules: []config.Rule{{Name: m + "-rule"}}, DryRun: true, DecisionCacheTTL: config.Duration(time.Minute)},
		OSV:          config.OSV{Enabled: true, URL: "https://" + m + "@osv.example.com/feeds#" + m, Ecosystems: []string{"npm"}},
		//nolint:gosec // A marker the test looks for, not a credential.
		Auth: config.Auth{AnonymousRead: true, TokensFile: "/etc/stowhouse/tokens.yaml",
			Tokens:     []config.Token{{Name: m + "-token", SHA256: m}, {Name: "b", SHA256: m}},
			Federation: []config.FederationRule{{Name: m + "-federation"}}},
		UI: config.UI{Enabled: true, SessionTTL: config.Duration(8 * time.Hour),
			OIDC:        &config.OIDC{Issuer: "https://idp.example.com", ClientID: "stowhouse", ClientSecretEnv: m + "_OIDC", AdminGroups: []string{"admins"}},
			LDAP:        &config.LDAP{URLs: []string{"ldaps://dc1.example.com"}, BindDN: "cn=" + m, BindPasswordEnv: m + "_LDAP", BindPasswordFile: "/" + m, UserBaseDN: "dc=example"},
			ProxySignIn: &config.ProxySignIn{AllowedPeers: []string{"192.0.2.1/32"}, SecretEnv: m + "_PROXY"}},
		Scan: config.Scan{Enabled: true, SandboxAllowConnectPorts: []int{4954}, Scanners: []config.Scanner{{Name: "trivy", Driver: "trivy", Path: "/usr/bin/trivy",
			Args: []string{"--token", m}, Env: []string{m + "_TRIVY"}}}},
		SupplyChain: config.SupplyChain{Sigstore: config.Sigstore{TUFURL: "://" + m}},
		GC:          config.GC{Enabled: true, Mode: "enforce", Interval: config.Duration(24 * time.Hour), MaxDeleteFraction: 0.1},
	}
}

// TestEffectiveSettingsRedacts checks no secret, no name of an environment
// variable that holds one and no list served elsewhere leaves the settings,
// and that what is withheld is marked.
func TestEffectiveSettingsRedacts(t *testing.T) {
	ss := EffectiveSettings(secretConfig())
	b, err := json.Marshal(ss)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "hunter2") {
		t.Fatalf("a secret is in the settings:\n%s", b)
	}
	got := map[string]Setting{}
	for _, s := range ss {
		if _, dup := got[s.Key]; dup {
			t.Errorf("key %s twice", s.Key)
		}
		if section, _, _ := strings.Cut(s.Key, "."); s.Section != section || s.Source != SettingSourceFile {
			t.Errorf("%+v: section or source", s)
		}
		got[s.Key] = s
	}
	for key, want := range map[string]Setting{
		"server.base_url":                         {Value: "https://stow.example.com/", Redacted: true},
		"server.listen":                           {Value: ":8080"},
		"server.trusted_proxies":                  {Value: []string{"10.0.0.0/8"}},
		"storage.blob.s3.endpoint":                {Value: "https://s3.example.com", Redacted: true},
		"storage.blob.s3.bucket":                  {Value: "stow"},
		"storage.blob.s3.secret_access_key_env":   {Redacted: true},
		"storage.blob.s3.access_key_id_env":       {Redacted: true},
		"storage.blob.s3.session_token_env":       {Redacted: true},
		"storage.blob.fs":                         {},
		"storage.metadata.postgres.dsn_env":       {Redacted: true},
		"storage.metadata.postgres.max_conns":     {Value: 8},
		"ui.ldap.bind_dn":                         {Redacted: true},
		"ui.ldap.bind_password_env":               {Redacted: true},
		"ui.ldap.bind_password_file":              {Redacted: true},
		"ui.proxy_sign_in.secret_env":             {Redacted: true},
		"ui.proxy_sign_in.allowed_peers":          {Value: []string{"192.0.2.1/32"}},
		"ui.ldap.user_base_dn":                    {Value: "dc=example"},
		"policy.rules":                            {Value: 1},
		"policy.dry_run":                          {Value: true},
		"policy.decision_cache_ttl":               {Value: "1m0s"},
		"osv.url":                                 {Value: "https://osv.example.com/feeds", Redacted: true},
		"auth.anonymous_read":                     {Value: true},
		"auth.tokens":                             {Value: 2},
		"auth.tokens_file":                        {Value: "/etc/stowhouse/tokens.yaml"},
		"auth.federation":                         {Value: 1},
		"ui.oidc.issuer":                          {Value: "https://idp.example.com"},
		"ui.oidc.client_id":                       {Value: "stowhouse"},
		"ui.oidc.client_secret_env":               {Redacted: true},
		"ui.oidc.scopes":                          {Value: []string{}},
		"scan.scanners[0].name":                   {Value: "trivy"},
		"scan.scanners[0].args":                   {Redacted: true},
		"scan.scanners[0].env":                    {Redacted: true},
		"scan.sandbox_allow_connect_ports":        {Value: []int{4954}},
		"supply_chain.sigstore.tuf_url":           {Redacted: true},
		"supply_chain.sigstore.trusted_root_file": {Value: ""},
		"gc.max_delete_fraction":                  {Value: 0.1},
		"gc.interval":                             {Value: "24h0m0s"},
		"replication.source":                      {Value: false},
		"file_definitions_enabled":                {Value: false},
	} {
		s, ok := got[key]
		if !ok {
			t.Errorf("no setting %s", key)
			continue
		}
		if !reflect.DeepEqual(s.Value, want.Value) || s.Redacted != want.Redacted {
			t.Errorf("%s = %#v redacted %v, want %#v redacted %v", key, s.Value, s.Redacted, want.Value, want.Redacted)
		}
	}
	for key := range got {
		if strings.HasPrefix(key, "repositories") {
			t.Errorf("repository setting %s is listed as global", key)
		}
	}
}

// TestEffectiveSettingsBanner checks the web UI's title and banner, which
// anyone can read, are shown as they are even where they look like a URL.
func TestEffectiveSettingsBanner(t *testing.T) {
	want := map[string]any{
		"ui.title":       "stow: a?b",
		"ui.banner.text": "See https://wiki.example.com/x?y=1 or ask ops:team@example.com",
		"ui.banner.url":  "https://wiki.example.com/p?id=1#when",
	}
	for _, s := range EffectiveSettings(&config.Config{UI: config.UI{Title: "stow: a?b", Banner: &config.Banner{
		Text: "See https://wiki.example.com/x?y=1 or ask ops:team@example.com", URL: "https://wiki.example.com/p?id=1#when"}}}) {
		if w, ok := want[s.Key]; ok {
			if s.Value != w || s.Redacted {
				t.Errorf("%s = %+v, want %q", s.Key, s, w)
			}
			delete(want, s.Key)
		}
	}
	if len(want) != 0 {
		t.Errorf("not listed: %v", want)
	}
}

// TestEffectiveSettingsUnset checks an unset secret reference reads as
// unset rather than as withheld, and an unconfigured block as null.
func TestEffectiveSettingsUnset(t *testing.T) {
	for _, s := range EffectiveSettings(&config.Config{Storage: config.Storage{Metadata: config.Metadata{Postgres: &config.PostgresMetadata{}}}}) {
		switch s.Key {
		case "storage.metadata.postgres.dsn_env":
			if s.Value != "" || s.Redacted {
				t.Errorf("unset dsn_env = %+v", s)
			}
		case "ui.oidc", "storage.blob.s3":
			if s.Value != nil || s.Redacted {
				t.Errorf("%s = %+v", s.Key, s)
			}
		}
		if s.Redacted {
			t.Errorf("%s is redacted in an empty configuration", s.Key)
		}
	}
}

// TestEffectiveSettingsEnvKeys walks the configuration schema and checks
// every key that names an environment variable outside the repositories
// is withheld once set, so that one added later is too.
func TestEffectiveSettingsEnvKeys(t *testing.T) {
	cfg := &config.Config{}
	n := fillEnv(reflect.ValueOf(cfg).Elem())
	if n < 5 {
		t.Fatalf("only %d _env keys found", n)
	}
	seen := 0
	for _, s := range EffectiveSettings(cfg) {
		if strings.HasSuffix(s.Key, "_env") {
			seen++
			if !s.Redacted || s.Value != nil {
				t.Errorf("%s = %+v", s.Key, s)
			}
		}
	}
	if seen == 0 {
		t.Error("no _env key in the settings")
	}
	if b, _ := json.Marshal(EffectiveSettings(cfg)); strings.Contains(string(b), "STOWHOUSE_SECRET") {
		t.Errorf("an environment variable name is in the settings:\n%s", b)
	}
}

// fillEnv sets every string and string list whose YAML key ends in "_env",
// allocating the blocks on the way, and returns how many it set.
func fillEnv(v reflect.Value) int {
	n := 0
	switch v.Kind() {
	case reflect.Pointer:
		if v.Type().Elem().Kind() != reflect.Struct {
			return 0
		}
		if v.IsNil() {
			v.Set(reflect.New(v.Type().Elem()))
		}
		return fillEnv(v.Elem())
	case reflect.Struct:
		for i := range v.NumField() {
			f := v.Type().Field(i)
			tag, _, _ := strings.Cut(f.Tag.Get("yaml"), ",")
			if !f.IsExported() || tag == "repositories" {
				continue
			}
			if f.Type == reflect.TypeFor[[]config.OIDCProvider]() {
				v.Field(i).Set(reflect.ValueOf(make([]config.OIDCProvider, 1)))
				n += fillEnv(v.Field(i).Index(0))
				continue
			}
			if f.Type.Kind() == reflect.String && strings.HasSuffix(tag, "_env") {
				v.Field(i).SetString("STOWHOUSE_SECRET")
				n++
				continue
			}
			if f.Type == reflect.TypeFor[[]string]() && strings.HasSuffix(tag, "_env") {
				v.Field(i).Set(reflect.ValueOf([]string{"STOWHOUSE_SECRET"}))
				n++
				continue
			}
			n += fillEnv(v.Field(i))
		}
	}
	return n
}

// TestPublicString checks a value that is or may be a URL is shown only
// when it is an absolute URL, without its credentials, query and
// fragment, and is withheld whole otherwise: no scheme, no host, user
// information under any key.
func TestPublicString(t *testing.T) {
	for _, c := range []struct {
		key, in, want   string
		shown, redacted bool
	}{
		{"url", "https://osv.example.com/feeds", "https://osv.example.com/feeds", true, false},
		{"url", "https://user:hunter2@osv.example.com/feeds?api_key=hunter2#hunter2", "https://osv.example.com/feeds", true, true},
		{"url", "https://osv.example.com/feeds?", "https://osv.example.com/feeds", true, true},
		{"url", "//user:hunter2@host/feed?api_key=hunter2", "", false, true},
		{"url", "https:/feed?token=hunter2", "", false, true},
		{"url", "https:feed?token=hunter2", "", false, true},
		{"url", "host/feed?token=hunter2", "", false, true},
		{"url", "user:hunter2@host/feed", "", false, true},
		{"url", "https://user:hunter2@host:port/feed", "", false, true},
		{"url", " https://user:hunter2@host/feed", "", false, true},
		{"tuf_url", "/feed?token=hunter2", "", false, true},
		{"base_url", "mailto:hunter2@example.com", "", false, true},
		{"endpoint", "s3.example.com:9000", "", false, true},
		{"endpoint", "http://127.0.0.1:9000", "http://127.0.0.1:9000", true, false},
		{"issuer", "?hunter2", "", false, true},
		{"url", "", "", true, false},
		// Keys that do not name a URL.
		{"path", "/var/lib/stowhouse//blobs", "/var/lib/stowhouse//blobs", true, false},
		{"listen", "127.0.0.1:8080", "127.0.0.1:8080", true, false},
		{"trusted_proxies", "fd00::/8", "fd00::/8", true, false},
		{"client_id", "stowhouse", "stowhouse", true, false},
		{"admin_groups", "team@example.com", "team@example.com", true, false},
		{"scopes", "https://graph.example.com/.default", "https://graph.example.com/.default", true, false},
		{"path", "//user:hunter2@host/share", "", false, true},
		{"scopes", "https:feed?token=hunter2", "", false, true},
		{"scopes", "https:feed#hunter2", "", false, true},
		{"prefix", "x:?hunter2", "", false, true},
		{"listen", "localhost:8080", "localhost:8080", true, false},
		{"endpoint_host", "s3.example.com:9000", "s3.example.com:9000", true, false},
		{"scopes", "api:read", "api:read", true, false},
		{"prefix", "https:/x?token=hunter2", "", false, true},
		{"bucket", "user:hunter2@bucket", "", false, true},
		{"temp_dir", "smb://user:hunter2@host/tmp", "smb://host/tmp", true, true},
	} {
		got, shown, redacted := publicString(c.key, c.in)
		if got != c.want || shown != c.shown || redacted != c.redacted {
			t.Errorf("publicString(%q, %q) = %q shown %v redacted %v, want %q %v %v", c.key, c.in, got, shown, redacted, c.want, c.shown, c.redacted)
		}
		if strings.Contains(got, "hunter2") {
			t.Errorf("publicString(%q, %q) = %q holds the secret", c.key, c.in, got)
		}
	}
}

// TestEffectiveSettingsDisabledSections checks URLs with credentials that
// validation does not look at, because their feature is off, are
// withheld: a network-path reference and a malformed URL have no "://".
func TestEffectiveSettingsDisabledSections(t *testing.T) {
	for _, u := range []string{"//user:hunter2@host/feed?api_key=hunter2", "https:/feed?token=hunter2", "host/feed?token=hunter2", "user:hunter2@host"} {
		// Under a key that does not name a URL (the S3 prefix, an OIDC
		// scope) only a value shaped like a URL is taken for one.
		other := "plain"
		if urlLike(u) {
			other = u
		}
		cfg := &config.Config{
			Server:      config.Server{BaseURL: u},
			Storage:     config.Storage{Blob: config.Blob{S3: &config.S3Blob{Endpoint: u, Prefix: other}}},
			OSV:         config.OSV{Enabled: false, URL: u},
			UI:          config.UI{OIDC: &config.OIDC{Issuer: u, Scopes: []string{"openid", other}}},
			SupplyChain: config.SupplyChain{Sigstore: config.Sigstore{TUFRefresh: false, TUFURL: u}},
		}
		ss := EffectiveSettings(cfg)
		if b, _ := json.Marshal(ss); strings.Contains(string(b), "hunter2") {
			t.Errorf("%q: a secret is in the settings:\n%s", u, b)
		}
		n := 0
		for _, s := range ss {
			switch s.Key {
			case "server.base_url", "storage.blob.s3.endpoint", "osv.url", "ui.oidc.issuer", "ui.oidc.scopes", "storage.blob.s3.prefix", "supply_chain.sigstore.tuf_url":
				n++
				if other != u && (s.Key == "ui.oidc.scopes" || s.Key == "storage.blob.s3.prefix") {
					continue
				}
				if s.Value != nil || !s.Redacted {
					t.Errorf("%q: %s = %#v redacted %v, want withheld", u, s.Key, s.Value, s.Redacted)
				}
			}
		}
		if n != 7 {
			t.Errorf("%q: %d of 7 URL settings found", u, n)
		}
	}
}

// TestSecretKeysOfEveryKind checks a key that names a secret is withheld
// whatever its type holds (a switch, a number, a duration, a block), not
// only a string or a list, and that nothing under a withheld block is
// listed; a zero value reads as unset.
func TestSecretKeysOfEveryKind(t *testing.T) {
	type block struct {
		Path string `yaml:"path"`
	}
	type schema struct {
		Password    bool            `yaml:"password_required"`
		SecretTTL   config.Duration `yaml:"secret_ttl"`
		DSNPort     int             `yaml:"dsn_port"`
		Credentials block           `yaml:"credentials"`
		PrivateKey  *block          `yaml:"private_key"`
		Unset       *block          `yaml:"client_secret"`
		ZeroTTL     config.Duration `yaml:"password_ttl"`
		Plain       bool            `yaml:"allow_private_upstreams"`
	}
	var out []Setting
	walkSettings(&out, "x", reflect.ValueOf(schema{Password: true, SecretTTL: config.Duration(time.Hour), DSNPort: 5432,
		Credentials: block{Path: "hunter2"}, PrivateKey: &block{Path: "hunter2"}, Plain: true}))
	want := map[string]Setting{
		"x.password_required": {Redacted: true}, "x.secret_ttl": {Redacted: true}, "x.dsn_port": {Redacted: true},
		"x.credentials": {Redacted: true}, "x.private_key": {Redacted: true}, "x.client_secret": {}, "x.password_ttl": {},
		"x.allow_private_upstreams": {Value: true},
	}
	if len(out) != len(want) {
		t.Errorf("%d settings, want %d: %+v", len(out), len(want), out)
	}
	for _, s := range out {
		w, ok := want[s.Key]
		if !ok || s.Value != w.Value || s.Redacted != w.Redacted {
			t.Errorf("%s = %#v redacted %v, want %#v redacted %v (expected %v)", s.Key, s.Value, s.Redacted, w.Value, w.Redacted, ok)
		}
	}
	for _, s := range EffectiveSettings(&config.Config{RuntimeRepositories: config.RuntimeRepositories{AllowPrivateUpstreams: true}}) {
		if s.Key == "runtime_repositories.allow_private_upstreams" && (s.Value != true || s.Redacted) {
			t.Errorf("%+v", s)
		}
	}
}

// TestEffectiveSettingsListenFlag checks server.listen carries the flag
// as its source once `serve -listen` replaced it, also on the copies the
// runtime merge makes, and that nothing else does.
func TestEffectiveSettingsListenFlag(t *testing.T) {
	sources := func(cfg *config.Config) (listen any, source string, flags int) {
		for _, s := range EffectiveSettings(cfg) {
			if s.Source == SettingSourceFlag {
				flags++
			}
			if s.Key == "server.listen" {
				listen, source = s.Value, s.Source
			}
		}
		return listen, source, flags
	}
	cfg := &config.Config{Server: config.Server{Listen: ":8080"}}
	cfg.OverrideListen("")
	if l, src, n := sources(cfg); l != ":8080" || src != SettingSourceFile || n != 0 {
		t.Errorf("no flag: %v from %s, %d flags", l, src, n)
	}
	cfg.OverrideListen("127.0.0.1:9090")
	for what, c := range map[string]*config.Config{"flag": cfg, "runtime copy": cfg.WithRuntimeRepositories(nil)} {
		if l, src, n := sources(c); l != "127.0.0.1:9090" || src != SettingSourceFlag || n != 1 {
			t.Errorf("%s: %v from %s, %d flags", what, l, src, n)
		}
	}
}

// TestEffectiveSettingsHostlessURLs checks, through the whole walk, that
// a URL with a scheme and no host is withheld under a key that does not
// name a URL, as a list element too, whatever the length of its scheme,
// while host:port and file paths stay as written.
func TestEffectiveSettingsHostlessURLs(t *testing.T) {
	for _, u := range []string{"https:feed?token=hunter2", "x:/feed?token=hunter2", "x:feed?token=hunter2", "x:feed#hunter2",
		"https:/feed?token=hunter2", "https:?hunter2", "a+b.c-d:feed?hunter2"} {
		cfg := &config.Config{
			Server:  config.Server{Listen: u, TrustedProxies: []string{"10.0.0.0/8", u}},
			Storage: config.Storage{Blob: config.Blob{FS: &config.FSBlob{Path: u}, S3: &config.S3Blob{Bucket: u, Prefix: u}}},
			UI:      config.UI{OIDC: &config.OIDC{ClientID: u, GroupsClaim: u, Scopes: []string{"openid", u}, AdminGroups: []string{u, "admins"}}},
			Scan:    config.Scan{SandboxAllowRead: []string{u}, Scanners: []config.Scanner{{Name: u, Path: u}}},
		}
		ss := EffectiveSettings(cfg)
		if b, _ := json.Marshal(ss); strings.Contains(string(b), "hunter2") {
			t.Errorf("%q: a secret is in the settings:\n%s", u, b)
		}
		n := 0
		for _, s := range ss {
			switch s.Key {
			case "server.listen", "server.trusted_proxies", "storage.blob.fs.path", "storage.blob.s3.bucket", "storage.blob.s3.prefix",
				"ui.oidc.client_id", "ui.oidc.groups_claim", "ui.oidc.scopes", "ui.oidc.admin_groups", "scan.sandbox_allow_read",
				"scan.scanners[0].name", "scan.scanners[0].path":
				n++
				if s.Value != nil || !s.Redacted {
					t.Errorf("%q: %s = %#v redacted %v, want withheld", u, s.Key, s.Value, s.Redacted)
				}
			}
		}
		if n != 12 {
			t.Errorf("%q: %d of 12 settings found", u, n)
		}
	}
	cfg := &config.Config{
		Server:  config.Server{Listen: "localhost:8080", TrustedProxies: []string{"fd00::/8", "10.0.0.0/8"}},
		Storage: config.Storage{Blob: config.Blob{FS: &config.FSBlob{Path: "C:/stowhouse/blobs"}}},
		UI:      config.UI{OIDC: &config.OIDC{Scopes: []string{"openid", "api:read", "https://graph.example.com/.default"}}},
	}
	for _, s := range EffectiveSettings(cfg) {
		if s.Redacted {
			t.Errorf("%s is withheld: %+v", s.Key, s)
		}
	}
}

// TestEffectiveSettingsCloudBlobStores checks the settings of the Azure and
// Google Cloud blob stores show where blobs go and not how it is authorized.
func TestEffectiveSettingsCloudBlobStores(t *testing.T) {
	const m = "hunter2"
	got := map[string]Setting{}
	for _, b := range []config.Blob{
		{Type: config.BlobAzure, Azure: &config.AzureBlob{Account: "acct", Container: "blobs", Endpoint: "https://" + m + "@blobs.example.com?sig=" + m,
			Credentials: config.AzureSharedKey, AccountKeyEnv: m + "_KEY"}},
		{Type: config.BlobGCS, GCS: &config.GCSBlob{Bucket: "blobs", Credentials: config.GCSServiceAccountKey, KeyFile: "/etc/gcs/key.json"}},
	} {
		for _, s := range EffectiveSettings(&config.Config{Storage: config.Storage{Blob: b}}) {
			if s.Value != nil {
				got[s.Key] = s
			}
			if strings.Contains(fmt.Sprint(s.Value), m) {
				t.Errorf("%s shows a secret: %v", s.Key, s.Value)
			}
		}
	}
	for key, want := range map[string]any{
		"storage.blob.azure.account": "acct", "storage.blob.azure.container": "blobs", "storage.blob.azure.endpoint": "https://blobs.example.com",
		"storage.blob.gcs.bucket": "blobs",
	} {
		if got[key].Value != want {
			t.Errorf("%s = %+v, want %v", key, got[key], want)
		}
	}
}
