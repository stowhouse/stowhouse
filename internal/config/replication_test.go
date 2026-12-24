package config

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestReplicationConfig checks the replication block (ADR 0045): its
// defaults (interval, page size, read-only deployment), the source
// repository name, and every refusal.
func TestReplicationConfig(t *testing.T) {
	cfg := mustParse(t, hostedBase+`  - name: mirror
    format: npm
    type: hosted
    replication: {source_url: "https://src.example.com/base", token_file: /var/run/token}
  - name: images
    format: oci
    type: hosted
    hosted: {max_upload_bytes: 10}
    replication: {source_url: "https://src.example.com", source_repo: oci-internal, token_env: SRC_TOKEN, interval: 5s, page_size: 50, skip_publish_policy: true}
`)
	m, _ := cfg.Repository("mirror")
	if m.Hosted.Deployment != DeployReadOnly || m.Replication.Interval.Std() != DefaultReplicationInterval ||
		m.Replication.PageSize != DefaultReplicationPageSize || m.Replication.Source("mirror") != "mirror" {
		t.Errorf("mirror = %+v %+v", *m.Hosted, *m.Replication)
	}
	img, _ := cfg.Repository("images")
	want := Replication{SourceURL: "https://src.example.com", SourceRepo: "oci-internal", TokenEnv: "SRC_TOKEN",
		Interval: Duration(5 * time.Second), PageSize: 50, SkipPublishPolicy: true}
	if !reflect.DeepEqual(*img.Replication, want) || img.Hosted.Deployment != DeployReadOnly || img.Hosted.MaxUploadBytes != 10 ||
		img.Replication.Source("images") != "oci-internal" {
		t.Errorf("images = %+v %+v", *img.Hosted, *img.Replication)
	}
	// Without replication, an omitted deployment keeps its default.
	if h, _ := cfg.Repository("npm-hosted"); h.Hosted.Deployment != DeployDisableRedeploy {
		t.Errorf("npm-hosted deployment = %q", h.Hosted.Deployment)
	}
	// A clone does not share the block.
	c := m.Clone()
	c.Replication.SourceURL = "https://other.example"
	if m.Replication.SourceURL == c.Replication.SourceURL {
		t.Error("Clone shares the replication block")
	}

	tests := []struct {
		name, repo string
		want       []string
	}{
		{"read only explicit", "{name: x, format: npm, type: hosted, hosted: {deployment: read_only}, replication: {source_url: 'https://s.example'}}", nil},
		{"no credentials", "{name: x, format: generic, type: hosted, replication: {source_url: 'https://s.example'}}", nil},
		{"proxy", "{name: x, format: npm, type: proxy, upstream: {url: 'https://r.example'}, replication: {source_url: 'https://s.example'}}", []string{".replication"}},
		{"group", "{name: x, format: npm, type: group, group: {members: [npm-proxy]}, replication: {source_url: 'https://s.example'}}", []string{".replication"}},
		{"no url", "{name: x, format: npm, type: hosted, replication: {token_env: T}}", []string{".replication.source_url"}},
		{"bad url", "{name: x, format: npm, type: hosted, replication: {source_url: 'ftp://s.example'}}", []string{".replication.source_url"}},
		{"url with user", "{name: x, format: npm, type: hosted, replication: {source_url: 'https://u:p@s.example'}}", []string{".replication.source_url"}},
		{"token over http", "{name: x, format: npm, type: hosted, replication: {source_url: 'http://s.example', token_env: T}}", []string{".replication.source_url"}},
		{"token over loopback http", "{name: x, format: npm, type: hosted, replication: {source_url: 'http://127.0.0.1:8080', token_env: T}}", nil},
		{"no token over http", "{name: x, format: npm, type: hosted, replication: {source_url: 'http://s.example'}}", nil},
		{"bad source repo", "{name: x, format: npm, type: hosted, replication: {source_url: 'https://s.example', source_repo: 'Bad Name'}}", []string{".replication.source_repo"}},
		{"both credentials", "{name: x, format: npm, type: hosted, replication: {source_url: 'https://s.example', token_env: T, token_file: /t}}", []string{".replication"}},
		{"bad env", "{name: x, format: npm, type: hosted, replication: {source_url: 'https://s.example', token_env: '1X'}}", []string{".replication.token_env"}},
		{"bad file", "{name: x, format: npm, type: hosted, replication: {source_url: 'https://s.example', token_file: 'a b'}}", []string{".replication.token_file"}},
		{"zero interval", "{name: x, format: npm, type: hosted, replication: {source_url: 'https://s.example', interval: 0s}}", []string{".replication.interval"}},
		{"page too big", "{name: x, format: npm, type: hosted, replication: {source_url: 'https://s.example', page_size: 5001}}", []string{".replication.page_size"}},
		{"page zero", "{name: x, format: npm, type: hosted, replication: {source_url: 'https://s.example', page_size: 0}}", []string{".replication.page_size"}},
		{"writable", "{name: x, format: npm, type: hosted, hosted: {deployment: allow_redeploy}, replication: {source_url: 'https://s.example'}}", []string{".replication"}},
		{"partial hosted block stays read only", "{name: x, format: npm, type: hosted, hosted: {max_upload_bytes: 5}, replication: {source_url: 'https://s.example'}}", nil},
		{"retention", "{name: x, format: npm, type: hosted, retention: {keep_last: 3}, replication: {source_url: 'https://s.example'}}", []string{".replication"}},
		{"report access", "{name: x, format: npm, type: hosted, replication: {source_url: 'https://s.example', report_access: true}}", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(hostedBase + "  - " + tt.repo + "\n"))
			var want []string
			for _, w := range tt.want {
				want = append(want, "repositories[7]"+w)
			}
			if got := fieldPaths(err); !slices.Equal(got, want) {
				t.Fatalf("paths = %q, want %q\nerror: %v", got, want, err)
			}
			if err != nil && !errors.Is(err, ErrInvalid) {
				t.Errorf("error %v does not wrap ErrInvalid", err)
			}
		})
	}
	if _, err := Parse(strings.NewReader(hostedBase + "  - {name: x, format: npm, type: hosted, replication: {source_url: 'https://s.example', nope: 1}}\n")); err == nil ||
		!strings.Contains(err.Error(), "nope") {
		t.Errorf("unknown field: %v", err)
	}
	if _, err := Parse(strings.NewReader(hostedBase + "  - {name: x, format: npm, type: hosted, replication: [1]}\n")); err == nil {
		t.Error("replication not a mapping accepted")
	}

	// A runtime repository may not replicate.
	rt := mustParse(t, hostedBase+"runtime_repositories: {enabled: true}\n")
	_, err := rt.MergeRuntimeRepository(Repository{Name: "rt", Format: FormatNPM, Type: TypeHosted,
		Replication: &Replication{SourceURL: "https://s.example", Interval: Duration(time.Minute), PageSize: 1}})
	var fe *FieldError
	if !errors.As(err, &fe) || fe.Path != "replication" {
		t.Errorf("runtime replication: %v", err)
	}
}

// TestReplicationSourceFlag checks the top-level replication.source flag:
// off by default, on when set.
func TestReplicationSourceFlag(t *testing.T) {
	c, err := Parse(strings.NewReader(hostedBase))
	if err != nil || c.Replication.Source {
		t.Fatalf("default: %+v %v", c.Replication, err)
	}
	c, err = Parse(strings.NewReader(hostedBase + "replication: {source: true}\n"))
	if err != nil || !c.Replication.Source {
		t.Fatalf("set: %+v %v", c.Replication, err)
	}
}

// TestReplicateScope checks the replicate scope is accepted, also beside
// viewer (each grants only its own, so together they grant no more), and
// refused with path patterns, which replication would ignore.
func TestReplicateScope(t *testing.T) {
	base := hostedBase + "auth:\n  tokens:\n"
	for _, tok := range []string{"repositories: [npm-hosted], scopes: [replicate]", `repositories: ["*"], scopes: [viewer, replicate]`} {
		ok := base + "    - {name: r, sha256: " + strings.Repeat("a", 64) + ", " + tok + "}\n"
		if _, err := Parse(strings.NewReader(strings.Replace(ok, "auth: {anonymous_read: true}\n", "", 1))); err != nil {
			t.Fatalf("%s: %v", tok, err)
		}
	}
	bad := base + "    - {name: r, sha256: " + strings.Repeat("a", 64) + ", repositories: [npm-hosted], scopes: [replicate], paths: [a]}\n"
	_, err := Parse(strings.NewReader(strings.Replace(bad, "auth: {anonymous_read: true}\n", "", 1)))
	if got := fieldPaths(err); !slices.Equal(got, []string{"auth.tokens[0].scopes[0]"}) {
		t.Fatalf("paths = %q (%v)", got, err)
	}
}

// TestTombstoneRetention checks replication.tombstone_retention: off by
// default, at least a day, and only on a source.
func TestTombstoneRetention(t *testing.T) {
	c := mustParse(t, hostedBase)
	if c.Replication.TombstoneRetention != 0 {
		t.Fatalf("default = %s", c.Replication.TombstoneRetention)
	}
	c = mustParse(t, hostedBase+"replication: {source: true, tombstone_retention: 720h}\n")
	if c.Replication.TombstoneRetention.Std() != 720*time.Hour {
		t.Fatalf("parsed = %s", c.Replication.TombstoneRetention)
	}
	for name, block := range map[string]string{
		"too short":    "{source: true, tombstone_retention: 1h}",
		"not a source": "{tombstone_retention: 720h}",
		"negative":     "{source: true, tombstone_retention: -720h}",
	} {
		_, err := Parse(strings.NewReader(hostedBase + "replication: " + block + "\n"))
		if got := fieldPaths(err); !slices.Equal(got, []string{"replication.tombstone_retention"}) {
			t.Errorf("%s: paths = %q, error: %v", name, got, err)
		}
	}
}

// TestReplicationSigningConfig checks the keys of signed feed pages (ADR
// 0058): replication.signing_key_envs on a source and trusted_keys on a
// replicated repository, their refusals, that a signing variable may not
// be lent to runtime repositories, and that a clone does not share the
// list.
func TestReplicationSigningConfig(t *testing.T) {
	c := mustParse(t, hostedBase+`  - name: mirror
    format: npm
    type: hosted
    replication: {source_url: "http://relay.example", trusted_keys: [/etc/stowhouse/feed.pub, /etc/stowhouse/feed-next.pub]}
replication: {source: true, signing_key_envs: [FEED_KEY, FEED_KEY_NEXT]}
`)
	if got := c.Replication.SigningKeyEnvs; !slices.Equal(got, []string{"FEED_KEY", "FEED_KEY_NEXT"}) {
		t.Errorf("signing_key_envs = %q", got)
	}
	m, _ := c.Repository("mirror")
	if got := m.Replication.TrustedKeys; !slices.Equal(got, []string{"/etc/stowhouse/feed.pub", "/etc/stowhouse/feed-next.pub"}) {
		t.Errorf("trusted_keys = %q", got)
	}
	clone := m.Clone()
	clone.Replication.TrustedKeys[0] = "/elsewhere"
	if m.Replication.TrustedKeys[0] == "/elsewhere" {
		t.Error("Clone shares trusted_keys")
	}
	if d := mustParse(t, hostedBase); len(d.Replication.SigningKeyEnvs) != 0 {
		t.Errorf("default signing_key_envs = %q", d.Replication.SigningKeyEnvs)
	}

	for name, tc := range map[string]struct {
		block string
		want  []string
	}{
		"not a source": {"{signing_key_envs: [FEED_KEY]}", []string{"replication.signing_key_envs"}},
		"bad name":     {"{source: true, signing_key_envs: [FEED_KEY, '1 KEY']}", []string{"replication.signing_key_envs[1]"}},
		"empty name":   {"{source: true, signing_key_envs: ['']}", []string{"replication.signing_key_envs[0]"}},
		"twice":        {"{source: true, signing_key_envs: [FEED_KEY, FEED_KEY]}", []string{"replication.signing_key_envs[1]"}},
		"too many": {"{source: true, signing_key_envs: [K1, K2, K3, K4, K5, K6, K7, K8, K9]}",
			[]string{"replication.signing_key_envs"}},
	} {
		_, err := Parse(strings.NewReader(hostedBase + "replication: " + tc.block + "\n"))
		if got := fieldPaths(err); !slices.Equal(got, tc.want) {
			t.Errorf("%s: paths = %q, want %q (%v)", name, got, tc.want, err)
		}
	}
	for name, tc := range map[string]struct {
		keys string
		want []string
	}{
		"bad path":   {"['a b']", []string{"repositories[7].replication.trusted_keys[0]"}},
		"empty path": {"[/ok.pub, '']", []string{"repositories[7].replication.trusted_keys[1]"}},
		"twice":      {"[/ok.pub, /ok.pub]", []string{"repositories[7].replication.trusted_keys[1]"}},
		"too many":   {"[/k1, /k2, /k3, /k4, /k5, /k6, /k7, /k8, /k9]", []string{"repositories[7].replication.trusted_keys"}},
	} {
		_, err := Parse(strings.NewReader(hostedBase + "  - {name: x, format: npm, type: hosted, replication: {source_url: 'https://s.example', trusted_keys: " + tc.keys + "}}\n"))
		if got := fieldPaths(err); !slices.Equal(got, tc.want) {
			t.Errorf("%s: paths = %q, want %q (%v)", name, got, tc.want, err)
		}
	}

	// A variable that holds a signing key is not one a runtime
	// repository's admin may send to an upstream.
	_, err := Parse(strings.NewReader(hostedBase + "replication: {source: true, signing_key_envs: [FEED_KEY]}\n" +
		"runtime_repositories: {enabled: true, credential_env: [FEED_KEY]}\n"))
	if got := fieldPaths(err); !slices.Equal(got, []string{"runtime_repositories.credential_env[0]"}) || !strings.Contains(err.Error(), "feed signing key") {
		t.Errorf("signing variable lent to runtime repositories: %q (%v)", got, err)
	}
}

// TestReplicationAccessKeys checks the two switches of reporting a
// target's downloads to its source (ADR 0045 section 5, issue 146): both
// are off by default; a target's report_access and a source's
// accept_access each need access tracking, and accept_access needs
// source.
func TestReplicationAccessKeys(t *testing.T) {
	repo := "  - {name: x, format: npm, type: hosted, replication: {source_url: 'https://s.example', report_access: true}}\n"
	c := mustParse(t, hostedBase+"  - {name: x, format: npm, type: hosted, replication: {source_url: 'https://s.example'}}\n")
	if x, _ := c.Repository("x"); x.Replication.ReportAccess || c.Replication.AcceptAccess {
		t.Fatalf("defaults: report_access %t, accept_access %t", x.Replication.ReportAccess, c.Replication.AcceptAccess)
	}
	c = mustParse(t, hostedBase+repo+"replication: {source: true, accept_access: true}\n")
	if x, _ := c.Repository("x"); !x.Replication.ReportAccess || !c.Replication.AcceptAccess {
		t.Fatalf("set: report_access %t, accept_access %t", x.Replication.ReportAccess, c.Replication.AcceptAccess)
	}
	for name, tc := range map[string]struct {
		yaml string
		want []string
	}{
		"report without tracking":  {hostedBase + repo + "access: {enabled: false}\n", []string{"repositories[7].replication.report_access"}},
		"accept without source":    {hostedBase + "replication: {accept_access: true}\n", []string{"replication.accept_access"}},
		"accept without tracking":  {hostedBase + "replication: {source: true, accept_access: true}\naccess: {enabled: false}\n", []string{"replication.accept_access"}},
		"accept is not a duration": {hostedBase + "replication: {source: true, accept_access: 1h}\n", nil},
	} {
		_, err := Parse(strings.NewReader(tc.yaml))
		if tc.want == nil {
			if err == nil {
				t.Errorf("%s: accepted", name)
			}
			continue
		}
		if got := fieldPaths(err); !slices.Equal(got, tc.want) {
			t.Errorf("%s: paths = %q, want %q (%v)", name, got, tc.want, err)
		}
	}
}
