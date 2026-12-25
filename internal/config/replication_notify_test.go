package config

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// notifyBase is a replication source; %[1]s stands for its replication
// block and %[2]s for the replication block of its replicated repository.
const notifyBase = `version: 1
file_definitions_enabled: true
auth: {anonymous_read: true}
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
osv: {enabled: false}
replication: {%[1]s}
repositories:
  - {name: npm, format: npm, type: hosted}
  - name: mirror
    format: npm
    type: hosted
    replication: {source_url: "https://src.example.com"%[2]s}
`

// TestReplicationNotifySettings checks the keys of ADR 0143: the defaults
// of a target to notify, and what is refused: a list on an installation
// that is no source, a target with no secret or two, a URL that carries
// credentials, is not http(s) or names an internal address without the
// opt-in, repositories missing or twice, bounds, and on the receiving
// side two secrets or a name that is none.
func TestReplicationNotifySettings(t *testing.T) {
	parse := func(source, target string) (*Config, []string) {
		t.Helper()
		src := strings.Replace(strings.Replace(notifyBase, "%[1]s", source, 1), "%[2]s", target, 1)
		cfg, err := Parse(strings.NewReader(src))
		return cfg, fieldPaths(err)
	}
	const ok = `name: eu, url: "https://eu.example.com", repositories: [npm], secret_env: NOTIFY_SECRET`

	cfg, refused := parse(`source: true, notify: [{`+ok+`}]`, `, notify_secret_file: /run/secrets/notify`)
	if refused != nil {
		t.Fatalf("refused at %v", refused)
	}
	n := cfg.Replication.Notify[0]
	if n.Timeout.Std() != 10*time.Second || n.CheckInterval.Std() != 5*time.Second || n.AllowPrivateAddresses {
		t.Errorf("defaults: %+v", n)
	}
	var mirror Repository
	for _, r := range cfg.Repositories {
		if r.Name == "mirror" {
			mirror = r
		}
	}
	if !mirror.Replication.Notified() || cfg.Repositories[0].Replication != nil {
		t.Error("the repository with a secret, and no other, takes notifications")
	}
	if none, _ := parse(`source: true`, ``); len(none.Replication.Notify) != 0 {
		t.Error("a source notifies somebody by default")
	}

	// The secret's value has no key: it cannot be written into the file.
	src := strings.Replace(strings.Replace(notifyBase, "%[1]s", `source: true, notify: [{name: eu, url: "https://eu.example.com", repositories: [npm], secret: abcdefghijklmnopqrstuvwxyz}]`, 1), "%[2]s", "", 1)
	if _, err := Parse(strings.NewReader(src)); err == nil || !strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "abcdefghijklmnopqrstuvwxyz") {
		t.Errorf("a secret in the file: %v", err)
	}

	for _, tt := range []struct {
		name, source, target string
		want                 []string
	}{
		{"file secret, private address allowed", `source: true, notify: [{name: eu, url: "http://10.0.0.5:8080", repositories: [npm, pypi], secret_file: /s, allow_private_addresses: true, timeout: 1s, check_interval: 10m}]`, ``, nil},
		{"not a source", `notify: [{` + ok + `}]`, ``, []string{"replication.notify"}},
		{"no secret", `source: true, notify: [{name: eu, url: "https://eu.example.com", repositories: [npm]}]`, ``, []string{"replication.notify[0]"}},
		{"two secrets", `source: true, notify: [{` + ok + `, secret_file: /s}]`, ``, []string{"replication.notify[0]"}},
		{"secret env that is no name", `source: true, notify: [{name: eu, url: "https://eu.example.com", repositories: [npm], secret_env: "a b"}]`, ``, []string{"replication.notify[0].secret_env"}},
		{"internal address", `source: true, notify: [{name: eu, url: "http://169.254.169.254/", repositories: [npm], secret_env: S}]`, ``, []string{"replication.notify[0].url"}},
		{"credentials in the URL", `source: true, notify: [{name: eu, url: "https://u:p@eu.example.com", repositories: [npm], secret_env: S}]`, ``, []string{"replication.notify[0].url"}},
		{"not http", `source: true, notify: [{name: eu, url: "ftp://eu.example.com", repositories: [npm], secret_env: S}]`, ``, []string{"replication.notify[0].url"}},
		{"no repositories", `source: true, notify: [{name: eu, url: "https://eu.example.com", secret_env: S}]`, ``, []string{"replication.notify[0].repositories"}},
		{"repository twice", `source: true, notify: [{name: eu, url: "https://eu.example.com", repositories: [npm, npm], secret_env: S}]`, ``, []string{"replication.notify[0].repositories[1]"}},
		{"name twice", `source: true, notify: [{` + ok + `}, {` + ok + `}]`, ``, []string{"replication.notify[1].name"}},
		{"bounds", `source: true, notify: [{` + ok + `, timeout: 5m, check_interval: 100ms}]`, ``, []string{"replication.notify[0].check_interval", "replication.notify[0].timeout"}},
		{"two secrets on the target", `source: true`, `, notify_secret_env: S, notify_secret_file: /s`, []string{"repositories[1].replication"}},
		{"target secret env that is no name", `source: true`, `, notify_secret_env: "a b"`, []string{"repositories[1].replication.notify_secret_env"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, got := parse(tt.source, tt.target)
			slices.Sort(got)
			if !slices.Equal(got, tt.want) {
				t.Errorf("refused at %v, want %v", got, tt.want)
			}
		})
	}
}
