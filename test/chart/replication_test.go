//go:build e2e

package chart_test

import (
	"strings"
	"testing"
)

// TestConfigReplicationImage: the keys of taking over another
// installation's configuration are refused with an image that does not know
// them, and reach the configuration file with one that does; replication as
// it was is not affected.
func TestConfigReplicationImage(t *testing.T) {
	const old = "image.tag=0.11.0"
	for key, set := range map[string]string{"replication.serve_config": "config.replication.source=true,config.replication.serve_config=true",
		"replication.config": "config.replication.config.source_url=https://a.example.com"} {
		if _, stderr, err := renderBlobChart(t, "--set", set, "--set", old); err == nil || !strings.Contains(stderr, "config."+key+" needs a Stowhouse image newer than 0.11.0") {
			t.Errorf("%s, older image: %v\n%s", key, err, stderr)
		}
		out, stderr, err := renderBlobChart(t, "--set", set, "--set", "image.tag=0.12.0")
		if _, name, _ := strings.Cut(key, "."); err != nil || !strings.Contains(out, name+":") {
			t.Errorf("%s, newer image: %v\n%s", key, err, stderr)
		}
	}
	if _, stderr, err := renderBlobChart(t, "--set", "config.replication.source=true", "--set", old); err != nil {
		t.Errorf("replication.source alone, older image: %v\n%s", err, stderr)
	}
}

// TestReplicationNotifyImage checks the chart refuses the keys of ADR 0143
// with a release that does not know them: the source's list of targets to
// notify, and a replicated repository's notification secret.
func TestReplicationNotifyImage(t *testing.T) {
	const old = "image.tag=0.11.0"
	for key, set := range map[string][]string{
		"replication.notify": {"config.replication.source=true", "config.replication.notify[0].name=eu", "config.replication.notify[0].url=https://eu.example.com",
			"config.replication.notify[0].repositories[0]=npm", "config.replication.notify[0].secret_env=NOTIFY_SECRET"},
		"repositories[].replication.notify_secret_env": {"config.repositories[0].name=mirror", "config.repositories[0].format=npm", "config.repositories[0].type=hosted",
			"config.repositories[0].replication.source_url=https://us.example.com", "config.repositories[0].replication.token_env=T",
			"config.repositories[0].replication.notify_secret_env=NOTIFY_SECRET"},
	} {
		args := []string{}
		for _, s := range set {
			args = append(args, "--set", s)
		}
		if _, stderr, err := renderBlobChart(t, append(args, "--set", old)...); err == nil || !strings.Contains(stderr, "config."+key+" needs a Stowhouse image newer than 0.11.0") {
			t.Errorf("%s, older image: %v\n%s", key, err, stderr)
		}
		if out, stderr, err := renderBlobChart(t, append(args, "--set", "image.tag=0.12.0")...); err != nil || !strings.Contains(out, "NOTIFY_SECRET") {
			t.Errorf("%s, newer image: %v\n%s", key, err, stderr)
		}
	}
}
