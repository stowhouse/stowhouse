//go:build e2e

package chart_test

import (
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const credentialsDir = "/etc/stowhouse/upstream-credentials" //nolint:gosec // A path.

// TestUpstreamCredentialsSecret checks upstreamCredentials.existingSecret
// (ADR 0088) is mounted whole at config.upstream_credentials.dir, as a
// directory (a subPath mount never sees a Secret's updates), read-only and
// not world-readable, and that nothing is mounted without it.
func TestUpstreamCredentialsSecret(t *testing.T) {
	args := []string{"template", "stowhouse", filepath.Join("charts", "stowhouse"), "--namespace", "stowhouse", "-f", productionValues,
		"--set", "config.upstream_credentials.dir=" + credentialsDir}
	for _, secret := range []string{"", "stowhouse-upstreams"} {
		out, stderr, err := renderChart(t, append(args, "--set", "upstreamCredentials.existingSecret="+secret)...)
		if err != nil {
			t.Fatalf("helm template: %v\n%s", err, stderr)
		}
		mounts, volumes := credentialMounts(t, out)
		if secret == "" {
			if len(mounts)+len(volumes) != 0 {
				t.Errorf("without the Secret: mounts %v, volumes %v", mounts, volumes)
			}
			continue
		}
		if len(mounts) != 1 || mounts[0]["mountPath"] != credentialsDir || mounts[0]["readOnly"] != true || mounts[0]["subPath"] != nil {
			t.Errorf("mounts = %v", mounts)
		}
		if len(volumes) != 1 {
			t.Fatalf("volumes = %v", volumes)
		}
		s, _ := volumes[0]["secret"].(map[string]any)
		if s["secretName"] != secret || s["items"] != nil || s["defaultMode"] != 0o440 {
			t.Errorf("volume = %v", volumes[0])
		}
	}
}

func credentialMounts(t *testing.T, out string) (mounts, volumes []map[string]any) {
	t.Helper()
	dec := yaml.NewDecoder(strings.NewReader(out))
	for {
		var o struct {
			Kind string `yaml:"kind"`
			Spec struct {
				Template struct {
					Spec struct {
						Containers []struct {
							VolumeMounts []map[string]any `yaml:"volumeMounts"`
						} `yaml:"containers"`
						Volumes []map[string]any `yaml:"volumes"`
					} `yaml:"spec"`
				} `yaml:"template"`
			} `yaml:"spec"`
		}
		if err := dec.Decode(&o); errors.Is(err, io.EOF) {
			return mounts, volumes
		} else if err != nil {
			t.Fatalf("decode helm output: %v", err)
		}
		if o.Kind != "Deployment" {
			continue
		}
		const name = "upstream-credentials"
		for _, c := range o.Spec.Template.Spec.Containers {
			for _, m := range c.VolumeMounts {
				if m["name"] == name {
					mounts = append(mounts, m)
				}
			}
		}
		for _, v := range o.Spec.Template.Spec.Volumes {
			if v["name"] == name {
				volumes = append(volumes, v)
			}
		}
	}
}

func TestUpstreamCredentialsRefusals(t *testing.T) {
	args := []string{"template", "stowhouse", filepath.Join("charts", "stowhouse"), "--namespace", "stowhouse", "-f", productionValues,
		"--set", "upstreamCredentials.existingSecret=stowhouse-upstreams"}
	for dir, want := range map[string]string{
		"":                              "needs config.upstream_credentials.dir",
		"relative":                      "must be absolute",
		"/":                             "directory of its own",
		"/tmp/credentials":              "directory of its own",
		"/etc/stowhouse/config":         "directory of its own",
		"/etc/stowhouse/tokens/":        "directory of its own",
		"/etc/stowhouse/x/../../../tmp": "directory of its own",
	} {
		if _, stderr, err := renderChart(t, append(args, "--set", "config.upstream_credentials.dir="+dir)...); err == nil || !strings.Contains(stderr, want) {
			t.Errorf("dir %q: err %v, stderr %q; want %q", dir, err, stderr, want)
		}
	}
}
