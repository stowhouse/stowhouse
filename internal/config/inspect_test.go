package config

import (
	"strings"
	"testing"
	"time"
)

const inspectRepos = `  - {name: wheels, format: pypi, type: hosted}
  - name: hub
    format: oci
    type: proxy
    upstream: {url: "https://registry-1.docker.io"}
  - {name: all, format: npm, type: group, group: {members: [npm]}}
`

func TestInspectDefaults(t *testing.T) {
	got := mustParse(t, minimal).Inspect
	want := Inspect{Secrets: true, PollInterval: Duration(time.Minute), Concurrency: 1, Timeout: Duration(15 * time.Minute),
		MaxArtifactBytes: 4 << 30, MaxUnpackedBytes: 8 << 30}
	if got.Enabled || got.Secrets != want.Secrets || got.PollInterval != want.PollInterval || got.Concurrency != want.Concurrency ||
		got.Timeout != want.Timeout || got.MaxArtifactBytes != want.MaxArtifactBytes || got.MaxUnpackedBytes != want.MaxUnpackedBytes ||
		got.TempDir != "" || len(got.Repositories) != 0 {
		t.Errorf("defaults = %+v, want %+v", got, want)
	}
}

// TestInspects: inspection covers hosted repositories and oci proxies, all
// of them or the ones named, and nothing while it is off.
func TestInspects(t *testing.T) {
	cfg := mustParse(t, minimal+inspectRepos+"inspect: {enabled: true}\n")
	want := map[string]bool{"npm": false, "wheels": true, "hub": true, "all": false}
	for _, r := range cfg.Repositories {
		if got := cfg.Inspect.Inspects(r); got != want[r.Name] {
			t.Errorf("all: %s inspected = %v", r.Name, got)
		}
	}
	cfg = mustParse(t, minimal+inspectRepos+"inspect: {enabled: true, repositories: [hub]}\n")
	for _, r := range cfg.Repositories {
		if got := cfg.Inspect.Inspects(r); got != (r.Name == "hub") {
			t.Errorf("named: %s inspected = %v", r.Name, got)
		}
	}
	cfg = mustParse(t, minimal+inspectRepos+"inspect: {repositories: [hub]}\n")
	for _, r := range cfg.Repositories {
		if cfg.Inspect.Inspects(r) {
			t.Errorf("off: %s inspected", r.Name)
		}
	}
}

func TestInspectValidation(t *testing.T) {
	for _, tc := range []struct {
		name, block, want string
	}{
		{"short poll", "  poll_interval: 0s\n", "inspect.poll_interval: must be at least 1s"},
		{"no concurrency", "  concurrency: 0\n", "inspect.concurrency: must be from 1 to 16"},
		{"much concurrency", "  concurrency: 17\n", "inspect.concurrency: must be from 1 to 16"},
		{"no timeout", "  timeout: 0s\n", "inspect.timeout: must be positive"},
		{"small artifact", "  max_artifact_bytes: 10\n", "inspect.max_artifact_bytes: must be at least 1048576"},
		{"small unpacked", "  max_unpacked_bytes: 0\n", "inspect.max_unpacked_bytes: must be at least 1048576"},
		{"relative temp", "  temp_dir: tmp\n", `inspect.temp_dir: "tmp" must be an absolute path`},
		{"unknown repository", "  repositories: [nope]\n", `inspect.repositories[0]: "nope" is not a repository`},
		{"twice", "  repositories: [hub, hub]\n", `inspect.repositories[1]: "hub" is listed twice`},
		{"group", "  repositories: [all]\n", `inspect.repositories[0]: "all" is a group`},
		{"package proxy", "  repositories: [npm]\n", `inspect.repositories[0]: "npm" is a proxy of a format other than oci`},
		{"unknown key", "  entropy: true\n", "entropy"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(minimal + inspectRepos + "inspect:\n" + tc.block))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %v\nlacks %q", err, tc.want)
			}
		})
	}
}

// TestScanOSVDriver: the osv driver runs in process, so it takes no path,
// arguments or environment, and it needs the records the OSV sync keeps.
func TestScanOSVDriver(t *testing.T) {
	osv := "osv: {enabled: true, vulnerabilities: true}\n"
	cfg := mustParse(t, minimal+osv+"scan:\n  enabled: true\n  scanners:\n    - {name: osv, driver: osv}\n")
	if s := cfg.Scan.Scanners; len(s) != 1 || s[0].Driver != ScanDriverOSV || s[0].Path != "" {
		t.Errorf("scanners = %+v", s)
	}
	for _, tc := range []struct {
		name, yaml, want string
	}{
		{"path", minimal + osv + "scan:\n  scanners:\n    - {name: osv, driver: osv, path: /opt/osv}\n", "scan.scanners[0]: the osv driver runs no program"},
		{"args", minimal + osv + "scan:\n  scanners:\n    - {name: osv, driver: osv, args: [--x]}\n", "scan.scanners[0]: the osv driver runs no program"},
		{"env", minimal + osv + "scan:\n  scanners:\n    - {name: osv, driver: osv, env: [HOME]}\n", "scan.scanners[0]: the osv driver runs no program"},
		{"no sync", minimal + "scan:\n  enabled: true\n  scanners:\n    - {name: osv, driver: osv}\n",
			"scan.scanners[0].driver: the osv driver needs osv.enabled and osv.vulnerabilities"},
		{"no records", minimal + "osv: {enabled: true}\nscan:\n  enabled: true\n  scanners:\n    - {name: osv, driver: osv}\n",
			"scan.scanners[0].driver: the osv driver needs osv.enabled and osv.vulnerabilities"},
		{"reserved name", minimal + "scan:\n  scanners:\n    - {name: stowhouse-secrets, driver: trivy, path: /t}\n", "scan.scanners[0].name"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(tc.yaml))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %v\nlacks %q", err, tc.want)
			}
		})
	}
}
