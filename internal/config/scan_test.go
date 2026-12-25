package config

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestScanDefaults(t *testing.T) {
	got := mustParse(t, minimal).Scan
	want := Scan{
		Interval:                 Duration(24 * time.Hour),
		PollInterval:             Duration(time.Minute),
		Timeout:                  Duration(10 * time.Minute),
		MaxOutputBytes:           64 << 20,
		Concurrency:              2,
		Sandbox:                  ScanSandboxAuto,
		SandboxAllowConnectPorts: []int{443},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("scan = %+v\nwant %+v", got, want)
	}
}

func TestScanParses(t *testing.T) {
	got := mustParse(t, minimal+`
scan:
  enabled: true
  interval: 6h
  poll_interval: 30s
  timeout: 2m
  max_output_bytes: 1048576
  concurrency: 4
  temp_dir: /var/tmp/scan
  sandbox: required
  sandbox_allow_read: [/etc/pki/custom]
  sandbox_allow_write: [/var/cache/scan]
  sandbox_allow_connect_ports: [443, 4954]
  scanners:
    - name: trivy
      driver: trivy
      path: /opt/scanners/trivy
      args: [--server, "http://trivy:4954", --skip-db-update]
      env: [SSL_CERT_FILE]
    - name: grype-2
      driver: grype
      path: /opt/scanners/grype
`).Scan
	want := Scan{
		Enabled: true, Interval: Duration(6 * time.Hour), PollInterval: Duration(30 * time.Second), Timeout: Duration(2 * time.Minute),
		MaxOutputBytes: 1 << 20, Concurrency: 4, TempDir: "/var/tmp/scan",
		Sandbox: ScanSandboxRequired, SandboxAllowRead: []string{"/etc/pki/custom"}, SandboxAllowWrite: []string{"/var/cache/scan"},
		SandboxAllowConnectPorts: []int{443, 4954},
		Scanners: []Scanner{
			{Name: "trivy", Driver: ScanDriverTrivy, Path: "/opt/scanners/trivy", Args: []string{"--server", "http://trivy:4954", "--skip-db-update"}, Env: []string{"SSL_CERT_FILE"}},
			{Name: "grype-2", Driver: ScanDriverGrype, Path: "/opt/scanners/grype"},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("scan = %+v\nwant %+v", got, want)
	}
	if ScanEnvPrefix(ScanDriverGrype) != "GRYPE_" || ScanEnvPrefix(ScanDriverTrivy) != "TRIVY_" {
		t.Error("ScanEnvPrefix")
	}
}

// TestScanArgFixed: arguments that set the output, a configuration file,
// the exit code or an ignore list are refused in every spelling; others
// pass.
func TestScanArgFixed(t *testing.T) {
	for _, a := range []string{
		"-f", "-fjson", "-f=json", "-o", "-o/tmp/x", "-t", "-c", "-qo", "-vf", "-ot",
		"--format", "--format=table", "--output=x", "--file", "--template=@x", "--report=all", "--config=/x",
		"--exit-code", "--exit-code=1", "--fail-on", "--fail-on=high", "--vex", "--vex=/x.json", "--ignorefile=/x",
		"--ignore-policy", "--ignore-policy=/p.rego", "--ignore-states", "--ignore-states=wont-fix", "--exclude", "--exclude=./x",
		"--only-fixed", "--only-fixed=true", "--only-notfixed",
	} {
		if !scanArgFixed(a) {
			t.Errorf("%q passed", a)
		}
	}
	for _, a := range []string{"-q", "-v", "-", "--quiet", "--severity=HIGH", "HIGH", "--formats", "--offline-scan", "--skip-db-update", "--scanners=vuln",
		"--ignore-unfixed-x", "--excluded"} {
		if scanArgFixed(a) {
			t.Errorf("%q refused", a)
		}
	}
}

// TestScanEnvDenied: the environment twins of the refused flags, by name
// and by prefix; others pass.
func TestScanEnvDenied(t *testing.T) {
	for _, e := range []string{"TRIVY_FORMAT", "TRIVY_IGNORE_POLICY", "TRIVY_IGNOREFILE", "GRYPE_IGNORE", "GRYPE_IGNORE_STATES",
		"GRYPE_IGNORE_WONTFIX", "GRYPE_EXCLUDE", "GRYPE_ONLY_FIXED", "GRYPE_ONLY_NOTFIXED", "GRYPE_CONFIG"} {
		if !ScanEnvDenied(e) {
			t.Errorf("%s passed", e)
		}
	}
	for _, e := range []string{"TRIVY_SEVERITY", "TRIVY_CACHE_DIR", "GRYPE_DB_CACHE_DIR", "TRIVY_IGNORE_UNFIXED_X", "PATH"} {
		if ScanEnvDenied(e) {
			t.Errorf("%s refused", e)
		}
	}
}

func TestScanValidation(t *testing.T) {
	scanner := "    - {name: trivy, driver: trivy, path: /opt/trivy}\n"
	for _, tc := range []struct {
		name  string
		block string
		want  []string
	}{
		{"short interval", "  interval: 5m\n", []string{"scan.interval: must be at least 10m0s"}},
		{"short poll", "  poll_interval: 0s\n", []string{"scan.poll_interval: must be at least 1s"}},
		{"poll over interval", "  interval: 1h\n  poll_interval: 2h\n", []string{"scan.poll_interval: must be at most interval"}},
		{"no timeout", "  timeout: 0s\n", []string{"scan.timeout: must be positive"}},
		{"small output", "  max_output_bytes: 10\n", []string{"scan.max_output_bytes: must be from 1048576"}},
		{"huge output", "  max_output_bytes: 2147483648\n", []string{"scan.max_output_bytes: must be from"}},
		{"no concurrency", "  concurrency: 0\n", []string{"scan.concurrency: must be from 1 to 64"}},
		{"much concurrency", "  concurrency: 65\n", []string{"scan.concurrency: must be from 1 to 64"}},
		{"relative temp", "  temp_dir: tmp\n", []string{`scan.temp_dir: "tmp" must be an absolute path`}},
		{"unknown sandbox", "  sandbox: strict\n", []string{`scan.sandbox: must be auto, required or off, got "strict"`}},
		{"sandbox paths", "  sandbox_allow_read: [relative, /a/../b, /]\n  sandbox_allow_write: [/ok, /x/]\n", []string{
			`scan.sandbox_allow_read[0]: "relative" must be a clean absolute path`,
			`scan.sandbox_allow_read[1]: "/a/../b" must be a clean absolute path`,
			`scan.sandbox_allow_read[2]: "/" would allow the whole file system`,
			`scan.sandbox_allow_write[1]: "/x/" must be a clean absolute path`,
		}},
		{"sandbox ports", "  sandbox_allow_connect_ports: [0, 443, 65536, 443]\n", []string{
			`scan.sandbox_allow_connect_ports[0]: must be a TCP port from 1 to 65535, got 0`,
			`scan.sandbox_allow_connect_ports[2]: must be a TCP port from 1 to 65535, got 65536`,
			`scan.sandbox_allow_connect_ports[3]: 443 is listed twice`,
		}},
		{"enabled without scanners", "  enabled: true\n", []string{"scan.scanners: at least one scanner is required"}},
		{"disabled scanners still checked", "  scanners:\n    - {name: Bad, driver: clair, path: trivy}\n", []string{
			`scan.scanners[0].name: "Bad" must be 1 to 64`,
			`scan.scanners[0].driver: must be trivy, grype or osv, got "clair"`,
			`scan.scanners[0].path: "trivy" must be a clean absolute path`,
		}},
		{"unclean path", "  scanners:\n    - {name: t, driver: trivy, path: /opt/../trivy}\n", []string{`scan.scanners[0].path: "/opt/../trivy"`}},
		{"duplicate name", "  scanners:\n" + scanner + scanner, []string{`scan.scanners[1].name: "trivy" is used by another scanner`}},
		{"long name", "  scanners:\n    - {name: " + strings.Repeat("a", 65) + ", driver: trivy, path: /t}\n", []string{"scan.scanners[0].name"}},
		{"name with bad char", "  scanners:\n    - {name: a_b, driver: trivy, path: /t}\n", []string{"scan.scanners[0].name"}},
		{"output flags", "  scanners:\n    - {name: t, driver: trivy, path: /t, args: [--format=table, -o, ok, \"\"]}\n    - {name: g, driver: grype, path: /g, args: [--file]}\n", []string{
			`scan.scanners[0].args[0]: "--format=table" sets the output`,
			`scan.scanners[0].args[1]: "-o" sets the output`,
			`scan.scanners[0].args[3]: must be 1 to 4096 bytes`,
			`scan.scanners[1].args[0]: "--file" sets the output`,
		}},
		{"denied env", "  scanners:\n    - {name: t, driver: trivy, path: /t, env: [TRIVY_FORMAT, GRYPE_CONFIG, TRIVY_IGNORE_POLICY, GRYPE_IGNORE_STATES, GRYPE_EXCLUDE, GRYPE_ONLY_FIXED]}\n", []string{
			`scan.scanners[0].env[0]: "TRIVY_FORMAT" sets something stowhouse fixes`,
			`scan.scanners[0].env[1]: "GRYPE_CONFIG" sets something stowhouse fixes`,
			`scan.scanners[0].env[2]: "TRIVY_IGNORE_POLICY" sets something stowhouse fixes`,
			`scan.scanners[0].env[3]: "GRYPE_IGNORE_STATES" sets something stowhouse fixes`,
			`scan.scanners[0].env[4]: "GRYPE_EXCLUDE" sets something stowhouse fixes`,
			`scan.scanners[0].env[5]: "GRYPE_ONLY_FIXED" sets something stowhouse fixes`,
		}},
		{"bad env", "  scanners:\n    - {name: t, driver: trivy, path: /t, env: [OK_1, 1BAD, \"A-B\"]}\n", []string{
			`scan.scanners[0].env[1]: "1BAD" is not an environment variable name`,
			`scan.scanners[0].env[2]: "A-B" is not an environment variable name`,
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(minimal + "scan:\n" + tc.block))
			if err == nil {
				t.Fatal("Parse accepted the block")
			}
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q\nlacks %q", err, w)
				}
			}
		})
	}
}

// TestScanSandboxNoPorts: an explicit empty port list allows no TCP
// connection rather than falling back to the default.
func TestScanSandboxNoPorts(t *testing.T) {
	got := mustParse(t, minimal+"scan:\n  sandbox: off\n  sandbox_allow_connect_ports: []\n").Scan
	if got.Sandbox != ScanSandboxOff || got.SandboxAllowConnectPorts == nil || len(got.SandboxAllowConnectPorts) != 0 {
		t.Errorf("sandbox = %q, ports = %#v", got.Sandbox, got.SandboxAllowConnectPorts)
	}
}
