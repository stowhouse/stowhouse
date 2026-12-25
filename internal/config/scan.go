package config

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Scanner drivers (ADR 0042): the scanner programs stowhouse knows how to
// run and whose JSON reports it parses.
const (
	ScanDriverTrivy = "trivy"
	ScanDriverGrype = "grype"
	// ScanDriverOSV runs no program: it matches the components of an SBOM
	// against the OSV vulnerability records stowhouse syncs
	// (osv.vulnerabilities), in process (ADR 0140).
	ScanDriverOSV = "osv"
)

// ScannerSecrets is the name under which the findings of content
// inspection's secret detection are stored (ADR 0140). No configured
// scanner may have it.
const ScannerSecrets = "stowhouse-secrets"

// Scanner sandbox modes (ADR 0051): how a scanner run is confined.
const (
	// ScanSandboxAuto confines each run with Landlock where the kernel
	// offers it and runs unconfined, with one warning at startup, where it
	// does not.
	ScanSandboxAuto = "auto"
	// ScanSandboxRequired confines each run with Landlock and fails
	// startup where the kernel does not offer it.
	ScanSandboxRequired = "required"
	// ScanSandboxOff runs the scanner directly, without the helper.
	ScanSandboxOff = "off"
)

// Scan configures vulnerability rescans of stored SBOMs (ADR 0042). The
// block is read from the file only and applied on restart.
type Scan struct {
	// Enabled runs the rescan loop. Off by default. A RuleVulnerability
	// rule needs it. YAML key enabled.
	Enabled bool `yaml:"enabled"`
	// Interval is how old the last attempt to scan an SBOM may get before
	// it is scanned again even though the scanner's database has not
	// changed; at least 10m. YAML key interval. Default 24h.
	Interval Duration `yaml:"interval"`
	// PollInterval is how often the loop looks for new SBOMs and database
	// changes; at least 1s and at most Interval. YAML key poll_interval.
	// Default 1m.
	PollInterval Duration `yaml:"poll_interval"`
	// Timeout bounds one scanner run; positive. YAML key timeout. Default
	// 10m.
	Timeout Duration `yaml:"timeout"`
	// MaxOutputBytes bounds a scanner's report; a longer one fails the
	// scan. From 1 MiB to 1 GiB. YAML key max_output_bytes. Default 64
	// MiB.
	MaxOutputBytes int64 `yaml:"max_output_bytes"`
	// Concurrency is how many scans run at once; 1 to 64. YAML key
	// concurrency. Default 2.
	Concurrency int `yaml:"concurrency"`
	// TempDir is where SBOM documents are written for a scanner to read;
	// absolute, or empty for the system temporary directory. YAML key
	// temp_dir.
	TempDir string `yaml:"temp_dir"`
	// Sandbox is ScanSandboxAuto, ScanSandboxRequired or ScanSandboxOff
	// (ADR 0051). YAML key sandbox. Default auto.
	Sandbox string `yaml:"sandbox"`
	// SandboxAllowRead are clean absolute paths a sandboxed scanner may
	// read and execute beneath, besides the system directories, its own
	// directory and the run's directory (ADR 0051): a database or
	// certificate bundle outside those. YAML key sandbox_allow_read.
	SandboxAllowRead []string `yaml:"sandbox_allow_read"`
	// SandboxAllowWrite are clean absolute paths a sandboxed scanner may
	// write beneath, besides the run's directory and the cache directories
	// named in its environment (TRIVY_CACHE_DIR, GRYPE_DB_CACHE_DIR,
	// XDG_CACHE_HOME, XDG_DATA_HOME): a cache passed in args. YAML key
	// sandbox_allow_write.
	SandboxAllowWrite []string `yaml:"sandbox_allow_write"`
	// SandboxAllowConnectPorts are the TCP ports a sandboxed scanner may
	// connect to, on kernels whose Landlock restricts the network (ABI 4,
	// Linux 6.7); 1 to 65535, unique, at most 64. Empty allows no TCP
	// connection. YAML key sandbox_allow_connect_ports. Default [443].
	SandboxAllowConnectPorts []int `yaml:"sandbox_allow_connect_ports"`
	// Scanners are the scanners to run, at least one when Enabled. Names
	// are unique.
	Scanners []Scanner `yaml:"scanners"`
}

// Scanner is one scanner program.
type Scanner struct {
	// Name identifies the scanner in results, metrics and the UI: 1 to 64
	// characters of lower-case letters, digits and '-', starting with a
	// letter. Required. Renaming a scanner discards its results.
	Name string `yaml:"name"`
	// Driver is ScanDriverTrivy, ScanDriverGrype or ScanDriverOSV.
	// Required.
	Driver string `yaml:"driver"`
	// Path is the scanner binary's absolute path. Required, except for
	// ScanDriverOSV, which runs no program and takes no path, args or env.
	Path string `yaml:"path"`
	// Args are extra arguments passed to each scan after the driver's own
	// (for example --server http://trivy:4954 or --skip-db-update). They
	// may not choose the output format or file, which the driver fixes.
	Args []string `yaml:"args"`
	// Env names extra environment variables passed to the scanner from
	// stowhouse's own environment. PATH, TMPDIR and every variable
	// starting with the driver's prefix (TRIVY_, GRYPE_) are always passed;
	// nothing else is. HOME is never passed: each scan gets its own, with
	// the XDG base directories, inside its private directory.
	Env []string `yaml:"env"`
}

const (
	defaultScanInterval     = 24 * time.Hour
	defaultScanPollInterval = time.Minute
	defaultScanTimeout      = 10 * time.Minute
	defaultScanMaxOutput    = 64 << 20
	defaultScanConcurrency  = 2

	minScanInterval     = 10 * time.Minute
	minScanPollInterval = time.Second
	minScanMaxOutput    = 1 << 20
	maxScanMaxOutput    = 1 << 30
	maxScanConcurrency  = 64
	maxScannerArgBytes  = 4096
	maxScanSandboxPaths = 64
	maxScanSandboxPorts = 64
)

func defaultScan() Scan {
	return Scan{
		Interval:       Duration(defaultScanInterval),
		PollInterval:   Duration(defaultScanPollInterval),
		Timeout:        Duration(defaultScanTimeout),
		MaxOutputBytes: defaultScanMaxOutput,
		Concurrency:    defaultScanConcurrency,
		Sandbox:        ScanSandboxAuto,
		// HTTPS: the scanners' database downloads (ADR 0051).
		SandboxAllowConnectPorts: []int{443},
	}
}

// scanSandboxModes are the scanner sandbox modes.
var scanSandboxModes = []string{ScanSandboxAuto, ScanSandboxRequired, ScanSandboxOff}

// scanDrivers are the scanner drivers.
var scanDrivers = []string{ScanDriverTrivy, ScanDriverGrype, ScanDriverOSV}

// scanFixedFlags are the long flags a scanner's args may not set, alone or
// as --flag=value, in either driver: those that choose the output format,
// file or template, a configuration file (which could set them), the exit
// code, and those that drop findings outside the rule's ignore list (an
// ignore file or policy, VEX documents, Grype's fix-state and path
// filters).
var scanFixedFlags = []string{
	"--format", "--output", "--file", "--template", "--report", "--config",
	"--exit-code", "--fail-on", "--vex", "--ignorefile", "--ignore-policy",
	"--ignore-states", "--exclude", "--only-fixed", "--only-notfixed",
}

// scanFixedShorthands are the one-letter flags of scanFixedFlags (-f, -o,
// -t, -c), refused alone, with a value attached and inside a combined
// shorthand such as -qo.
const scanFixedShorthands = "fotc"

// scanEnvDenied are the environment variables a scanner never gets, though
// they carry its driver's prefix or a scanner's env names them: the
// environment twins of scanFixedFlags. scanEnvDeniedPrefixes deny every
// name they start (GRYPE_IGNORE, GRYPE_IGNORE_STATES, GRYPE_EXCLUDE, ...).
var (
	scanEnvDenied = []string{
		"TRIVY_FORMAT", "TRIVY_OUTPUT", "TRIVY_TEMPLATE", "TRIVY_REPORT", "TRIVY_EXIT_CODE", "TRIVY_IGNOREFILE",
		"TRIVY_IGNORE_POLICY", "TRIVY_CONFIG", "TRIVY_VEX",
		"GRYPE_OUTPUT", "GRYPE_FILE", "GRYPE_FAIL_ON_SEVERITY", "GRYPE_CONFIG", "GRYPE_VEX_DOCUMENTS",
		"GRYPE_ONLY_FIXED", "GRYPE_ONLY_NOTFIXED",
	}
	scanEnvDeniedPrefixes = []string{"GRYPE_IGNORE", "GRYPE_EXCLUDE"}
)

// ScanEnvDenied reports whether a scanner never gets environment variable
// name, because it would change the output, configuration file, exit code
// or ignore list.
func ScanEnvDenied(name string) bool {
	return slices.Contains(scanEnvDenied, name) ||
		slices.ContainsFunc(scanEnvDeniedPrefixes, func(p string) bool { return strings.HasPrefix(name, p) })
}

// scanArgFixed reports whether a scanner argument sets something stowhouse
// fixes (scanFixedFlags, scanFixedShorthands).
func scanArgFixed(a string) bool {
	if strings.HasPrefix(a, "--") {
		flag, _, _ := strings.Cut(a, "=")
		return slices.Contains(scanFixedFlags, flag)
	}
	if len(a) < 2 || a[0] != '-' {
		return false
	}
	letters, _, _ := strings.Cut(a[1:], "=")
	return strings.ContainsAny(letters, scanFixedShorthands)
}

// ScanEnvPrefix returns the prefix of the environment variables always
// passed to a scanner of driver.
func ScanEnvPrefix(driver string) string { return strings.ToUpper(driver) + "_" }

func (v *validator) scan(s *Scan) {
	if s.Interval.Std() < minScanInterval {
		v.add("scan.interval", "must be at least %s, got %s", minScanInterval, s.Interval)
	}
	switch {
	case s.PollInterval.Std() < minScanPollInterval:
		v.add("scan.poll_interval", "must be at least %s, got %s", minScanPollInterval, s.PollInterval)
	case s.PollInterval > s.Interval:
		v.add("scan.poll_interval", "must be at most interval (%s), got %s", s.Interval, s.PollInterval)
	}
	if s.Timeout <= 0 {
		v.add("scan.timeout", "must be positive")
	}
	if s.MaxOutputBytes < minScanMaxOutput || s.MaxOutputBytes > maxScanMaxOutput {
		v.add("scan.max_output_bytes", "must be from %d (1 MiB) to %d (1 GiB), got %d", minScanMaxOutput, maxScanMaxOutput, s.MaxOutputBytes)
	}
	if s.Concurrency < 1 || s.Concurrency > maxScanConcurrency {
		v.add("scan.concurrency", "must be from 1 to %d, got %d", maxScanConcurrency, s.Concurrency)
	}
	if s.TempDir != "" && !filepath.IsAbs(s.TempDir) {
		v.add("scan.temp_dir", "%q must be an absolute path", s.TempDir)
	}
	if !slices.Contains(scanSandboxModes, s.Sandbox) {
		v.add("scan.sandbox", "must be %s, %s or %s, got %q", ScanSandboxAuto, ScanSandboxRequired, ScanSandboxOff, s.Sandbox)
	}
	v.scanSandboxPaths("scan.sandbox_allow_read", s.SandboxAllowRead)
	v.scanSandboxPaths("scan.sandbox_allow_write", s.SandboxAllowWrite)
	if len(s.SandboxAllowConnectPorts) > maxScanSandboxPorts {
		v.add("scan.sandbox_allow_connect_ports", "at most %d ports, got %d", maxScanSandboxPorts, len(s.SandboxAllowConnectPorts))
	}
	for i, p := range s.SandboxAllowConnectPorts {
		path := fmt.Sprintf("scan.sandbox_allow_connect_ports[%d]", i)
		switch {
		case p < 1 || p > 65535:
			v.add(path, "must be a TCP port from 1 to 65535, got %d", p)
		case slices.Index(s.SandboxAllowConnectPorts, p) < i:
			v.add(path, "%d is listed twice", p)
		}
	}
	if s.Enabled && len(s.Scanners) == 0 {
		v.add("scan.scanners", "at least one scanner is required when enabled")
	}
	for i, sc := range s.Scanners {
		path := fmt.Sprintf("scan.scanners[%d]", i)
		switch {
		case !isScannerName(sc.Name):
			v.add(path+".name", "%q must be 1 to 64 lower-case letters, digits and '-', starting with a letter", sc.Name)
		case slices.IndexFunc(s.Scanners, func(o Scanner) bool { return o.Name == sc.Name }) < i:
			v.add(path+".name", "%q is used by another scanner", sc.Name)
		}
		if sc.Name == ScannerSecrets {
			v.add(path+".name", "%q is the name of content inspection's secret findings", sc.Name)
		}
		if !slices.Contains(scanDrivers, sc.Driver) {
			v.add(path+".driver", "must be %s, %s or %s, got %q", ScanDriverTrivy, ScanDriverGrype, ScanDriverOSV, sc.Driver)
		}
		if sc.Driver == ScanDriverOSV {
			if sc.Path != "" || len(sc.Args) > 0 || len(sc.Env) > 0 {
				v.add(path, "the %s driver runs no program: path, args and env must be empty", ScanDriverOSV)
			}
			continue
		}
		if !filepath.IsAbs(sc.Path) || filepath.Clean(sc.Path) != sc.Path {
			v.add(path+".path", "%q must be a clean absolute path to the scanner binary", sc.Path)
		}
		for j, a := range sc.Args {
			ap := fmt.Sprintf("%s.args[%d]", path, j)
			switch {
			case a == "" || len(a) > maxScannerArgBytes || strings.ContainsRune(a, 0):
				v.add(ap, "must be 1 to %d bytes without NUL", maxScannerArgBytes)
			case scanArgFixed(a):
				v.add(ap, "%q sets the output, configuration file, exit code or ignore list, which stowhouse fixes", a)
			}
		}
		for j, e := range sc.Env {
			switch {
			case !isEnvName(e):
				v.add(fmt.Sprintf("%s.env[%d]", path, j), "%q is not an environment variable name", e)
			case ScanEnvDenied(e):
				v.add(fmt.Sprintf("%s.env[%d]", path, j), "%q sets something stowhouse fixes and is never passed", e)
			}
		}
	}
}

// scanSandboxPaths checks the paths of a sandbox allow list at key: clean
// and absolute, at most maxScanSandboxPaths, and not the root, which would
// allow everything.
func (v *validator) scanSandboxPaths(key string, paths []string) {
	if len(paths) > maxScanSandboxPaths {
		v.add(key, "at most %d paths, got %d", maxScanSandboxPaths, len(paths))
	}
	for i, p := range paths {
		path := fmt.Sprintf("%s[%d]", key, i)
		switch {
		case !filepath.IsAbs(p) || filepath.Clean(p) != p || strings.ContainsRune(p, 0):
			v.add(path, "%q must be a clean absolute path", p)
		case p == "/":
			v.add(path, "%q would allow the whole file system", p)
		}
	}
}

// scanRepositoryPolicy reports a RuleVulnerability rule named name at path
// in a configuration without scanning.
func (v *validator) scanRepositoryPolicy(c *Config, path, name string, r *Repository) {
	switch {
	case r.Format == FormatGeneric:
		v.add(path, "rule %q judges SBOMs of versions, which generic files do not have", name)
	case r.Format == FormatHelm:
		v.add(path, "rule %q judges SBOMs, and a Helm chart holds no packages for one to list, only the names of images: use the rule on the oci repository the images come from", name)
	case !c.Scan.Enabled:
		v.add(path, "rule %q needs scan.enabled: true", name)
	}
}

func isScannerName(s string) bool {
	if s == "" || len(s) > 64 || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}
