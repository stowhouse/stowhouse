// Package scan rescans stored SBOMs for known vulnerabilities with Trivy
// or Grype and judges versions by the results (ADR 0042).
//
// Scanning runs out of process: a Driver runs a scanner binary the
// operator provides, with a fixed argument vector, a minimal environment,
// a timeout and a bound on its output, and parses its JSON report as
// untrusted input. The Rescanner runs on every replica and, under the
// cluster-wide lock meta.LockScanRescan, scans each stored SBOM that a
// scanner has not scanned, scanned against another database version, or
// scanned longer than scan.interval ago, storing the latest findings per
// SBOM and scanner (meta.Scans). The vulnerability policy rule (rule.go)
// judges a version by the latest findings of every configured scanner over
// its SBOMs, keyed in the decision cache by the scan generation, which
// moves whenever some result's findings change.
package scan

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// Report is what one scan of one SBOM found.
type Report struct {
	// ScannerVersion is the scanner's version when its report states it,
	// or "".
	ScannerVersion string
	// Findings are the vulnerabilities found, deduplicated and sorted
	// (meta.SortFindings); empty, not nil, for none.
	Findings []meta.ScanFinding
	// NoTargets reports a report that lists no scan target at all (Trivy:
	// no Results entry), so the scanner recognised none of the document's
	// packages. For an SBOM that lists components the scan is a failure,
	// not a clean result.
	NoTargets bool
}

// Driver runs one configured scanner. Implementations are safe for
// concurrent use.
type Driver interface {
	// Name is the scanner's configured name, and Kind its driver
	// (config.ScanDriverTrivy, config.ScanDriverGrype).
	Name() string
	Kind() string
	// DBVersion identifies the advisory database the scanner would scan
	// against now; a change triggers a rescan of every SBOM.
	DBVersion(ctx context.Context) (string, error)
	// Scan scans one SBOM document (SPDX or CycloneDX JSON).
	Scan(ctx context.Context, document []byte) (Report, error)
}

// Bounds of one exec driver run that the configuration does not set.
const (
	// maxStderr is how much of a scanner's standard error is kept for
	// the error of a failed run: its last bytes, where the reason is.
	maxStderr = 4096
	// versionOutput bounds a version command's output.
	versionOutput = 1 << 20
	// waitDelay is how long a killed scanner's pipes are waited for
	// before they are abandoned (a grandchild holding them open).
	waitDelay = 5 * time.Second
)

// newDrivers returns the drivers of o.Config's scanners, in their order:
// the exec drivers of NewDrivers and an osv driver for each scanner of
// config.ScanDriverOSV. Without a scanner that runs a program the sandbox is
// not probed.
func newDrivers(o Options, log *slog.Logger) ([]Driver, error) {
	cfg := o.Config
	var execs []Driver
	if slices.ContainsFunc(cfg.Scanners, func(sc config.Scanner) bool { return sc.Driver != config.ScanDriverOSV }) {
		var err error
		if execs, err = NewDrivers(cfg, log); err != nil {
			return nil, err
		}
	}
	out := make([]Driver, 0, len(cfg.Scanners))
	for _, sc := range cfg.Scanners {
		if sc.Driver != config.ScanDriverOSV {
			out, execs = append(out, execs[0]), execs[1:]
			continue
		}
		if o.OSV == nil {
			return nil, fmt.Errorf("scan: scanner %q: the %s driver needs the OSV vulnerability records (osv.vulnerabilities)", sc.Name, sc.Driver)
		}
		out = append(out, NewOSVDriver(sc.Name, o.OSV, o.OSVEcosystems))
	}
	return out, nil
}

// NewDrivers returns the exec drivers of cfg's scanners that run a program
// (every driver but config.ScanDriverOSV), which must have passed
// config.Validate. It probes the scanner sandbox once (ADR 0051):
// under scan.sandbox: required a host without Landlock is an error, and
// under auto it is one warning to log, which nil discards.
func NewDrivers(cfg config.Scan, log *slog.Logger) ([]Driver, error) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	sb, err := newSandbox(cfg, log)
	if err != nil {
		return nil, err
	}
	out := make([]Driver, 0, len(cfg.Scanners))
	for _, sc := range cfg.Scanners {
		if sc.Driver == config.ScanDriverOSV {
			continue
		}
		d, err := newExecDriver(sc, cfg, sb)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, nil
}

// format is what an exec driver knows about one scanner program.
type format struct {
	// scanArgs is the argument vector of a scan of the document at file,
	// with the operator's extra arguments.
	scanArgs func(file string, extra []string) []string
	// versionArgs is the argument vector of the database version command.
	versionArgs []string
	parseReport func([]byte) (Report, error)
	parseDB     func([]byte) (string, error)
}

var formats = map[string]format{
	config.ScanDriverTrivy: {
		scanArgs: func(file string, extra []string) []string {
			return append(append([]string{"sbom", "--format", "json", "--quiet"}, extra...), file)
		},
		versionArgs: []string{"version", "--format", "json"},
		parseReport: ParseTrivyReport,
		parseDB:     ParseTrivyVersion,
	},
	config.ScanDriverGrype: {
		scanArgs: func(file string, extra []string) []string {
			return append([]string{"sbom:" + file, "-o", "json", "-q"}, extra...)
		},
		versionArgs: []string{"db", "status", "-o", "json"},
		parseReport: ParseGrypeReport,
		parseDB:     ParseGrypeDBStatus,
	},
}

// dedupe drops repeated findings (the same advisory for the same
// component, which a report lists once per location) and sorts the rest.
func dedupe(fs []meta.ScanFinding) []meta.ScanFinding {
	type key struct{ id, pkg, version, purl string }
	seen := make(map[key]int, len(fs))
	out := make([]meta.ScanFinding, 0, len(fs))
	for _, f := range fs {
		k := key{f.ID, f.Package, f.Version, f.PURL}
		if i, ok := seen[k]; ok {
			// A report may give the CVSS score at one location only.
			out[i].CVSS = better(out[i].CVSS, f.CVSS)
			continue
		}
		seen[k] = len(out)
		out = append(out, f)
	}
	meta.SortFindings(out)
	return out
}

// severity normalizes a scanner's severity, ignoring case.
func severity(s string) (string, error) {
	l := strings.ToLower(s)
	if meta.SeverityRank(l) < 0 {
		return "", invalid("severity %q is not one of %s", clip(s), strings.Join(meta.Severities, ", "))
	}
	return l, nil
}

// aliases returns ids without id, empty entries and repeats.
func aliases(id string, ids []string) []string {
	var out []string
	for _, a := range ids {
		if a != "" && a != id && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out
}

// finish dedupes fs and checks them as the store will.
func finish(fs []meta.ScanFinding) ([]meta.ScanFinding, error) {
	if len(fs) > meta.MaxScanFindings {
		return nil, invalid("%d findings, want at most %d", len(fs), meta.MaxScanFindings)
	}
	fs = dedupe(fs)
	if _, err := meta.ValidateFindings(fs); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	return fs, nil
}
