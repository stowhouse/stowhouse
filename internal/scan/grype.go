package scan

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// grypeReport is the part of `grype sbom:<file> -o json` output stowhouse
// reads.
type grypeReport struct {
	Matches *[]grypeMatch `json:"matches"`
	// IgnoredMatches are matches an ignore rule dropped: Grype's built-in
	// rules (indirect kernel-header matches and the like), a .grype.yaml
	// in the scanner's HOME, or --only-fixed and VEX. They count as
	// findings like Matches: only the vulnerability rule's ignore list may
	// drop one.
	IgnoredMatches []grypeMatch `json:"ignoredMatches"`
	Descriptor     *struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"descriptor"`
}

// grypeMatch is one match (or ignored match) of a Grype report.
type grypeMatch struct {
	Vulnerability struct {
		ID       string      `json:"id"`
		Severity string      `json:"severity"`
		CVSS     []grypeCVSS `json:"cvss"`
		Fix      struct {
			Versions []string `json:"versions"`
			State    string   `json:"state"`
		} `json:"fix"`
	} `json:"vulnerability"`
	RelatedVulnerabilities []struct {
		ID   string      `json:"id"`
		CVSS []grypeCVSS `json:"cvss"`
	} `json:"relatedVulnerabilities"`
	Artifact struct {
		Name    string `json:"name"`
		Version string `json:"version"`
		PURL    string `json:"purl"`
	} `json:"artifact"`
}

// grypeCVSS is one CVSS rating of a vulnerability.
type grypeCVSS struct {
	Version string `json:"version"`
	Vector  string `json:"vector"`
	Metrics struct {
		BaseScore *float64 `json:"baseScore"`
	} `json:"metrics"`
}

// cvss returns the score that counts of those of the vulnerability and of
// the related ones, which are the same vulnerability in another database:
// of the newest version, the highest.
func (m grypeMatch) cvss() *meta.CVSS {
	ratings := slices.Clone(m.Vulnerability.CVSS)
	for _, r := range m.RelatedVulnerabilities {
		ratings = append(ratings, r.CVSS...)
	}
	var top *meta.CVSS
	for _, c := range ratings {
		top = better(top, cvssOf(c.Version, c.Vector, c.Metrics.BaseScore))
	}
	return top
}

// grypeFixed is the fix state whose versions fix the finding.
const grypeFixed = "fixed"

// ParseGrypeReport parses a Grype JSON report (`grype -o json`) strictly
// (see decodeStrict) into a Report. A report without "matches", or a
// match without a vulnerability ID, artifact name or known severity, is
// ErrInvalid. Ignored matches ("ignoredMatches") are findings too, under
// the same checks: only the rule's ignore list may drop a finding, so an
// ignore rule of Grype's own or of its configuration cannot hide one, and
// a scan that has some still succeeds. The fix versions count only when
// the fix state is "fixed"; the related vulnerabilities' IDs become the
// aliases. Of the CVSS scores the one that counts is kept
// (meta.CVSS.Over).
func ParseGrypeReport(data []byte) (Report, error) {
	var r grypeReport
	if err := decodeStrict(data, &r); err != nil {
		return Report{}, err
	}
	if r.Matches == nil {
		return Report{}, invalid("grype report has no matches")
	}
	var fs []meta.ScanFinding
	for _, m := range slices.Concat(*r.Matches, r.IgnoredMatches) {
		if len(fs) == meta.MaxScanFindings {
			return Report{}, invalid("more than %d findings", meta.MaxScanFindings)
		}
		v := m.Vulnerability
		if v.ID == "" || m.Artifact.Name == "" {
			return Report{}, invalid("grype match without a vulnerability id or artifact name")
		}
		sev, err := severity(v.Severity)
		if err != nil {
			return Report{}, err
		}
		related := make([]string, len(m.RelatedVulnerabilities))
		for i, rv := range m.RelatedVulnerabilities {
			related[i] = rv.ID
		}
		f := meta.ScanFinding{ID: v.ID, Aliases: aliases(v.ID, related), Package: m.Artifact.Name, Version: m.Artifact.Version,
			PURL: m.Artifact.PURL, Severity: sev, CVSS: m.cvss()}
		if v.Fix.State == grypeFixed {
			for _, fv := range v.Fix.Versions {
				if fv = strings.TrimSpace(fv); fv != "" && !slices.Contains(f.FixedVersions, fv) {
					f.FixedVersions = append(f.FixedVersions, fv)
				}
			}
		}
		fs = append(fs, f)
	}
	out, err := finish(fs)
	if err != nil {
		return Report{}, err
	}
	rep := Report{Findings: out}
	if d := r.Descriptor; d != nil {
		if d.Name != "" && d.Name != "grype" {
			return Report{}, invalid("report written by %q, not grype", clip(d.Name))
		}
		rep.ScannerVersion = d.Version
	}
	if err := checkVersion("scanner version", rep.ScannerVersion); err != nil {
		return Report{}, err
	}
	return rep, nil
}

// grypeDBStatus is the part of `grype db status -o json` read: the
// database's build time and schema version (a number in schema 5, a
// string such as "v6.0.2" from schema 6 on), and whether it is usable.
type grypeDBStatus struct {
	Built         string          `json:"built"`
	SchemaVersion json.RawMessage `json:"schemaVersion"`
	Valid         *bool           `json:"valid"`
	Error         json.RawMessage `json:"error"`
}

// ParseGrypeDBStatus parses `grype db status -o json` into the database's
// version, as "<schema>@<built>". A status that reports the database
// invalid or an error, or names no build time, is an error.
func ParseGrypeDBStatus(data []byte) (string, error) {
	var s grypeDBStatus
	if err := decodeStrict(data, &s); err != nil {
		return "", err
	}
	switch {
	case s.Valid != nil && !*s.Valid:
		return "", invalid("grype reports its database invalid")
	case len(s.Error) > 0 && string(s.Error) != "null" && string(s.Error) != `""`:
		return "", invalid("grype reports a database error: %s", clip(string(s.Error)))
	case s.Built == "":
		return "", invalid("grype database status has no build time")
	}
	var schema any = ""
	if len(s.SchemaVersion) > 0 {
		var n json.Number
		var str string
		switch {
		case json.Unmarshal(s.SchemaVersion, &str) == nil:
			schema = str
		case json.Unmarshal(s.SchemaVersion, &n) == nil:
			schema = n.String()
		default:
			return "", invalid("grype schema version %s is neither a string nor a number", clip(string(s.SchemaVersion)))
		}
	}
	v := dbVersion(schema, s.Built)
	if err := checkVersion("database version", v); err != nil {
		return "", err
	}
	return v, nil
}

// checkVersion refuses a scanner or database version the store would not
// take: longer than meta.MaxScannerNameBytes, or holding a NUL.
func checkVersion(what, v string) error {
	if len(v) > meta.MaxScannerNameBytes || strings.IndexByte(v, 0) >= 0 {
		return invalid("%s %q is longer than %d bytes or holds a NUL", what, clip(v), meta.MaxScannerNameBytes)
	}
	return nil
}

// dbVersion writes a database version as "<schema>@<built>".
func dbVersion(schema any, built string) string { return fmt.Sprint(schema) + "@" + built }
