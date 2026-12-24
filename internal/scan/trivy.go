package scan

import (
	"slices"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// trivyReport is the part of `trivy sbom --format json` output stowhouse
// reads (Trivy's report schema version 2).
type trivyReport struct {
	SchemaVersion *int `json:"SchemaVersion"`
	Trivy         *struct {
		Version string `json:"Version"`
	} `json:"Trivy"`
	Results []struct {
		Vulnerabilities []trivyVulnerability `json:"Vulnerabilities"`
	} `json:"Results"`
}

type trivyVulnerability struct {
	VulnerabilityID  string   `json:"VulnerabilityID"`
	VendorIDs        []string `json:"VendorIDs"`
	PkgName          string   `json:"PkgName"`
	InstalledVersion string   `json:"InstalledVersion"`
	FixedVersion     string   `json:"FixedVersion"`
	Severity         string   `json:"Severity"`
	PkgIdentifier    *struct {
		PURL string `json:"PURL"`
	} `json:"PkgIdentifier"`
	// CVSS holds, by the source that gave them ("nvd", "ghsa", "redhat"),
	// scores and vectors of up to three versions of CVSS.
	CVSS map[string]trivyCVSS `json:"CVSS"`
}

type trivyCVSS struct {
	V2Vector  string   `json:"V2Vector"`
	V3Vector  string   `json:"V3Vector"`
	V40Vector string   `json:"V40Vector"`
	V2Score   *float64 `json:"V2Score"`
	V3Score   *float64 `json:"V3Score"`
	V40Score  *float64 `json:"V40Score"`
}

// cvss returns the score that counts of all the sources gave: of the newest
// version, the highest.
func (v trivyVulnerability) cvss() *meta.CVSS {
	var top *meta.CVSS
	for _, c := range v.CVSS {
		for _, s := range []*meta.CVSS{cvssOf("2.0", c.V2Vector, c.V2Score), cvssOf("3.1", c.V3Vector, c.V3Score), cvssOf("4.0", c.V40Vector, c.V40Score)} {
			top = better(top, s)
		}
	}
	return top
}

// trivySchemaVersion is the only report schema version understood.
const trivySchemaVersion = 2

// ParseTrivyReport parses a Trivy JSON report (`trivy sbom --format json`)
// strictly (see decodeStrict) into a Report. A finding without an ID,
// package or known severity, or a schema version other than 2, is
// ErrInvalid. FixedVersion's comma-separated versions become the fixed
// versions; VendorIDs the aliases. Of the CVSS scores the one that counts is
// kept (meta.CVSS.Over).
func ParseTrivyReport(data []byte) (Report, error) {
	var r trivyReport
	if err := decodeStrict(data, &r); err != nil {
		return Report{}, err
	}
	if r.SchemaVersion == nil || *r.SchemaVersion != trivySchemaVersion {
		return Report{}, invalid("trivy report schema version is not %d", trivySchemaVersion)
	}
	var fs []meta.ScanFinding
	for _, res := range r.Results {
		for _, v := range res.Vulnerabilities {
			if len(fs) == meta.MaxScanFindings {
				return Report{}, invalid("more than %d findings", meta.MaxScanFindings)
			}
			if v.VulnerabilityID == "" || v.PkgName == "" {
				return Report{}, invalid("trivy finding without VulnerabilityID or PkgName")
			}
			sev, err := severity(v.Severity)
			if err != nil {
				return Report{}, err
			}
			f := meta.ScanFinding{ID: v.VulnerabilityID, Aliases: aliases(v.VulnerabilityID, v.VendorIDs), Package: v.PkgName,
				Version: v.InstalledVersion, Severity: sev, FixedVersions: splitVersions(v.FixedVersion), CVSS: v.cvss()}
			if v.PkgIdentifier != nil {
				f.PURL = v.PkgIdentifier.PURL
			}
			fs = append(fs, f)
		}
	}
	out, err := finish(fs)
	if err != nil {
		return Report{}, err
	}
	rep := Report{Findings: out, NoTargets: len(r.Results) == 0}
	if r.Trivy != nil {
		rep.ScannerVersion = r.Trivy.Version
	}
	if err := checkVersion("scanner version", rep.ScannerVersion); err != nil {
		return Report{}, err
	}
	return rep, nil
}

// splitVersions splits Trivy's FixedVersion ("1.2.4, 1.3.1") into
// versions, dropping empty entries and repeats.
func splitVersions(s string) []string {
	var out []string
	for v := range strings.SplitSeq(s, ",") {
		if v = strings.TrimSpace(v); v != "" && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}

// trivyVersion is the part of `trivy version --format json` read.
type trivyVersion struct {
	Version         string `json:"Version"`
	VulnerabilityDB *struct {
		Version   *int64     `json:"Version"`
		UpdatedAt *time.Time `json:"UpdatedAt"`
	} `json:"VulnerabilityDB"`
}

// ParseTrivyVersion parses `trivy version --format json` into the
// vulnerability database's version: its schema and update time, as
// "2@2026-11-20T06:00:00Z". A client in server mode, which holds no
// database, reports none: "".
func ParseTrivyVersion(data []byte) (string, error) {
	var v trivyVersion
	if err := decodeStrict(data, &v); err != nil {
		return "", err
	}
	db := v.VulnerabilityDB
	if db == nil || db.UpdatedAt == nil {
		return "", nil
	}
	schema := int64(0)
	if db.Version != nil {
		schema = *db.Version
	}
	return dbVersion(schema, db.UpdatedAt.UTC().Format(time.RFC3339)), nil
}
