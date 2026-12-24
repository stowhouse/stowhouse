package scan

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/meta"
)

func TestParseTrivyReport(t *testing.T) {
	rep, err := ParseTrivyReport(readFixture(t, "trivy-report.json"))
	if err != nil {
		t.Fatal(err)
	}
	want := Report{ScannerVersion: "0.58.1", Findings: []meta.ScanFinding{
		{ID: "CVE-2020-28500", Aliases: []string{"GHSA-29mw-wpgm-hmr9"}, Package: "lodash", Version: "4.17.20", PURL: "pkg:npm/lodash@4.17.20",
			Severity: meta.SeverityMedium, FixedVersions: []string{"4.17.21", "5.0.0"}},
		{ID: "CVE-2021-23337", Aliases: []string{"GHSA-35jh-r3h4-6jhm"}, Package: "lodash", Version: "4.17.20", PURL: "pkg:npm/lodash@4.17.20",
			Severity: meta.SeverityHigh, FixedVersions: []string{"4.17.21"}, CVSS: &meta.CVSS{Score: 7.2, Version: "3.1"}},
		{ID: "CVE-2023-4911", Package: "libc6", Version: "2.36-9", Severity: meta.SeverityCritical},
		{ID: "CVE-2026-0001", Package: "zlib1g", Version: "1:1.2.13", Severity: meta.SeverityUnknown},
		{ID: "TEMP-0841856-B18BAF", Package: "bash", Version: "5.2.15-2", Severity: meta.SeverityLow},
	}}
	if !reflect.DeepEqual(rep, want) {
		t.Errorf("report = %+v\nwant %+v", rep, want)
	}
	// No vulnerabilities is an empty list, and no Trivy block no version.
	rep, err = ParseTrivyReport([]byte(`{"SchemaVersion":2,"Results":[{"Target":"x"}]}`))
	if err != nil || rep.Findings == nil || len(rep.Findings) != 0 || rep.ScannerVersion != "" || rep.NoTargets {
		t.Errorf("empty report = %#v, %v", rep, err)
	}
	// No Results entry at all: Trivy recognised no package.
	for _, in := range []string{`{"SchemaVersion":2}`, `{"SchemaVersion":2,"Results":[]}`} {
		if rep, err = ParseTrivyReport([]byte(in)); err != nil || !rep.NoTargets {
			t.Errorf("%s = %#v, %v; want NoTargets", in, rep, err)
		}
	}
}

func TestParseTrivyReportRefused(t *testing.T) {
	vuln := func(fields string) string {
		return `{"SchemaVersion":2,"Results":[{"Vulnerabilities":[{` + fields + `}]}]}`
	}
	for name, in := range map[string]string{
		"not json":            `{`,
		"no schema":           `{"Results":[]}`,
		"schema 1":            `{"SchemaVersion":1}`,
		"no id":               vuln(`"PkgName":"a","Severity":"LOW"`),
		"no package":          vuln(`"VulnerabilityID":"CVE-1","Severity":"LOW"`),
		"bad severity":        vuln(`"VulnerabilityID":"CVE-1","PkgName":"a","Severity":"SEVERE"`),
		"no severity":         vuln(`"VulnerabilityID":"CVE-1","PkgName":"a"`),
		"wrong type":          vuln(`"VulnerabilityID":1,"PkgName":"a","Severity":"LOW"`),
		"case duplicate":      vuln(`"VulnerabilityID":"CVE-1","PkgName":"a","Severity":"LOW","severity":"CRITICAL"`),
		"fold duplicate":      vuln(`"VulnerabilityID":"CVE-1","PkgName":"a","Severity":"LOW","ſeverity":"CRITICAL"`),
		"exact duplicate":     `{"SchemaVersion":2,"Extra":{"a":1,"a":2}}`,
		"nul in id":           vuln(`"VulnerabilityID":"CVE\u0000","PkgName":"a","Severity":"LOW"`),
		"long id":             vuln(`"VulnerabilityID":"` + strings.Repeat("C", meta.MaxScanIDBytes+1) + `","PkgName":"a","Severity":"LOW"`),
		"nul scanner version": `{"SchemaVersion":2,"Trivy":{"Version":"0\u0000"}}`,
		"two values":          `{"SchemaVersion":2} {}`,
	} {
		if _, err := ParseTrivyReport([]byte(in)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
	// Case-variant keys the parser does not read are compared exactly:
	// image labels may legitimately differ only in case.
	if _, err := ParseTrivyReport([]byte(`{"SchemaVersion":2,"Metadata":{"Labels":{"maintainer":"a","Maintainer":"b"}}}`)); err != nil {
		t.Errorf("labels differing in case: %v", err)
	}
}

func TestParseTrivyVersion(t *testing.T) {
	v, err := ParseTrivyVersion(readFixture(t, "trivy-version.json"))
	if err != nil || v != "2@2026-11-20T06:13:57Z" {
		t.Errorf("version = %q, %v", v, err)
	}
	// A client in server mode has no database.
	if v, err := ParseTrivyVersion([]byte(`{"Version":"0.58.1"}`)); err != nil || v != "" {
		t.Errorf("no database = %q, %v", v, err)
	}
	if v, err := ParseTrivyVersion([]byte(`{"VulnerabilityDB":{"UpdatedAt":"2026-11-20T06:13:57+02:00"}}`)); err != nil || v != "0@2026-11-20T04:13:57Z" {
		t.Errorf("no schema = %q, %v", v, err)
	}
	if _, err := ParseTrivyVersion([]byte(`{"VulnerabilityDB":{"UpdatedAt":"yesterday"}}`)); !errors.Is(err, ErrInvalid) {
		t.Errorf("bad time: %v", err)
	}
}

// TestParseGrypeReportIgnoredMatches: matches an ignore rule dropped
// (here a built-in-style rule for an indirect kernel-headers match) are
// findings like any other, and the scan succeeds.
func TestParseGrypeReportIgnoredMatches(t *testing.T) {
	rep, err := ParseGrypeReport(readFixture(t, "grype-report-ignored.json"))
	if err != nil {
		t.Fatal(err)
	}
	want := []meta.ScanFinding{
		{ID: "CVE-2023-4911", Package: "libc6", Version: "2.36-9", Severity: meta.SeverityCritical},
		{ID: "CVE-2024-26581", Package: "linux-headers-amd64", Version: "6.1.76-1", Severity: meta.SeverityHigh, FixedVersions: []string{"6.1.85-1"}},
	}
	if !reflect.DeepEqual(rep.Findings, want) {
		t.Errorf("findings = %+v\nwant %+v", rep.Findings, want)
	}
}

func TestParseGrypeReport(t *testing.T) {
	rep, err := ParseGrypeReport(readFixture(t, "grype-report.json"))
	if err != nil {
		t.Fatal(err)
	}
	want := Report{ScannerVersion: "0.86.1", Findings: []meta.ScanFinding{
		{ID: "CVE-2005-2541", Package: "tar", Version: "1.34+dfsg-1.2", Severity: meta.SeverityNegligible},
		{ID: "CVE-2023-4911", Package: "libc6", Version: "2.36-9", PURL: "pkg:deb/debian/libc6@2.36-9?arch=amd64&distro=debian-12", Severity: meta.SeverityCritical},
		{ID: "GHSA-35jh-r3h4-6jhm", Aliases: []string{"CVE-2021-23337"}, Package: "lodash", Version: "4.17.20", PURL: "pkg:npm/lodash@4.17.20",
			Severity: meta.SeverityHigh, FixedVersions: []string{"4.17.21"}, CVSS: &meta.CVSS{Score: 7.2, Version: "3.1"}},
	}}
	if !reflect.DeepEqual(rep, want) {
		t.Errorf("report = %+v\nwant %+v", rep, want)
	}
	rep, err = ParseGrypeReport([]byte(`{"matches":[]}`))
	if err != nil || rep.Findings == nil || len(rep.Findings) != 0 {
		t.Errorf("no matches = %#v, %v", rep, err)
	}
	// Repeated and blank fix versions are dropped; repeated aliases too.
	rep, err = ParseGrypeReport([]byte(`{"matches":[{"vulnerability":{"id":"CVE-1","severity":"low","fix":{"versions":["1"," 1 ",""],"state":"fixed"}},` +
		`"relatedVulnerabilities":[{"id":"CVE-1"},{"id":"GHSA-1"},{"id":"GHSA-1"},{"id":""}],"artifact":{"name":"a"}}]}`))
	if err != nil || !reflect.DeepEqual(rep.Findings, []meta.ScanFinding{{ID: "CVE-1", Aliases: []string{"GHSA-1"}, Package: "a", Severity: "low", FixedVersions: []string{"1"}}}) {
		t.Errorf("fix versions = %+v, %v", rep.Findings, err)
	}
}

func TestParseGrypeReportRefused(t *testing.T) {
	match := func(fields string) string { return `{"matches":[{` + fields + `}]}` }
	for name, in := range map[string]string{
		"not json":      `[`,
		"no matches":    `{"descriptor":{"name":"grype"}}`,
		"null matches":  `{"matches":null}`,
		"no id":         match(`"vulnerability":{"severity":"Low"},"artifact":{"name":"a"}`),
		"no artifact":   match(`"vulnerability":{"id":"CVE-1","severity":"Low"}`),
		"bad severity":  match(`"vulnerability":{"id":"CVE-1","severity":"Bad"},"artifact":{"name":"a"}`),
		"other scanner": `{"matches":[],"descriptor":{"name":"syft"}}`,
		"bad ignored":   `{"matches":[],"ignoredMatches":[{"vulnerability":{"id":"CVE-1"}}],"descriptor":{"name":"grype"}}`,
		"long version":  `{"matches":[],"descriptor":{"name":"grype","version":"` + strings.Repeat("9", meta.MaxScannerNameBytes+1) + `"}}`,
		"deep":          `{"matches":[],"x":` + strings.Repeat("[", maxDepth+1) + strings.Repeat("]", maxDepth+1) + `}`,
		"bad utf8":      "{\"matches\":[],\"x\":\"\xff\"}",
		"too many aliases": match(`"vulnerability":{"id":"CVE-1","severity":"Low"},"artifact":{"name":"a"},"relatedVulnerabilities":[` +
			strings.TrimSuffix(strings.Repeat(`{"id":"X"},`, 1)+manyIDs(meta.MaxScanFindingList+1), ",") + `]`),
	} {
		if _, err := ParseGrypeReport([]byte(in)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
}

func manyIDs(n int) string {
	var b strings.Builder
	for i := range n {
		b.WriteString(`{"id":"GHSA-` + strings.Repeat("a", i+1) + `"},`)
	}
	return b.String()
}

func TestParseGrypeDBStatus(t *testing.T) {
	for _, tc := range []struct {
		in, want string
	}{
		{string(readFixture(t, "grype-db-status.json")), "v6.0.2@2026-11-20T01:31:45Z"},
		{string(readFixture(t, "grype-db-status-v5.json")), "5@2026-11-19T01:30:12Z"},
		{`{"built":"2026-11-19","error":""}`, "@2026-11-19"},
	} {
		if got, err := ParseGrypeDBStatus([]byte(tc.in)); err != nil || got != tc.want {
			t.Errorf("ParseGrypeDBStatus(%s) = %q, %v; want %q", tc.in, got, err, tc.want)
		}
	}
	for name, in := range map[string]string{
		"invalid":       `{"built":"x","valid":false}`,
		"error":         `{"built":"x","error":"no database"}`,
		"no built":      `{"schemaVersion":5}`,
		"odd schema":    `{"built":"x","schemaVersion":{"major":6}}`,
		"long":          `{"built":"` + strings.Repeat("x", meta.MaxScannerNameBytes) + `"}`,
		"nul":           `{"built":"x\u0000"}`,
		"duplicate":     `{"built":"x","Built":"y"}`,
		"not an object": `"x"`,
	} {
		if _, err := ParseGrypeDBStatus([]byte(in)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
}

func TestCheckStructure(t *testing.T) {
	folded := map[string]bool{fold("a"): true}
	for name, tc := range map[string]struct {
		in string
		ok bool
	}{
		"object":              {`{"a":1,"b":[{"a":1},{"a":2}],"c":{"a":{}}}`, true},
		"array top":           {`[1,{"a":[]}]`, true},
		"scalar top":          {`"x"`, true},
		"empty":               {``, false},
		"whitespace":          {` `, false},
		"two values":          {`1 2`, false},
		"duplicate":           {`{"b":1,"b":2}`, false},
		"folded duplicate":    {`{"a":1,"A":2}`, false},
		"unfolded case pair":  {`{"b":1,"B":2}`, true},
		"nested duplicate":    {`[{"x":{"b":1,"b":1}}]`, false},
		"same key, siblings":  {`[{"b":1},{"b":1}]`, true},
		"truncated":           {`{"a":[1,2}`, false},
		"max depth":           {strings.Repeat("[", maxDepth) + strings.Repeat("]", maxDepth), true},
		"over max depth":      {strings.Repeat("[", maxDepth+1) + strings.Repeat("]", maxDepth+1), false},
		"object after object": {`{}{}`, false},
	} {
		err := checkStructure([]byte(tc.in), folded)
		if (err == nil) != tc.ok || (err != nil && !errors.Is(err, ErrInvalid)) {
			t.Errorf("%s: err = %v, want ok %v", name, err, tc.ok)
		}
	}
	if got := fold("ſeverity"); got != fold("SEVERITY") {
		t.Errorf("fold(ſeverity) = %q, fold(SEVERITY) = %q", got, fold("SEVERITY"))
	}
	if clip(strings.Repeat("é", 40)) == strings.Repeat("é", 40) || clip("short") != "short" {
		t.Error("clip")
	}
}

func TestFinish(t *testing.T) {
	if _, err := finish(make([]meta.ScanFinding, meta.MaxScanFindings+1)); !errors.Is(err, ErrInvalid) {
		t.Errorf("too many: %v", err)
	}
	if _, err := ParseTrivyReport([]byte(`{"SchemaVersion":2,"Results":[{"Vulnerabilities":[` +
		strings.Repeat(`{"VulnerabilityID":"C","PkgName":"a","Severity":"LOW"},`, 3) + `{"VulnerabilityID":"C","PkgName":"a","Severity":"LOW"}]}]}`)); err != nil {
		t.Errorf("duplicates: %v", err)
	}
}
