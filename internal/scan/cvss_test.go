package scan

import (
	"fmt"
	"testing"

	"github.com/stowhouse/stowhouse/internal/meta"
)

const (
	v2  = "AV:N/AC:L/Au:N/C:N/I:N/A:C"                                      // 7.8
	v31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"                    // 9.8
	v30 = "CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H"                    // 9.9
	v4  = "CVSS:4.0/AV:L/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N" // 7.3
)

// TestReportCVSS: of the scores a scanner's report has for a finding the
// newest version's counts, and of several of it the highest, whichever
// source gave it; one that is no score is as good as none.
func TestReportCVSS(t *testing.T) {
	for _, tt := range []struct {
		name string
		// trivy is the finding's CVSS object; grype its cvss array and the
		// related vulnerability's.
		trivy, grype, related string
		want                  *meta.CVSS
	}{
		{"none", `{}`, `[]`, `[]`, nil},
		{"one", `{"nvd":{"V3Vector":"` + v31 + `","V3Score":9.8}}`, `[{"version":"3.1","vector":"` + v31 + `","metrics":{"baseScore":9.8}}]`, `[]`, &meta.CVSS{Score: 9.8, Version: "3.1"}},
		{"the highest of two sources", `{"redhat":{"V3Vector":"` + v31 + `","V3Score":9.8},"nvd":{"V3Vector":"` + v30 + `","V3Score":9.9}}`,
			`[{"version":"3.1","vector":"` + v31 + `","metrics":{"baseScore":9.8}}]`, `[{"version":"3.0","vector":"` + v30 + `","metrics":{"baseScore":9.9}}]`, &meta.CVSS{Score: 9.9, Version: "3.0"}},
		{"the newest though lower", `{"nvd":{"V2Vector":"` + v2 + `","V2Score":7.8,"V3Vector":"` + v31 + `","V3Score":9.8},"ghsa":{"V40Vector":"` + v4 + `","V40Score":7.3}}`,
			`[{"version":"2.0","vector":"` + v2 + `","metrics":{"baseScore":7.8}},{"version":"3.1","vector":"` + v31 + `","metrics":{"baseScore":9.8}}]`,
			`[{"version":"4.0","vector":"` + v4 + `","metrics":{"baseScore":7.3}}]`, &meta.CVSS{Score: 7.3, Version: "4.0"}},
		{"a vector alone", `{"ghsa":{"V40Vector":"` + v4 + `"}}`, `[{"version":"4.0","vector":"` + v4 + `"}]`, `[]`, &meta.CVSS{Score: 7.3, Version: "4.0"}},
		{"a score alone", `{"nvd":{"V2Score":5}}`, `[{"version":"2.0","metrics":{"baseScore":5}}]`, `[]`, &meta.CVSS{Score: 5, Version: "2.0"}},
		{"not scores", `{"nvd":{"V3Score":11},"x":{"V3Score":-1},"y":{"V3Vector":"CVSS:3.1/nonsense"}}`,
			`[{"version":"3.1","metrics":{"baseScore":11}},{"version":"9","metrics":{"baseScore":5}},{"version":"3.1","vector":"CVSS:3.1/nonsense"}]`, `[]`, nil},
	} {
		check := func(scanner string, rep Report, err error) {
			t.Helper()
			if err != nil || len(rep.Findings) != 1 {
				t.Errorf("%s, %s: %+v, %v", tt.name, scanner, rep, err)
				return
			}
			got := rep.Findings[0].CVSS
			if (got == nil) != (tt.want == nil) || got != nil && *got != *tt.want {
				t.Errorf("%s, %s: %+v, want %+v", tt.name, scanner, got, tt.want)
			}
		}
		rep, err := ParseTrivyReport(fmt.Appendf(nil, `{"SchemaVersion":2,"Results":[{"Target":"x","Vulnerabilities":[
			{"VulnerabilityID":"CVE-2024-1","PkgName":"p","InstalledVersion":"1","Severity":"HIGH","CVSS":%s}]}]}`, tt.trivy))
		check("trivy", rep, err)
		rep, err = ParseGrypeReport(fmt.Appendf(nil, `{"matches":[{"vulnerability":{"id":"GHSA-1","severity":"High","cvss":%s},
			"relatedVulnerabilities":[{"id":"CVE-2024-1","cvss":%s}],"artifact":{"name":"p","version":"1"}}]}`, tt.grype, tt.related))
		check("grype", rep, err)
	}
}

// TestDuplicateFindingKeepsCVSS: a package found at two places is one
// finding, with the score only one of them has.
func TestDuplicateFindingKeepsCVSS(t *testing.T) {
	const f = `{"VulnerabilityID":"CVE-2024-1","PkgName":"p","InstalledVersion":"1","Severity":"HIGH"%s}`
	rep, err := ParseTrivyReport([]byte(`{"SchemaVersion":2,"Results":[{"Target":"a","Vulnerabilities":[` + fmt.Sprintf(f, "") + `]},{"Target":"b","Vulnerabilities":[` +
		fmt.Sprintf(f, `,"CVSS":{"nvd":{"V3Vector":"`+v31+`","V3Score":9.8}}`) + `]}]}`))
	if err != nil || len(rep.Findings) != 1 || rep.Findings[0].CVSS == nil || rep.Findings[0].CVSS.Score != 9.8 {
		t.Errorf("report = %+v, %v", rep, err)
	}
}
