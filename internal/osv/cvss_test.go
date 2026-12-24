package osv

import (
	"fmt"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
)

const (
	vector31 = `{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}`                    // 9.8
	low31    = `{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"}`                    // 7.2
	vector4  = `{"type":"CVSS_V4","score":"CVSS:4.0/AV:L/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}` // 7.3
)

// TestVulnerabilityCVSS: a record's score is of the newest version of CVSS,
// and of several of it the highest; a package's own vectors come before the
// advisory's; a word is no score.
func TestVulnerabilityCVSS(t *testing.T) {
	for _, tt := range []struct {
		name, record, affected string
		want                   *meta.CVSS
	}{
		{"none", ``, ``, nil},
		{"one", vector31, ``, &meta.CVSS{Score: 9.8, Version: "3.1"}},
		{"the newest though lower", vector31 + `,` + vector4, ``, &meta.CVSS{Score: 7.3, Version: "4.0"}},
		{"the highest", low31 + `,` + vector31, ``, &meta.CVSS{Score: 9.8, Version: "3.1"}},
		{"the package's own", vector4, low31, &meta.CVSS{Score: 7.2, Version: "3.1"}},
		{"unreadable", `{"type":"Ubuntu","score":"high"},` + low31, ``, &meta.CVSS{Score: 7.2, Version: "3.1"}},
	} {
		recs, _, err := ParseVulnerability(fmt.Appendf(nil, `{"id":"GHSA-1","severity":[%s],"database_specific":{"severity":"CRITICAL"},
			"affected":[{"package":{"ecosystem":"npm","name":"p"},"versions":["1.0.0"],"severity":[%s]}]}`, tt.record, tt.affected), EcosystemNPM)
		if err != nil || len(recs) != 1 {
			t.Fatalf("%s: %+v, %v", tt.name, recs, err)
		}
		if got := recs[0].CVSS; (got == nil) != (tt.want == nil) || got != nil && *got != *tt.want {
			t.Errorf("%s: %+v, want %+v", tt.name, got, tt.want)
		}
	}
}

// TestAdvisoriesCVSSAndKnownSince: records of one vulnerability make one
// finding, with the score that counts of those that cover the version, or
// failing that of the others, and known since the first of them was.
func TestAdvisoriesCVSSAndKnownSince(t *testing.T) {
	day := func(d int) time.Time { return time.Date(2026, 12, d, 0, 0, 0, 0, time.UTC) }
	score := func(s float64) *meta.CVSS { return &meta.CVSS{Score: s, Version: "3.1"} }
	rec := func(id, alias, version string, c *meta.CVSS, since time.Time) meta.VulnerabilityRecord {
		return meta.VulnerabilityRecord{Ecosystem: "npm", Name: "p", ID: id, Aliases: []string{alias}, Severity: meta.SeverityHigh, Versions: []string{version}, CVSS: c, KnownSince: since}
	}
	for _, tt := range []struct {
		name  string
		recs  []meta.VulnerabilityRecord
		want  *meta.CVSS
		since time.Time
	}{
		{"both cover it", []meta.VulnerabilityRecord{rec("GHSA-1", "CVE-1", "1.0.0", score(7), day(3)), rec("PYSEC-1", "CVE-1", "1.0.0", score(8), day(2))}, score(8), day(2)},
		{"the other has the score", []meta.VulnerabilityRecord{rec("GHSA-1", "CVE-1", "1.0.0", nil, day(2)), rec("PYSEC-1", "CVE-1", "9.0.0", score(8), day(3))}, score(8), day(2)},
		{"the covering one's counts", []meta.VulnerabilityRecord{rec("GHSA-1", "CVE-1", "1.0.0", score(5), day(2)), rec("PYSEC-1", "CVE-1", "9.0.0", score(8), day(3))}, score(5), day(2)},
	} {
		m := NewAdvisories("npm", "p", tt.recs).Match("1.0.0")
		if len(m.Findings) != 1 {
			t.Fatalf("%s: %+v", tt.name, m)
		}
		if f := m.Findings[0]; f.CVSS == nil || *f.CVSS != *tt.want || !f.KnownSince.Equal(tt.since) {
			t.Errorf("%s: %+v since %s, want %+v since %s", tt.name, f.CVSS, f.KnownSince, tt.want, tt.since)
		}
	}
}
