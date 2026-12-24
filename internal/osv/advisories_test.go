package osv

import (
	"fmt"
	"slices"
	"testing"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// ids lists findings as "ID severity [fixed versions]".
func ids(fs []meta.ScanFinding) []string {
	out := []string{}
	for _, f := range fs {
		out = append(out, fmt.Sprintf("%s %s %v", f.ID, f.Severity, f.FixedVersions))
	}
	return out
}

func vuln(id, severity string, ranges ...meta.Range) meta.VulnerabilityRecord {
	return meta.VulnerabilityRecord{ID: id, Severity: severity, Ranges: ranges}
}

func aliased(r meta.VulnerabilityRecord, aliases ...string) meta.VulnerabilityRecord {
	r.Aliases = aliases
	return r
}

func listing(r meta.VulnerabilityRecord, versions ...string) meta.VulnerabilityRecord {
	r.Versions = versions
	return r
}

func TestAdvisoriesMatch(t *testing.T) {
	const unknown, low, high, critical = meta.SeverityUnknown, meta.SeverityLow, meta.SeverityHigh, meta.SeverityCritical
	tests := []struct {
		name string
		eco  string
		recs []meta.VulnerabilityRecord
		// want maps a version to its findings, "?" before undetermined ones.
		want map[string][]string
	}{
		{"semver range", EcosystemNPM, []meta.VulnerabilityRecord{vuln("GHSA-1", high, rng(RangeSemVer, ev("i", "1.0.0"), ev("f", "1.2.0")))},
			map[string][]string{"0.9.0": {}, "1.0.0": {"GHSA-1 high [1.2.0]"}, "1.2.0-rc.1": {"GHSA-1 high [1.2.0]"}, "1.2.0": {}, "2.0.0": {}}},
		{"the fix of the branch a version is on", EcosystemNPM, []meta.VulnerabilityRecord{vuln("GHSA-1", high,
			rng(RangeSemVer, ev("i", "0"), ev("f", "1.2.0")), rng(RangeSemVer, ev("i", "2.0.0"), ev("f", "2.3.0")))},
			map[string][]string{"1.1.0": {"GHSA-1 high [1.2.0]"}, "2.1.0": {"GHSA-1 high [2.3.0]"}, "1.5.0": {}}},
		{"last affected, and no fix", EcosystemNPM, []meta.VulnerabilityRecord{vuln("GHSA-1", low, rng(RangeSemVer, ev("i", "0"), ev("l", "1.5.0")))},
			map[string][]string{"1.5.0": {"GHSA-1 low []"}, "1.5.1": {}}},
		{"listed versions", EcosystemPyPI, []meta.VulnerabilityRecord{listing(vuln("PYSEC-1", high), "1.0", "2.0rc1")},
			map[string][]string{"1.0.0": {"PYSEC-1 high []"}, "2.0RC1": {"PYSEC-1 high []"}, "1.1": {}, "1.0+cu118": {"PYSEC-1 high []"}}},
		{"a local build of the last affected release", EcosystemPyPI, []meta.VulnerabilityRecord{vuln("PYSEC-1", high, rng(RangeEcosystem, ev("i", "0"), ev("l", "2.0")))},
			map[string][]string{"2.0+cu118": {"PYSEC-1 high []"}, "2.0.1": {}}},
		{"a local build of the fixed release", EcosystemPyPI, []meta.VulnerabilityRecord{vuln("PYSEC-1", high, rng(RangeEcosystem, ev("i", "0"), ev("f", "2.0")))},
			map[string][]string{"2.0+cu118": {}, "1.9+cu118": {"PYSEC-1 high [2.0]"}}},
		{"maven order", EcosystemMaven, []meta.VulnerabilityRecord{vuln("GHSA-1", high, rng(RangeEcosystem, ev("i", "2.0-beta9"), ev("f", "2.15.0")))},
			map[string][]string{"2.0-beta9": {"GHSA-1 high [2.15.0]"}, "2.0-alpha1": {}, "2.14.1": {"GHSA-1 high [2.15.0]"}, "2.15.0": {}}},
		{"go versions with their v", EcosystemGo, []meta.VulnerabilityRecord{vuln("GO-1", unknown, rng(RangeSemVer, ev("i", "0"), ev("f", "1.2.0")))},
			map[string][]string{"v1.1.0": {"GO-1 unknown [1.2.0]"}, "v1.2.0": {}}},

		{"one vulnerability in two databases", EcosystemPyPI, []meta.VulnerabilityRecord{
			aliased(vuln("GHSA-1", high, rng(RangeEcosystem, ev("i", "0"), ev("f", "2.0"))), "CVE-1"),
			aliased(vuln("PYSEC-1", unknown, rng(RangeEcosystem, ev("i", "0"), ev("f", "2.0"))), "cve-1")},
			map[string][]string{"1.0": {"GHSA-1 high [2.0]"}}},
		{"only the unrated record covers it", EcosystemPyPI, []meta.VulnerabilityRecord{
			aliased(vuln("GHSA-1", high, rng(RangeEcosystem, ev("i", "0"), ev("f", "2.0"))), "CVE-1"),
			aliased(vuln("PYSEC-1", unknown, rng(RangeEcosystem, ev("i", "0"), ev("f", "3.0"))), "CVE-1")},
			map[string][]string{"2.5": {"PYSEC-1 high [3.0]"}}},
		{"a record that stands for several", EcosystemCratesIO, []meta.VulnerabilityRecord{
			aliased(vuln("GHSA-1", critical, rng(RangeSemVer, ev("i", "0"), ev("f", "2.0.0"))), "CVE-1"),
			aliased(vuln("GHSA-2", low, rng(RangeSemVer, ev("i", "0"), ev("f", "2.0.0"))), "CVE-2"),
			aliased(vuln("RUSTSEC-1", unknown, rng(RangeSemVer, ev("i", "0"), ev("f", "2.0.0"))), "CVE-1", "CVE-2")},
			map[string][]string{"1.0.0": {"GHSA-1 critical [2.0.0]", "GHSA-2 low [2.0.0]", "RUSTSEC-1 critical [2.0.0]"}}},

		{"a version without an order", EcosystemNPM, []meta.VulnerabilityRecord{vuln("GHSA-1", high, rng(RangeSemVer, ev("i", "1.0.0"), ev("f", "1.2.0")))},
			map[string][]string{"latest": {"? GHSA-1 high [1.2.0]"}}},
		{"listed although unordered", EcosystemNPM, []meta.VulnerabilityRecord{listing(vuln("GHSA-1", high), "latest")},
			map[string][]string{"latest": {"GHSA-1 high []"}, "newest": {}}},
		{"an event without an order", EcosystemNPM, []meta.VulnerabilityRecord{vuln("GHSA-1", high, rng(RangeSemVer, ev("i", "one"), ev("f", "1.2.0")))},
			map[string][]string{"1.0.0": {"? GHSA-1 high [1.2.0]"}}},
		{"an unreadable record beside one that covers it", EcosystemNPM, []meta.VulnerabilityRecord{
			aliased(vuln("GHSA-1", high, rng(RangeSemVer, ev("i", "0"), ev("f", "1.2.0"))), "CVE-1"),
			aliased(vuln("SNYK-1", low, rng(RangeSemVer, ev("i", "one"))), "CVE-1")},
			map[string][]string{"1.0.0": {"GHSA-1 high [1.2.0]"}}},

		// As reviewed records of next, github.com/docker/docker and torch
		// write their events.
		{"short semver events", EcosystemNPM, []meta.VulnerabilityRecord{vuln("GHSA-1", high, rng(RangeSemVer, ev("i", "13.0"), ev("f", "13.5.1")))},
			map[string][]string{"13.4.0": {"GHSA-1 high [13.5.1]"}, "12.9.9": {}, "13.5.1": {}}},
		{"leading zeros", EcosystemGo, []meta.VulnerabilityRecord{vuln("GO-1", high, rng(RangeSemVer, ev("i", "0"), ev("f", "17.06.0-ce")))},
			map[string][]string{"v17.5.0": {"GO-1 high [17.06.0-ce]"}, "v17.6.0": {}}},
		{"a CPE without an update", EcosystemPyPI, []meta.VulnerabilityRecord{vuln("PYSEC-1", high, rng(RangeEcosystem, ev("i", "0"), ev("l", "2.7.1-NA")))},
			map[string][]string{"2.7.1": {"PYSEC-1 high []"}, "2.7.2": {}}},
		{"a fix that names a build", EcosystemPyPI, []meta.VulnerabilityRecord{vuln("PYSEC-1", high, rng(RangeEcosystem, ev("i", "0"), ev("f", "2.6.0-cu124")))},
			map[string][]string{"2.5.0": {"? PYSEC-1 high [2.6.0-cu124]"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := NewAdvisories(tt.eco, "pkg", tt.recs)
			if a.Len() != len(tt.recs) {
				t.Errorf("Len = %d", a.Len())
			}
			for v, want := range tt.want {
				m := a.Match(v)
				got := ids(m.Findings)
				for _, s := range ids(m.Undetermined) {
					got = append(got, "? "+s)
				}
				if !slices.Equal(got, want) {
					t.Errorf("%s: %q, want %q (%v)", v, got, want, m.Err)
				}
				if (m.Err != nil) != (len(m.Undetermined) > 0) {
					t.Errorf("%s: error %v with %d undetermined", v, m.Err, len(m.Undetermined))
				}
				for _, f := range m.Findings {
					if f.Package != "pkg" || f.Version != v {
						t.Errorf("%s: finding %+v", v, f)
					}
				}
			}
		})
	}
	if m := NewAdvisories(EcosystemNPM, "pkg", nil).Match("1.0.0"); len(m.Findings)+len(m.Undetermined) != 0 || m.Err != nil {
		t.Errorf("no records: %+v", m)
	}
}

// TestAdvisoriesRecorded judges versions against real records: the GitHub
// and PYSEC records of CVE-2020-28493 are one finding, rated as GitHub does,
// that every identifier names.
func TestAdvisoriesRecorded(t *testing.T) {
	jinja := NewAdvisories(EcosystemPyPI, "jinja2", append(mustParseVulnerability(t, EcosystemPyPI, "GHSA-g3rq-g295-4j3m"),
		mustParseVulnerability(t, EcosystemPyPI, "PYSEC-2021-66")...))
	m := jinja.Match("2.11.2")
	if got := ids(m.Findings); !slices.Equal(got, []string{"GHSA-g3rq-g295-4j3m medium [2.11.3]"}) || m.Err != nil {
		t.Fatalf("jinja2 2.11.2: %q, %v", got, m.Err)
	}
	for _, id := range []string{"CVE-2020-28493", "PYSEC-2021-66"} {
		if !slices.Contains(m.Findings[0].Aliases, id) {
			t.Errorf("aliases %v lack %s", m.Findings[0].Aliases, id)
		}
	}
	if m := jinja.Match("2.11.3"); len(m.Findings)+len(m.Undetermined) != 0 {
		t.Errorf("jinja2 2.11.3: %+v", m)
	}

	var lodash []meta.VulnerabilityRecord
	for _, id := range []string{"GHSA-35jh-r3h4-6jhm", "GHSA-jf85-cpcp-j695"} {
		for _, r := range mustParseVulnerability(t, EcosystemNPM, id) {
			if r.Name == "lodash" {
				lodash = append(lodash, r)
			}
		}
	}
	a := NewAdvisories(EcosystemNPM, "lodash", lodash)
	for v, want := range map[string][]string{
		"4.17.11": {"GHSA-35jh-r3h4-6jhm high [4.17.21]", "GHSA-jf85-cpcp-j695 critical [4.17.12]"},
		"4.17.12": {"GHSA-35jh-r3h4-6jhm high [4.17.21]"},
		"4.17.21": {},
	} {
		if got := ids(a.Match(v).Findings); !slices.Equal(got, want) {
			t.Errorf("lodash %s: %q, want %q", v, got, want)
		}
	}
}

// TestAdvisoriesMavenSnapshotBuild: a timestamped build is affected when its
// own spelling or its SNAPSHOT version is (ADR 0078), as osv-malicious judges
// it.
func TestAdvisoriesMavenSnapshotBuild(t *testing.T) {
	const build = "1.0-20261127.120000-3"
	for name, tt := range map[string]struct {
		versions []string
		ranges   []meta.Range
		v        string
		want     []string
	}{
		"fixed in the release":       {nil, []meta.Range{rng(RangeEcosystem, ev("i", "0"), ev("f", "1.0"))}, build, []string{"X-1 high [1.0]"}},
		"introduced in the release":  {nil, []meta.Range{rng(RangeEcosystem, ev("i", "1.0"), ev("f", "1.1"))}, build, []string{"X-1 high [1.1]"}},
		"last affected before":       {nil, []meta.Range{rng(RangeEcosystem, ev("i", "0"), ev("l", "0.9"))}, build, []string{}},
		"last affected the release":  {nil, []meta.Range{rng(RangeEcosystem, ev("i", "0"), ev("l", "1.0"))}, build, []string{"X-1 high []"}},
		"only the release":           {nil, []meta.Range{rng(RangeEcosystem, ev("i", "1.0"), ev("l", "1.0"))}, build, []string{}},
		"fixed before":               {nil, []meta.Range{rng(RangeEcosystem, ev("i", "0"), ev("f", "0.9"))}, build, []string{}},
		"SNAPSHOT version listed":    {[]string{"1.0-SNAPSHOT"}, nil, build, []string{"X-1 high []"}},
		"build listed":               {[]string{build}, nil, build, []string{"X-1 high []"}},
		"another build listed":       {[]string{"1.0-20261127.120000-4"}, nil, build, []string{}},
		"the release is not a build": {nil, []meta.Range{rng(RangeEcosystem, ev("i", "0"), ev("f", "1.0"))}, "1.0", []string{}},
	} {
		a := NewAdvisories(EcosystemMaven, "g:a", []meta.VulnerabilityRecord{{ID: "X-1", Severity: meta.SeverityHigh, Versions: tt.versions, Ranges: tt.ranges}})
		m := a.Match(tt.v)
		if got := ids(m.Findings); !slices.Equal(got, tt.want) || m.Err != nil {
			t.Errorf("%s: %q, %v, want %q", name, got, m.Err, tt.want)
		}
		spellings := []string{tt.v}
		if tt.v == build {
			spellings = append(spellings, "1.0-SNAPSHOT")
		}
		either := false
		for _, v := range spellings {
			in, err := Affected(EcosystemMaven, tt.versions, tt.ranges, v)
			if err != nil {
				t.Fatal(err)
			}
			either = either || in
		}
		if either != (len(m.Findings) > 0) {
			t.Errorf("%s: Affected = %v, Match = %+v", name, either, m)
		}
	}
}

// FuzzAdvisoriesAgreeWithAffected holds the compiled index to Affected, the
// plain matcher osv-malicious uses: where Affected decides, Match says the
// same. The exceptions are the documented ones: a local build, and events
// the vulnerability matcher repairs, for which Affected has an error.
func FuzzAdvisoriesAgreeWithAffected(f *testing.F) {
	f.Add(0, "1.0.0", "1.2.0", "1.1.0", "2.0.0")
	f.Add(1, "1.0", "2.0rc1", "1.5", "3.0")
	f.Add(2, "1.0-beta-1", "1.0", "1.0-rc1", "2")
	f.Add(3, "0", "1.2.3", "v1.0.0", "1.4.0")
	f.Add(0, "0", "", "not a version", "0")
	ecosystems := []string{EcosystemNPM, EcosystemPyPI, EcosystemMaven, EcosystemGo, EcosystemCratesIO, EcosystemRubyGems}
	f.Fuzz(func(t *testing.T, e int, from, to, v, listed string) {
		eco := ecosystems[int(uint(e)%uint(len(ecosystems)))]
		typ := RangeEcosystem
		if eco != EcosystemPyPI && eco != EcosystemMaven && eco != EcosystemRubyGems {
			typ = RangeSemVer
		}
		for _, end := range []string{"f", "l"} {
			ranges := []meta.Range{rng(typ, ev("i", from), ev(end, to))}
			want, err := Affected(eco, []string{listed}, ranges, v)
			a := NewAdvisories(eco, "p", []meta.VulnerabilityRecord{{ID: "X-1", Severity: meta.SeverityHigh, Versions: []string{listed}, Ranges: ranges}})
			c := a.candidate(v)
			if err != nil || c.release.s != c.own.s {
				continue
			}
			if m := a.Match(v); m.Err != nil || (len(m.Findings) > 0) != want {
				t.Errorf("%s %q in [%q, %s %q] or %q: Affected = %v, Match = %+v", eco, v, from, end, to, listed, want, m)
			}
		}
	})
}
