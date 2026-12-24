package meta

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
)

func testVulnerabilities(t *testing.T, s Store) {
	ctx := context.Background()
	if got, err := s.VulnerabilitiesFor(ctx, "npm", "lodash"); err != nil || got == nil || len(got) != 0 {
		t.Fatalf("no records: %#v, %v; want empty non-nil slice", got, err)
	}
	// Malicious-package records live beside them and are not touched.
	if err := s.ReplaceMalicious(ctx, "npm", []MaliciousRecord{{Ecosystem: "npm", Name: "lodash", ID: "MAL-1"}}, FeedState{Ecosystem: "npm", ETag: `"mal"`}); err != nil {
		t.Fatal(err)
	}
	v1 := []VulnerabilityRecord{
		{Ecosystem: "npm", Name: "lodash", ID: "GHSA-b", Aliases: []string{"CVE-2019-1", "SNYK-1"}, Severity: SeverityCritical, CVSS: &CVSS{Score: 9.1, Version: "3.1"}, Summary: "Prototype pollution", Modified: t0,
			Ranges: []Range{{Type: "SEMVER", Events: []Event{{Introduced: "0"}, {Fixed: "4.17.12"}}}}},
		{Ecosystem: "npm", Name: "lodash", ID: "GHSA-a", Severity: SeverityUnknown, Versions: []string{"1.0.0", "1.0.1"}},
		{Ecosystem: "npm", Name: "minimist", ID: "GHSA-a", Severity: SeverityLow, Versions: []string{"2.0.0"}},
		// A repeated record is stored once, as its last occurrence.
		{Ecosystem: "npm", Name: "minimist", ID: "GHSA-a", Severity: SeverityMedium, Versions: []string{"2.0.1"}},
	}
	if err := s.ReplaceVulnerabilities(ctx, "npm", v1, FeedState{Ecosystem: "npm", ETag: `"e1"`, LastAttempt: t0, LastSuccess: t0, Records: 99}); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceVulnerabilities(ctx, "PyPI", []VulnerabilityRecord{{Ecosystem: "PyPI", Name: "lodash", ID: "PYSEC-1", Severity: SeverityHigh}}, FeedState{Ecosystem: "PyPI"}); err != nil {
		t.Fatal(err)
	}
	got, err := s.VulnerabilitiesFor(ctx, "npm", "lodash")
	if err != nil {
		t.Fatal(err)
	}
	want := []VulnerabilityRecord{
		{Ecosystem: "npm", Name: "lodash", ID: "GHSA-a", Severity: SeverityUnknown, Versions: []string{"1.0.0", "1.0.1"}, Ranges: []Range{}},
		{Ecosystem: "npm", Name: "lodash", ID: "GHSA-b", Aliases: []string{"CVE-2019-1", "SNYK-1"}, Severity: SeverityCritical, CVSS: &CVSS{Score: 9.1, Version: "3.1"}, Summary: "Prototype pollution", Modified: us(t0),
			Versions: []string{}, Ranges: []Range{{Type: "SEMVER", Events: []Event{{Introduced: "0"}, {Fixed: "4.17.12"}}}}},
	}
	for i := range got {
		if got[i].KnownSince.IsZero() {
			t.Errorf("%s: not known since any time", got[i].ID)
		}
		got[i].KnownSince = time.Time{} // The store's clock's; testAdvisoriesKnownSince.
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("VulnerabilitiesFor(npm, lodash) =\n%+v\nwant\n%+v", got, want)
	}
	if got, _ := s.VulnerabilitiesFor(ctx, "npm", "minimist"); len(got) != 1 || got[0].Severity != SeverityMedium {
		t.Errorf("repeated record = %+v", got)
	}
	if st, err := s.GetVulnerabilityFeed(ctx, "npm"); err != nil || st.Records != 3 || st.ETag != `"e1"` {
		t.Errorf("feed state = %+v, %v; want Records 3 (the stored count, not the caller's)", st, err)
	}
	if st, err := s.GetFeedState(ctx, "npm"); err != nil || st.Records != 1 || st.ETag != `"mal"` {
		t.Errorf("malicious feed state = %+v, %v", st, err)
	}
	if got, _ := s.MaliciousFor(ctx, "npm", "lodash"); len(got) != 1 {
		t.Errorf("malicious records = %+v", got)
	}
	names, err := s.VulnerableNames(ctx, "npm")
	if slices.Sort(names); err != nil || !slices.Equal(names, []string{"lodash", "minimist"}) {
		t.Errorf("VulnerableNames = %q, %v", names, err)
	}
	if names, err := s.MaliciousNames(ctx, "npm"); err != nil || !slices.Equal(names, []string{"lodash"}) {
		t.Errorf("MaliciousNames = %q, %v", names, err)
	}
	if names, err := s.MaliciousNames(ctx, "Go"); err != nil || len(names) != 0 {
		t.Errorf("MaliciousNames of an ecosystem without records = %q, %v", names, err)
	}

	// An invalid replacement changes nothing.
	npm := FeedState{Ecosystem: "npm"}
	for name, tt := range map[string]struct {
		rec   VulnerabilityRecord
		state FeedState
	}{
		"wrong record ecosystem": {VulnerabilityRecord{Ecosystem: "PyPI", Name: "x", ID: "G", Severity: SeverityLow}, npm},
		"no ID":                  {VulnerabilityRecord{Ecosystem: "npm", Name: "x", Severity: SeverityLow}, npm},
		"no severity":            {VulnerabilityRecord{Ecosystem: "npm", Name: "x", ID: "G"}, npm},
		"unknown severity":       {VulnerabilityRecord{Ecosystem: "npm", Name: "x", ID: "G", Severity: "MODERATE"}, npm},
		"empty alias":            {VulnerabilityRecord{Ecosystem: "npm", Name: "x", ID: "G", Severity: SeverityLow, Aliases: []string{""}}, npm},
		"unstorable alias":       {VulnerabilityRecord{Ecosystem: "npm", Name: "x", ID: "G", Severity: SeverityLow, Aliases: []string{"a\x00"}}, npm},
		"CVSS above 10":          {VulnerabilityRecord{Ecosystem: "npm", Name: "x", ID: "G", Severity: SeverityLow, CVSS: &CVSS{Score: 10.1, Version: "3.1"}}, npm},
		"CVSS of no version":     {VulnerabilityRecord{Ecosystem: "npm", Name: "x", ID: "G", Severity: SeverityLow, CVSS: &CVSS{Score: 5}}, npm},
		"unstorable version":     {VulnerabilityRecord{Ecosystem: "npm", Name: "x", ID: "G", Severity: SeverityLow, Versions: []string{"\xff"}}, npm},
		"wrong state ecosystem":  {VulnerabilityRecord{Ecosystem: "npm", Name: "x", ID: "G", Severity: SeverityLow}, FeedState{Ecosystem: "PyPI"}},
	} {
		if err := s.ReplaceVulnerabilities(ctx, "npm", []VulnerabilityRecord{tt.rec}, tt.state); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
	if got, _ := s.VulnerabilitiesFor(ctx, "npm", "lodash"); len(got) != 2 {
		t.Errorf("an invalid replace changed data: %+v", got)
	}
	if got, err := s.VulnerabilitiesFor(ctx, "npm", "\xff"); err != nil || len(got) != 0 {
		t.Errorf("invalid name = %+v, %v", got, err)
	}

	if err := s.ReplaceVulnerabilities(ctx, "npm", nil, npm); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.VulnerabilitiesFor(ctx, "npm", "lodash"); len(got) != 0 {
		t.Errorf("empty replace kept %+v", got)
	}
	if got, _ := s.VulnerabilitiesFor(ctx, "PyPI", "lodash"); len(got) != 1 {
		t.Errorf("other ecosystem affected by replace: %+v", got)
	}
}

func testVulnerabilityFeed(t *testing.T, s Store) {
	ctx := context.Background()
	if _, err := s.GetVulnerabilityFeed(ctx, "npm"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing feed: err = %v", err)
	}
	recs := []VulnerabilityRecord{{Ecosystem: "npm", Name: "a", ID: "GHSA-1", Severity: SeverityLow}}
	ok := FeedState{Ecosystem: "npm", ETag: `"e"`, LastModified: "Fri, 20 Nov 2026 10:00:00 GMT", LastAttempt: t0, LastSuccess: t0}
	if err := s.ReplaceVulnerabilities(ctx, "npm", recs, ok); err != nil {
		t.Fatal(err)
	}
	later := ok
	later.LastAttempt, later.LastError, later.Records = t0.Add(time.Hour), "HTTP 503", 7
	if err := s.PutVulnerabilityFeed(ctx, later); err != nil {
		t.Fatal(err)
	}
	want := later
	want.LastAttempt, want.LastSuccess, want.Records = us(later.LastAttempt), us(later.LastSuccess), 1
	if got, err := s.GetVulnerabilityFeed(ctx, "npm"); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("after a failure: %+v, %v; want %+v", got, err, want)
	}
	if _, err := s.GetFeedState(ctx, "npm"); !errors.Is(err, ErrNotFound) {
		t.Errorf("the malicious feed state was written: %v", err)
	}
	if err := s.PutVulnerabilityFeed(ctx, FeedState{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("empty feed state: err = %v", err)
	}
}

func testAdvisedCachedVersions(t *testing.T, s Store) {
	ctx := context.Background()
	for i, a := range []struct{ repo, eco, name, version, file string }{
		{"npm", "npm", "lodash", "4.17.11", "lodash-4.17.11.tgz"},
		{"npm", "npm", "lodash", "4.17.21", "lodash-4.17.21.tgz"},
		{"npm", "npm", "clean", "1.0.0", "clean-1.0.0.tgz"},
		{"npm", "npm", "Lodash", "1.0.0", "Lodash-1.0.0.tgz"}, // Another npm package.
		{"npm2", "npm", "lodash", "4.17.11", "lodash-4.17.11.tgz"},
		{"crates", "cargo", "Fast_Log", "1.0.0", "fast_log-1.0.0.crate"},
		{"pypi", "pypi", "torch", "2.0.0", "torch-2.0.0-cp311.whl"},
		{"pypi", "pypi", "torch", "2.0.0", "torch-2.0.0-cp312.whl"},
	} {
		if err := s.PutArtifact(ctx, Artifact{ArtifactKey: ArtifactKey{Repo: a.repo, Coordinates: coord.Coordinates{Ecosystem: a.eco, Name: a.name, Version: a.version}, Filename: a.file},
			Digest: blob.Sum([]byte(a.repo + a.file)), Size: 1, UpstreamURL: "https://up.example/" + a.file, CreatedAt: t0.Add(time.Duration(i) * time.Minute)}); err != nil {
			t.Fatal(err)
		}
	}
	for eco, recs := range map[string][]VulnerabilityRecord{
		"npm":       {{Name: "lodash", ID: "GHSA-1", Aliases: []string{"CVE-2019-1"}, Severity: SeverityCritical}, {Name: "lodash", ID: "GHSA-2", Severity: SeverityLow}, {Name: "absent", ID: "GHSA-3", Severity: SeverityHigh}},
		"crates.io": {{Name: "fast-log", ID: "RUSTSEC-1", Severity: SeverityUnknown}},
		"PyPI":      {{Name: "torch", ID: "PYSEC-1", Aliases: []string{"CVE-2025-1"}, Severity: SeverityHigh}},
	} {
		for i := range recs {
			recs[i].Ecosystem = eco
		}
		if err := s.ReplaceVulnerabilities(ctx, eco, recs, FeedState{Ecosystem: eco}); err != nil {
			t.Fatal(err)
		}
	}
	all := []AdvisedRepo{{"pypi", "PyPI"}, {"npm", "npm"}, {"npm2", "npm"}, {"crates", "crates.io"}, {"gone", "npm"}}
	const (
		crate   = "crates/Fast_Log@1.0.0"
		vuln    = "npm/lodash@4.17.11"
		patched = "npm/lodash@4.17.21"
		other   = "npm2/lodash@4.17.11"
		torch   = "pypi/torch@2.0.0"
	)
	for _, tt := range []struct {
		name string
		f    AdvisedVersionFilter
		want []string
	}{
		{"all", AdvisedVersionFilter{Repos: all}, []string{crate, vuln, patched, other, torch}},
		{"no repositories", AdvisedVersionFilter{}, nil},
		{"one repository", AdvisedVersionFilter{Repos: all[1:2]}, []string{vuln, patched}},
		{"package", AdvisedVersionFilter{Repos: all, Package: "torch"}, []string{torch}},
		{"version", AdvisedVersionFilter{Repos: all, Package: "torch", Version: "2.0.0"}, []string{torch}},
		{"another version", AdvisedVersionFilter{Repos: all, Package: "torch", Version: "0.0.1"}, nil},
		{"unstorable version", AdvisedVersionFilter{Repos: all, Version: "\xff"}, nil},
		{"package without records", AdvisedVersionFilter{Repos: all, Package: "clean"}, nil},
		{"severity", AdvisedVersionFilter{Repos: all, Severity: SeverityUnknown}, []string{crate}},
		{"severity of another package", AdvisedVersionFilter{Repos: all, Severity: SeverityMedium}, nil},
		{"unlisted severity", AdvisedVersionFilter{Repos: all, Severity: "MODERATE"}, nil},
		{"advisory", AdvisedVersionFilter{Repos: all, Advisory: "ghsa-2"}, []string{vuln, patched, other}},
		{"alias", AdvisedVersionFilter{Repos: all, Advisory: "cve-2025-1"}, []string{torch}},
		{"advisory and severity", AdvisedVersionFilter{Repos: all, Advisory: "CVE-2019-1", Severity: SeverityHigh}, nil},
		{"page", AdvisedVersionFilter{Repos: all, Limit: 2, Offset: 1}, []string{vuln, patched}},
		{"past the end", AdvisedVersionFilter{Repos: all, Offset: 9}, nil},
		{"unstorable package", AdvisedVersionFilter{Repos: all, Package: "\xff"}, nil},
	} {
		if tt.want != nil && tt.f.Offset == 0 && tt.f.Limit == 0 {
			// The same read on from the last version of each page.
			var names []string
			f := tt.f
			for f.Limit = 1; len(names) <= len(tt.want); {
				page, err := s.ListAdvisedCachedVersions(ctx, f)
				if err != nil {
					t.Fatalf("%s after %+v: %v", tt.name, f.After, err)
				}
				if len(page) == 0 {
					break
				}
				f.After = &page[0]
				names = append(names, page[0].Repo+"/"+page[0].Coordinates.Name+"@"+page[0].Coordinates.Version)
			}
			if !slices.Equal(names, tt.want) {
				t.Errorf("%s one at a time: %s, want %s", tt.name, strings.Join(names, " "), strings.Join(tt.want, " "))
			}
		}
		got, err := s.ListAdvisedCachedVersions(ctx, tt.f)
		if err != nil || got == nil {
			t.Fatalf("%s: %#v, %v", tt.name, got, err)
		}
		var names []string
		for _, v := range got {
			names = append(names, v.Repo+"/"+v.Coordinates.Name+"@"+v.Coordinates.Version)
		}
		if !slices.Equal(names, tt.want) {
			t.Errorf("%s: %s, want %s", tt.name, strings.Join(names, " "), strings.Join(tt.want, " "))
		}
		if tt.name == "alias" && (!got[0].CachedAt.Equal(us(t0.Add(6*time.Minute))) || got[0].Coordinates.Ecosystem != "pypi") {
			t.Errorf("torch = %+v, want the first file's time", got[0])
		}
	}
}

// TestPostgresAdvisedVersionPagesByLocale: in a database whose collation is
// not the one the pages are ordered in, reading on leaves out no version.
func TestPostgresAdvisedVersionPagesByLocale(t *testing.T) {
	ctx := context.Background()
	pg := newTestPostgres(t)
	if _, err := pg.pool.Exec(ctx, `ALTER TABLE artifacts ALTER COLUMN repo TYPE text COLLATE "en-x-icu",
		ALTER COLUMN name TYPE text COLLATE "en-x-icu", ALTER COLUMN version TYPE text COLLATE "en-x-icu"`); err != nil {
		t.Fatal(err)
	}
	s := autoPin(pg)
	var recs []VulnerabilityRecord
	want := []string{"npm/Zlib@1", "npm/apple@1.0.0-RC", "npm/apple@1.0.0-beta", "npm2/apple@1"}
	for _, w := range want {
		repo, rest, _ := strings.Cut(w, "/")
		name, version, _ := strings.Cut(rest, "@")
		if err := s.PutArtifact(ctx, Artifact{ArtifactKey: ArtifactKey{Repo: repo, Coordinates: coord.Coordinates{Ecosystem: "npm", Name: name, Version: version}, Filename: "f.tgz"},
			Digest: blob.Sum([]byte(w)), Size: 1, UpstreamURL: "https://up.example/f.tgz", CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
		recs = append(recs, VulnerabilityRecord{Ecosystem: "npm", Name: name, ID: "GHSA-" + name, Severity: SeverityLow})
	}
	if err := pg.ReplaceVulnerabilities(ctx, "npm", recs, FeedState{Ecosystem: "npm"}); err != nil {
		t.Fatal(err)
	}
	var got []string
	f := AdvisedVersionFilter{Repos: []AdvisedRepo{{"npm", "npm"}, {"npm2", "npm"}}, Limit: 1}
	for len(got) <= len(want) {
		page, err := pg.ListAdvisedCachedVersions(ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		if len(page) == 0 {
			break
		}
		f.After = &page[0]
		got = append(got, page[0].Repo+"/"+page[0].Coordinates.Name+"@"+page[0].Coordinates.Version)
	}
	if !slices.Equal(got, want) {
		t.Errorf("read page by page: %q, want %q", got, want)
	}
}
