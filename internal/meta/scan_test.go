package meta

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func putTestSBOM(t *testing.T, s Store, c, artifact, document string) SBOM {
	t.Helper()
	sb, _, err := s.PutSBOM(context.Background(), testSBOM(t, c, artifact, document), sbomComponents)
	if err != nil {
		t.Fatal(err)
	}
	return sb
}

var testFindings = []ScanFinding{
	{ID: "CVE-2024-0001", Aliases: []string{"GHSA-aaaa-bbbb-cccc"}, Package: "left-pad", Version: "1.3.0",
		PURL: "pkg:npm/left-pad@1.3.0", Severity: SeverityCritical, FixedVersions: []string{"1.3.1"}},
	{ID: "CVE-2024-0002", Package: "requests", Severity: SeverityLow},
}

func testScanResult(id int64, scanner string, at time.Time, fs []ScanFinding) ScanResult {
	return ScanResult{SBOMID: id, Scanner: scanner, Driver: "trivy", ScannerVersion: "0.58.1", DBVersion: "2@2026-11-20T00:00:00Z",
		Findings: fs, ScannedAt: at}
}

func testScans(t *testing.T, s Store) {
	ctx := context.Background()
	if g, err := s.ScanGeneration(ctx); err != nil || g != 0 {
		t.Fatalf("empty generation = %d, %v", g, err)
	}
	a := putTestSBOM(t, s, "npm:@acme/app@1.0.0", "tarball", "doc-1")
	b := putTestSBOM(t, s, "npm:@acme/app@1.0.0", "tarball", "doc-2")

	got, err := s.PutScanResult(ctx, testScanResult(a.ID, "trivy", t0, testFindings))
	if err != nil {
		t.Fatal(err)
	}
	want := testScanResult(a.ID, "trivy", us(t0), testFindings)
	want.AttemptedAt, want.AttemptDBVersion, want.Generation = us(t0), want.DBVersion, got.Generation
	if got.Generation <= 0 || !reflect.DeepEqual(got, want) {
		t.Errorf("stored = %+v\nwant %+v", got, want)
	}
	g1, err := s.ScanGeneration(ctx)
	if err != nil || g1 != got.Generation {
		t.Errorf("generation = %d, %v; want %d", g1, err, got.Generation)
	}

	// The same findings again keep the generation; the times move.
	t1 := t0.Add(time.Hour)
	again, err := s.PutScanResult(ctx, testScanResult(a.ID, "trivy", t1, testFindings))
	if err != nil || again.Generation != g1 || !again.ScannedAt.Equal(us(t1)) {
		t.Errorf("same findings = %+v, %v; want generation %d at %v", again, err, g1, us(t1))
	}
	if g, _ := s.ScanGeneration(ctx); g != g1 {
		t.Errorf("generation after an unchanged scan = %d, want %d", g, g1)
	}

	// Other findings draw a new one; none found is an empty list.
	none, err := s.PutScanResult(ctx, testScanResult(a.ID, "trivy", t1, nil))
	if err != nil || none.Generation <= g1 || none.Findings == nil || len(none.Findings) != 0 {
		t.Errorf("no findings = %+v, %v; want a generation after %d and an empty list", none, err, g1)
	}
	g2, _ := s.ScanGeneration(ctx)
	if g2 != none.Generation {
		t.Errorf("generation = %d, want %d", g2, none.Generation)
	}

	// A failure keeps the findings and the generation.
	t2 := t1.Add(time.Hour)
	if err := s.RecordScanFailure(ctx, ScanFailure{SBOMID: a.ID, Scanner: "trivy", Driver: "trivy", DBVersion: "3", At: t2, Error: "exit status 1"}); err != nil {
		t.Fatal(err)
	}
	// A failure of an SBOM never scanned leaves an unscanned row.
	if err := s.RecordScanFailure(ctx, ScanFailure{SBOMID: b.ID, Scanner: "grype", Driver: "grype", DBVersion: "", At: t2, Error: "boom"}); err != nil {
		t.Fatal(err)
	}
	if g, _ := s.ScanGeneration(ctx); g != g2 {
		t.Errorf("generation after failures = %d, want %d", g, g2)
	}
	rs, err := s.ListScanResults(ctx, []int64{b.ID, a.ID, 999999})
	if err != nil || len(rs) != 2 {
		t.Fatalf("results = %+v, %v; want 2", rs, err)
	}
	if r := rs[0]; r.SBOMID != a.ID || r.Generation != g2 || !r.ScannedAt.Equal(us(t1)) || !r.AttemptedAt.Equal(us(t2)) ||
		r.AttemptDBVersion != "3" || r.Error != "exit status 1" || len(r.Findings) != 0 || r.DBVersion != want.DBVersion {
		t.Errorf("failed rescan = %+v", r)
	}
	if r := rs[1]; r.SBOMID != b.ID || r.Scanner != "grype" || r.Scanned() || r.Generation != 0 || r.Findings == nil ||
		len(r.Findings) != 0 || r.Error != "boom" || !r.AttemptedAt.Equal(us(t2)) {
		t.Errorf("failed first scan = %+v", r)
	}

	// The first success after a failure draws a generation even with no
	// findings.
	first, err := s.PutScanResult(ctx, testScanResult(b.ID, "grype", t2, nil))
	if err != nil || first.Generation <= g2 || first.Error != "" {
		t.Errorf("first success = %+v, %v", first, err)
	}
	// Results are per scanner.
	if _, err := s.PutScanResult(ctx, testScanResult(b.ID, "trivy", t2, testFindings[:1])); err != nil {
		t.Fatal(err)
	}
	rs, err = s.ListScanResults(ctx, []int64{b.ID})
	if err != nil || len(rs) != 2 || rs[0].Scanner != "grype" || rs[1].Scanner != "trivy" || len(rs[1].Findings) != 1 {
		t.Errorf("results of b = %+v, %v", rs, err)
	}
	if rs, err := s.ListScanResults(ctx, nil); err != nil || rs == nil || len(rs) != 0 {
		t.Errorf("results of none = %#v, %v", rs, err)
	}

	// A missing SBOM is not found.
	if _, err := s.PutScanResult(ctx, testScanResult(999999, "trivy", t0, nil)); !errors.Is(err, ErrNotFound) {
		t.Errorf("put for a missing sbom = %v, want ErrNotFound", err)
	}
	if err := s.RecordScanFailure(ctx, ScanFailure{SBOMID: 999999, Scanner: "trivy", Driver: "trivy", At: t0}); !errors.Is(err, ErrNotFound) {
		t.Errorf("failure for a missing sbom = %v, want ErrNotFound", err)
	}
}

func testScanValidation(t *testing.T, s Store) {
	ctx := context.Background()
	sb := putTestSBOM(t, s, "npm:left-pad@1.3.0", "tarball", "doc")
	long := strings.Repeat("x", MaxScanStringBytes+1)
	ok := testFindings[0]
	finding := func(f func(*ScanFinding)) []ScanFinding {
		c := ok
		f(&c)
		return []ScanFinding{c}
	}
	tooMany := make([]string, MaxScanFindingList+1)
	for i := range tooMany {
		tooMany[i] = "x"
	}
	bad := map[string]ScanResult{
		"no sbom":         testScanResult(0, "trivy", t0, nil),
		"no scanner":      testScanResult(sb.ID, "", t0, nil),
		"no driver":       {SBOMID: sb.ID, Scanner: "trivy", ScannedAt: t0},
		"long scanner":    testScanResult(sb.ID, strings.Repeat("s", MaxScannerNameBytes+1), t0, nil),
		"bad scanner":     testScanResult(sb.ID, "tri\x00vy", t0, nil),
		"no time":         testScanResult(sb.ID, "trivy", time.Time{}, nil),
		"long db version": {SBOMID: sb.ID, Scanner: "trivy", Driver: "trivy", DBVersion: long, ScannedAt: t0},
		"bad db version":  {SBOMID: sb.ID, Scanner: "trivy", Driver: "trivy", DBVersion: "\xff", ScannedAt: t0},
		"no id":           testScanResult(sb.ID, "trivy", t0, finding(func(f *ScanFinding) { f.ID = "" })),
		"no package":      testScanResult(sb.ID, "trivy", t0, finding(func(f *ScanFinding) { f.Package = "" })),
		"bad severity":    testScanResult(sb.ID, "trivy", t0, finding(func(f *ScanFinding) { f.Severity = "severe" })),
		"many aliases":    testScanResult(sb.ID, "trivy", t0, finding(func(f *ScanFinding) { f.Aliases = tooMany })),
		"many fixes":      testScanResult(sb.ID, "trivy", t0, finding(func(f *ScanFinding) { f.FixedVersions = tooMany })),
		"empty alias":     testScanResult(sb.ID, "trivy", t0, finding(func(f *ScanFinding) { f.Aliases = []string{""} })),
		"long id":         testScanResult(sb.ID, "trivy", t0, finding(func(f *ScanFinding) { f.ID = strings.Repeat("C", MaxScanIDBytes+1) })),
		"empty fix":       testScanResult(sb.ID, "trivy", t0, finding(func(f *ScanFinding) { f.FixedVersions = []string{""} })),
		"long purl":       testScanResult(sb.ID, "trivy", t0, finding(func(f *ScanFinding) { f.PURL = long })),
		"nul version":     testScanResult(sb.ID, "trivy", t0, finding(func(f *ScanFinding) { f.Version = "1\x00" })),
		"too many":        testScanResult(sb.ID, "trivy", t0, make([]ScanFinding, MaxScanFindings+1)),
	}
	for name, r := range bad {
		if _, err := s.PutScanResult(ctx, r); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
	badFailures := map[string]ScanFailure{
		"no sbom":     {Scanner: "trivy", Driver: "trivy", At: t0},
		"no time":     {SBOMID: sb.ID, Scanner: "trivy", Driver: "trivy"},
		"long error":  {SBOMID: sb.ID, Scanner: "trivy", Driver: "trivy", At: t0, Error: strings.Repeat("e", MaxScanErrorBytes+1)},
		"bad error":   {SBOMID: sb.ID, Scanner: "trivy", Driver: "trivy", At: t0, Error: "\xff"},
		"long db":     {SBOMID: sb.ID, Scanner: "trivy", Driver: "trivy", At: t0, DBVersion: long},
		"long driver": {SBOMID: sb.ID, Scanner: "trivy", Driver: strings.Repeat("d", MaxScannerNameBytes+1), At: t0},
	}
	for name, f := range badFailures {
		if err := s.RecordScanFailure(ctx, f); !errors.Is(err, ErrInvalid) {
			t.Errorf("failure %s: err = %v, want ErrInvalid", name, err)
		}
	}
	if rs, err := s.ListScanResults(ctx, []int64{sb.ID}); err != nil || len(rs) != 0 {
		t.Errorf("a refused write stored %+v, %v", rs, err)
	}
}

func testScanQueue(t *testing.T, s Store) {
	ctx := context.Background()
	a := putTestSBOM(t, s, "npm:a@1.0.0", "a", "doc-a")
	b := putTestSBOM(t, s, "npm:b@1.0.0", "b", "doc-b")
	c := putTestSBOM(t, s, "npm:c@1.0.0", "c", "doc-c")
	queue := func(q ScanQueueQuery) []int64 {
		t.Helper()
		q.Scanner = "trivy"
		got, err := s.ScanQueue(ctx, q)
		if err != nil {
			t.Fatal(err)
		}
		return sbomIDs(got)
	}
	ids := func(ss ...SBOM) []int64 { return sbomIDs(ss) }
	if got := queue(ScanQueueQuery{Unscanned: true}); !reflect.DeepEqual(got, ids(a, b, c)) {
		t.Errorf("unscanned = %v", got)
	}
	if got := queue(ScanQueueQuery{Unscanned: true, AfterID: a.ID, Limit: 1}); !reflect.DeepEqual(got, ids(b)) {
		t.Errorf("unscanned page = %v", got)
	}
	if got := queue(ScanQueueQuery{DBVersion: "1", StaleBefore: t0}); len(got) != 0 {
		t.Errorf("stale before any attempt = %v", got)
	}

	// a scanned against db 1 at t0, b failed against db 1 at t0+1h.
	r := testScanResult(a.ID, "trivy", t0, nil)
	r.DBVersion = "1"
	if _, err := s.PutScanResult(ctx, r); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordScanFailure(ctx, ScanFailure{SBOMID: b.ID, Scanner: "trivy", Driver: "trivy", DBVersion: "1", At: t0.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if got := queue(ScanQueueQuery{Unscanned: true}); !reflect.DeepEqual(got, ids(c)) {
		t.Errorf("unscanned after attempts = %v", got)
	}
	// Another scanner has attempted nothing.
	if got, _ := s.ScanQueue(ctx, ScanQueueQuery{Scanner: "grype", Unscanned: true}); !reflect.DeepEqual(sbomIDs(got), ids(a, b, c)) {
		t.Errorf("grype unscanned = %v", sbomIDs(got))
	}
	cases := []struct {
		name string
		q    ScanQueueQuery
		want []int64
	}{
		{"current", ScanQueueQuery{DBVersion: "1", StaleBefore: t0}, nil},
		{"unknown database is no change", ScanQueueQuery{DBVersion: "", StaleBefore: t0}, nil},
		{"unknown database, interval passed", ScanQueueQuery{DBVersion: "", StaleBefore: t0.Add(time.Minute)}, ids(a)},
		// b never succeeded: one failure backs off RetryBase, capped at
		// Now-StaleBefore; a has succeeded and ignores the backoff.
		{"backoff not yet", ScanQueueQuery{DBVersion: "1", StaleBefore: t0, Now: t0.Add(time.Hour + time.Minute), RetryBase: time.Minute}, nil},
		{"backoff passed", ScanQueueQuery{DBVersion: "1", StaleBefore: t0, Now: t0.Add(time.Hour + 2*time.Minute), RetryBase: time.Minute}, ids(b)},
		{"backoff capped", ScanQueueQuery{DBVersion: "1", StaleBefore: t0.Add(2 * time.Hour), Now: t0.Add(3 * time.Hour), RetryBase: 10 * time.Hour}, ids(a, b)},
		{"backoff ignores the database", ScanQueueQuery{DBVersion: "2", StaleBefore: t0, Now: t0.Add(time.Hour + time.Minute), RetryBase: time.Minute}, ids(a)},
		{"new database", ScanQueueQuery{DBVersion: "2", StaleBefore: t0}, ids(a, b)},
		{"interval passed for a", ScanQueueQuery{DBVersion: "1", StaleBefore: t0.Add(time.Minute)}, ids(a)},
		{"interval passed for both", ScanQueueQuery{DBVersion: "1", StaleBefore: t0.Add(2 * time.Hour)}, ids(a, b)},
		{"after cursor", ScanQueueQuery{DBVersion: "2", StaleBefore: t0, AfterID: a.ID}, ids(b)},
		{"limit", ScanQueueQuery{DBVersion: "2", StaleBefore: t0, Limit: 1}, ids(a)},
	}
	for _, tc := range cases {
		got := queue(tc.q)
		if len(got) == 0 {
			got = nil
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: queue = %v, want %v", tc.name, got, tc.want)
		}
	}

	// Failures count up and keep the last known database; a success
	// against an unknown database resets the count and keeps it too.
	if err := s.RecordScanFailure(ctx, ScanFailure{SBOMID: b.ID, Scanner: "trivy", Driver: "trivy", At: t0.Add(2 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	get := func(id int64) ScanResult {
		t.Helper()
		rs, err := s.ListScanResults(ctx, []int64{id})
		if err != nil || len(rs) != 1 {
			t.Fatalf("results of %d = %+v, %v", id, rs, err)
		}
		return rs[0]
	}
	if r := get(b.ID); r.Failures != 2 || r.AttemptDBVersion != "1" {
		t.Errorf("after two failures = %+v; want 2 failures against db 1", r)
	}
	ok := testScanResult(b.ID, "trivy", t0.Add(3*time.Hour), nil)
	ok.DBVersion = ""
	if _, err := s.PutScanResult(ctx, ok); err != nil {
		t.Fatal(err)
	}
	if r := get(b.ID); r.Failures != 0 || r.AttemptDBVersion != "1" || r.DBVersion != "" {
		t.Errorf("after an unknown-database success = %+v", r)
	}
}

// testScanGenerationVisible checks that a reader that sees a generation
// sees the result that drew it: the generation moves in the result's
// transaction, not before it.
func testScanGenerationVisible(t *testing.T, s Store) {
	ctx := context.Background()
	sb := putTestSBOM(t, s, "npm:visible@1.0.0", "visible", "doc-visible")
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		defer close(done)
		for i := range 40 {
			fs := testFindings[:i%2+1]
			if _, err := s.PutScanResult(ctx, testScanResult(sb.ID, "trivy", t0, fs)); err != nil {
				t.Error(err)
				return
			}
		}
	})
	for {
		select {
		case <-done:
			wg.Wait()
			return
		default:
		}
		g, err := s.ScanGeneration(ctx)
		if err != nil {
			t.Fatal(err)
		}
		rs, err := s.ListScanResults(ctx, []int64{sb.ID})
		if err != nil {
			t.Fatal(err)
		}
		if g > 0 && (len(rs) != 1 || rs[0].Generation < g) {
			t.Fatalf("generation %d visible before its result: %+v", g, rs)
		}
	}
}

func testScanConcurrent(t *testing.T, s Store) {
	ctx := context.Background()
	sb := putTestSBOM(t, s, "npm:race@1.0.0", "race", "doc-race")
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := range 8 {
		wg.Go(func() {
			fs := testFindings[:i%2+1]
			if _, err := s.PutScanResult(ctx, testScanResult(sb.ID, "trivy", t0, fs)); err != nil {
				errs <- err
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	rs, err := s.ListScanResults(ctx, []int64{sb.ID})
	if err != nil || len(rs) != 1 || !rs[0].Scanned() {
		t.Fatalf("results = %+v, %v; want one", rs, err)
	}
	if g, _ := s.ScanGeneration(ctx); g < rs[0].Generation {
		t.Errorf("generation %d is behind the stored result's %d", g, rs[0].Generation)
	}
}
