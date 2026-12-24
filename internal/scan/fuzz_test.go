package scan

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/metrics"
)

// fuzzReport checks a report parser's contract on arbitrary input: it
// never panics, fails only with ErrInvalid, and what it accepts is UTF-8
// JSON whose findings and version the store accepts.
func fuzzReport(f *testing.F, parse func([]byte) (Report, error), fixtures ...string) {
	for _, fx := range fixtures {
		f.Add(readFixture(f, fx))
	}
	f.Add([]byte(`{"SchemaVersion":2,"Results":[{"Vulnerabilities":[{"VulnerabilityID":"C","PkgName":"a","Severity":"low","severity":"high"}]}]}`))
	f.Add([]byte(`{"matches":[{"vulnerability":{"id":"C","severity":"Low","fix":{"versions":["1"],"state":"fixed"}},"artifact":{"name":"a"}}]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		rep, err := parse(b)
		if err != nil {
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("error %v does not wrap ErrInvalid", err)
			}
			return
		}
		if !utf8.Valid(b) {
			t.Fatal("accepted output that is not UTF-8")
		}
		r := meta.ScanResult{SBOMID: 1, Scanner: "s", Driver: "d", ScannerVersion: rep.ScannerVersion, ScannedAt: time.Now(), Findings: rep.Findings}
		if _, err := r.Validate(); err != nil {
			t.Fatalf("the store refuses what the parser accepted: %v", err)
		}
		if rep.Findings == nil {
			t.Fatal("nil findings")
		}
	})
}

func FuzzParseTrivyReport(f *testing.F) {
	fuzzReport(f, ParseTrivyReport, "trivy-report.json")
}

func FuzzParseGrypeReport(f *testing.F) {
	fuzzReport(f, ParseGrypeReport, "grype-report.json", "grype-report-ignored.json")
}

// FuzzParseDBVersion holds both database version parsers to the same
// contract: ErrInvalid or a version the store accepts.
func FuzzParseDBVersion(f *testing.F) {
	for _, fx := range []string{"trivy-version.json", "grype-db-status.json", "grype-db-status-v5.json"} {
		f.Add(readFixture(f, fx))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, parse := range []func([]byte) (string, error){ParseTrivyVersion, ParseGrypeDBStatus} {
			v, err := parse(b)
			if err != nil {
				if !errors.Is(err, ErrInvalid) {
					t.Fatalf("error %v does not wrap ErrInvalid", err)
				}
				continue
			}
			fl := meta.ScanFailure{SBOMID: 1, Scanner: "s", Driver: "d", DBVersion: v, At: time.Now()}
			if err := fl.Validate(); err != nil {
				t.Fatalf("the store refuses version %q: %v", v, err)
			}
		}
	})
}

func TestMetrics(t *testing.T) {
	var none *Metrics
	none.scan("trivy", true, time.Second)
	none.round("trivy", false, time.Now())
	reg := metrics.NewRegistry()
	m := NewMetrics(reg)
	m.scan("trivy", true, time.Second)
	m.scan("trivy", false, time.Second)
	m.round("trivy", true, time.Unix(1700000000, 0))
	m.round("trivy", false, time.Now())
	var buf bytes.Buffer
	reg.WriteTo(&buf)
	out := buf.String()
	for _, want := range []string{
		`stowhouse_scan_scans_total{scanner="trivy",result="success"} 1`,
		`stowhouse_scan_scans_total{scanner="trivy",result="error"} 1`,
		`stowhouse_scan_rounds_total{scanner="trivy",result="error"} 1`,
		`stowhouse_scan_last_round_timestamp_seconds{scanner="trivy"} 1.7e+09`,
		`stowhouse_scan_duration_seconds_count{scanner="trivy"} 2`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("metrics lack %s", want)
		}
	}
}
