package osv

import (
	"archive/zip"
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// The files under testdata/recorded were downloaded on 2026-11-21 from
// https://osv-vulnerabilities.storage.googleapis.com/<ecosystem>/<id>.json:
// three MAL- advisories and one GHSA advisory per ecosystem, which is the
// shape of the real all.zip exports (one record per file, named after its
// ID) at a size fit for the repository. The Go files (one MAL- and one GO-
// advisory) were downloaded the same way on 2026-11-22, and the crates.io
// files (three MAL- and one RUSTSEC- advisory) were taken from
// crates.io/all.zip the same day. The Packagist file (its one MAL- advisory)
// was taken from Packagist/all.zip on 2026-12-24.
func recorded(t testing.TB, eco string) map[string][]byte {
	t.Helper()
	dir := filepath.Join("testdata", "recorded", eco)
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{}
	for _, e := range ents {
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		files[e.Name()] = data
	}
	return files
}

func buildZip(t testing.TB, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		w, err := zw.Create(n)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(files[n]); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestParseEntryRecorded(t *testing.T) {
	npm := recorded(t, "npm")
	recs, err := ParseEntry(npm["MAL-2024-10.json"], EcosystemNPM)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 {
		t.Fatalf("got %d records, want 1", len(recs))
	}
	r := recs[0]
	if r.Ecosystem != "npm" || r.Name != "@msmg-money/vue-datadog" || r.ID != "MAL-2024-10" {
		t.Errorf("record = %+v", r)
	}
	if !strings.Contains(r.Summary, "Malicious code") {
		t.Errorf("summary = %q", r.Summary)
	}
	if want := time.Date(2024, 10, 24, 1, 1, 55, 0, time.UTC); !r.Modified.Equal(want) {
		t.Errorf("modified = %v, want %v", r.Modified, want)
	}
	if !slices.Equal(r.Versions, []string{"99.99.99", "2.0.0"}) {
		t.Errorf("versions = %v", r.Versions)
	}
	if len(r.Ranges) != 1 || r.Ranges[0].Type != RangeSemVer || r.Ranges[0].Events[0].Introduced != "0" {
		t.Errorf("ranges = %+v", r.Ranges)
	}
	// Every version is affected: the range is introduced "0".
	if ok, err := Affected(r.Ecosystem, r.Versions, r.Ranges, "1.0.0"); !ok || err != nil {
		t.Errorf("Affected(1.0.0) = %v, %v", ok, err)
	}

	recs, err = ParseEntry(npm["GHSA-2234-fmw7-43wr.json"], EcosystemNPM)
	if err != nil || len(recs) != 0 {
		t.Errorf("GHSA record: %v, %v; want no records", recs, err)
	}
	recs, err = ParseEntry(npm["MAL-2024-10.json"], EcosystemPyPI)
	if err != nil || len(recs) != 0 {
		t.Errorf("other ecosystem: %v, %v; want no records", recs, err)
	}
}

// TestParseEntryRecordedPackagist: a malicious Composer package is matched
// however its version is written.
func TestParseEntryRecordedPackagist(t *testing.T) {
	recs, err := ParseEntry(recorded(t, "Packagist")["MAL-2026-3637.json"], EcosystemPackagist)
	if err != nil || len(recs) != 1 || recs[0].Name != "intercom/intercom-php" {
		t.Fatalf("records = %+v, %v", recs, err)
	}
	for v, want := range map[string]bool{"5.0.2": true, "v5.0.2": true, "5.0.2.0": true, "5.0.1": false, "dev-main#abc": false} {
		if ok, err := Affected(recs[0].Ecosystem, recs[0].Versions, recs[0].Ranges, v); ok != want || err != nil {
			t.Errorf("Affected(%s) = %v, %v; want %v", v, ok, err, want)
		}
	}
}

// TestParseEntryRecordedGo checks the Go export's shape: module paths as
// names, SEMVER ranges with versions written without Go's "v" prefix,
// matched against module versions that have it.
func TestParseEntryRecordedGo(t *testing.T) {
	goRecs := recorded(t, "Go")
	recs, err := ParseEntry(goRecs["MAL-2025-2544.json"], EcosystemGo)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 || recs[0].Name != "github.com/belatedplanet/hypert" || recs[0].Ecosystem != EcosystemGo {
		t.Fatalf("records = %+v", recs)
	}
	r := recs[0]
	for _, v := range []string{"v0.1.0", "v0.0.0-20250101000000-abcdefabcdef", "v2.0.0+incompatible"} {
		if ok, err := Affected(r.Ecosystem, r.Versions, r.Ranges, v); !ok || err != nil {
			t.Errorf("Affected(%s) = %v, %v; want every version", v, ok, err)
		}
	}
	recs, err = ParseEntry(goRecs["GO-2022-0603.json"], EcosystemGo)
	if err != nil || len(recs) != 0 {
		t.Errorf("GO- vulnerability record: %v, %v; want no records (not malicious)", recs, err)
	}
}

// TestParseEntryRecordedCratesIO checks the crates.io export's shape:
// crate names as published, malicious-package advisories either for every
// version (introduced "0") or for listed versions, and RUSTSEC
// vulnerabilities, which are not malicious-package advisories.
func TestParseEntryRecordedCratesIO(t *testing.T) {
	recs := recorded(t, EcosystemCratesIO)
	tests := []struct {
		file, name string
		affected   []string
		unaffected []string
	}{
		{"MAL-2022-1.json", "rustdecimal", []string{"1.23.1", "0.0.1-alpha"}, nil},
		{"MAL-2023-8429.json", "littest", []string{"0.3.1"}, []string{"0.3.0", "0.3.2"}},
		{"MAL-2026-14332.json", "aovine", []string{"0.1.0"}, nil},
	}
	for _, tt := range tests {
		got, err := ParseEntry(recs[tt.file], EcosystemCratesIO)
		if err != nil {
			t.Fatalf("%s: %v", tt.file, err)
		}
		if len(got) != 1 || got[0].Name != tt.name || got[0].Ecosystem != EcosystemCratesIO {
			t.Fatalf("%s: records = %+v", tt.file, got)
		}
		r := got[0]
		for _, v := range tt.affected {
			if ok, err := Affected(r.Ecosystem, r.Versions, r.Ranges, v); !ok || err != nil {
				t.Errorf("%s: Affected(%s) = %v, %v; want true", tt.file, v, ok, err)
			}
		}
		for _, v := range tt.unaffected {
			if ok, err := Affected(r.Ecosystem, r.Versions, r.Ranges, v); ok || err != nil {
				t.Errorf("%s: Affected(%s) = %v, %v; want false", tt.file, v, ok, err)
			}
		}
	}
	got, err := ParseEntry(recs["RUSTSEC-2016-0001.json"], EcosystemCratesIO)
	if err != nil || len(got) != 0 {
		t.Errorf("RUSTSEC vulnerability record: %v, %v; want no records (not malicious)", got, err)
	}
}

func TestParseEntry(t *testing.T) {
	tests := []struct {
		name    string
		eco     string
		json    string
		want    []meta.MaliciousRecord
		wantErr bool
	}{
		{
			name: "pypi name normalised and affected merged",
			eco:  EcosystemPyPI,
			json: `{"id":"MAL-1","summary":"bad","affected":[
				{"package":{"ecosystem":"PyPI","name":"Evil.Pkg"},"versions":["1.0"]},
				{"package":{"ecosystem":"PyPI","name":"evil_pkg"},"versions":["1.0","2.0"],"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]},
				{"package":{"ecosystem":"npm","name":"other"},"versions":["1.0.0"]}]}`,
			want: []meta.MaliciousRecord{{
				Ecosystem: "PyPI", Name: "evil-pkg", ID: "MAL-1", Summary: "bad",
				Versions: []string{"1.0", "2.0"},
				Ranges:   []meta.Range{{Type: "ECOSYSTEM", Events: []meta.Event{{Introduced: "0"}}}},
			}},
		},
		{
			name: "withdrawn",
			eco:  EcosystemNPM,
			json: `{"id":"MAL-2","withdrawn":"2025-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"x"},"versions":["1.0.0"]}]}`,
		},
		{
			name: "not malicious",
			eco:  EcosystemNPM,
			json: `{"id":"GHSA-x","affected":[{"package":{"ecosystem":"npm","name":"x"},"versions":["1.0.0"]}]}`,
		},
		{
			name: "NUL in name dropped, NUL in summary removed",
			eco:  EcosystemNPM,
			json: `{"id":"MAL-3","summary":"a\u0000b","affected":[
				{"package":{"ecosystem":"npm","name":"x\u0000"},"versions":["1.0.0"]},
				{"package":{"ecosystem":"npm","name":"y"},"versions":["1.0.0\u0000"]},
				{"package":{"ecosystem":"npm","name":"z"},"versions":["1.0.0"]}]}`,
			want: []meta.MaliciousRecord{{Ecosystem: "npm", Name: "z", ID: "MAL-3", Summary: "ab", Versions: []string{"1.0.0"}}},
		},
		{
			name: "unknown fields ignored, empty name skipped",
			eco:  EcosystemNPM,
			json: `{"id":"MAL-4","new_field":{"a":1},"affected":[{"package":{"ecosystem":"npm","name":""}},{"package":{"ecosystem":"npm","name":"q","purl":"pkg:npm/q"},"severity":[]}]}`,
			want: []meta.MaliciousRecord{{Ecosystem: "npm", Name: "q", ID: "MAL-4"}},
		},
		{name: "not json", eco: EcosystemNPM, json: `{"id":`, wantErr: true},
		{name: "wrong type", eco: EcosystemNPM, json: `{"id":"MAL-5","affected":{}}`, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseEntry([]byte(tt.json), tt.eco)
			if (err != nil) != tt.wantErr {
				t.Fatalf("error = %v, wantErr %v", err, tt.wantErr)
			}
			if len(got) != len(tt.want) {
				t.Fatalf("got %+v, want %+v", got, tt.want)
			}
			for i := range got {
				g, w := got[i], tt.want[i]
				if g.Ecosystem != w.Ecosystem || g.Name != w.Name || g.ID != w.ID || g.Summary != w.Summary ||
					!slices.Equal(g.Versions, w.Versions) || len(g.Ranges) != len(w.Ranges) {
					t.Errorf("record %d = %+v, want %+v", i, g, w)
				}
			}
		})
	}
}

func TestSanitize(t *testing.T) {
	tests := []struct {
		in    string
		limit int
		want  string
	}{
		{"plain", 100, "plain"},
		{"a\x00b\x01c\td\ne\x7f", 100, "abc\td\ne"},
		{"bad \xff utf8", 100, "bad � utf8"},
		{"héllo", 2, "h"},
		{"héllo", 3, "hé"},
	}
	for _, tt := range tests {
		if got := Sanitize(tt.in, tt.limit); got != tt.want {
			t.Errorf("Sanitize(%q, %d) = %q, want %q", tt.in, tt.limit, got, tt.want)
		}
	}
}

func TestReadArchive(t *testing.T) {
	files := recorded(t, "PyPI")
	files["osv/nested/MAL-9999-1.json"] = []byte(`{"id":"MAL-9999-1","affected":[{"package":{"ecosystem":"PyPI","name":"Nested_Pkg"},"versions":["0.1"]}]}`)
	files["MAL-9999-2.json"] = []byte(`not json`)
	files["MAL-9999-3.json"] = bytes.Repeat([]byte(" "), 16<<10)
	files["MAL-9999-4.txt"] = []byte(`{"id":"MAL-9999-4"}`)
	// A second copy of a record under another file name is kept once.
	files["MAL-2024-10000-copy.json"] = files["MAL-2024-10000.json"]
	data := buildZip(t, files)

	recs, st, err := ReadArchive(bytes.NewReader(data), int64(len(data)), EcosystemPyPI, 8<<10)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, r := range recs {
		names = append(names, r.Name+"/"+r.ID)
	}
	slices.Sort(names)
	want := []string{"etherreeum/MAL-2024-10000", "etherreum/MAL-2024-10001", "etherreumm/MAL-2024-10002", "nested-pkg/MAL-9999-1"}
	if !slices.Equal(names, want) {
		t.Errorf("records = %v, want %v", names, want)
	}
	if st.Entries != len(files) {
		t.Errorf("entries = %d, want %d", st.Entries, len(files))
	}
	if st.Malicious != 7 {
		t.Errorf("malicious entries = %d, want 7", st.Malicious)
	}
	// The malformed entry and the one over the entry limit.
	if st.Skipped != 2 {
		t.Errorf("skipped entries = %d, want 2", st.Skipped)
	}
}

func TestReadArchiveErrors(t *testing.T) {
	empty := buildZip(t, map[string][]byte{})
	if _, _, err := ReadArchive(bytes.NewReader(empty), int64(len(empty)), EcosystemNPM, 0); !errors.Is(err, ErrEmptyArchive) {
		t.Errorf("empty archive: %v, want ErrEmptyArchive", err)
	}
	junk := []byte("this is not a zip file")
	if _, _, err := ReadArchive(bytes.NewReader(junk), int64(len(junk)), EcosystemNPM, 0); err == nil {
		t.Error("non-zip input succeeded")
	}
}
