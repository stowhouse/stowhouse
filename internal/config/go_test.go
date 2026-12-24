package config

import (
	"slices"
	"strings"
	"testing"
)

const goRepo = `
version: 1
file_definitions_enabled: true
auth: {anonymous_read: true}
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
  - name: go
    format: go
    type: proxy
`

func TestGoDefaults(t *testing.T) {
	cfg := mustParse(t, goRepo)
	r := cfg.Repositories[0]
	if r.Upstream.URL != DefaultGoProxyURL {
		t.Errorf("upstream url = %q, want %q", r.Upstream.URL, DefaultGoProxyURL)
	}
	want := GoSumDB{Name: DefaultGoSumDBName, URL: DefaultGoSumDBURL, PublicKey: DefaultGoSumDBKey}
	if r.Go == nil || r.Go.SumDB != want {
		t.Fatalf("go settings = %+v, want sumdb %+v", r.Go, want)
	}
	if r.OSVEcosystem() != "Go" || !slices.Contains(cfg.OSV.Ecosystems, "Go") {
		t.Errorf("OSV ecosystem %q, ecosystems %v", r.OSVEcosystem(), cfg.OSV.Ecosystems)
	}

	cfg = mustParse(t, goRepo+"    go: {sumdb: {name: sum.golang.org}}\n")
	if cfg.Repositories[0].Go.SumDB != want {
		t.Errorf("sum.golang.org by name = %+v", cfg.Repositories[0].Go.SumDB)
	}
}

func TestGoValidation(t *testing.T) {
	const otherKey = "sum.example.com+2c25b3e3+AVVi94cL64SlBsi7HiPosK1InZEFertS9fklwr1deyOr"
	tests := []struct {
		name  string
		extra string
		paths []string
	}{
		{"other database", `    go: {sumdb: {name: sum.example.com, url: "https://sum.example.com", public_key: "` + otherKey + `"}}`, nil},
		{"key of another name", `    go: {sumdb: {name: sum.other.com, url: "https://sum.example.com", public_key: "` + otherKey + `"}}`,
			[]string{"repositories[0].go.sumdb.public_key"}},
		{"bad key", `    go: {sumdb: {name: sum.example.com, url: "https://sum.example.com", public_key: "garbage"}}`,
			[]string{"repositories[0].go.sumdb.public_key"}},
		{"other database needs url and key", `    go: {sumdb: {name: sum.example.com}}`,
			[]string{"repositories[0].go.sumdb.url", "repositories[0].go.sumdb.public_key"}},
		{"bad url", `    go: {sumdb: {name: sum.example.com, url: "ftp://x", public_key: "` + otherKey + `"}}`,
			[]string{"repositories[0].go.sumdb.url"}},
		{"key without name", `    go: {sumdb: {url: "https://sum.example.com", public_key: "` + otherKey + `"}}`,
			[]string{"repositories[0].go.sumdb.name"}},
		{"private patterns", `    go: {private_patterns: ["*.corp.example.com", "github.com/acme"]}`, nil},
		{"bad private patterns", `    go: {private_patterns: ["a,b", "[", "", "x.com", "x.com"]}`,
			[]string{"repositories[0].go.private_patterns[0]", "repositories[0].go.private_patterns[1]",
				"repositories[0].go.private_patterns[2]", "repositories[0].go.private_patterns[4]"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(goRepo + tt.extra + "\n"))
			if got := fieldPaths(err); !slices.Equal(got, tt.paths) {
				t.Errorf("errors at %v, want %v (%v)", got, tt.paths, err)
			}
		})
	}

	_, err := Parse(strings.NewReader(minimal + "    go: {}\n"))
	if got := fieldPaths(err); !slices.Equal(got, []string{"repositories[0].go"}) {
		t.Errorf("go block on an npm repository: %v", err)
	}
}
