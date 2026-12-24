package config

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// runtimeBase is a file configuration runtime repositories merge into: an
// npm repository, two rules and OSV syncing npm only.
const runtimeBase = minimal + `
policy:
  rules:
    - {name: osv, type: osv-malicious}
    - {name: min-age, type: min-age, min_age: 3d}
runtime_repositories: {enabled: true}
`

// up returns the default upstream block with url, what the YAML decoder
// gives for "upstream: {url: ...}".
func up(url string) Upstream {
	u := DefaultUpstream()
	u.URL = url
	return u
}

func withHosts(u Upstream, hosts []string) Upstream {
	u.ArtifactHosts = hosts
	return u
}

func TestMergeRuntimeRepository(t *testing.T) {
	cfg := mustParse(t, runtimeBase)
	tests := []struct {
		name string
		repo Repository
		want []string // field paths, nil for valid
	}{
		{"npm with rules", Repository{Name: "npm2", Format: FormatNPM, Type: TypeProxy,
			Upstream: up("https://registry.example.com"), Policy: []string{"osv", "min-age"}}, nil},
		{"go with defaults", Repository{Name: "go", Format: FormatGo, Type: TypeProxy}, nil},
		{"cargo with defaults", Repository{Name: "crates", Format: FormatCargo, Type: TypeProxy}, nil},
		{"file name", Repository{Name: "npm", Format: FormatNPM, Type: TypeProxy,
			Upstream: up("https://registry.example.com")}, []string{"name"}},
		{"unknown rule", Repository{Name: "x", Format: FormatNPM, Type: TypeProxy,
			Upstream: up("https://registry.example.com"), Policy: []string{"nope"}}, []string{"policy[0]"}},
		// OSV syncs only npm (defaulted from the file's repositories), so
		// a pypi repository cannot use the osv rule.
		{"osv ecosystem not synced", Repository{Name: "py", Format: FormatPyPI, Type: TypeProxy,
			Upstream: up("https://pypi.org"), Policy: []string{"osv"}}, []string{"policy[0]"}},
		{"bad url and name", Repository{Name: "Bad Name", Format: FormatNPM, Type: TypeProxy,
			Upstream: up("ftp://x")}, []string{"name", "upstream.url"}},
		{"no type", Repository{Name: "x", Format: FormatNPM, Upstream: up("https://r.example.com")}, []string{"type"}},
		{"go block on npm", Repository{Name: "x", Format: FormatNPM, Type: TypeProxy,
			Upstream: up("https://r.example.com"), Go: &GoSettings{}}, []string{"go"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before := len(cfg.Repositories)
			eff, err := cfg.MergeRuntimeRepository(tt.repo)
			if got := fieldPaths(err); !slices.Equal(got, tt.want) {
				t.Fatalf("field paths = %v, want %v (%v)", got, tt.want, err)
			}
			if err != nil && !errors.Is(err, ErrInvalid) {
				t.Errorf("error %v does not wrap ErrInvalid", err)
			}
			if len(cfg.Repositories) != before {
				t.Error("the file configuration was modified")
			}
			if err == nil && eff.Upstream.Timeout.Std() != time.Minute {
				t.Errorf("effective upstream = %+v, want defaults", eff.Upstream)
			}
		})
	}

	eff, err := cfg.MergeRuntimeRepository(Repository{Name: "go", Format: FormatGo, Type: TypeProxy})
	if err != nil {
		t.Fatal(err)
	}
	if eff.Upstream.URL != DefaultGoProxyURL || eff.Go == nil || eff.Go.SumDB.Name != DefaultGoSumDBName {
		t.Errorf("go defaults = %+v, %+v", eff.Upstream, eff.Go)
	}
	if !slices.Equal(eff.Upstream.ArtifactHosts, []string{DefaultGoArtifactHost}) {
		t.Errorf("go artifact_hosts on the public mirror = %v", eff.Upstream.ArtifactHosts)
	}
	eff, err = cfg.MergeRuntimeRepository(Repository{Name: "gopriv", Format: FormatGo, Type: TypeProxy, Upstream: up("https://goproxy.example.com")})
	if err != nil {
		t.Fatal(err)
	}
	if len(eff.Upstream.ArtifactHosts) != 0 {
		t.Errorf("go artifact_hosts on a private upstream = %v, want none", eff.Upstream.ArtifactHosts)
	}
	eff, err = cfg.MergeRuntimeRepository(Repository{Name: "py", Format: FormatPyPI, Type: TypeProxy, Upstream: up("https://pypi.org")})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(eff.Upstream.ArtifactHosts, []string{DefaultPyPIArtifactHost}) {
		t.Errorf("pypi artifact_hosts = %v", eff.Upstream.ArtifactHosts)
	}
}

// TestMergeRuntimeRepositoryDoesNotAlias checks the defaults are applied to
// a copy: the caller's GoSettings is not filled in.
func TestMergeRuntimeRepositoryDoesNotAlias(t *testing.T) {
	cfg := mustParse(t, runtimeBase)
	g := &GoSettings{}
	if _, err := cfg.MergeRuntimeRepository(Repository{Name: "go", Format: FormatGo, Type: TypeProxy, Go: g}); err != nil {
		t.Fatal(err)
	}
	if g.SumDB.Name != "" {
		t.Errorf("caller's go settings were filled: %+v", g)
	}
}

func TestRepositoryJSONRoundTrip(t *testing.T) {
	cfg := mustParse(t, runtimeBase)
	f := false
	for _, in := range []Repository{
		{Name: "npm2", Format: FormatNPM, Type: TypeProxy, Upstream: withHosts(up("https://r.example.com"), []string{}), Policy: []string{"min-age"}, DryRun: &f},
		{Name: "py", Format: FormatPyPI, Type: TypeProxy, Upstream: up("https://pypi.org")},
		{Name: "go", Format: FormatGo, Type: TypeProxy, Go: &GoSettings{PrivatePatterns: []string{"*.corp.example.com"}}},
		{Name: "crates", Format: FormatCargo, Type: TypeProxy},
	} {
		eff, err := cfg.MergeRuntimeRepository(in)
		if err != nil {
			t.Fatalf("%s: %v", in.Name, err)
		}
		b, err := MarshalRepositoryJSON(eff)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "null") {
			t.Errorf("%s: JSON keeps null fields: %s", in.Name, b)
		}
		back, err := ParseRepositoryJSON(b)
		if err != nil {
			t.Fatalf("%s: %v\n%s", in.Name, err, b)
		}
		again, err := cfg.MergeRuntimeRepository(back)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(again, eff) {
			t.Errorf("%s: round trip\n got %+v\nwant %+v\njson %s", in.Name, again, eff, b)
		}
	}

	// An explicit empty artifact_hosts survives: it is not the pypi default.
	eff, err := cfg.MergeRuntimeRepository(Repository{Name: "py", Format: FormatPyPI, Type: TypeProxy,
		Upstream: withHosts(up("https://pypi.org"), []string{})})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := MarshalRepositoryJSON(eff)
	back, _ := ParseRepositoryJSON(b)
	if again, _ := cfg.MergeRuntimeRepository(back); again.Upstream.ArtifactHosts == nil || len(again.Upstream.ArtifactHosts) != 0 {
		t.Errorf("artifact_hosts [] became %#v (%s)", again.Upstream.ArtifactHosts, b)
	}
}

func TestParseRepositoryJSON(t *testing.T) {
	r, err := ParseRepositoryJSON([]byte("{\n\t\"name\": \"npm2\",\n\t\"format\": \"npm\",\n\t\"type\": \"proxy\",\n\t\"upstream\": {\"url\": \"https://r.example.com\", \"max_stale\": \"0\", \"metadata_ttl\": \"7d\"}\n}"))
	if err != nil {
		t.Fatal(err)
	}
	if r.Name != "npm2" || r.Upstream.MaxStale != 0 || r.Upstream.MetadataTTL.Std() != 7*24*time.Hour ||
		r.Upstream.Timeout.Std() != time.Minute {
		t.Errorf("decoded = %+v", r)
	}
	for _, bad := range []string{
		``,
		`[]`,
		`"npm"`,
		`name: npm`,
		`{"name": "a", "nope": 1}`,
		`{"upstream": {"url": "https://x", "nope": 1}}`,
		`{"name": "a", "name": "b"}`,
		`{"upstream": {"timeout": "soon"}}`,
		`{"policy": "osv"}`,
	} {
		if _, err := ParseRepositoryJSON([]byte(bad)); !errors.Is(err, ErrInvalid) {
			t.Errorf("ParseRepositoryJSON(%q) = %v, want ErrInvalid", bad, err)
		}
	}
}

// TestMarshalRepositoriesYAML checks the export pastes into a file: the
// file plus the exported list parses and validates as a configuration.
func TestMarshalRepositoriesYAML(t *testing.T) {
	cfg := mustParse(t, runtimeBase)
	var rs []Repository
	for _, in := range []Repository{
		{Name: "npm2", Format: FormatNPM, Type: TypeProxy, Upstream: up("https://r.example.com"), Policy: []string{"min-age"}},
		{Name: "go", Format: FormatGo, Type: TypeProxy},
	} {
		eff, err := cfg.MergeRuntimeRepository(in)
		if err != nil {
			t.Fatal(err)
		}
		rs = append(rs, eff)
	}
	out, err := MarshalRepositoriesYAML(rs)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(out), "repositories:\n  - name: npm2\n") || strings.Contains(string(out), "null") {
		t.Fatalf("export:\n%s", out)
	}
	file := strings.Replace(runtimeBase, "repositories:\n", string(out), 1)
	got := mustParse(t, file)
	for _, want := range rs {
		r, ok := got.Repository(want.Name)
		if !ok || !reflect.DeepEqual(r, want) {
			t.Errorf("%s after export and parse:\n got %+v\nwant %+v", want.Name, r, want)
		}
	}
	if empty, err := MarshalRepositoriesYAML(nil); err != nil || string(empty) != "repositories: []\n" {
		t.Errorf("empty export = %q, %v", empty, err)
	}
}
