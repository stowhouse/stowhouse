package meta

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// purlSpellings are package URLs as tools write them, with what
// normalizePURL makes of each.
var purlSpellings = []struct{ in, key, version string }{
	{"", "", ""},
	{"pkg:npm/lodash", "pkg:npm/lodash", ""},
	{"pkg:npm/lodash@4.17.21", "pkg:npm/lodash", "4.17.21"},
	{"PKG:NPM/Lodash@4.17.21", "pkg:npm/lodash", "4.17.21"},
	{"pkg://npm/lodash@4.17.21", "pkg:npm/lodash", "4.17.21"},
	{"pkg:npm/%40babel/core@7.0.0", "pkg:npm/@babel/core", "7.0.0"},
	{"pkg:npm/@babel/core@7.0.0", "pkg:npm/@babel/core", "7.0.0"},
	{"pkg:npm/%40babel%2Fcore@7.0.0", "pkg:npm/@babel/core", "7.0.0"},
	{"pkg:npm/@babel/core", "pkg:npm/@babel/core", ""},
	{"pkg:pypi/Foo_Bar.baz@1!2.0%2Blocal", "pkg:pypi/foo-bar-baz", "1!2.0+local"},
	{"pkg:/pypi/foo_bar", "pkg:pypi/foo-bar", ""},
	{"pkg:npm/foo_bar.js@1_0.0", "pkg:npm/foo_bar.js", "1_0.0"},
	{"pkg:deb/debian/openssl@1%3A3.0.11-1~deb12u2?arch=amd64&distro=debian-12", "pkg:deb/debian/openssl", "1:3.0.11-1~deb12u2"},
	{"pkg:deb/debian/libstdc%2B%2B6@12", "pkg:deb/debian/libstdc++6", "12"},
	{"pkg:golang/github.com/acme/lib/v2@v2.1.0%2Bincompatible#sub/dir@x", "pkg:golang/github.com/acme/lib/v2", "v2.1.0+incompatible"},
	{"pkg:oci/app@sha256%3Aabcd?repository_url=ghcr.io/acme/app@x", "pkg:oci/app", "sha256:abcd"},
	{"pkg:githubactions/actions/checkout@refs/heads/main", "pkg:githubactions/actions/checkout", "refs/heads/main"},
	{"pkg:maven//org.acme//core@1", "pkg:maven/org.acme/core", "1"},
	{"pkg:maven/org.acme/core/@1", "pkg:maven/org.acme/core/@1", ""},
	{"pkg:generic/a%2540b@1", "pkg:generic/a%2540b", "1"},
	{"pkg:generic/a%%400@1", "pkg:generic/a%@0", "1"},
	{"pkg:generic/ünï@é", "pkg:generic/ünï", "é"},
	{"pkg:generic/a@@b", "pkg:generic/a", "@b"},
	{"pkg:generic/@@b", "pkg:generic/@", "b"},
	{"pkg:/@b", "pkg:", "b"},
	{"pkg:generic/new\nline@1\n2", "pkg:generic/new\nline", "1\n2"},
	{"not a purl_@x", "not a purl_", "x"},
	{"@", "@", ""}, {"%", "%", ""}, {"?#", "", ""}, {"#?a", "", ""}, {"a?b#c", "a", ""}, {"///", "", ""},
	{"pkg:generic/" + strings.Repeat("é", 600) + "@1", "pkg:generic/" + strings.Repeat("é", 500), "1"},
}

func TestNormalizePURL(t *testing.T) {
	for _, tt := range purlSpellings {
		if got := normalizePURL(tt.in); got.Key != tt.key || got.Version != tt.version {
			t.Errorf("normalizePURL(%q) = %q, %q; want %q, %q", tt.in, got.Key, got.Version, tt.key, tt.version)
		}
	}
}

func TestParseComponentPURL(t *testing.T) {
	for _, s := range []string{"pkg:npm/lodash", "pkg:npm/%40babel/core@7.0.0", "pkg:deb/debian/openssl?arch=amd64", "pkg:generic/caf%C3%A9"} {
		if _, err := ParseComponentPURL(s); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	for _, s := range []string{"", "lodash", "npm/lodash", "pkg:", "pkg:npm", "pkg:npm/", "pkg:/npm", "pkg:n%m/x", "pkg:n_m/x",
		"pkg:npm/lodash%4", "pkg:npm/lodash@1%zz", "pkg:?a", "https://example.com/a"} {
		if p, err := ParseComponentPURL(s); err == nil {
			t.Errorf("%q parsed as %+v", s, p)
		}
	}
}

// TestPostgresComponentKeys holds the SQL the component indexes and
// queries use to the Go that the in-memory store and the validation use,
// over the spellings above.
func TestPostgresComponentKeys(t *testing.T) {
	pg := newTestPostgres(t)
	for _, tt := range purlSpellings {
		var key, version, name string
		if err := pg.pool.QueryRow(context.Background(), `SELECT `+componentPURLKey("$1::text")+`, `+componentPURLVersion("$1::text")+
			`, `+componentNameKey("$1::text"), tt.in).Scan(&key, &version, &name); err != nil {
			t.Fatalf("%q: %v", tt.in, err)
		}
		if key != tt.key || version != tt.version {
			t.Errorf("%q in SQL = %q, %q; want %q, %q", tt.in, key, version, tt.key, tt.version)
		}
		want := []rune(SearchFold(tt.in))
		if name != string(want[:min(len(want), componentKeyChars)]) {
			t.Errorf("name key of %q in SQL = %q", tt.in, name)
		}
	}
}

// FuzzPostgresComponentKeys is TestPostgresComponentKeys on any string.
func FuzzPostgresComponentKeys(f *testing.F) {
	for _, tt := range purlSpellings {
		f.Add(tt.in)
	}
	pg := newTestPostgres(f)
	f.Fuzz(func(t *testing.T, s string) {
		if !storable(s) {
			t.Skip()
		}
		var key, version string
		if err := pg.pool.QueryRow(context.Background(), `SELECT `+componentPURLKey("$1::text")+`, `+componentPURLVersion("$1::text"), s).
			Scan(&key, &version); err != nil {
			t.Fatal(err)
		}
		if got := normalizePURL(s); got.Key != key || got.Version != version {
			t.Errorf("%q: Go %q, %q; SQL %q, %q", s, got.Key, got.Version, key, version)
		}
	})
}

// testComponentSearch finds the versions that contain a component, by
// name, version and purl, in the repositories asked for only.
func testComponentSearch(t *testing.T, s Store) {
	ctx := context.Background()
	hosted := SBOMRepo{Name: "npm-hosted", Ecosystem: "npm", Content: SBOMContentHosted}
	proxy := SBOMRepo{Name: "npm-proxy", Ecosystem: "npm", Content: SBOMContentCached}
	secret := SBOMRepo{Name: "secret", Ecosystem: "npm", Content: SBOMContentHosted}
	images := SBOMRepo{Name: "oci", Ecosystem: "oci", Content: SBOMContentOCI}
	group := SBOMRepo{Name: "all", Ecosystem: "npm", Content: "group"}
	readable := []SBOMRepo{hosted, proxy, images, group}

	publish := func(repo, name, version, content string) {
		t.Helper()
		if _, err := s.PutHosted(ctx, HostedPublish{Repo: repo, Name: name, Version: &HostedVersion{Version: version, Metadata: []byte(`{}`)},
			Files: []HostedFile{hostedFile(name+"/-/"+name+"-"+version+".tgz", content)}, Actor: "ci", Time: t0}); err != nil {
			t.Fatal(err)
		}
	}
	publish("npm-hosted", "app", "1.0.0", "app one")
	publish("npm-hosted", "app", "2.0.0", "app two")
	publish("secret", "vault", "1.0.0", "vault")
	if err := s.PutArtifact(ctx, Artifact{ArtifactKey: ArtifactKey{Repo: "npm-proxy", Coordinates: mustCoord(t, "npm:app@1.0.0"), Filename: "app.tgz"},
		Digest: blob.Sum([]byte("app one")), Size: 1, UpstreamURL: "https://registry.example/app.tgz", CreatedAt: t0}); err != nil {
		t.Fatal(err)
	}
	img := ociManifest("library/app", "image")
	if _, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: img, Actor: "ci", Time: t0}); err != nil {
		t.Fatal(err)
	}
	put := func(c, artifact, document string, comps ...SBOMComponent) {
		t.Helper()
		sb := testSBOM(t, c, artifact, document)
		sb.Components = len(comps)
		if _, _, err := s.PutSBOM(ctx, sb, comps); err != nil {
			t.Fatal(err)
		}
	}
	long := strings.Repeat("ü", 2000)
	put("npm:app@1.0.0", "app one", "d1",
		SBOMComponent{Name: "lodash", Version: "4.17.20", PURL: "pkg:npm/lodash@4.17.20", Licences: []string{"MIT"}},
		SBOMComponent{Name: "core", Version: "7.0.0", PURL: "pkg:npm/%40babel/core@7.0.0"},
		// Installed in two places: listed once.
		SBOMComponent{Name: "lodash", Version: "4.17.20", PURL: "pkg:npm/lodash@4.17.20"},
		SBOMComponent{Name: "lodash", Version: "3.0.0", PURL: "pkg:npm/lodash@3.0.0"})
	put("npm:app@2.0.0", "app two", "d2",
		SBOMComponent{Name: "Lodash", Version: "4.17.21"},
		SBOMComponent{Name: "lodash-es", Version: "4.17.21", PURL: "pkg:npm/lodash-es@4.17.21"},
		SBOMComponent{Name: "100%_sure", Version: "1.0.0-RC1"},
		SBOMComponent{Name: "100 not sure", Version: "1"},
		SBOMComponent{Name: "undated", PURL: "pkg:npm/undated@9.9.9"},
		SBOMComponent{Name: "versioned", Version: "5.0.0", PURL: "pkg:npm/versioned?x=y"},
		SBOMComponent{Name: long, PURL: "pkg:npm/" + long})
	put("npm:vault@1.0.0", "vault", "d3", SBOMComponent{Name: "lodash", Version: "4.17.21", PURL: "pkg:npm/lodash@4.17.21"},
		SBOMComponent{Name: "secret-sauce", Version: "1"})
	put("oci:library/app@"+img.Digest.String(), "image", "d4",
		SBOMComponent{Name: "requests", Version: "2.31.0", PURL: "pkg:pypi/requests@2.31.0"},
		SBOMComponent{Name: "typing_extensions", Version: "4.0.0", PURL: "pkg:pypi/typing_extensions@4.0.0"})
	// An SBOM of bytes no repository holds.
	put("npm:app@1.0.0", "other bytes", "d5", SBOMComponent{Name: "lodash", Version: "0.0.1"})

	const (
		h1    = "npm-hosted app@1.0.0: "
		p1    = "npm-proxy app@1.0.0: "
		h2    = "npm-hosted app@2.0.0: "
		image = "oci library/app: "
	)
	type row = RepositoryComponent
	checkListSorts(t, ComponentSorts, map[ListSort]func(a, b row) int{
		SortName:       func(a, b row) int { return strings.Compare(a.Component.Name, b.Component.Name) },
		SortVersion:    func(a, b row) int { return strings.Compare(a.Component.Version, b.Component.Version) },
		SortRepository: func(a, b row) int { return strings.Compare(a.Repo, b.Repo) },
		SortCreated:    func(a, b row) int { return cmp.Compare(a.ID, b.ID) },
	}, func(by ListSort, desc bool, offset, limit int) ([]row, error) {
		return s.ListRepositoryComponents(ctx, RepositoryComponentFilter{Repos: readable, Name: "lod", NamePrefix: true,
			Sort: by, Desc: desc, Offset: offset, Limit: limit})
	})

	lodash := []string{h2 + "Lodash@4.17.21", h1 + "lodash@4.17.20", p1 + "lodash@4.17.20", h1 + "lodash@3.0.0", p1 + "lodash@3.0.0"}
	for _, tt := range []struct {
		name string
		f    RepositoryComponentFilter
		want []string
	}{
		{"name", RepositoryComponentFilter{Name: "lodash"}, lodash},
		{"name in another case", RepositoryComponentFilter{Name: "LODASH"}, lodash},
		{"name and version", RepositoryComponentFilter{Name: "lodash", Version: "4.17.21"}, lodash[:1]},
		{"part of a name", RepositoryComponentFilter{Name: "odash"}, nil},
		{"start of a name", RepositoryComponentFilter{Name: "loda"}, nil},
		{"name prefix", RepositoryComponentFilter{Name: "Lodash-", NamePrefix: true}, []string{h2 + "lodash-es@4.17.21"}},
		{"prefix is not a pattern", RepositoryComponentFilter{Name: "100%_", NamePrefix: true}, []string{h2 + "100%_sure@1.0.0-RC1"}},
		{"wildcards alone", RepositoryComponentFilter{Name: "%%%", NamePrefix: true}, nil},
		{"wildcards in an exact name", RepositoryComponentFilter{Name: "lod_sh"}, nil},
		{"version in another case", RepositoryComponentFilter{Name: "100%_sure", Version: "1.0.0-rc1"}, []string{h2 + "100%_sure@1.0.0-RC1"}},
		{"version of the purl", RepositoryComponentFilter{Name: "undated", Version: "9.9.9"}, []string{h2 + "undated@"}},
		{"purl", RepositoryComponentFilter{PURL: "pkg:npm/lodash"}, lodash[1:]},
		{"purl with a version", RepositoryComponentFilter{PURL: "pkg:npm/lodash@4.17.20"}, lodash[1:3]},
		{"purl and another version", RepositoryComponentFilter{PURL: "pkg:npm/lodash@4.17.20", Version: "3.0.0"}, nil},
		{"purl and version", RepositoryComponentFilter{PURL: "pkg:npm/lodash", Version: "3.0.0"}, lodash[3:]},
		{"purl and name", RepositoryComponentFilter{PURL: "pkg:npm/%40babel/core", Name: "lodash"}, nil},
		{"scoped purl", RepositoryComponentFilter{PURL: "pkg:npm/@babel/core@7.0.0"}, []string{h1 + "core@7.0.0", p1 + "core@7.0.0"}},
		{"purl of another namespace", RepositoryComponentFilter{PURL: "pkg:npm/core"}, nil},
		{"purl of another type", RepositoryComponentFilter{PURL: "pkg:pypi/lodash"}, nil},
		{"start of a purl", RepositoryComponentFilter{PURL: "pkg:npm/lodas"}, nil},
		{"pypi purl", RepositoryComponentFilter{PURL: "pkg:pypi/Typing-Extensions?x=y#z"}, []string{image + "typing_extensions@4.0.0"}},
		{"version beside the purl", RepositoryComponentFilter{PURL: "pkg:npm/versioned@5.0.0"}, []string{h2 + "versioned@5.0.0"}},
		{"another version beside the purl", RepositoryComponentFilter{PURL: "pkg:npm/versioned@5.0.1"}, nil},
		{"limit", RepositoryComponentFilter{Name: "lodash", Limit: 2}, lodash[:2]},
		{"offset", RepositoryComponentFilter{Name: "lodash", Offset: 2, Limit: 2}, lodash[2:4]},
		{"negative offset", RepositoryComponentFilter{Name: "lodash", Offset: -1, Limit: 1}, lodash[:1]},
		{"past the end", RepositoryComponentFilter{Name: "lodash", Offset: 5}, nil},
		{"one repository", RepositoryComponentFilter{Name: "lodash", Repos: []SBOMRepo{proxy}}, []string{lodash[2], lodash[4]}},
		{"a repository not asked for", RepositoryComponentFilter{Name: "secret-sauce"}, nil},
		{"the same, asked for", RepositoryComponentFilter{Name: "secret-sauce", Repos: []SBOMRepo{secret}}, []string{"secret vault@1.0.0: secret-sauce@1"}},
		{"group only", RepositoryComponentFilter{Name: "lodash", Repos: []SBOMRepo{group}}, nil},
		{"wrong ecosystem", RepositoryComponentFilter{Name: "lodash", Repos: []SBOMRepo{{Name: "npm-hosted", Ecosystem: "pypi", Content: SBOMContentHosted}}}, nil},
	} {
		if tt.f.Repos == nil {
			tt.f.Repos = readable
		}
		got, err := s.ListRepositoryComponents(ctx, tt.f)
		if err != nil || got == nil {
			t.Errorf("%s: %v, %v", tt.name, got, err)
			continue
		}
		var lines []string
		for _, c := range got {
			v := "@" + c.Coordinates.Version
			if c.Repo == "oci" {
				v = ""
			}
			lines = append(lines, fmt.Sprintf("%s %s%s: %s@%s", c.Repo, c.Coordinates.Name, v, c.Component.Name, c.Component.Version))
		}
		if !reflect.DeepEqual(lines, tt.want) {
			t.Errorf("%s: got %q, want %q", tt.name, lines, tt.want)
		}
	}
	got, err := s.ListRepositoryComponents(ctx, RepositoryComponentFilter{Repos: []SBOMRepo{hosted}, PURL: "pkg:npm/lodash@4.17.20"})
	if err != nil || len(got) != 1 {
		t.Fatalf("one component = %+v, %v", got, err)
	}
	if g := got[0]; g.Path != "app/-/app-1.0.0.tgz" || g.Ordinal != 0 || g.Tool != "syft 1.18.0" ||
		!reflect.DeepEqual(g.Component, SBOMComponent{Name: "lodash", Version: "4.17.20", PURL: "pkg:npm/lodash@4.17.20", Licences: []string{"MIT"}}) {
		t.Errorf("component = %+v", g)
	}
	if got, err := s.ListRepositoryComponents(ctx, RepositoryComponentFilter{Name: "lodash"}); err != nil || got == nil || len(got) != 0 {
		t.Errorf("no repositories = %v, %v", got, err)
	}
	for name, f := range map[string]RepositoryComponentFilter{
		"nothing to look for": {},
		"a version alone":     {Version: "1.0.0"},
		"not a purl":          {PURL: "lodash"},
		"short prefix":        {Name: "lo", NamePrefix: true},
		"long name":           {Name: strings.Repeat("a", MaxComponentQueryBytes+1)},
		"NUL":                 {Name: "a\x00b"},
		"invalid UTF-8":       {Name: "lodash", Version: "\xff"},
	} {
		f.Repos = readable
		if _, err := s.ListRepositoryComponents(ctx, f); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
}

// TestPostgresComponentSearchIndexes checks that the queries' expressions
// are those of the indexes, so a search by name, prefix or purl is served
// by one instead of reading every component.
func TestPostgresComponentSearchIndexes(t *testing.T) {
	ctx := context.Background()
	pg := newTestPostgres(t)
	tx, err := pg.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// On a small table the planner prefers other plans; with these off it
	// uses the index whose expression and condition the query matches.
	if _, err := tx.Exec(ctx, `SET LOCAL enable_seqscan = off; SET LOCAL enable_sort = off; SET LOCAL enable_hashjoin = off; SET LOCAL enable_mergejoin = off`); err != nil {
		t.Fatal(err)
	}
	repos := []SBOMRepo{{Name: "npm", Ecosystem: "npm", Content: SBOMContentHosted}}
	// The condition as the plan prints it, so that the index a duplicate is
	// looked up by does not count.
	for name, tt := range map[string]struct {
		f          RepositoryComponentFilter
		index, key string
	}{
		"name":   {RepositoryComponentFilter{Repos: repos, Name: "lodash"}, "sbom_components_name_key", `Index Cond: ("left"(lower((name)::text), 512) = 'lodash'::text)`},
		"prefix": {RepositoryComponentFilter{Repos: repos, Name: "lodash", NamePrefix: true}, "sbom_components_name_key", `Index Cond: (("left"(lower((name)::text), 512) >= 'lodash'::text)`},
		"purl":   {RepositoryComponentFilter{Repos: repos, PURL: "pkg:npm/lodash@1"}, "sbom_components_purl_key", `Index Cond: ("left"(translate(`},
	} {
		sql, args := componentSearchSQL(tt.f)
		if name == "prefix" {
			// The primary key gives the order asked for and would do on an
			// empty table; the range must still be an index condition.
			sql = strings.Replace(sql, "ORDER BY c.sbom_id DESC, c.ordinal, held.repo COLLATE \"C\"", "", 1)
		}
		rows, err := tx.Query(ctx, `EXPLAIN (COSTS OFF) `+sql, args...)
		if err != nil {
			t.Fatal(err)
		}
		var plan strings.Builder
		for rows.Next() {
			var l string
			if err := rows.Scan(&l); err != nil {
				t.Fatal(err)
			}
			plan.WriteString(l + "\n")
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(plan.String(), tt.index) || !strings.Contains(plan.String(), tt.key) {
			t.Errorf("%s: the plan does not look %s up by %s:\n%s", name, tt.index, tt.key, plan.String())
		}
	}
}

// TestPostgresComponentSearchTimeout gives a search up when it runs too
// long, and leaves the connection usable.
func TestPostgresComponentSearchTimeout(t *testing.T) {
	ctx := context.Background()
	pg := newTestPostgres(t)
	f := RepositoryComponentFilter{Repos: []SBOMRepo{{Name: "npm", Ecosystem: "npm", Content: SBOMContentHosted}}, Name: "lodash"}
	pg.componentTimeout = 50 * time.Millisecond
	// A lock the search waits for stands in for a long scan.
	tx, err := pg.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `LOCK TABLE sbom_components IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.ListRepositoryComponents(ctx, f); !errors.Is(err, ErrComponentSearchTimeout) {
		t.Errorf("a search that waits = %v, want ErrComponentSearchTimeout", err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	// Nothing holds the next search up, but a busy machine may take 50 ms.
	pg.componentTimeout = componentSearchTimeout
	if got, err := pg.ListRepositoryComponents(ctx, f); err != nil || len(got) != 0 {
		t.Errorf("the next search = %v, %v", got, err)
	}
	var timeout string
	if err := pg.pool.QueryRow(ctx, `SHOW statement_timeout`).Scan(&timeout); err != nil || timeout != "0" {
		t.Errorf("statement_timeout after a search = %q, %v; want the connection's own", timeout, err)
	}
}

// TestPostgresComponentSearchPrebuiltIndexes applies the migration to a
// schema where an operator built the indexes beforehand.
func TestPostgresComponentSearchPrebuiltIndexes(t *testing.T) {
	ctx := context.Background()
	pg := newTestPostgres(t)
	ms, err := loadMigrations(postgresMigrationFS, postgresMigrationDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range ms {
		if strings.HasSuffix(m.name, "_sbom_component_search.sql") {
			if _, err := pg.pool.Exec(ctx, m.sql); err != nil {
				t.Errorf("%s with the indexes in place: %v", m.name, err)
			}
			return
		}
	}
	t.Fatal("no migration adds the component search indexes")
}
