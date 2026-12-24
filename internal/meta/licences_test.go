package meta

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// declared shows a declaration of the tests.
func declared(d Declaration) string {
	switch {
	case d.Oversized:
		return "oversized"
	case d.Metadata != nil:
		return strings.ReplaceAll(string(d.Metadata), " ", "")
	case d.Licences == nil:
		return "unrecorded"
	}
	return fmt.Sprintf("%q", d.Licences)
}

// testLicenceReport counts and lists what versions and SBOM components
// declare, in the repositories asked for only.
func testLicenceReport(t *testing.T, s Store) {
	ctx := context.Background()
	hosted := SBOMRepo{Name: "npm-hosted", Ecosystem: "npm", Content: SBOMContentHosted}
	proxy := SBOMRepo{Name: "npm-proxy", Ecosystem: "npm", Content: SBOMContentCached}
	pypi := SBOMRepo{Name: "pypi", Ecosystem: "pypi", Content: SBOMContentCached}
	pypiHosted := SBOMRepo{Name: "pypi-hosted", Ecosystem: "pypi", Content: SBOMContentHosted}
	rpm := SBOMRepo{Name: "rpm", Ecosystem: "rpm", Content: SBOMContentCached}
	helm := SBOMRepo{Name: "helm", Ecosystem: "helm", Content: SBOMContentHosted}
	conda := SBOMRepo{Name: "science", Ecosystem: "conda", Content: SBOMContentHosted}
	gems := SBOMRepo{Name: "vault-gems", Ecosystem: "rubygems", Content: SBOMContentHosted}
	cppHosted := SBOMRepo{Name: "xcpp", Ecosystem: "conan", Content: SBOMContentHosted}
	cpp := SBOMRepo{Name: "xcpp-proxy", Ecosystem: "conan", Content: SBOMContentCached}
	alpineHosted := SBOMRepo{Name: "yapk", Ecosystem: "apk", Content: SBOMContentHosted}
	alpine := SBOMRepo{Name: "yapk-proxy", Ecosystem: "apk", Content: SBOMContentCached}
	nuget := SBOMRepo{Name: "nuget", Ecosystem: "nuget", Content: SBOMContentHosted}
	images := SBOMRepo{Name: "oci", Ecosystem: "oci", Content: SBOMContentOCI}
	maven := SBOMRepo{Name: "maven", Ecosystem: "maven", Content: SBOMContentCached}
	group := SBOMRepo{Name: "all", Ecosystem: "npm", Content: "group"}
	all := []SBOMRepo{rpm, hosted, proxy, pypi, pypiHosted, helm, nuget, conda, gems, images, maven, group, cppHosted, cpp, alpineHosted, alpine}

	publish := func(repo, name, version, metadata string) {
		t.Helper()
		if _, err := s.PutHosted(ctx, HostedPublish{Repo: repo, Name: name, Version: &HostedVersion{Version: version, Metadata: []byte(metadata)},
			Files: []HostedFile{hostedFile(name+"/-/"+name+"-"+version+".tgz", repo+name+version)}, Actor: "ci", Time: t0}); err != nil {
			t.Fatal(err)
		}
	}
	cache := func(repo, c, file, content string, licences []string) {
		t.Helper()
		if err := s.PutArtifact(ctx, Artifact{ArtifactKey: ArtifactKey{Repo: repo, Coordinates: mustCoord(t, c), Filename: file},
			Digest: blob.Sum([]byte(content)), Size: 1, UpstreamURL: "https://registry.example/x", CreatedAt: t0, Licences: licences}); err != nil {
			t.Fatal(err)
		}
	}
	publish("npm-hosted", "app", "1.0.0", `{"name":"app","license":"MIT","readme":"x"}`)
	publish("npm-hosted", "app", "1.1.0", `{"name":"app","license":"MIT","scripts":{"a":"b"}}`)
	publish("npm-hosted", "app", "2.0.0", `{"name":"app","licenses":[{"type":"MIT"},{"type":"ISC"}]}`)
	publish("npm-hosted", "bare", "1.0.0", `{"name":"bare","license":null}`)
	publish("npm-hosted", "huge", "1.0.0", `{"license":"`+strings.Repeat("x", 20<<10)+`"}`)
	publish("pypi-hosted", "lib", "1.0", `{"license_expression":"BSD-3-Clause","classifiers":["Programming Language :: Python"]}`)
	publish("pypi-hosted", "lib", "2.0", `{"classifiers":["Programming Language :: Python"," License :: OSI Approved :: MIT License"]}`)
	publish("helm", "chart", "1.0.0", `{"name":"chart","annotations":{"artifacthub.io/license":"Apache-2.0","a":"b"}}`)
	publish("science", "web", "1.0-0.linux-64", `{"name":"web","license":"BSD-3-Clause","depends":[]}`)
	publish("nuget", "acme.lib", "1.0.0", `{"id":"Acme.Lib","licenseExpression":"MIT","licenseUrl":"https://acme.example/1.0.0/licence"}`)
	publish("nuget", "acme.lib", "2.0.0", `{"id":"Acme.Lib","licenseUrl":"https://licenses.nuget.org/ISC"}`)
	// A repository nobody asks for.
	publish("vault-gems", "web", "1.0-java", `{"name":"web","version":"1.0","platform":"java","licenses":["MIT","ISC"]}`)
	publish("xcpp", "zlib", "1.3#0123456789abcdef0123456789abcdef", `{"licences":["Zlib"],"description":"x"}`)
	publish("yapk", "web", "1.0-r0.x86_64", `{"license":"ISC","description":"x"}`)
	publish("secret", "vault", "1.0.0", `{"license":"SECRET"}`)

	cache("npm-proxy", "npm:left-pad@1.0.0", "left-pad-1.0.0.tgz", "left-pad", []string{"WTFPL"})
	cache("npm-proxy", "npm:left-pad@1.1.0", "left-pad-1.1.0.tgz", "left-pad 1.1", []string{"WTFPL"})
	cache("npm-proxy", "npm:none@1.0.0", "none-1.0.0.tgz", "none", []string{})
	cache("npm-proxy", "npm:old@1.0.0", "old-1.0.0.tgz", "old", nil)
	// One version, whose core metadata says what its files do not.
	cache("pypi", "pypi:torch@2.0", "torch-2.0-py3-none-any.whl", "whl", nil)
	cache("pypi", "pypi:torch@2.0", "torch-2.0.tar.gz", "sdist", nil)
	cache("pypi", "pypi:torch@2.0", "torch-2.0-py3-none-any.whl.metadata", "metadata", []string{"BSD-3-Clause"})
	// Looked at by a resolver and not downloaded.
	cache("pypi", "pypi:torch@1.0", "torch-1.0-py3-none-any.whl.metadata", "old metadata", []string{"GPL-3.0-only"})
	cache("rpm", "rpm:bash@5.2-1.x86_64", "Packages/bash-5.2-1.x86_64.rpm#sha256=ab", "bash", []string{"GPLv3+"})
	cache("rpm", "rpm:repodata/primary.xml.gz@sha256:ab", "primary.xml.gz", "primary", nil)
	cache("xcpp-proxy", "conan:zlib@1.3#0123456789abcdef0123456789abcdef", "files/conanfile.py", "recipe", []string{"Zlib"})
	cache("xcpp-proxy", "conan:zlib@1.3#0123456789abcdef0123456789abcdef", "files/conanmanifest.txt", "manifest", nil)
	// Judged and not downloaded.
	cache("xcpp-proxy", "conan:zlib@1.4#0123456789abcdef0123456789abcdef", "files/conanmanifest.txt", "manifest", nil)
	cache("yapk-proxy", "apk:zlib@1.3-r0.x86_64", "main/x86_64/zlib-1.3-r0.apk", "zlib", []string{"Zlib"})
	cache("maven", "maven:org.acme:core@1.0", "core-1.0.jar", "jar", nil)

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
	put("npm:app@1.0.0", "npm-hostedapp1.0.0", "d1",
		SBOMComponent{Name: "lodash", Version: "4.17.20", Licences: []string{"MIT"}},
		SBOMComponent{Name: "core", Version: "7.0.0"},
		// In two places, and again with another licence.
		SBOMComponent{Name: "lodash", Version: "4.17.20", Licences: []string{"MIT"}},
		SBOMComponent{Name: "lodash", Version: "4.17.20", Licences: []string{"MIT", "CC0-1.0"}},
		SBOMComponent{Name: "lodash", Version: "3.0.0", Licences: []string{"MIT"}})
	put("oci:library/app@"+img.Digest.String(), "image", "d2",
		SBOMComponent{Name: "requests", Version: "2.31.0", Licences: []string{"Apache-2.0"}},
		SBOMComponent{Name: "lodash", Version: "1.0.0", Licences: []string{"MIT"}})
	put("npm:vault@1.0.0", "secretvault1.0.0", "d3", SBOMComponent{Name: "sauce", Version: "1", Licences: []string{"SECRET"}})
	put("npm:left-pad@1.0.0", "left-pad", "d4", SBOMComponent{Name: "nothing", Version: "1", Licences: []string{"MIT"}})
	// An SBOM of bytes no repository holds, and one without components.
	put("npm:app@1.0.0", "other bytes", "d5", SBOMComponent{Name: "lodash", Version: "0.0.1", Licences: []string{"MIT"}})
	put("npm:app@1.1.0", "npm-hostedapp1.1.0", "d6")

	groups, err := s.ListLicenceGroups(ctx, all)
	if err != nil {
		t.Fatal(err)
	}
	const huge = "npm-hosted npm oversized"
	want := map[string]int64{
		`npm-hosted npm {"license":"MIT"}`:                            2,
		`npm-hosted npm {"licenses":[{"type":"MIT"},{"type":"ISC"}]}`: 1,
		`npm-hosted npm {}`: 1,
		huge:                1,
		`pypi-hosted pypi {"classifiers":[],"license_expression":"BSD-3-Clause"}`: 1,
		`pypi-hosted pypi {"classifiers":["License::OSIApproved::MITLicense"]}`:   1,
		`science conda {"license":"BSD-3-Clause"}`:                                1,
		`helm helm {"annotations":{"artifacthub.io/license":"Apache-2.0"}}`:       1,
		`vault-gems rubygems {"licenses":["MIT","ISC"]}`:                          1,
		`xcpp conan {"licences":["Zlib"]}`:                                        1,
		`yapk apk {"license":"ISC"}`:                                              1,
		`yapk-proxy apk ["Zlib"]`:                                                 1,
		`xcpp-proxy conan ["Zlib"]`:                                               1,
		`nuget nuget {"licenseExpression":"MIT"}`:                                 1,
		`nuget nuget {"licenseUrl":"https://licenses.nuget.org/ISC"}`:             1,
		`npm-proxy npm ["WTFPL"]`:                                                 2,
		`npm-proxy npm []`:                                                        1,
		`npm-proxy npm unrecorded`:                                                1,
		`pypi pypi ["BSD-3-Clause"]`:                                              1,
		`rpm rpm ["GPLv3+"]`:                                                      1,
		`sbom npm-hosted npm ["MIT"]`:                                             2,
		`sbom npm-hosted npm []`:                                                  1,
		`sbom npm-hosted npm ["MIT" "CC0-1.0"]`:                                   1,
		`sbom oci oci ["Apache-2.0"]`:                                             1,
		`sbom oci oci ["MIT"]`:                                                    1,
		`sbom npm-proxy npm ["MIT"]`:                                              1,
	}
	got, keys := map[string]int64{}, map[string]LicenceKey{}
	for _, g := range groups {
		k := g.Repo + " " + g.Ecosystem + " " + declared(g.Declaration)
		if g.SBOM {
			k = "sbom " + k
		}
		if _, dup := got[k]; dup {
			t.Errorf("%s is listed twice", k)
		}
		got[k], keys[k] = g.Count, g.LicenceKey
	}
	if !maps.Equal(got, want) {
		t.Errorf("groups:\n%s\nwant:\n%s", lines(got), lines(want))
	}

	// versions and components read the listings page by page.
	versions := func(f LicensedVersionFilter) (out []string) {
		t.Helper()
		for {
			page, err := s.ListLicensedVersions(ctx, f)
			if err != nil || page == nil || len(out) > 100 {
				t.Fatalf("versions after %+v: %#v, %v", f.After, page, err)
			}
			for _, v := range page {
				out = append(out, v.Repo+" "+v.Ecosystem+" "+v.Name+"@"+v.Version+" "+declared(v.Declaration))
				f.After = &LicensedVersionCursor{Repo: v.Repo, Name: v.Name, Version: v.Version}
			}
			if f.Limit == 0 || len(page) < f.Limit {
				return out
			}
		}
	}
	components := func(f LicensedComponentFilter) (out []string) {
		t.Helper()
		for {
			page, err := s.ListLicensedComponents(ctx, f)
			if err != nil || page == nil || len(out) > 100 {
				t.Fatalf("components after %+v: %#v, %v", f.After, page, err)
			}
			for _, c := range page {
				out = append(out, fmt.Sprintf("%s %s: %s@%s %q", c.Repo, c.Coordinates.Name, c.Component.Name, c.Component.Version, c.Component.Licences))
				f.After = &LicensedComponentCursor{SBOMID: c.ID, Ordinal: c.Ordinal, Repo: c.Repo}
			}
			if f.Limit == 0 || len(page) < f.Limit {
				return out
			}
		}
	}
	allVersions := []string{
		`helm helm chart@1.0.0 {"annotations":{"artifacthub.io/license":"Apache-2.0"}}`,
		`npm-hosted npm app@1.0.0 {"license":"MIT"}`, `npm-hosted npm app@1.1.0 {"license":"MIT"}`,
		`npm-hosted npm app@2.0.0 {"licenses":[{"type":"MIT"},{"type":"ISC"}]}`, `npm-hosted npm bare@1.0.0 {}`,
		`npm-hosted npm huge@1.0.0 oversized`,
		`npm-proxy npm left-pad@1.0.0 ["WTFPL"]`, `npm-proxy npm left-pad@1.1.0 ["WTFPL"]`, `npm-proxy npm none@1.0.0 []`, `npm-proxy npm old@1.0.0 unrecorded`,
		`nuget nuget acme.lib@1.0.0 {"licenseExpression":"MIT"}`, `nuget nuget acme.lib@2.0.0 {"licenseUrl":"https://licenses.nuget.org/ISC"}`,
		`pypi pypi torch@2.0 ["BSD-3-Clause"]`,
		`pypi-hosted pypi lib@1.0 {"classifiers":[],"license_expression":"BSD-3-Clause"}`,
		`pypi-hosted pypi lib@2.0 {"classifiers":["License::OSIApproved::MITLicense"]}`,
		`rpm rpm bash@5.2-1.x86_64 ["GPLv3+"]`,
		`science conda web@1.0-0.linux-64 {"license":"BSD-3-Clause"}`,
		`vault-gems rubygems web@1.0-java {"licenses":["MIT","ISC"]}`,
		`xcpp conan zlib@1.3#0123456789abcdef0123456789abcdef {"licences":["Zlib"]}`,
		`xcpp-proxy conan zlib@1.3#0123456789abcdef0123456789abcdef ["Zlib"]`,
		`yapk apk web@1.0-r0.x86_64 {"license":"ISC"}`,
		`yapk-proxy apk zlib@1.3-r0.x86_64 ["Zlib"]`,
	}
	allComponents := []string{
		`npm-proxy left-pad: nothing@1 ["MIT"]`,
		`oci library/app: requests@2.31.0 ["Apache-2.0"]`, `oci library/app: lodash@1.0.0 ["MIT"]`,
		`npm-hosted app: lodash@4.17.20 ["MIT"]`, `npm-hosted app: core@7.0.0 []`, `npm-hosted app: lodash@4.17.20 ["MIT" "CC0-1.0"]`, `npm-hosted app: lodash@3.0.0 ["MIT"]`,
	}
	for _, limit := range []int{0, 1, 2, 5} {
		if got := versions(LicensedVersionFilter{Repos: all, Limit: limit}); !slices.Equal(got, allVersions) {
			t.Errorf("versions, %d at a time:\n%s\nwant\n%s", limit, strings.Join(got, "\n"), strings.Join(allVersions, "\n"))
		}
		if got := components(LicensedComponentFilter{Repos: all, Limit: limit}); !slices.Equal(got, allComponents) {
			t.Errorf("components, %d at a time:\n%s\nwant\n%s", limit, strings.Join(got, "\n"), strings.Join(allComponents, "\n"))
		}
		if got, want := versions(LicensedVersionFilter{Repos: all, Name: "app", Version: "1.1.0", Limit: limit}), allVersions[2:3]; !slices.Equal(got, want) {
			t.Errorf("one hosted version, %d at a time: %q, want %q", limit, got, want)
		}
		if got, want := versions(LicensedVersionFilter{Repos: all, Name: "left-pad", Limit: limit}), allVersions[6:8]; !slices.Equal(got, want) {
			t.Errorf("one cached package, %d at a time: %q, want %q", limit, got, want)
		}
		if got := components(LicensedComponentFilter{Repos: all, Name: "library/app", Limit: limit}); !slices.Equal(got, allComponents[1:3]) {
			t.Errorf("the components of one package, %d at a time: %q", limit, got)
		}
		pick := []LicenceKey{keys[`npm-hosted npm {"license":"MIT"}`], keys[huge], keys[`npm-proxy npm unrecorded`], keys[`rpm rpm ["GPLv3+"]`]}
		if got, want := versions(LicensedVersionFilter{Repos: all, Keys: pick, Limit: limit}), []string{allVersions[1], allVersions[2], allVersions[5], allVersions[9], allVersions[15]}; !slices.Equal(got, want) {
			t.Errorf("chosen versions, %d at a time: %q, want %q", limit, got, want)
		}
		pick = []LicenceKey{keys[`sbom oci oci ["MIT"]`], keys[`sbom npm-hosted npm []`]}
		if got, want := components(LicensedComponentFilter{Repos: all, Keys: pick, Limit: limit}), []string{allComponents[0], allComponents[2], allComponents[3], allComponents[4], allComponents[6]}; !slices.Equal(got, want) {
			t.Errorf("chosen components, %d at a time: %q, want %q", limit, got, want)
		}
	}
	for _, name := range []string{"\x00", "nope"} {
		if n := len(versions(LicensedVersionFilter{Repos: all, Name: name})) + len(components(LicensedComponentFilter{Repos: all, Name: name})) +
			len(versions(LicensedVersionFilter{Repos: all, Version: name})) + len(components(LicensedComponentFilter{Repos: all, Version: name})); n != 0 {
			t.Errorf("%q names %d rows", name, n)
		}
	}
	// Each group's count is the length of its listing.
	for name, k := range keys {
		var n int
		if strings.HasPrefix(name, "sbom ") {
			i := slices.IndexFunc(all, func(r SBOMRepo) bool { return r.Name == k.Repo })
			n = len(components(LicensedComponentFilter{Repos: all[i : i+1], Keys: []LicenceKey{k}}))
		} else {
			n = len(versions(LicensedVersionFilter{Repos: all, Keys: []LicenceKey{k}}))
		}
		if int64(n) != got[name] {
			t.Errorf("%s: %d counted, %d listed", name, got[name], n)
		}
	}
	// A file two of the repositories hold.
	both := []SBOMRepo{proxy, {Name: "npm-second", Ecosystem: "npm", Content: SBOMContentCached}}
	cache("npm-second", "npm:left-pad@1.0.0", "left-pad-1.0.0.tgz", "left-pad", nil)
	for _, limit := range []int{0, 1} {
		if got, want := components(LicensedComponentFilter{Repos: both, Limit: limit}), []string{allComponents[0], `npm-second left-pad: nothing@1 ["MIT"]`}; !slices.Equal(got, want) {
			t.Errorf("components two repositories hold: %q, want %q", got, want)
		}
	}
	for _, repos := range [][]SBOMRepo{nil, {group}, {maven}} {
		if g, err := s.ListLicenceGroups(ctx, repos); err != nil || g == nil || len(g) != 0 {
			t.Errorf("groups of %v = %#v, %v", repos, g, err)
		}
		if len(versions(LicensedVersionFilter{Repos: repos}))+len(components(LicensedComponentFilter{Repos: repos})) != 0 {
			t.Errorf("%v lists something", repos)
		}
	}
	if len(versions(LicensedVersionFilter{Repos: all, Keys: []LicenceKey{}}))+len(components(LicensedComponentFilter{Repos: all, Keys: []LicenceKey{}})) != 0 {
		t.Error("no key selects something")
	}
	if _, err := s.ListLicensedVersions(ctx, LicensedVersionFilter{Repos: all, After: &LicensedVersionCursor{Name: "\x00"}}); !errors.Is(err, ErrInvalid) {
		t.Errorf("a version cursor no column can hold = %v", err)
	}
	if _, err := s.ListLicensedComponents(ctx, LicensedComponentFilter{Repos: all, After: &LicensedComponentCursor{Repo: "\xff"}}); !errors.Is(err, ErrInvalid) {
		t.Errorf("a component cursor no column can hold = %v", err)
	}
}

func lines(m map[string]int64) string {
	var out []string
	for _, k := range slices.Sorted(maps.Keys(m)) {
		out = append(out, fmt.Sprintf("%d %s", m[k], k))
	}
	return strings.Join(out, "\n")
}

// testArtifactLicences records an artifact's licences once, with it or
// after it, and forgets them with its content.
func testArtifactLicences(t *testing.T, s Store) {
	ctx := context.Background()
	a := Artifact{ArtifactKey: ArtifactKey{Repo: "npm", Coordinates: mustCoord(t, "npm:left-pad@1.0.0"), Filename: "left-pad.tgz"},
		Digest: blob.Sum([]byte("one")), Size: 3, CreatedAt: t0}
	put := func(a Artifact) {
		t.Helper()
		if err := s.PutArtifact(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	set := func(a Artifact) {
		t.Helper()
		if err := s.SetArtifactLicences(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	check := func(when string, want []string) {
		t.Helper()
		got, err := s.GetArtifact(ctx, a.ArtifactKey)
		if err != nil || !reflect.DeepEqual(got.Licences, want) {
			t.Errorf("%s: licences %#v, %v; want %#v", when, got.Licences, err, want)
		}
	}
	set(a) // No such artifact: nothing happens.
	if _, err := s.GetArtifact(ctx, a.ArtifactKey); !errors.Is(err, ErrNotFound) {
		t.Fatalf("recording licences made an artifact: %v", err)
	}
	put(a)
	check("not recorded", nil)
	other := a
	other.Digest, other.Licences = blob.Sum([]byte("other")), []string{"GPL-2.0-only"}
	set(other)
	check("of other content", nil)
	a.Licences = []string{"MIT", "bad\x00\xff"}
	set(a)
	check("recorded", []string{"MIT", "bad\uFFFD\uFFFD"})
	a.Licences = []string{"ISC"}
	set(a)
	check("recorded already", []string{"MIT", "bad\uFFFD\uFFFD"})
	a.Licences = nil
	put(a)
	check("the same bytes without them", []string{"MIT", "bad\uFFFD\uFFFD"})
	put(other)
	check("other bytes with them", []string{"GPL-2.0-only"})
	put(a)
	check("other bytes without them", nil)
	a.Licences = []string{}
	put(a)
	check("none declared", []string{})
}

func TestDeclaredLicences(t *testing.T) {
	if got := DeclaredLicences(nil); got == nil || len(got) != 0 {
		t.Errorf("of nil: %#v", got)
	}
	long := DeclaredLicences([]string{strings.Repeat("é", 3000)})[0]
	if len(long) != MaxDeclaredLicenceBytes || !storable(long) {
		t.Errorf("a long licence is kept as %d bytes", len(long))
	}
	many := DeclaredLicences(slices.Repeat([]string{"MIT"}, 100))
	if len(many) != MaxDeclaredLicences || many[MaxDeclaredLicences-2] != "MIT" || many[MaxDeclaredLicences-1] != "(and 37 more)" {
		t.Errorf("a hundred licences: %d, %q", len(many), many[len(many)-1])
	}
	if n := len(DeclaredLicences(slices.Repeat([]string{"MIT"}, MaxDeclaredLicences))); n != MaxDeclaredLicences {
		t.Errorf("as many as may be: %d", n)
	}
}

// TestPostgresLicenceReportTimeout gives the report up when it runs too
// long, and leaves the connection usable.
func TestPostgresLicenceReportTimeout(t *testing.T) {
	ctx := context.Background()
	pg := newTestPostgres(t)
	repos := []SBOMRepo{{Name: "npm", Ecosystem: "npm", Content: SBOMContentHosted}}
	pg.licenceTimeout = 50 * time.Millisecond
	tx, err := pg.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `LOCK TABLE hosted_versions, sboms IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.ListLicenceGroups(ctx, repos); !errors.Is(err, ErrLicenceReportTimeout) {
		t.Errorf("groups that wait = %v", err)
	}
	if _, err := pg.ListLicensedVersions(ctx, LicensedVersionFilter{Repos: repos}); !errors.Is(err, ErrLicenceReportTimeout) {
		t.Errorf("versions that wait = %v", err)
	}
	if _, err := pg.ListLicensedComponents(ctx, LicensedComponentFilter{Repos: repos}); !errors.Is(err, ErrLicenceReportTimeout) {
		t.Errorf("components that wait = %v", err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	pg.licenceTimeout = licenceReportTimeout
	if got, err := pg.ListLicenceGroups(ctx, repos); err != nil || len(got) != 0 {
		t.Errorf("the next report = %v, %v", got, err)
	}
}

// TestPostgresTooManyLicences refuses a report with more declarations than
// it may hold.
func TestPostgresTooManyLicences(t *testing.T) {
	ctx := context.Background()
	pg := newTestPostgres(t)
	repos := []SBOMRepo{{Name: "npm", Ecosystem: "npm", Content: SBOMContentHosted}}
	fill := func(from, to int) {
		t.Helper()
		if _, err := pg.pool.Exec(ctx, `INSERT INTO hosted_versions (repo, name, version, metadata, created_at, created_by)
			SELECT 'npm', 'a', i::text, jsonb_build_object('license', 'text ' || i), now(), 'ci' FROM generate_series($1::int, $2::int) i`, from, to); err != nil {
			t.Fatal(err)
		}
	}
	fill(1, MaxLicenceGroups)
	if got, err := pg.ListLicenceGroups(ctx, repos); err != nil || len(got) != MaxLicenceGroups {
		t.Errorf("as many as may be: %d, %v", len(got), err)
	}
	fill(MaxLicenceGroups+1, MaxLicenceGroups+1)
	if _, err := pg.ListLicenceGroups(ctx, repos); !errors.Is(err, ErrTooManyLicences) {
		t.Errorf("one more = %v", err)
	}
	// Fewer, but long ones.
	repos = []SBOMRepo{{Name: "long", Ecosystem: "npm", Content: SBOMContentHosted}}
	if _, err := pg.pool.Exec(ctx, `INSERT INTO hosted_versions (repo, name, version, metadata, created_at, created_by)
		SELECT 'long', 'a', i::text, jsonb_build_object('license', i || repeat('x', 16000)), now(), 'ci' FROM generate_series(1, $1::int) i`, MaxLicenceGroupBytes/16000+1); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.ListLicenceGroups(ctx, repos); !errors.Is(err, ErrTooManyLicences) {
		t.Errorf("too much text = %v", err)
	}
}

// TestPostgresLicenceMigration has the components stored before migration
// 0056 counted, and those a previous release writes beside it.
func TestPostgresLicenceMigration(t *testing.T) {
	ctx := context.Background()
	dsn := testDSN(t)
	s := openTestPostgres(t, dsn, newTestSchema(t, dsn))
	ms, err := loadMigrations(postgresMigrationFS, postgresMigrationDir)
	if err != nil {
		t.Fatal(err)
	}
	at := slices.IndexFunc(ms, func(m migration) bool { return strings.HasSuffix(m.name, "_licence_report.sql") })
	if at < 0 {
		t.Fatal("no migration licence_report")
	}
	if _, err := s.pool.Exec(ctx, `DROP SCHEMA `+pgx.Identifier{s.schema}.Sanitize()+` CASCADE`); err != nil {
		t.Fatal(err)
	}
	if err := migrate(ctx, s.pool.Pool, s.schema, ms[:at]); err != nil {
		t.Fatal(err)
	}
	put := func(document string, licences ...string) int64 {
		t.Helper()
		sb := testSBOM(t, "npm:app@1.0.0", "app", document)
		comps := make([]SBOMComponent, len(licences))
		for i, l := range licences {
			comps[i] = SBOMComponent{Name: fmt.Sprint("c", i/2), Licences: []string{l}}
		}
		sb.Components = len(comps)
		out, _, err := autoPin(s).PutSBOM(ctx, sb, comps)
		if err != nil {
			t.Fatal(err)
		}
		return out.ID
	}
	before := put("before", "MIT", "MIT", "ISC", "MIT", "MIT")
	if err := migrate(ctx, s.pool.Pool, s.schema, ms); err != nil {
		t.Fatal(err)
	}
	after := put("after", "MIT", "MIT", "ISC", "MIT", "MIT")
	for _, id := range []int64{before, after} {
		var got string
		if err := s.pool.QueryRow(ctx, `SELECT string_agg(first_ordinal || ' ' || licences::text || ' ' || components, ', ' ORDER BY first_ordinal)
			FROM sbom_licences WHERE sbom_id = $1`, id).Scan(&got); err != nil || got != "0 {MIT} 3, 2 {ISC} 1" {
			t.Errorf("sbom %d: %q, %v", id, got, err)
		}
	}
	if _, err := s.pool.Exec(ctx, `DELETE FROM sboms WHERE id = $1`, before); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM sbom_licences`).Scan(&n); err != nil || n != 2 {
		t.Errorf("%d rows after a deletion, %v", n, err)
	}
}
