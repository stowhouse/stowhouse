package meta

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestPropertiesValidate(t *testing.T) {
	long := strings.Repeat("v", MaxPropertyValueBytes)
	many, big := Properties{}, Properties{}
	for i := range MaxProperties {
		many[fmt.Sprint("k", i)] = ""
	}
	for i := range MaxPropertiesTotalSize / MaxPropertyValueBytes {
		big[fmt.Sprint("k", i)] = long
	}
	for name, p := range map[string]Properties{
		"none": nil, "plain": {"build.number": "42", "Commit_SHA-1": "0f", "9": "x"}, "empty value": {"a": ""},
		"text": {"a": `né "quoted" <b> 世界 a=b`}, "longest": {strings.Repeat("k", MaxPropertyKeyBytes): long}, "most": many,
	} {
		if err := p.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	tooMany := maps.Clone(many)
	tooMany["one-more"] = ""
	for name, p := range map[string]Properties{
		"empty key": {"": "v"}, "long key": {strings.Repeat("k", MaxPropertyKeyBytes+1): "v"}, "leading dot": {".a": "v"}, "leading dash": {"-a": "v"},
		"space": {"a b": "v"}, "equals": {"a=b": "v"}, "slash": {"a/b": "v"}, "not ASCII": {"é": "v"}, "newline key": {"a\n": "v"},
		"long value": {"a": long + "v"}, "newline": {"a": "x\ny"}, "tab": {"a": "x\ty"}, "NUL": {"a": "x\x00"}, "escape": {"a": "\x1b[31m"},
		"bidi": {"a": "x\u202ey"}, "zero width": {"a": "x\u200by"}, "line separator": {"a": "\u2028"}, "not UTF-8": {"a": "\xff"},
		"too many": tooMany, "too big": big,
	} {
		if err := p.Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
	if err := (Properties{"token": "s3cret\n"}).Validate(); strings.Contains(err.Error(), "s3cret") {
		t.Errorf("the error repeats the value: %v", err)
	}
}

// propertiesOf returns the properties of a version, or with version "" of a
// file.
func propertiesOf(t *testing.T, s Store, repo, name, version string) Properties {
	t.Helper()
	if version == "" {
		f, err := s.GetHostedFile(t.Context(), repo, name)
		if err != nil {
			t.Fatal(err)
		}
		return f.Properties
	}
	v, err := s.GetHostedVersion(t.Context(), repo, name, version)
	if err != nil {
		t.Fatal(err)
	}
	return v.Properties
}

func mustSetProperties(t *testing.T, s Store, repo, name, version string, p Properties) {
	t.Helper()
	if _, err := s.ChangeHostedProperties(t.Context(), repo, name, version, PropertyChange{Set: p, Replace: true}); err != nil {
		t.Fatal(err)
	}
}

// testHostedProperties changes the properties of a version and of a file of
// no version, and reads them back wherever either is read.
func testHostedProperties(t *testing.T, s Store) {
	ctx := context.Background()
	w := assetWorld{t, s}
	w.publish("npm", "left-pad", "1.0.0", "left-pad/-/left-pad-1.0.0.tgz", "one", t0)
	w.publish("npm", "left-pad", "2.0.0", "left-pad/-/left-pad-2.0.0.tgz", "two", t0)
	w.publish("files", "tools/x.bin", "", "tools/x.bin", "x", t0)

	for _, u := range []struct{ repo, name, version string }{{"npm", "left-pad", "1.0.0"}, {"files", "tools/x.bin", ""}} {
		change := func(c PropertyChange) PropertyResult {
			t.Helper()
			res, err := s.ChangeHostedProperties(ctx, u.repo, u.name, u.version, c)
			if err != nil {
				t.Fatal(err)
			}
			return res
		}
		if p := propertiesOf(t, s, u.repo, u.name, u.version); p != nil {
			t.Errorf("%s: published with %v", u.repo, p)
		}
		res := change(PropertyChange{Set: Properties{"build": "1", "commit": `a"b\c <é>`}})
		if !res.Changed || len(res.Before) != 0 || !maps.Equal(res.Properties, Properties{"build": "1", "commit": `a"b\c <é>`}) {
			t.Errorf("%s: first change = %+v", u.repo, res)
		}
		// Keys nobody named stay; a missing one is removed already.
		res = change(PropertyChange{Set: Properties{"build": "2"}, Remove: []string{"commit", "absent"}})
		if want := (Properties{"build": "2"}); !res.Changed || len(res.Before) != 2 || !maps.Equal(res.Properties, want) || !maps.Equal(propertiesOf(t, s, u.repo, u.name, u.version), want) {
			t.Errorf("%s: second change = %+v", u.repo, res)
		}
		if res = change(PropertyChange{Set: Properties{"build": "2"}, Remove: []string{"absent"}}); res.Changed {
			t.Errorf("%s: a change to what is there = %+v", u.repo, res)
		}
		// Bounds hold for the result, not only the change.
		full := Properties{}
		for i := range MaxProperties {
			full[fmt.Sprint("k", i)] = "v"
		}
		for name, c := range map[string]PropertyChange{"over the count": {Set: full}, "a key": {Set: Properties{"a b": ""}}, "a removed key": {Remove: []string{"a b"}}} {
			if _, err := s.ChangeHostedProperties(ctx, u.repo, u.name, u.version, c); !errors.Is(err, ErrInvalid) {
				t.Errorf("%s: %s: %v, want ErrInvalid", u.repo, name, err)
			}
		}
		// Whoever writes may not be allowed to read what is there.
		_, err := s.ChangeHostedProperties(ctx, u.repo, u.name, u.version, PropertyChange{Set: full})
		if msg := fmt.Sprint(err); strings.Contains(msg, "33") || !strings.Contains(msg, "32") {
			t.Errorf("%s: %q, want the limit and not how many there are", u.repo, msg)
		}
		if res = change(PropertyChange{Set: full, Replace: true}); len(res.Properties) != MaxProperties {
			t.Errorf("%s: replaced = %+v", u.repo, res)
		}
		if res = change(PropertyChange{Replace: true}); !res.Changed || res.Properties == nil || propertiesOf(t, s, u.repo, u.name, u.version) != nil {
			t.Errorf("%s: cleared = %+v", u.repo, res)
		}
		change(PropertyChange{Set: Properties{"build": "3"}})
	}
	if p := propertiesOf(t, s, "npm", "left-pad", "2.0.0"); p != nil {
		t.Errorf("another version has %v", p)
	}
	// Every other way to read them.
	vs, err := s.ListHostedVersions(ctx, "npm", "left-pad")
	if err != nil || len(vs) != 2 || !maps.Equal(vs[0].Properties, Properties{"build": "3"}) || vs[1].Properties != nil {
		t.Errorf("listed versions = %+v, %v", vs, err)
	}
	fs, err := s.ListHostedFiles(ctx, HostedFileFilter{Repo: "files"})
	if err != nil || len(fs) != 1 || fs[0].Properties["build"] != "3" {
		t.Errorf("listed files = %+v, %v", fs, err)
	}
	for _, u := range []struct{ repo, name, version string }{
		{"npm", "left-pad", "9"}, {"npm", "nope", "1.0.0"}, {"nope", "left-pad", "1.0.0"}, {"npm", "left-pad", ""},
		{"npm", "left-pad/-/left-pad-1.0.0.tgz", ""}, {"files", "tools/y.bin", ""}, {"files", "tools/x.bin", "1"}, {"npm", "a\x00", "1"},
	} {
		if _, err := s.ChangeHostedProperties(ctx, u.repo, u.name, u.version, PropertyChange{Set: Properties{"a": "b"}}); !errors.Is(err, ErrNotFound) {
			t.Errorf("%v: %v, want ErrNotFound", u, err)
		}
	}
}

// testHostedPropertiesPublish: what a publish does to the properties of
// what is there.
func testHostedPropertiesPublish(t *testing.T, s Store) {
	ctx := context.Background()
	put := func(version, path, content string, edit func(*HostedPublish)) {
		t.Helper()
		p := HostedPublish{Repo: "r", Name: "lib", Files: []HostedFile{hostedFile(path, content)}, Redeploy: true, Actor: "ci", Time: t0}
		if version != "" {
			p.Version = &HostedVersion{Version: version, Metadata: []byte(`{}`)}
		} else {
			p.Name = path
		}
		if edit != nil {
			edit(&p)
		}
		if _, err := s.PutHosted(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	add := func(p *HostedPublish) { p.AddToVersion = true }
	set := func() { t.Helper(); mustSetProperties(t, s, "r", "lib", "1", Properties{"a": "b"}) }
	check := func(what string, want Properties) {
		t.Helper()
		if got := propertiesOf(t, s, "r", "lib", "1"); !maps.Equal(got, want) {
			t.Errorf("%s: %v, want %v", what, got, want)
		}
	}
	put("1", "lib-1.whl", "wheel", nil)
	set()
	put("1", "lib-1.tar.gz", "sdist", add)
	check("a file more", Properties{"a": "b"})
	put("1", "lib-1.whl", "wheel", add)
	check("the same bytes again", Properties{"a": "b"})
	put("1", "lib-1.whl", "wheel, rebuilt", add)
	check("a file with other bytes", nil)
	set()
	put("1", "lib-1-py3.whl", "other wheel", func(p *HostedPublish) {
		add(p)
		p.SameFile = func(a, b HostedFile) bool {
			return strings.HasSuffix(a.Path, ".whl") && strings.HasSuffix(b.Path, ".whl")
		}
	})
	check("a file superseded", nil)
	set()
	put("1", "lib-1.whl", "wheel, again", nil)
	check("the version with other bytes", nil)
	set()
	put("1", "lib-1.whl", "wheel, again", nil)
	check("the version with the same bytes", Properties{"a": "b"})
	put("1", "lib-1.whl", "wheel, again", func(p *HostedPublish) { p.Version.Properties = Properties{} })
	check("the same bytes, with none", nil)
	set()
	put("1", "lib-1.zip", "a zip", nil)
	check("the version with another file", nil)
	set()
	put("1", "lib-1.zip", "a zip", func(p *HostedPublish) { p.ExactFiles = true })
	check("the version without some of its files", nil)
	set()
	put("1", "lib-1.zip", "a zip", func(p *HostedPublish) { p.ExactFiles = true })
	check("exactly the same files", Properties{"a": "b"})
	put("1", "lib-1.whl", "wheel", func(p *HostedPublish) { p.Version.Properties = Properties{"c": "d"} })
	check("the publish's own", Properties{"c": "d"})

	put("", "x.bin", "x", nil)
	mustSetProperties(t, s, "r", "x.bin", "", Properties{"a": "b"})
	put("", "x.bin", "x", nil)
	if got := propertiesOf(t, s, "r", "x.bin", ""); got["a"] != "b" {
		t.Errorf("a file uploaded again: %v", got)
	}
	put("", "x.bin", "y", nil)
	if got := propertiesOf(t, s, "r", "x.bin", ""); got != nil {
		t.Errorf("a file with other bytes: %v", got)
	}
	p := HostedPublish{Repo: "r", Name: "lib", Version: &HostedVersion{Version: "2", Metadata: []byte(`{}`)}, Files: []HostedFile{hostedFile("lib-2", "2")}, Time: t0}
	p.Files[0].Properties = Properties{"a": "b"}
	if _, err := s.PutHosted(ctx, p); !errors.Is(err, ErrInvalid) {
		t.Errorf("properties on a version's file: %v, want ErrInvalid", err)
	}
	// Deleted with the version, and not back with the next of its name.
	set()
	if _, err := s.DeleteHostedVersion(ctx, "r", "lib", "1"); err != nil {
		t.Fatal(err)
	}
	put("1", "lib-1.whl", "wheel", nil)
	check("published after a deletion", nil)
}

// testHostedPropertiesConcurrent: writers of their own keys lose nothing.
func testHostedPropertiesConcurrent(t *testing.T, s Store) {
	assetWorld{t, s}.publish("npm", "lib", "1", "lib-1.tgz", "one", t0)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			if _, err := s.ChangeHostedProperties(context.Background(), "npm", "lib", "1", PropertyChange{Set: Properties{fmt.Sprint("k", i): "v"}}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if got := propertiesOf(t, s, "npm", "lib", "1"); len(got) != 8 {
		t.Errorf("after 8 writers: %v", got)
	}
}

// testPromotionProperties: a promotion takes them along, over those of a
// version it replaces.
func testPromotionProperties(t *testing.T, s Store) {
	ctx := context.Background()
	src := publishForPromotion(t, s, "staging", "lib", "1", "ci", t0, "lib-1.tgz", "one")
	mustSetProperties(t, s, "staging", "lib", "1", Properties{"build": "7"})
	res, err := s.PromoteHosted(ctx, promotion(s, "staging", "prod", "lib", "1", src))
	if err != nil {
		t.Fatal(err)
	}
	want := Properties{"build": "7"}
	if !maps.Equal(res.Version.Properties, want) || !maps.Equal(propertiesOf(t, s, "prod", "lib", "1"), want) || !maps.Equal(propertiesOf(t, s, "staging", "lib", "1"), want) {
		t.Errorf("promoted = %+v", res.Version)
	}
	mustSetProperties(t, s, "prod", "lib", "1", Properties{"approved": "yes"})
	p := promotion(s, "staging", "prod", "lib", "1", src)
	p.Redeploy, p.Move = true, true
	if _, err := s.PromoteHosted(ctx, p); err != nil {
		t.Fatal(err)
	}
	if got := propertiesOf(t, s, "prod", "lib", "1"); !maps.Equal(got, want) {
		t.Errorf("promoted over a version: %v, want %v", got, want)
	}
}

// testAssetSearchProperties finds files by the properties of their version,
// or their own, in hosted repositories only.
func testAssetSearchProperties(t *testing.T, s Store) {
	ctx := context.Background()
	w := assetWorld{t, s}
	npm, files := SBOMRepo{"npm", "npm", SBOMContentHosted}, SBOMRepo{"files", "generic", SBOMContentHosted}
	secret, up := SBOMRepo{"secret", "npm", SBOMContentHosted}, SBOMRepo{"up", "npm", SBOMContentCached}
	at := func(h int) time.Time { return t0.Add(time.Duration(h) * time.Hour) }
	for i, v := range []string{"1", "2", "3"} {
		w.publish("npm", "lib", v, "lib-"+v+".tgz", v, at(i))
	}
	w.publish("secret", "lib", "1", "lib-1.tgz", "1", at(0))
	w.publish("files", "a/x.bin", "", "a/x.bin", "x", at(4))
	w.publish("files", "a/y.bin", "", "a/y.bin", "y", at(5))
	w.cache("up", "npm:lib@1", "lib-1.tgz", "1", at(6))
	mustSetProperties(t, s, "npm", "lib", "1", Properties{"build": "7", "team": "core"})
	mustSetProperties(t, s, "npm", "lib", "2", Properties{"build": "7", "note": `a"b=c\`})
	mustSetProperties(t, s, "npm", "lib", "3", Properties{"build": "77"})
	mustSetProperties(t, s, "secret", "lib", "1", Properties{"build": "7"})
	mustSetProperties(t, s, "files", "a/x.bin", "", Properties{"build": "7"})

	all := []SBOMRepo{npm, files, up}
	for name, tt := range map[string]struct {
		q    AssetQuery
		want []string
	}{
		"one":              {AssetQuery{Repos: all, Properties: Properties{"build": "7"}}, []string{"files a/x.bin", "npm lib-1.tgz", "npm lib-2.tgz"}},
		"all must match":   {AssetQuery{Repos: all, Properties: Properties{"build": "7", "team": "core"}}, []string{"npm lib-1.tgz"}},
		"not a prefix":     {AssetQuery{Repos: all, Properties: Properties{"build": "77"}}, []string{"npm lib-3.tgz"}},
		"case matters":     {AssetQuery{Repos: all, Properties: Properties{"team": "CORE"}}, nil},
		"quoting":          {AssetQuery{Repos: all, Properties: Properties{"note": `a"b=c\`}}, []string{"npm lib-2.tgz"}},
		"with a name":      {AssetQuery{Repos: all, Name: "x.bin", Properties: Properties{"build": "7"}}, []string{"files a/x.bin"}},
		"with a version":   {AssetQuery{Repos: all, Version: "2", Properties: Properties{"build": "7"}}, []string{"npm lib-2.tgz"}},
		"cached only":      {AssetQuery{Repos: []SBOMRepo{up}, Properties: Properties{"build": "7"}}, nil},
		"through a group":  {AssetQuery{Groups: []AssetGroup{{Name: "g", Members: []SBOMRepo{npm, up}}}, Name: "lib", Properties: Properties{"team": "core"}}, []string{"g lib-1.tgz"}},
		"nobody's":         {AssetQuery{Repos: all, Properties: Properties{"nope": ""}}, nil},
		"the other's repo": {AssetQuery{Repos: []SBOMRepo{secret}, Properties: Properties{"build": "7"}}, []string{"secret lib-1.tgz"}},
	} {
		got, err := s.SearchAssets(ctx, tt.q)
		var lines []string
		for _, a := range got {
			lines = append(lines, a.Repo+" "+a.Path)
		}
		if err != nil || !slices.Equal(lines, tt.want) {
			t.Errorf("%s: %q, %v; want %q", name, lines, err, tt.want)
		}
	}
	six := Properties{}
	for i := range MaxPropertyTerms + 1 {
		six[fmt.Sprint(i)] = ""
	}
	for name, p := range map[string]Properties{"none": nil, "too many": six, "a bad key": {"a b": ""}, "a bad value": {"a": "\n"}} {
		if _, err := s.SearchAssets(ctx, AssetQuery{Repos: all, Properties: p}); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
}

// TestPostgresPropertiesBesidePreviousRelease runs the previous release's
// redeploy, by its exact statements, on this schema: it works, and leaves
// the properties alone.
func TestPostgresPropertiesBesidePreviousRelease(t *testing.T) {
	s := newTestPostgres(t)
	w := assetWorld{t, autoPin(s)}
	w.publish("npm", "lib", "1", "lib-1.tgz", "one", t0)
	mustSetProperties(t, s, "npm", "lib", "1", Properties{"a": "b"})
	for _, q := range []string{
		`INSERT INTO hosted_versions (repo, name, version, metadata, deprecated, created_at, created_by)
			VALUES ('npm', 'lib', '2', '{}', '', now(), 'ci') ON CONFLICT (repo, name, version) DO NOTHING`,
		`UPDATE hosted_versions SET metadata = '{}', deprecated = '', created_at = now(), created_by = 'ci'
			WHERE repo = 'npm' AND name = 'lib' AND version = '1'`,
	} {
		if tag, err := s.pool.Exec(t.Context(), q); err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("%s: %v, %v", q, tag, err)
		}
	}
	if got := propertiesOf(t, s, "npm", "lib", "1"); got["a"] != "b" {
		t.Errorf("after the previous release's redeploy: %v", got)
	}
	if got := propertiesOf(t, s, "npm", "lib", "2"); got != nil {
		t.Errorf("the previous release's version has %v", got)
	}
}
