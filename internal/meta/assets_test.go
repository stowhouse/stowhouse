package meta

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// assetNames are names whose split and folding Go and SQL must agree on.
var assetNames = []string{"lodash", "@acme/Widget", "com.acme.sub:widget", "github.com/Acme/widget/v2", "dir/sub/file-1.0.tgz", "a:b/c", "a/b:c",
	"trailing/", ":", "/", "", "@", "new\nline/ba\nse", "ÉCOLE/École", "100%_sure/x\\y", strings.Repeat("ü", 600) + "/" + strings.Repeat("Z", 600)}

// TestPostgresAssetKeys: the SQL splits and folds a name as Go does.
func TestPostgresAssetKeys(t *testing.T) {
	pg := newTestPostgres(t)
	cut := func(s string) string {
		r := []rune(SearchFold(s))
		return string(r[:min(len(r), assetKeyChars)])
	}
	for _, name := range assetNames {
		var group, base string
		if err := pg.pool.QueryRow(context.Background(), `SELECT `+assetGroupKey("$1::text")+`, `+assetBaseKey("$1::text"), name).Scan(&group, &base); err != nil {
			t.Fatal(err)
		}
		g, b := SplitAssetName(name)
		if cut(g) != group || cut(b) != base {
			t.Errorf("%.40q: Go %.40q, %.40q; SQL %.40q, %.40q", name, cut(g), cut(b), group, base)
		}
	}
}

func TestParseSHA1(t *testing.T) {
	const s = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
	for _, in := range []string{s, strings.ToUpper(s)} {
		if d, err := ParseSHA1(in); err != nil || d.Hex() != s || d.IsZero() {
			t.Errorf("ParseSHA1(%q) = %s, %v", in, d.Hex(), err)
		}
	}
	for _, in := range []string{"", s[1:], s + "0", "sha1:" + s, strings.Repeat("g", 40)} {
		if _, err := ParseSHA1(in); !errors.Is(err, ErrInvalid) {
			t.Errorf("ParseSHA1(%q) = %v, want ErrInvalid", in, err)
		}
	}
	if (SHA1{}).Hex() != "" || !(SHA1{}).IsZero() {
		t.Error("the zero SHA-1 is not unknown")
	}
}

// assetWorld is what testAssetSearch searches.
type assetWorld struct {
	t *testing.T
	s Store
}

func (w assetWorld) publish(repo, name, version, path, content string, at time.Time) {
	w.t.Helper()
	p := HostedPublish{Repo: repo, Name: name, Files: []HostedFile{hostedFile(path, content)}, Claim: true, Actor: "ci", Time: at}
	if version != "" {
		p.Version = &HostedVersion{Version: version, Metadata: []byte(`{}`)}
	}
	if _, err := w.s.PutHosted(context.Background(), p); err != nil {
		w.t.Fatal(err)
	}
}

func (w assetWorld) cache(repo, coords, file, content string, at time.Time) Artifact {
	w.t.Helper()
	a := Artifact{ArtifactKey: ArtifactKey{Repo: repo, Coordinates: mustCoord(w.t, coords), Filename: file},
		Digest: blob.Sum([]byte(content)), Size: int64(len(content)), UpstreamURL: "https://up.example/" + file, CreatedAt: at}
	copy(a.SHA1[:], hostedFile("x", content).SHA1)
	if err := w.s.PutArtifact(context.Background(), a); err != nil {
		w.t.Fatal(err)
	}
	return a
}

func assetLines(as []Asset) []string {
	out := []string{}
	for _, a := range as {
		v := a.Version
		if rest, ok := strings.CutPrefix(v, "sha256:"); ok {
			v = rest[:6]
		}
		l := fmt.Sprintf("%s %s@%s %s", a.Repo, a.Name, v, a.Path)
		if a.Member != "" {
			l += " <" + a.Member + ">"
		}
		out = append(out, l)
	}
	return out
}

// testAssetSearch finds files by checksum and coordinates in the
// repositories asked for only, in every kind of repository.
func testAssetSearch(t *testing.T, s Store) {
	ctx := context.Background()
	w := assetWorld{t, s}
	repo := func(name, eco, content string) SBOMRepo {
		return SBOMRepo{Name: name, Ecosystem: eco, Content: content}
	}
	npmInt, npmUp := repo("npm-int", "npm", SBOMContentHosted), repo("npm-up", "npm", SBOMContentCached)
	npmTwo := repo("npm-two", "npm", SBOMContentCached)
	mvn, pypi, files := repo("mvn", "maven", SBOMContentCached), repo("pypi", "pypi", SBOMContentCached), repo("files", "generic", SBOMContentCached)
	images, hub := repo("oci", "oci", SBOMContentOCI), repo("hub", "oci", SBOMContentCachedOCI)
	secret := repo("secret", "npm", SBOMContentHosted)
	all := []SBOMRepo{npmInt, npmUp, mvn, pypi, files, images, hub}

	at := func(h int) time.Time { return t0.Add(time.Duration(h) * time.Hour) }
	w.publish("npm-int", "@acme/widget", "1.0.0", "@acme/widget/-/widget-1.0.0.tgz", "widget one", at(1))
	w.publish("npm-int", "@acme/widget", "10.0.0", "@acme/widget/-/widget-10.0.0.tgz", "widget ten", at(5))
	w.publish("npm-int", "@acme/widget-kit", "1.0.0", "@acme/widget-kit/-/widget-kit-1.0.0.tgz", "kit", at(2))
	w.publish("secret", "@acme/widget", "1.0.0", "@acme/widget/-/widget-1.0.0.tgz", "widget one", at(1))
	w.publish("secret", "widget-secret", "1.0.0", "widget-secret/-/widget-secret-1.0.0.tgz", "sssh", at(1))
	w.cache("npm-up", "npm:widget@2.0.0-RC1", "widget-2.0.0-RC1.tgz", "public widget", at(3))
	same := w.cache("npm-up", "npm:copy@1.0.0", "copy-1.0.0.tgz", "widget one", at(4))
	w.cache("mvn", "maven:com.acme.sub:widget@1.0", "widget-1.0.jar", "jar", at(3))
	w.cache("mvn", "maven:com.acme.sub:widget@1.0", "widget-1.0.pom", "pom", at(3))
	w.cache("pypi", "pypi:foo-bar@1.0", "foo_bar-1.0.tar.gz", "sdist", at(3))
	w.cache("npm-up", "npm:foo-bar@1.0.0", "foo-bar-1.0.0.tgz", "npm foo-bar", at(3))
	w.cache("files", "generic:tools/widget@-", "tools/widget", "tool", at(3))
	// Left over from a repository of the same name and another format.
	w.cache("npm-up", "cargo:widget@9.9.9", "widget.crate", "crate", at(3))

	img := ociManifest("team/widget", "image")
	layer := ociLink(t, s, "oci", "team/widget", "layer")
	if _, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: img, Tag: "v1", Actor: "ci", Time: at(3)}); err != nil {
		t.Fatal(err)
	}
	hubImage := blob.Sum([]byte("hub image"))
	w.cache("hub", "oci:library/widget@"+hubImage.String(), OCICachedManifestFilename, "hub image", at(3))
	w.cache("hub", "oci:library/widget@"+layer.String(), OCICachedBlobFilename, "layer", at(3))
	if err := s.PutDocument(ctx, Document{Repo: "hub", Key: "manifests/library/widget:v1", Digest: hubImage, Size: 9, FetchedAt: t0}); err != nil {
		t.Fatal(err)
	}

	const (
		w1, w10  = "npm-int @acme/widget@1.0.0 @acme/widget/-/widget-1.0.0.tgz", "npm-int @acme/widget@10.0.0 @acme/widget/-/widget-10.0.0.tgz"
		kit      = "npm-int @acme/widget-kit@1.0.0 @acme/widget-kit/-/widget-kit-1.0.0.tgz"
		pub      = "npm-up widget@2.0.0-RC1 widget-2.0.0-RC1.tgz"
		cp       = "npm-up copy@1.0.0 copy-1.0.0.tgz"
		jar, pom = "mvn com.acme.sub:widget@1.0 widget-1.0.jar", "mvn com.acme.sub:widget@1.0 widget-1.0.pom"
		tool     = "files tools/widget@ tools/widget"
	)
	image := "oci team/widget@" + img.Digest.Hex()[:6] + " manifest"
	hubbed := "hub library/widget@" + hubImage.Hex()[:6] + " manifest"
	sum := func(content string) blob.Digest { return blob.Sum([]byte(content)) }
	sha1Of := func(content string) (d SHA1) { copy(d[:], hostedFile("x", content).SHA1); return d }
	widgets := []string{w1, w10, jar, pom, hubbed, image, tool, pub}
	reversed := func(in []string) []string {
		out := make([]string, len(in))
		for i, l := range in {
			out[len(in)-1-i] = l
		}
		return out
	}
	for _, tt := range []struct {
		name string
		q    AssetQuery
		want []string
	}{
		{"sha256", AssetQuery{SHA256: sum("widget one")}, []string{w1, cp}},
		{"sha256 of a layer", AssetQuery{SHA256: layer}, []string{"hub library/widget@" + layer.Hex()[:6] + " blob", "oci team/widget@" + layer.Hex()[:6] + " blob"}},
		{"sha256 of a manifest", AssetQuery{SHA256: img.Digest}, []string{image}},
		{"sha256 of a hidden file", AssetQuery{SHA256: sum("sssh")}, []string{}},
		{"sha1", AssetQuery{SHA1: sha1Of("widget one")}, []string{w1, cp}},
		{"sha1 and name", AssetQuery{SHA1: sha1Of("widget one"), Name: "copy"}, []string{cp}},
		{"both checksums, of different files", AssetQuery{SHA1: sha1Of("widget one"), SHA256: sum("kit")}, []string{}},
		{"last part of a name", AssetQuery{Name: "Widget"}, widgets},
		{"whole name", AssetQuery{Name: "@ACME/widget"}, []string{w1, w10}},
		{"whole maven name", AssetQuery{Name: "com.acme.sub:widget"}, []string{jar, pom}},
		{"other separator", AssetQuery{Name: "com.acme.sub/widget"}, []string{}},
		{"name and version", AssetQuery{Name: "widget", Version: "1.0.0"}, []string{w1}},
		{"version in another case", AssetQuery{Name: "widget", Version: "2.0.0-rc1"}, []string{pub}},
		{"start of a version", AssetQuery{Name: "widget", Version: "1.0", VersionPrefix: true}, []string{w1, jar, pom}},
		{"tag", AssetQuery{Name: "widget", Version: "v1"}, []string{hubbed, image}},
		{"tag in another case", AssetQuery{Name: "widget", Version: "V1"}, []string{}},
		{"digest as version", AssetQuery{Name: "widget", Version: img.Digest.String()}, []string{image}},
		{"start of a name", AssetQuery{Name: "widget-", NamePrefix: true}, []string{kit}},
		{"start of a whole name", AssetQuery{Name: "@acme/w", NamePrefix: true}, []string{w1, w10, kit}},
		{"everything under a group", AssetQuery{Name: "@acme/", NamePrefix: true}, []string{w1, w10, kit}},
		{"start of a name is no pattern", AssetQuery{Name: "w%t", NamePrefix: true}, []string{}},
		{"group", AssetQuery{Group: "@Acme"}, []string{w1, w10, kit}},
		{"group and name", AssetQuery{Group: "@acme", Name: "widget-kit"}, []string{kit}},
		{"start of a group", AssetQuery{Group: "com.acme", GroupPrefix: true}, []string{jar, pom}},
		{"part of a group", AssetQuery{Group: "com.acme"}, []string{}},
		{"group of an image", AssetQuery{Group: "library"}, []string{hubbed}},
		{"python spelling", AssetQuery{Name: "Foo_Bar"}, []string{"pypi foo-bar@1.0 foo_bar-1.0.tar.gz"}},
		{"python normalized", AssetQuery{Name: "foo-bar"}, []string{"pypi foo-bar@1.0 foo_bar-1.0.tar.gz", "npm-up foo-bar@1.0.0 foo-bar-1.0.0.tgz"}},
		{"by name, last first", AssetQuery{Name: "widget", Desc: true}, reversed(widgets)},
		{"by version", AssetQuery{Name: "widget", Group: "@acme", Sort: AssetSortVersion, Desc: true}, []string{w10, w1}},
		{"by repository", AssetQuery{SHA256: sum("widget one"), Sort: AssetSortRepository, Desc: true}, []string{cp, w1}},
		{"by time", AssetQuery{Name: "widget", Sort: AssetSortCreated, Repos: []SBOMRepo{npmInt, npmUp}, Desc: true}, []string{w10, pub, w1}},
		{"by size", AssetQuery{Name: "widget", Sort: AssetSortSize, Repos: []SBOMRepo{npmInt, npmUp, files}}, []string{tool, w1, w10, pub}},
		{"limit", AssetQuery{Name: "widget", Limit: 2}, widgets[:2]},
		{"another ecosystem's leftovers", AssetQuery{Name: "widget", Repos: []SBOMRepo{repo("npm-up", "pypi", SBOMContentCached)}}, []string{}},
		{"a group repository", AssetQuery{Name: "widget", Repos: []SBOMRepo{repo("npm-int", "npm", "group")}}, []string{}},
		{"no repositories", AssetQuery{Name: "widget", Repos: []SBOMRepo{}}, []string{}},
	} {
		if tt.q.Repos == nil {
			tt.q.Repos = all
		}
		got, err := s.SearchAssets(ctx, tt.q)
		if err != nil || got == nil || !reflect.DeepEqual(assetLines(got), tt.want) {
			t.Errorf("%s: %v\n got %q\nwant %q", tt.name, err, assetLines(got), tt.want)
		}
		// Every order pages through the same assets, one at a time.
		if tt.q.Limit != 0 {
			continue
		}
		for _, sort := range AssetSorts {
			q := tt.q
			q.Sort = sort
			whole, err := s.SearchAssets(ctx, q)
			if err != nil {
				t.Fatal(err)
			}
			var paged []Asset
			for q.Limit = 1; len(paged) <= len(whole); {
				page, err := s.SearchAssets(ctx, q)
				if err != nil {
					t.Fatal(err)
				}
				if len(page) == 0 {
					break
				}
				paged = append(paged, page...)
				c := page[0].Cursor()
				q.After = &c
			}
			if len(whole) != len(tt.want) || !reflect.DeepEqual(assetLines(paged), assetLines(whole)) {
				t.Errorf("%s by %s: paged %q, whole %q", tt.name, sort, assetLines(paged), assetLines(whole))
			}
		}
	}

	// A row carries what the repository recorded.
	got, err := s.SearchAssets(ctx, AssetQuery{Repos: []SBOMRepo{npmUp}, Name: "copy"})
	want := Asset{Repo: "npm-up", Ecosystem: "npm", Name: "copy", Version: "1.0.0", Path: "copy-1.0.0.tgz", Digest: same.Digest, SHA1: same.SHA1, Size: same.Size, CreatedAt: us(at(4))}
	if err != nil || len(got) != 1 || !got[0].CreatedAt.Equal(want.CreatedAt) {
		t.Fatalf("copy = %+v, %v", got, err)
	}
	if got[0].CreatedAt = want.CreatedAt; got[0] != want {
		t.Errorf("copy = %+v, want %+v", got[0], want)
	}

	// Through a group: each file once, from the first member; nothing
	// public under a name that is internal, claimed or stored.
	w.cache("npm-two", "npm:widget@2.0.0-RC1", "widget-2.0.0-RC1.tgz", "public widget", at(9))
	w.cache("npm-two", "npm:only-two@1.0.0", "only-two-1.0.0.tgz", "two", at(9))
	w.cache("npm-two", "npm:copy@1.0.0", "copy-1.0.0.tgz", "not what npm-up has", at(9))
	w.cache("npm-up", "npm:@acme/widget@66.6.6", "widget-66.6.6.tgz", "confusion", at(9))
	w.publish("secret", "claimed", "1.0.0", "claimed/-/claimed-1.0.0.tgz", "claimed", at(1))
	if _, err := s.DeleteHostedPackage(ctx, "secret", "claimed"); err != nil {
		t.Fatal(err)
	}
	w.cache("npm-up", "npm:claimed@66.6.6", "claimed-66.6.6.tgz", "confusion", at(9))
	group := AssetGroup{Name: "npm-all", Members: []SBOMRepo{npmUp, npmInt, secret, npmTwo}}
	for _, tt := range []struct {
		name string
		q    AssetQuery
		want []string
	}{
		{"name", AssetQuery{Name: "widget"}, []string{
			"npm-all @acme/widget@1.0.0 @acme/widget/-/widget-1.0.0.tgz <npm-int>",
			"npm-all @acme/widget@10.0.0 @acme/widget/-/widget-10.0.0.tgz <npm-int>",
			"npm-all widget@2.0.0-RC1 widget-2.0.0-RC1.tgz <npm-up>"}},
		{"checksum of the public package of an internal name", AssetQuery{SHA256: sum("confusion")}, []string{}},
		{"checksum of a file an earlier member has with other bytes", AssetQuery{SHA256: sum("not what npm-up has")}, []string{}},
		{"second proxy", AssetQuery{Name: "only-two"}, []string{"npm-all only-two@1.0.0 only-two-1.0.0.tgz <npm-two>"}},
		{"with a member of its own", AssetQuery{Name: "only-two", Repos: []SBOMRepo{npmTwo}},
			[]string{"npm-all only-two@1.0.0 only-two-1.0.0.tgz <npm-two>", "npm-two only-two@1.0.0 only-two-1.0.0.tgz"}},
	} {
		tt.q.Groups = []AssetGroup{group}
		got, err := s.SearchAssets(ctx, tt.q)
		if err != nil || !reflect.DeepEqual(assetLines(got), tt.want) {
			t.Errorf("group: %s: %v\n got %q\nwant %q", tt.name, err, assetLines(got), tt.want)
		}
	}

	for name, q := range map[string]AssetQuery{
		"nothing to look for": {},
		"a version alone":     {Version: "1.0.0"},
		"short prefix":        {Name: "wi", NamePrefix: true},
		"short group prefix":  {Group: "co", GroupPrefix: true},
		"long name":           {Name: strings.Repeat("a", MaxAssetQueryBytes+1)},
		"NUL":                 {Name: "a\x00b"},
		"invalid UTF-8":       {Name: "widget", Version: "\xff"},
		"unknown order":       {Name: "widget", Sort: "rank"},
		"NUL in the cursor":   {Name: "widget", After: &AssetCursor{Path: "\x00"}},
	} {
		q.Repos = all
		if _, err := s.SearchAssets(ctx, q); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
}

// testArtifactSHA1: the SHA-1 is kept with the bytes it is of.
func testArtifactSHA1(t *testing.T, s Store) {
	ctx := context.Background()
	w := assetWorld{t, s}
	a := w.cache("npm-up", "npm:left-pad@1.0.0", "left-pad-1.0.0.tgz", "one", t0)
	check := func(what string, want SHA1) {
		t.Helper()
		got, err := s.GetArtifact(ctx, a.ArtifactKey)
		if err != nil || got.SHA1 != want {
			t.Errorf("%s: SHA-1 %q, %v; want %q", what, got.SHA1.Hex(), err, want.Hex())
		}
		if l, err := s.ListPackageArtifacts(ctx, "npm-up", "left-pad", 0); err != nil || len(l) != 1 || l[0].SHA1 != want {
			t.Errorf("%s: package artifacts %+v, %v", what, l, err)
		}
		if l, err := s.ListVersionArtifacts(ctx, "npm-up", a.Coordinates); err != nil || len(l) != 1 || l[0].SHA1 != want {
			t.Errorf("%s: version artifacts %+v, %v", what, l, err)
		}
	}
	check("stored", a.SHA1)
	again := a
	again.SHA1 = SHA1{}
	if err := s.PutArtifact(ctx, again); err != nil {
		t.Fatal(err)
	}
	check("the same bytes, without it", a.SHA1)
	again.Digest = blob.Sum([]byte("two"))
	if err := s.PutArtifact(ctx, again); err != nil {
		t.Fatal(err)
	}
	check("other bytes, without it", SHA1{})
	b := w.cache("npm-up", "npm:left-pad@1.0.0", "left-pad-1.0.0.tgz", "three", t0)
	check("other bytes, with theirs", b.SHA1)
}

// testUnindexedPackages lists the cached packages search does not know.
func testUnindexedPackages(t *testing.T, s Store) {
	ctx := context.Background()
	w := assetWorld{t, s}
	w.cache("mvn", "maven:org.a:one@1", "one-1.jar", "1", t0)
	w.cache("mvn", "maven:org.a:one@2", "one-2.jar", "2", t0)
	w.cache("mvn", "maven:org.B:two@1", "two-1.jar", "3", t0)
	w.cache("mvn", "maven:org.a:three@1", "three-1.jar", "4", t0)
	w.cache("mvn", "npm:leftover@1.0.0", "leftover.tgz", "5", t0)
	w.cache("other", "maven:org.a:elsewhere@1", "e.jar", "6", t0)
	for repo, name := range map[string]string{"mvn": "org.a:three", "other": "org.a:one"} {
		if err := s.PutSearchEntry(ctx, SearchEntry{Repo: repo, Ecosystem: "maven", Name: name, UpdatedAt: t0}); err != nil {
			t.Fatal(err)
		}
	}
	for _, tt := range []struct {
		after string
		limit int
		want  []string
	}{{"", 0, []string{"org.B:two", "org.a:one"}}, {"", 1, []string{"org.B:two"}}, {"org.B:two", 1, []string{"org.a:one"}}, {"org.a:one", 0, []string{}}, {"\x00", 0, []string{}}} {
		if got, err := s.ListUnindexedPackages(ctx, "mvn", "maven", tt.after, tt.limit); err != nil || !reflect.DeepEqual(got, tt.want) {
			t.Errorf("after %q, limit %d: %q, %v; want %q", tt.after, tt.limit, got, err, tt.want)
		}
	}
}

// testUnindexedHosted lists the hosted packages, and the files without a
// version, search does not know or not since their last publish.
func testUnindexedHosted(t *testing.T, s Store) {
	ctx := context.Background()
	publish := func(repo, name, version string, at time.Time) {
		t.Helper()
		p := HostedPublish{Repo: repo, Name: name, Actor: "ci", Time: at,
			Files: []HostedFile{{Path: name + version, Digest: blob.Sum([]byte(repo + name + version)), Size: 1, SHA1: make([]byte, 20)}}}
		if version != "" {
			p.Version = &HostedVersion{Version: version, Metadata: []byte("{}")}
		}
		if _, err := s.PutHosted(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	publish("h", "a", "1", t0)
	publish("h", "a", "2", t0.Add(time.Hour))
	publish("h", "B", "1", t0)
	publish("h", "dir/file", "", t0)
	publish("h", "fresh", "1", t0)
	publish("h", "fresh", "2", t0.Add(time.Hour))
	publish("h", "stale", "1", t0)
	publish("h", "stale", "2", t0.Add(time.Hour))
	publish("h", "stale-file", "", t0.Add(time.Hour))
	publish("other", "elsewhere", "1", t0)
	for _, e := range []SearchEntry{
		{Repo: "h", Name: "fresh", UpdatedAt: t0.Add(time.Hour)}, {Repo: "h", Name: "stale", UpdatedAt: t0},
		{Repo: "h", Name: "stale-file", UpdatedAt: t0}, {Repo: "other", Name: "a", UpdatedAt: t0.Add(time.Hour)},
	} {
		e.Ecosystem = "npm"
		if err := s.PutSearchEntry(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	for _, tt := range []struct {
		after string
		limit int
		want  []string
	}{{"", 0, []string{"B", "a", "dir/file", "stale", "stale-file"}}, {"", 2, []string{"B", "a"}}, {"a", 2, []string{"dir/file", "stale"}},
		{"stale-file", 0, []string{}}, {"\x00", 0, []string{}}} {
		if got, err := s.ListUnindexedHosted(ctx, "h", tt.after, tt.limit); err != nil || !reflect.DeepEqual(got, tt.want) {
			t.Errorf("after %q, limit %d: %q, %v; want %q", tt.after, tt.limit, got, err, tt.want)
		}
	}
}

// explainAssets returns the plan of q.
func explainAssets(t *testing.T, pg *Postgres, q AssetQuery, set string) string {
	t.Helper()
	ctx := context.Background()
	tx, err := pg.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, set); err != nil {
		t.Fatal(err)
	}
	sql, args := assetSearchSQL(q)
	rows, err := tx.Query(ctx, `EXPLAIN (COSTS OFF) `+sql, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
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
	return plan.String()
}

// TestPostgresAssetSearchIndexes checks, on tables large enough for the
// planner to choose by cost, that every kind of search starts from the
// index made for it and reads no table whole.
func TestPostgresAssetSearchIndexes(t *testing.T) {
	ctx := context.Background()
	pg := newTestPostgres(t)
	if _, err := pg.pool.Exec(ctx, `
		SET session_replication_role = replica;
		INSERT INTO artifacts (repo, ecosystem, name, version, filename, digest, size, upstream_url, created_at, sha1)
			SELECT 'up' || i % 5, 'npm', '@g' || i % 500 || '/pkg' || i, '1.0.0', 'f.tgz', sha256(i::text::bytea), i, '', now(), substring(sha256(i::text::bytea) for 20)
			FROM generate_series(1, 20000) i;
		INSERT INTO hosted_files (repo, path, name, version, digest, size, content_type, sha1, created_at, created_by)
			SELECT 'int' || i % 5, 'p' || i, '@g' || i % 500 || '/pkg' || i, '1.0.0', sha256(i::text::bytea), i, '', substring(sha256(i::text::bytea) for 20), now(), ''
			FROM generate_series(1, 20000) i;
		INSERT INTO oci_manifests (repo, name, digest, media_type, artifact_type, size, created_at, created_by)
			SELECT 'img' || i % 5, 'g' || i % 500 || '/pkg' || i, sha256(i::text::bytea), '', '', i, now(), '' FROM generate_series(1, 20000) i;
		INSERT INTO oci_blob_links (repo, name, digest, created_at, created_by)
			SELECT 'img' || i % 5, 'g' || i % 500 || '/pkg' || i, sha256(i::text::bytea), now(), '' FROM generate_series(1, 20000) i;
		INSERT INTO hosted_versions (repo, name, version, metadata, created_at, created_by, properties)
			SELECT 'int' || i % 5, '@g' || i % 500 || '/pkg' || i, '1.0.0', '{}', now(), '', jsonb_build_object('build', i::text, 'team', 't' || i % 5)
			FROM generate_series(1, 20000) i;
		INSERT INTO hosted_files (repo, path, name, digest, size, content_type, sha1, created_at, created_by, properties)
			SELECT 'int' || i % 5, 'loose' || i, 'loose' || i, sha256(i::text::bytea), i, '', substring(sha256(i::text::bytea) for 20), now(), '', jsonb_build_object('build', i::text)
			FROM generate_series(1, 5000) i;
		SET session_replication_role = origin;
		ANALYZE artifacts, hosted_versions, hosted_files, oci_manifests, oci_blob_links`); err != nil {
		t.Fatal(err)
	}
	var repos []SBOMRepo
	for i := range 5 {
		repos = append(repos, SBOMRepo{fmt.Sprintf("up%d", i), "npm", SBOMContentCached}, SBOMRepo{fmt.Sprintf("int%d", i), "npm", SBOMContentHosted},
			SBOMRepo{fmt.Sprintf("img%d", i), "oci", SBOMContentOCI}, SBOMRepo{fmt.Sprintf("hub%d", i), "oci", SBOMContentCachedOCI})
	}
	groups := []AssetGroup{{Name: "all", Members: repos}}
	for name, tt := range map[string]struct {
		q       AssetQuery
		indexes []string
	}{
		"sha256":      {AssetQuery{SHA256: blob.Sum([]byte("7"))}, []string{"artifacts_digest", "hosted_files_digest", "oci_manifests_digest", "oci_blob_links_digest"}},
		"sha1":        {AssetQuery{SHA1: SHA1{1}}, []string{"artifacts_sha1", "hosted_files_sha1"}},
		"name":        {AssetQuery{Name: "pkg7"}, []string{"artifacts_name_base", "hosted_files_name_base", "oci_manifests_name_base"}},
		"spellings":   {AssetQuery{Name: "pkg_7"}, []string{"artifacts_name_base", "hosted_files_name_base", "oci_manifests_name_base"}},
		"whole name":  {AssetQuery{Name: "@g7/pkg7"}, []string{"artifacts_name_base", "hosted_files_name_base", "oci_manifests_name_base"}},
		"name prefix": {AssetQuery{Name: "pkg777", NamePrefix: true}, []string{"artifacts_name_base", "hosted_files_name_base", "oci_manifests_name_base"}},
		"group":       {AssetQuery{Group: "@g7"}, []string{"artifacts_name_group", "hosted_files_name_group", "oci_manifests_name_group"}},
		"property":    {AssetQuery{Properties: Properties{"build": "7"}}, []string{"hosted_versions_properties", "hosted_files_properties"}},
	} {
		for kind, q := range map[string]AssetQuery{"repositories": {Repos: repos}, "a group": {Groups: groups}} {
			tt.q.Repos, tt.q.Groups = q.Repos, q.Groups
			plan := explainAssets(t, pg, tt.q, `SET LOCAL jit = off`)
			for _, ix := range tt.indexes {
				if !strings.Contains(plan, ix) {
					t.Errorf("%s in %s: the plan does not use %s:\n%s", name, kind, ix, plan)
				}
			}
			for _, table := range []string{"artifacts", "hosted_versions", "hosted_files", "oci_manifests", "oci_blob_links"} {
				if strings.Contains(plan, "Seq Scan on "+table) {
					t.Errorf("%s in %s: the plan reads %s whole:\n%s", name, kind, table, plan)
				}
			}
		}
	}
}

// TestPostgresAssetSearchTimeout gives a search up when it runs too long,
// and leaves the connection usable.
func TestPostgresAssetSearchTimeout(t *testing.T) {
	ctx := context.Background()
	pg := newTestPostgres(t)
	q := AssetQuery{Repos: []SBOMRepo{{Name: "npm", Ecosystem: "npm", Content: SBOMContentHosted}}, Name: "lodash"}
	pg.searchTimeout = 50 * time.Millisecond
	// A lock the search waits for stands in for a long scan.
	tx, err := pg.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `LOCK TABLE hosted_files IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.SearchAssets(ctx, q); !errors.Is(err, ErrAssetSearchTimeout) {
		t.Errorf("a search that waits = %v, want ErrAssetSearchTimeout", err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	// Nothing holds the next one up, but a busy machine may take 50 ms.
	pg.searchTimeout = assetSearchTimeout
	if got, err := pg.SearchAssets(ctx, q); err != nil || len(got) != 0 {
		t.Errorf("the next search = %v, %v", got, err)
	}
}

// TestPostgresAssetSearchPrebuiltIndexes applies the migration to a schema
// where an operator built the indexes beforehand.
func TestPostgresAssetSearchPrebuiltIndexes(t *testing.T) {
	pg := newTestPostgres(t)
	ms, err := loadMigrations(postgresMigrationFS, postgresMigrationDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range ms {
		if strings.HasSuffix(m.name, "_asset_search.sql") {
			if _, err := pg.pool.Exec(context.Background(), m.sql); err != nil {
				t.Errorf("%s with the indexes in place: %v", m.name, err)
			}
			return
		}
	}
	t.Fatal("no migration adds the asset search indexes")
}

// oldReplicaArtifacts, on the migrated schema (migration 0051), writes cached artifacts as a replica of the previous
// release does, which does not know their SHA-1.
func oldReplicaArtifacts(t *testing.T, s *Postgres) {
	t.Helper()
	ctx := context.Background()
	w := assetWorld{t, autoPin(s)}
	a := w.cache("old-up", "npm:left-pad@1.0.0", "left-pad.tgz", "one", t0)
	a.Licences = []string{"WTFPL"}
	if err := s.SetArtifactLicences(ctx, a); err != nil {
		t.Fatal(err)
	}
	put := func(content string) {
		t.Helper()
		d := blob.Sum([]byte(content))
		if _, err := s.pool.Exec(ctx, `INSERT INTO artifacts
			(repo, ecosystem, name, version, filename, digest, size, upstream_url, created_at)
			VALUES ('old-up', 'npm', 'left-pad', '1.0.0', 'left-pad.tgz', $1, 3, '', now())
			ON CONFLICT (repo, ecosystem, name, version, filename) DO UPDATE SET
				digest = EXCLUDED.digest, size = EXCLUDED.size, upstream_url = EXCLUDED.upstream_url`, d[:]); err != nil {
			t.Fatal(err)
		}
	}
	put("one")
	if got, err := s.GetArtifact(ctx, a.ArtifactKey); err != nil || got.SHA1 != a.SHA1 {
		t.Errorf("the same bytes from an old replica: SHA-1 %q, %v; want it kept", got.SHA1.Hex(), err)
	} else if !slices.Equal(got.Licences, a.Licences) {
		t.Errorf("the same bytes from an old replica: licences %q; want them kept", got.Licences)
	}
	put("two")
	if got, err := s.GetArtifact(ctx, a.ArtifactKey); err != nil || !got.SHA1.IsZero() {
		t.Errorf("other bytes from an old replica: SHA-1 %q, %v; want it forgotten", got.SHA1.Hex(), err)
	} else if got.Licences != nil {
		t.Errorf("other bytes from an old replica: licences %q; want them forgotten", got.Licences)
	}
}
