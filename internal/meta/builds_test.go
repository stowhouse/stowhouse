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

	"github.com/stowhouse/stowhouse/internal/blob"
)

func TestPostgresBuilds(t *testing.T) {
	testDSN(t)
	for name, fn := range BuildConformance {
		t.Run(name, func(t *testing.T) { t.Parallel(); fn(t, autoPin(newTestPostgres(t))) })
	}
}

func npmArtifact(repo, name, version string) BuildArtifact {
	return BuildArtifact{Repo: repo, Ecosystem: "npm", Name: name, Version: version}
}

func genArtifact(path string) BuildArtifact {
	const repo = "gen"
	return BuildArtifact{Repo: repo, Ecosystem: "generic", Name: path}
}

func imageArtifact(version, tag string) BuildArtifact {
	const repo, name = "oci", "app"
	return BuildArtifact{Repo: repo, Ecosystem: "oci", Name: name, Version: version, Tag: tag}
}

func newBuild(name, number string, as ...BuildArtifact) Build {
	return Build{Name: name, Number: number, StartedAt: t0, URL: "https://ci.example/1", Revision: "abc", Artifacts: as, CreatedAt: t0.Add(time.Hour), CreatedBy: "ci"}
}

// claimOf is the claim a build makes for a new name.
func claimOf(b Build) BuildClaim { return BuildClaim{b.Artifacts[0].Repo, b.Artifacts[0].Name} }

func putBuild(t *testing.T, s Store, b Build) Build {
	t.Helper()
	got, created, err := s.PutBuild(context.Background(), b, claimOf(b))
	if err != nil || !created {
		t.Fatalf("PutBuild %s %s = %v, %v", b.Name, b.Number, created, err)
	}
	return got
}

func putGeneric(t *testing.T, s Store, path, content string) HostedFile {
	const repo = "gen"
	t.Helper()
	f := hostedFile(path, content)
	if _, err := s.PutHosted(context.Background(), HostedPublish{Repo: repo, Name: path, Files: []HostedFile{f}, Redeploy: true, Actor: "ci", Time: t0}); err != nil {
		t.Fatal(err)
	}
	return f
}

func sameBuild(a, b Build) bool {
	return a.ID == b.ID && a.Name == b.Name && a.Number == b.Number && a.StartedAt.Equal(b.StartedAt) && a.URL == b.URL && a.Revision == b.Revision &&
		a.CreatedAt.Equal(b.CreatedAt) && a.CreatedBy == b.CreatedBy && slices.EqualFunc(a.Artifacts, b.Artifacts, func(x, y BuildArtifact) bool {
		return x.Compare(y) == 0 && x.Ecosystem == y.Ecosystem && x.State == y.State && slices.Equal(x.Files, y.Files)
	})
}

func testBuildRecord(t *testing.T, s Store) {
	ctx := context.Background()
	retPublish(t, s, "npm", "web", "1.0.0", t0, nil)
	f := putGeneric(t, s, "web/1.zip", "zip")
	pinned := genArtifact("web/1.zip")
	pinned.Files = []PromotedFile{{Path: f.Path, Digest: f.Digest}}
	b := newBuild("web", "1", npmArtifact("npm", "web", "1.0.0"), pinned)
	if _, err := s.BuildNameClaim(ctx, "web"); !errors.Is(err, ErrNotFound) {
		t.Errorf("claim of a new name = %v", err)
	}
	got := putBuild(t, s, b)
	if got.ID == 0 || !got.StartedAt.Equal(us(t0)) || !got.CreatedAt.Equal(us(t0.Add(time.Hour))) || len(got.Artifacts) != 2 {
		t.Fatalf("stored = %+v", got)
	}
	g, n := got.Artifacts[0], got.Artifacts[1] // By repository.
	if g.Repo != "gen" || len(g.Files) != 1 || g.Files[0] != (PromotedFile{Path: f.Path, Digest: f.Digest, Size: f.Size}) ||
		n.Repo != "npm" || len(n.Files) != 1 || n.Files[0].Path != "web/-/web-1.0.0.tgz" || n.Files[0].Size == 0 || n.State != BuildArtifactPresent {
		t.Fatalf("artifacts = %+v", got.Artifacts)
	}
	if b.Artifacts[0].Repo != "npm" || b.Artifacts[0].Files != nil {
		t.Errorf("PutBuild changed its argument: %+v", b.Artifacts)
	}
	if read, err := s.GetBuild(ctx, "web", "1"); err != nil || !sameBuild(read, got) {
		t.Errorf("GetBuild = %+v, %v; want %+v", read, err, got)
	}
	if c, err := s.BuildNameClaim(ctx, "web"); err != nil || c != (BuildClaim{"npm", "web"}) {
		t.Errorf("claim = %+v, %v", c, err)
	}
	// Recorded once: a second one is answered with the first, unchecked.
	other := newBuild("web", "1", npmArtifact("npm", "nope", "9"))
	again, created, err := s.PutBuild(ctx, other, claimOf(b))
	if err != nil || created || !sameBuild(again, got) {
		t.Errorf("second PutBuild = %+v, %v, %v", again, created, err)
	}
	// Without the optional fields.
	bare := newBuild("web", "2", npmArtifact("npm", "web", "1.0.0"))
	bare.StartedAt, bare.URL, bare.Revision = time.Time{}, "", ""
	putBuild(t, s, bare)
	if read, err := s.GetBuild(ctx, "web", "2"); err != nil || !read.StartedAt.IsZero() || read.URL != "" {
		t.Errorf("bare = %+v, %v", read, err)
	}
	for _, id := range [][2]string{{"web", "3"}, {"nope", "1"}, {"web\x00", "1"}} {
		if _, err := s.GetBuild(ctx, id[0], id[1]); !errors.Is(err, ErrNotFound) {
			t.Errorf("GetBuild %q = %v", id, err)
		}
		if err := s.DeleteBuild(ctx, id[0], id[1]); !errors.Is(err, ErrNotFound) {
			t.Errorf("DeleteBuild %q = %v", id, err)
		}
	}
	if err := s.DeleteBuild(ctx, "web", "1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetBuild(ctx, "web", "1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleted build = %v", err)
	}
	if _, err := s.GetHostedVersion(ctx, "npm", "web", "1.0.0"); err != nil {
		t.Errorf("the version went with the record: %v", err)
	}
	if _, err := s.BuildNameClaim(ctx, "web"); err != nil {
		t.Errorf("the claim went with one of two builds: %v", err)
	}
	if err := s.DeleteBuild(ctx, "web", "2"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.BuildNameClaim(ctx, "web"); !errors.Is(err, ErrNotFound) {
		t.Errorf("claim after the last build = %v", err)
	}
}

func testBuildRefused(t *testing.T, s Store) {
	ctx := context.Background()
	retPublish(t, s, "npm", "web", "1.0.0", t0, nil)
	putGeneric(t, s, "a.zip", "a")
	web, gen := npmArtifact("npm", "web", "1.0.0"), genArtifact("a.zip")
	wrong := gen
	wrong.Files = []PromotedFile{{Path: "a.zip", Digest: blob.Sum([]byte("other"))}}
	many := make([]BuildArtifact, MaxBuildArtifacts+1)
	for i := range many {
		many[i] = npmArtifact("npm", "web", fmt.Sprint(i))
	}
	tagged := web
	tagged.Tag = "v1"
	noCreator := newBuild("b", "1", web)
	noCreator.CreatedBy = ""
	badURL := newBuild("b", "1", web)
	badURL.URL = "\xff"
	for name, tc := range map[string]struct {
		b     Build
		kind  error
		index int // -1: about no artifact.
	}{
		"missing version": {newBuild("b", "1", web, npmArtifact("npm", "web", "2.0.0")), ErrNotFound, 1},
		"missing file":    {newBuild("b", "1", genArtifact("b.zip"), web), ErrNotFound, 0},
		"missing image":   {newBuild("b", "1", web, imageArtifact(OCIDigestVersion(blob.Sum(nil)), "")), ErrNotFound, 1},
		"missing tag":     {newBuild("b", "1", imageArtifact("", "v1")), ErrNotFound, 0},
		"other bytes":     {newBuild("b", "1", web, wrong), ErrBuildArtifactChanged, 1},
		"twice":           {newBuild("b", "1", web, gen, web), ErrInvalid, -1},
		"no artifact":     {newBuild("b", "1"), ErrInvalid, -1},
		"too many":        {newBuild("b", "1", many...), ErrInvalid, -1},
		"no number":       {newBuild("b", "", web), ErrInvalid, -1},
		"no creator":      {noCreator, ErrInvalid, -1},
		"unstorable url":  {badURL, ErrInvalid, -1},
		"unstorable name": {newBuild("b", "1", web, npmArtifact("npm", "a\x00", "1")), ErrInvalid, 1},
		"tag of npm":      {newBuild("b", "1", tagged), ErrInvalid, 0},
	} {
		_, _, err := s.PutBuild(ctx, tc.b, BuildClaim{"npm", "web"})
		index := -1
		if ae := (*BuildArtifactError)(nil); errors.As(err, &ae) {
			index = ae.Index
		}
		if !errors.Is(err, tc.kind) || index != tc.index {
			t.Errorf("%s: err = %v (artifact %d), want %v (%d)", name, err, index, tc.kind, tc.index)
		}
	}
	if _, _, err := s.PutBuild(ctx, newBuild("b", "1", web), BuildClaim{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("no claim = %v", err)
	}
	// A refused build leaves no claim.
	if _, err := s.BuildNameClaim(ctx, "b"); !errors.Is(err, ErrNotFound) {
		t.Errorf("claim = %v", err)
	}
	// The files together are bounded.
	for v := range 3 {
		files := make([]HostedFile, MaxBuildFiles/2)
		for i := range files {
			files[i] = hostedFile(fmt.Sprintf("big/%d/%d", v, i), "x")
		}
		if _, err := s.PutHosted(ctx, HostedPublish{Repo: "npm", Name: "big", Version: &HostedVersion{Version: fmt.Sprint(v)}, Files: files, Actor: "ci", Time: t0}); err != nil {
			t.Fatal(err)
		}
	}
	big := []BuildArtifact{npmArtifact("npm", "big", "0"), npmArtifact("npm", "big", "1")}
	if _, _, err := s.PutBuild(ctx, newBuild("big", "2", append(big, npmArtifact("npm", "big", "2"))...), BuildClaim{"npm", "big"}); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "files") {
		t.Errorf("too many files = %v", err)
	}
	putBuild(t, s, newBuild("big", "1", big...))
}

func states(b Build) []string {
	var out []string
	for _, a := range b.Artifacts {
		out = append(out, a.State)
	}
	return out
}

// testBuildState: a record outlives its artifacts and says what became of
// them.
func testBuildState(t *testing.T, s Store) {
	ctx := context.Background()
	for _, v := range []string{"1.0.0", "2.0.0", "3.0.0"} {
		retPublish(t, s, "npm", "web", v, t0, nil)
	}
	putGeneric(t, s, "a", "a")
	putGeneric(t, s, "b", "b")
	recorded := putBuild(t, s, newBuild("web", "1", genArtifact("a"), genArtifact("b"),
		npmArtifact("npm", "web", "1.0.0"), npmArtifact("npm", "web", "2.0.0"), npmArtifact("npm", "web", "3.0.0")))
	want := func(want ...string) {
		t.Helper()
		b, err := s.GetBuild(ctx, "web", "1")
		if err != nil || !slices.Equal(states(b), want) {
			t.Errorf("states = %v, %v; want %v", states(b), err, want)
		}
		for i, a := range b.Artifacts {
			if !slices.Equal(a.Files, recorded.Artifacts[i].Files) {
				t.Errorf("the record of %s %s changed", a.Name, a.Version)
			}
		}
	}
	want("present", "present", "present", "present", "present")
	putGeneric(t, s, "a", "other")
	if _, err := s.DeleteHostedFile(ctx, "gen", "b"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteHostedVersion(ctx, "npm", "web", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutHosted(ctx, HostedPublish{Repo: "npm", Name: "web", Version: &HostedVersion{Version: "2.0.0"},
		Files: []HostedFile{hostedFile("web/-/web-2.0.0.tgz", "rebuilt")}, Redeploy: true, Actor: "ci", Time: t0}); err != nil {
		t.Fatal(err)
	}
	want("changed", "gone", "gone", "changed", "present")
}

func testBuildImage(t *testing.T, s Store) {
	ctx := context.Background()
	one := retManifest(t, s, "oci", "app", "one", "v1", blob.Digest{}, nil, t0)
	two := retManifest(t, s, "oci", "app", "two", "v2", blob.Digest{}, nil, t0)
	b := putBuild(t, s, newBuild("app", "1", imageArtifact("", "v1"), imageArtifact(OCIDigestVersion(two), "")))
	byTag := b.Artifacts[slices.IndexFunc(b.Artifacts, func(a BuildArtifact) bool { return a.Tag != "" })]
	if byTag.Version != OCIDigestVersion(one) || byTag.Tag != "v1" || !slices.Equal(states(b), []string{"present", "present"}) {
		t.Fatalf("artifacts = %+v", b.Artifacts)
	}
	// The tag moves; the image recorded is still there.
	retManifest(t, s, "oci", "app", "two", "v1", blob.Digest{}, nil, t0.Add(time.Hour))
	if b, err := s.GetBuild(ctx, "app", "1"); err != nil || !slices.Equal(states(b), []string{"present", "present"}) {
		t.Errorf("after the tag moved: %v, %v", states(b), err)
	}
	if _, err := s.DeleteOCIManifest(ctx, OCIManifestDelete{Repo: "oci", Name: "app", Digest: one}); err != nil {
		t.Fatal(err)
	}
	b, err := s.GetBuild(ctx, "app", "1")
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range b.Artifacts {
		if want := map[string]string{"v1": "gone", "": "present"}[a.Tag]; a.State != want {
			t.Errorf("%s %s is %s, want %s", a.Tag, a.Version, a.State, want)
		}
	}
}

// testBuildClaim: a name's builds are recorded only by who knows whose it
// is, and the claim comes free with the last build.
func testBuildClaim(t *testing.T, s Store) {
	ctx := context.Background()
	retPublish(t, s, "npm", "web", "1.0.0", t0, nil)
	retPublish(t, s, "npm", "api", "1.0.0", t0, nil)
	putBuild(t, s, newBuild("ci", "1", npmArtifact("npm", "web", "1.0.0")))
	theirs := newBuild("ci", "2", npmArtifact("npm", "api", "1.0.0"))
	if _, _, err := s.PutBuild(ctx, theirs, claimOf(theirs)); !errors.Is(err, ErrBuildClaimed) || !errors.Is(err, ErrConflict) {
		t.Errorf("another package's build = %v", err)
	}
	// Not even to read back one that is there.
	same := newBuild("ci", "1", npmArtifact("npm", "api", "1.0.0"))
	if b, _, err := s.PutBuild(ctx, same, claimOf(same)); !errors.Is(err, ErrBuildClaimed) || b.Name != "" {
		t.Errorf("another package's repeat = %+v, %v", b, err)
	}
	if _, created, err := s.PutBuild(ctx, theirs, BuildClaim{"npm", "web"}); err != nil || !created {
		t.Errorf("with the name's claim = %v, %v", created, err)
	}
	for _, n := range []string{"1", "2"} {
		if err := s.DeleteBuild(ctx, "ci", n); err != nil {
			t.Fatal(err)
		}
	}
	putBuild(t, s, theirs)
}

// testBuildConcurrent: of many requests for one build one records it and
// the others get that record; of two packages after one name one gets it.
func testBuildConcurrent(t *testing.T, s Store) {
	ctx := context.Background()
	retPublish(t, s, "npm", "web", "1.0.0", t0, nil)
	retPublish(t, s, "npm", "api", "1.0.0", t0, nil)
	const n = 8
	var wg sync.WaitGroup
	builds, created, errs := make([]Build, 2*n), make([]bool, 2*n), make([]error, 2*n)
	for i := range 2 * n {
		wg.Go(func() {
			b := newBuild("one", "1", npmArtifact("npm", "web", "1.0.0"))
			if i >= n {
				b = newBuild("two", "1", npmArtifact("npm", []string{"web", "api"}[i%2], "1.0.0"))
			}
			b.Revision = fmt.Sprint(i)
			builds[i], created[i], errs[i] = s.PutBuild(ctx, b, claimOf(b))
		})
	}
	wg.Wait()
	first := 0
	for i := range n {
		if errs[i] != nil || !sameBuild(builds[i], builds[0]) {
			t.Errorf("request %d = %+v, %v; the first got %+v", i, builds[i], errs[i], builds[0])
		}
		if created[i] {
			first++
		}
	}
	if first != 1 {
		t.Errorf("%d requests recorded the build", first)
	}
	claim, err := s.BuildNameClaim(ctx, "two")
	if err != nil {
		t.Fatal(err)
	}
	for i := n; i < 2*n; i++ {
		if mine := claim.Package == []string{"web", "api"}[i%2]; mine != (errs[i] == nil) || !mine && !errors.Is(errs[i], ErrBuildClaimed) {
			t.Errorf("request %d (name goes to %s) = %v", i, claim.Package, errs[i])
		}
	}
}

func numbers(bs []Build) string {
	var out []string
	for _, b := range bs {
		out = append(out, b.Name+b.Number)
	}
	return strings.Join(out, " ")
}

func testBuildList(t *testing.T, s Store) {
	ctx := context.Background()
	// prod's 1.0.0 is a copy of dev's; other's has other bytes.
	for _, r := range []string{"dev", "prod", "other"} {
		content := "same"
		if r == "other" {
			content = r
		}
		if _, err := s.PutHosted(ctx, HostedPublish{Repo: r, Name: "web", Version: &HostedVersion{Version: "1.0.0"},
			Files: []HostedFile{hostedFile("web/-/web-1.0.0.tgz", content)}, Actor: "ci", Time: t0}); err != nil {
			t.Fatal(err)
		}
	}
	retPublish(t, s, "dev", "web", "2.0.0", t0, nil)
	d := retManifest(t, s, "oci", "app", "one", "v1", blob.Digest{}, nil, t0)
	putBuild(t, s, newBuild("a", "1", npmArtifact("dev", "web", "1.0.0")))
	putBuild(t, s, newBuild("a", "2", npmArtifact("dev", "web", "2.0.0"), imageArtifact("", "v1")))
	last := putBuild(t, s, newBuild("b", "1", npmArtifact("other", "web", "1.0.0")))

	files := func(repo string) []PromotedFile {
		fs, err := s.ListHostedFiles(ctx, HostedFileFilter{Repo: repo, Name: "web", Version: "1.0.0"})
		if err != nil {
			t.Fatal(err)
		}
		return PromotedFiles(fs)
	}
	unit := func(repo, version string, files []PromotedFile) *BuildUnit {
		return &BuildUnit{Repo: repo, Ecosystem: "npm", Name: "web", Version: version, Files: files}
	}
	image := BuildUnit{Repo: "oci-prod", Ecosystem: "oci", Name: "app", Version: OCIDigestVersion(d)}
	for name, tc := range map[string]struct {
		f       BuildFilter
		want    string
		matched string // Of the first.
	}{
		"all":                     {BuildFilter{}, "b1 a2 a1", ""},
		"limit":                   {BuildFilter{Limit: 2}, "b1 a2", ""},
		"before":                  {BuildFilter{BeforeID: last.ID}, "a2 a1", ""},
		"name":                    {BuildFilter{Name: "a", Limit: 1}, "a2", ""},
		"unstorable":              {BuildFilter{Name: "\x00"}, "", ""},
		"readable":                {BuildFilter{Readable: []string{"oci", "other"}}, "b1 a2", ""},
		"nothing readable":        {BuildFilter{Readable: []string{}}, "", ""},
		"version":                 {BuildFilter{Unit: unit("dev", "1.0.0", files("dev"))}, "a1", "dev"},
		"promoted copy":           {BuildFilter{Unit: unit("prod", "1.0.0", files("prod"))}, "a1", "dev"},
		"copy, source hidden":     {BuildFilter{Unit: unit("prod", "1.0.0", files("prod")), Readable: []string{"prod"}}, "", ""},
		"deleted version":         {BuildFilter{Unit: unit("dev", "1.0.0", nil)}, "a1", "dev"},
		"other bytes":             {BuildFilter{Unit: unit("other", "1.0.0", files("other"))}, "b1", "other"},
		"version of another name": {BuildFilter{Name: "b", Unit: unit("dev", "1.0.0", files("dev"))}, "", ""},
		"never recorded":          {BuildFilter{Unit: unit("prod", "2.0.0", nil)}, "", ""},
		"image by digest":         {BuildFilter{Unit: &image}, "a2", "oci"},
	} {
		got, err := s.ListBuilds(ctx, tc.f)
		if err != nil || got == nil || numbers(got) != tc.want {
			t.Errorf("%s: %q, %v; want %q", name, numbers(got), err, tc.want)
			continue
		}
		if tc.matched != "" && !slices.Equal(got[0].Matched, []string{tc.matched}) {
			t.Errorf("%s: matched %v, want %s", name, got[0].Matched, tc.matched)
		}
		for _, b := range got {
			if len(b.Artifacts) == 0 || b.Artifacts[0].Files != nil || b.Artifacts[0].Repo == "" {
				t.Errorf("%s: %s%s artifacts = %+v", name, b.Name, b.Number, b.Artifacts)
			}
		}
	}
}

func testBuildRecentUnits(t *testing.T, s Store) {
	ctx := context.Background()
	for _, v := range []string{"1.0.0", "2.0.0", "3.0.0"} {
		retPublish(t, s, "npm", "web", v, t0, nil)
		putBuild(t, s, newBuild("web", v, npmArtifact("npm", "web", v)))
	}
	retPublish(t, s, "npm", "api", "1.0.0", t0, nil)
	putGeneric(t, s, "a", "a")
	// Another name's last build is its own.
	putBuild(t, s, newBuild("api", "1", npmArtifact("npm", "api", "1.0.0"), npmArtifact("npm", "web", "3.0.0"), genArtifact("a")))
	for _, tc := range []struct {
		repo string
		last int
		want string
	}{
		{"npm", 0, ""},
		{"npm", 1, "api@1.0.0 web@3.0.0"},
		{"npm", 2, "api@1.0.0 web@2.0.0 web@3.0.0"},
		{"npm", 9, "api@1.0.0 web@1.0.0 web@2.0.0 web@3.0.0"},
		{"gen", 1, "a@"},
		{"other", 9, ""},
	} {
		us, err := s.RecentBuildUnits(ctx, tc.repo, tc.last)
		var got []string
		for _, u := range us {
			got = append(got, u.Name+"@"+u.Version)
		}
		if err != nil || strings.Join(got, " ") != tc.want {
			t.Errorf("%s, last %d: %v, %v; want %s", tc.repo, tc.last, got, err, tc.want)
		}
	}
}

// testBuildRetention: the conditional deletes keep what a recent build
// recorded after the plan was made.
func testBuildRetention(t *testing.T, s Store) {
	ctx := context.Background()
	for i, v := range []string{"1.0.0", "2.0.0", "3.0.0"} {
		retPublish(t, s, "npm", "web", v, t0.Add(time.Duration(i)*time.Hour), nil)
	}
	f := putGeneric(t, s, "a", "a")
	putBuild(t, s, newBuild("web", "1", npmArtifact("npm", "web", "1.0.0"), genArtifact("a")))
	c := retVersionCond("npm", "web", "1.0.0", t0)
	c.KeepBuilds = 1
	_, err := s.DeleteHostedVersionIf(ctx, c)
	retKept(t, err, KeptBuild)
	fc := HostedFileCond{Repo: "gen", Path: "a", Digest: f.Digest, CreatedAt: t0, AgeBefore: retFar(), KeepBuilds: 1}
	_, err = s.DeleteHostedFileIf(ctx, fc)
	retKept(t, err, KeptBuild)
	// A newer build of the name takes its place.
	putBuild(t, s, newBuild("web", "2", npmArtifact("npm", "web", "3.0.0")))
	c.KeepBuilds = 2
	_, err = s.DeleteHostedVersionIf(ctx, c)
	retKept(t, err, KeptBuild)
	c.KeepBuilds = 1
	if _, err := s.DeleteHostedVersionIf(ctx, c); err != nil {
		t.Errorf("version of an old build = %v", err)
	}
	if _, err := s.DeleteHostedFileIf(ctx, fc); err != nil {
		t.Errorf("file of an old build = %v", err)
	}
}

func testBuildRetentionOCI(t *testing.T, s Store) {
	ctx := context.Background()
	child := retManifest(t, s, "oci", "app", "child", "", blob.Digest{}, nil, t0)
	index := retManifest(t, s, "oci", "app", "index", "v1", blob.Digest{}, []OCIRef{{Kind: OCIRefManifest, Digest: child}}, t0)
	sig := retManifest(t, s, "oci", "app", "sig", "", index, nil, t0)
	retManifest(t, s, "oci", "app", "new", "v2", blob.Digest{}, nil, t0.Add(time.Hour))
	putBuild(t, s, newBuild("app", "1", imageArtifact("", "v1")))
	tc := OCITagCond{Repo: "oci", Name: "app", Tag: "v1", Digest: index, UpdatedAt: t0, UpdatedBefore: retFar(), KeepNewer: 1, KeepBuilds: 1}
	retKept(t, s.DeleteOCITagIf(ctx, tc), KeptBuild)
	tc.KeepBuilds = 0
	if err := s.DeleteOCITagIf(ctx, tc); err != nil {
		t.Fatal(err)
	}
	// Untagged, the build alone keeps the image, its platforms and its
	// signature.
	mc := func(d blob.Digest, builds int) OCIManifestCond {
		return OCIManifestCond{Repo: "oci", Name: "app", Digest: d, CreatedBefore: retFar(), UnusedBefore: retFar(), KeepBuilds: builds}
	}
	_, err := s.DeleteOCIManifestIf(ctx, mc(index, 1))
	retKept(t, err, KeptBuild)
	for _, d := range []blob.Digest{child, sig} {
		if _, err := s.DeleteOCIManifestIf(ctx, mc(d, 1)); !errors.Is(err, ErrRetentionKept) {
			t.Errorf("a manifest of the image = %v", err)
		}
	}
	if _, err := s.DeleteOCIManifestIf(ctx, mc(index, 0)); err != nil {
		t.Errorf("without the protection = %v", err)
	}
}

// testBuildRetentionRace: when a build is recorded while retention deletes,
// either the build has the version and it is kept, or it is gone and the
// build is refused.
func testBuildRetentionRace(t *testing.T, s Store) {
	ctx := context.Background()
	retPublish(t, s, "npm", "web", "9.0.0", t0.Add(time.Hour), nil)
	for i := range 20 {
		v := fmt.Sprintf("1.0.%d", i)
		retPublish(t, s, "npm", "web", v, t0, nil)
		c := retVersionCond("npm", "web", v, t0)
		c.KeepBuilds = 1
		b := newBuild("n"+v, "1", npmArtifact("npm", "web", v))
		var wg sync.WaitGroup
		var delErr, putErr error
		wg.Go(func() { _, delErr = s.DeleteHostedVersionIf(ctx, c) })
		wg.Go(func() { _, _, putErr = s.PutBuild(ctx, b, claimOf(b)) })
		wg.Wait()
		_, err := s.GetHostedVersion(ctx, "npm", "web", v)
		switch {
		case putErr == nil && errors.Is(delErr, ErrRetentionKept) && err == nil:
		case errors.Is(putErr, ErrNotFound) && delErr == nil && errors.Is(err, ErrNotFound):
		default:
			t.Fatalf("%s: delete %v, record %v, version %v", v, delErr, putErr, err)
		}
	}
}

// testBuildDetails: what a build says of itself and of what it used comes
// back as it was stored, in one order, and too much of it is refused.
func testBuildDetails(t *testing.T, s Store) {
	ctx := context.Background()
	retPublish(t, s, "npm", "web", "1.0.0", t0, nil)
	a := npmArtifact("npm", "web", "1.0.0")
	a.Module = "ui"
	b := newBuild("web", "1", a)
	d := blob.Sum([]byte("log4j"))
	b.BuildDetails = BuildDetails{FinishedAt: t0.Add(90*time.Second + 7*time.Nanosecond), VCSURL: "https://git.example/web.git", Branch: "main",
		AgentName: "jenkins", AgentVersion: "2.4", Environment: map[string]string{"OS": "linux", "EMPTY": ""},
		Issues: []BuildIssue{{Key: "WEB-2", URL: "https://issues.example/WEB-2", Summary: "second"}, {Key: "WEB-1"}},
		Dependencies: []BuildDependency{
			{Module: "ui", Name: "zlib", Version: "1.3"},
			{Module: "ui", Repo: "npm", Name: "left-pad", Version: "1.3.0", Digest: d, Scope: "dev"},
			{Module: "ui", Name: "zlib", Version: "1.3"}, // Twice: kept once.
			{Name: "tool"},
		}}
	want := b.BuildDetails
	want.FinishedAt = us(want.FinishedAt)
	want.Dependencies = []BuildDependency{{Name: "tool"}, want.Dependencies[1], want.Dependencies[0]}
	check := func(what string, got Build) {
		t.Helper()
		g := got.BuildDetails
		if !g.FinishedAt.Equal(want.FinishedAt) || g.VCSURL != want.VCSURL || g.Branch != want.Branch || g.AgentName != want.AgentName || g.AgentVersion != want.AgentVersion ||
			!maps.Equal(g.Environment, want.Environment) || !slices.Equal(g.Issues, want.Issues) || !slices.Equal(g.Dependencies, want.Dependencies) {
			t.Errorf("%s: details = %+v\nwant %+v", what, g, want)
		}
		if len(got.Artifacts) != 1 || got.Artifacts[0].Module != "ui" {
			t.Errorf("%s: artifacts = %+v", what, got.Artifacts)
		}
	}
	check("stored", putBuild(t, s, b))
	got, err := s.GetBuild(ctx, "web", "1")
	if err != nil {
		t.Fatal(err)
	}
	check("read", got)
	// A build that says nothing reads as one.
	plain := putBuild(t, s, newBuild("web", "2", npmArtifact("npm", "web", "1.0.0")))
	if got, err := s.GetBuild(ctx, "web", "2"); err != nil || !got.BuildDetails.IsZero() || !plain.BuildDetails.IsZero() || got.Artifacts[0].Module != "" {
		t.Errorf("a plain build = %+v, %v", got.BuildDetails, err)
	}
	for name, change := range map[string]func(*BuildDetails){
		"too many dependencies": func(d *BuildDetails) { d.Dependencies = make([]BuildDependency, MaxBuildDependencies+1) },
		"a nameless dependency": func(d *BuildDetails) { d.Dependencies = []BuildDependency{{Version: "1"}} },
		"a long value":          func(d *BuildDetails) { d.Branch = strings.Repeat("b", MaxBuildDetailBytes+1) },
		"a NUL":                 func(d *BuildDetails) { d.AgentName = "a\x00" },
		"an empty variable":     func(d *BuildDetails) { d.Environment = map[string]string{"": "x"} },
		"an empty issue":        func(d *BuildDetails) { d.Issues = []BuildIssue{{Summary: "x"}} },
		"finished too early":    func(d *BuildDetails) { d.FinishedAt = t0.Add(-time.Second) },
		"too many variables": func(d *BuildDetails) {
			d.Environment = map[string]string{}
			for i := range MaxBuildEnvironment + 1 {
				d.Environment[fmt.Sprint("V", i)] = "x"
			}
		},
	} {
		bad := newBuild("web", "3", npmArtifact("npm", "web", "1.0.0"))
		change(&bad.BuildDetails)
		if _, _, err := s.PutBuild(ctx, bad, claimOf(bad)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s = %v", name, err)
		}
	}
	if _, err := s.GetBuild(ctx, "web", "3"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a refused build was stored: %v", err)
	}
}

func TestSecretEnvironment(t *testing.T) {
	for name, value := range map[string]string{"NPM_TOKEN": "x", "aws_secret_access_key": "x", "DB_PASSWORD": "", "GITHUB_AUTH": "x", "SIGNING_KEY_ID": "x",
		"MIRROR": "https://user:" + "pw@host/", "HEADER": "Bearer abc", "PEM": "-----BEGIN PRIVATE KEY-----", "DATABASE_DSN": "x"} {
		if !SecretEnvironment(name, value) {
			t.Errorf("%s=%s is taken as no secret", name, value)
		}
	}
	for name, value := range map[string]string{"RUNNER_OS": "Linux", "PWD": "/work", "CI": "true", "URL": "https://host/path@v1", "GIT_URL": "https://git.example/a.git", "NODE_VERSION": "22"} {
		if SecretEnvironment(name, value) {
			t.Errorf("%s=%s is taken as a secret", name, value)
		}
	}
}
