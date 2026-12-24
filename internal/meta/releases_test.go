package meta

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
)

func TestPostgresReleases(t *testing.T) {
	testDSN(t)
	for name, fn := range ReleaseConformance {
		t.Run(name, func(t *testing.T) { t.Parallel(); fn(t, autoPin(newTestPostgres(t))) })
	}
}

func newRelease(name, version string, es ...BuildArtifact) Release {
	return Release{Name: name, Version: version, Entries: es, CreatedAt: t0.Add(time.Hour), CreatedBy: "ci"}
}

func releaseClaim(r Release) BuildClaim { return BuildClaim{r.Entries[0].Repo, r.Entries[0].Name} }

func sealTest(r Release, installID string) ([]byte, []byte, error) {
	return fmt.Appendf(nil, "%s %s %s %d", installID, r.Name, r.Version, len(r.Entries)), []byte("sig"), nil
}

// sameRelease takes no files and nil files for the same.
func sameRelease(a, b Release) bool { return fmt.Sprintf("%+v", a) == fmt.Sprintf("%+v", b) }

func putRelease(t *testing.T, s Store, r Release) Release {
	t.Helper()
	got, created, err := s.PutRelease(context.Background(), r, releaseClaim(r), sealTest)
	if err != nil || !created {
		t.Fatalf("PutRelease %s %s = %v, %v", r.Name, r.Version, created, err)
	}
	return got
}

func testReleaseRecord(t *testing.T, s Store) {
	ctx := context.Background()
	retPublish(t, s, "npm", "web", "1.0.0", t0, nil)
	putGeneric(t, s, "web/1.zip", "zip")
	d := retManifest(t, s, "oci", "app", "one", "v1", blob.Digest{}, nil, t0)
	r := newRelease("suite", "2026.1", npmArtifact("npm", "web", "1.0.0"), genArtifact("web/1.zip"), imageArtifact("", "v1"))
	if _, err := s.ReleaseNameClaim(ctx, "suite"); !errors.Is(err, ErrNotFound) {
		t.Errorf("claim of a new name = %v", err)
	}
	got := putRelease(t, s, r)
	gc, err := s.GCState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if want := gc.InstallID + " suite 2026.1 3"; got.ID == 0 || string(got.Manifest) != want || string(got.Signatures) != "sig" || gc.InstallID == "" {
		t.Errorf("stored = %+v, want manifest %q", got, want)
	}
	if e := got.Entries; len(e) != 3 || e[0].Repo != "gen" || len(e[0].Files) != 1 || e[1].Repo != "npm" || len(e[1].Files) != 1 ||
		e[2].Version != OCIDigestVersion(d) || e[2].Tag != "v1" || e[2].State != BuildArtifactPresent {
		t.Fatalf("entries = %+v", got.Entries)
	}
	if read, err := s.GetRelease(ctx, "suite", "2026.1"); err != nil || !sameRelease(read, got) {
		t.Errorf("GetRelease = %+v, %v; want %+v", read, err, got)
	}
	if c, err := s.ReleaseNameClaim(ctx, "suite"); err != nil || c != (BuildClaim{"npm", "web"}) {
		t.Errorf("claim = %+v, %v", c, err)
	}
	// Made once: a second one is answered with the first, unchecked.
	again, created, err := s.PutRelease(ctx, newRelease("suite", "2026.1", npmArtifact("npm", "nope", "9")), releaseClaim(r), sealTest)
	if err != nil || created || !sameRelease(again, got) {
		t.Errorf("second PutRelease = %+v, %v, %v", again, created, err)
	}
	other := newRelease("suite", "2026.2", genArtifact("web/1.zip"))
	if _, _, err := s.PutRelease(ctx, other, releaseClaim(other), sealTest); !errors.Is(err, ErrReleaseClaimed) || !errors.Is(err, ErrConflict) {
		t.Errorf("another package's release = %v", err)
	}
	// It outlives its versions and says what became of them.
	if _, err := s.DeleteHostedVersion(ctx, "npm", "web", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	putGeneric(t, s, "web/1.zip", "other")
	read, err := s.GetRelease(ctx, "suite", "2026.1")
	if err != nil || !slices.Equal(states(Build{Artifacts: read.Entries}), []string{"changed", "gone", "present"}) || !reflect.DeepEqual(read.Entries[0].Files, got.Entries[0].Files) {
		t.Errorf("after changes: %+v, %v", read.Entries, err)
	}
	for _, id := range [][2]string{{"suite", "3"}, {"nope", "1"}, {"web\x00", "1"}} {
		if _, err := s.GetRelease(ctx, id[0], id[1]); !errors.Is(err, ErrNotFound) {
			t.Errorf("GetRelease %q = %v", id, err)
		}
	}
}

func testReleaseRefused(t *testing.T, s Store) {
	ctx := context.Background()
	retPublish(t, s, "npm", "web", "1.0.0", t0, nil)
	if _, err := s.PutHosted(ctx, HostedPublish{Repo: "npm", Name: "empty", Version: &HostedVersion{Version: "1"}, Actor: "ci", Time: t0}); err != nil {
		t.Fatal(err)
	}
	web := npmArtifact("npm", "web", "1.0.0")
	wrong := web
	wrong.Files = []PromotedFile{{Path: "web/-/web-1.0.0.tgz", Digest: blob.Sum([]byte("other"))}}
	many := make([]BuildArtifact, MaxReleaseEntries+1)
	for i := range many {
		many[i] = npmArtifact("npm", "web", fmt.Sprint(i))
	}
	for name, tc := range map[string]struct {
		r    Release
		kind error
	}{
		"missing":    {newRelease("r", "1", web, npmArtifact("npm", "web", "2")), ErrNotFound},
		"other":      {newRelease("r", "1", wrong), ErrBuildArtifactChanged},
		"twice":      {newRelease("r", "1", web, web), ErrInvalid},
		"no files":   {newRelease("r", "1", npmArtifact("npm", "empty", "1")), ErrInvalid},
		"no entry":   {newRelease("r", "1"), ErrInvalid},
		"too many":   {newRelease("r", "1", many...), ErrInvalid},
		"no version": {newRelease("r", "", web), ErrInvalid},
	} {
		if _, _, err := s.PutRelease(ctx, tc.r, BuildClaim{"npm", "web"}, sealTest); !errors.Is(err, tc.kind) {
			t.Errorf("%s: %v, want %v", name, err, tc.kind)
		}
	}
	boom := errors.New("boom")
	if _, _, err := s.PutRelease(ctx, newRelease("r", "1", web), BuildClaim{"npm", "web"}, func(Release, string) ([]byte, []byte, error) { return nil, nil, boom }); !errors.Is(err, boom) {
		t.Errorf("failing seal = %v", err)
	}
	if _, _, err := s.PutRelease(ctx, newRelease("r", "1", web), BuildClaim{}, sealTest); !errors.Is(err, ErrInvalid) {
		t.Errorf("no claim = %v", err)
	}
	// What was refused left no claim.
	if _, err := s.ReleaseNameClaim(ctx, "r"); !errors.Is(err, ErrNotFound) {
		t.Errorf("claim = %v", err)
	}
}

// testReleaseConcurrentCreate: of many requests for one release one makes it
// and the others get that one.
func testReleaseConcurrentCreate(t *testing.T, s Store) {
	retPublish(t, s, "npm", "web", "1.0.0", t0, nil)
	const n = 8
	var wg sync.WaitGroup
	got, created, errs := make([]Release, n), make([]bool, n), make([]error, n)
	for i := range n {
		wg.Go(func() {
			r := newRelease("one", "1", npmArtifact("npm", "web", "1.0.0"))
			r.CreatedBy = fmt.Sprint(i)
			got[i], created[i], errs[i] = s.PutRelease(context.Background(), r, releaseClaim(r), sealTest)
		})
	}
	wg.Wait()
	first := 0
	for i := range n {
		if errs[i] != nil || !sameRelease(got[i], got[0]) {
			t.Errorf("request %d = %+v, %v; want %+v", i, got[i], errs[i], got[0])
		}
		if created[i] {
			first++
		}
	}
	if first != 1 {
		t.Errorf("%d requests made the release", first)
	}
}

func testReleaseList(t *testing.T, s Store) {
	ctx := context.Background()
	retPublish(t, s, "npm", "web", "1.0.0", t0, nil)
	putGeneric(t, s, "a", "a")
	putRelease(t, s, newRelease("a", "1", npmArtifact("npm", "web", "1.0.0")))
	putRelease(t, s, newRelease("b", "1", genArtifact("a")))
	last := putRelease(t, s, newRelease("a", "2", npmArtifact("npm", "web", "1.0.0"), genArtifact("a")))
	for name, tc := range map[string]struct {
		f    ReleaseFilter
		want string
	}{
		"all":              {ReleaseFilter{}, "a2 b1 a1"},
		"limit":            {ReleaseFilter{Limit: 1}, "a2"},
		"before":           {ReleaseFilter{BeforeID: last.ID}, "b1 a1"},
		"name":             {ReleaseFilter{Name: "a"}, "a2 a1"},
		"unstorable":       {ReleaseFilter{Name: "\x00"}, ""},
		"readable":         {ReleaseFilter{Readable: []string{"gen"}}, "a2 b1"},
		"nothing readable": {ReleaseFilter{Readable: []string{}}, ""},
	} {
		got, err := s.ListReleases(ctx, tc.f)
		var names []string
		for _, r := range got {
			names = append(names, r.Name+r.Version)
			if len(r.Entries) == 0 || r.Entries[0].Files != nil || r.Manifest != nil {
				t.Errorf("%s: %+v", name, r)
			}
		}
		if err != nil || got == nil || strings.Join(names, " ") != tc.want {
			t.Errorf("%s: %v, %v; want %q", name, names, err, tc.want)
		}
	}
}

// releaseOf makes a release of two npm versions, a generic file and an image,
// and returns it with its promotion to prod-npm, prod-gen and prod.
func releaseOf(t *testing.T, s Store) (Release, ReleasePromotion) {
	t.Helper()
	api := publishForPromotion(t, s, "npm", "api", "1.0.0", "ci", t0, "api/-/api-1.0.0.tgz", "api")
	web := publishForPromotion(t, s, "npm", "web", "1.0.0", "ci", t0, "web/-/web-1.0.0.tgz", "web")
	putGeneric(t, s, "web/1.zip", "zip")
	img := pushOCIImage(t, s, "one")
	image := imageArtifact("", "1.0")
	image.Repo = "staging"
	r := putRelease(t, s, newRelease("suite", "1", npmArtifact("npm", "web", "1.0.0"), npmArtifact("npm", "api", "1.0.0"), genArtifact("web/1.zip"), image))
	// By repository: gen, npm api, npm web, staging.
	f, err := s.GetHostedFile(context.Background(), "gen", "web/1.zip")
	if err != nil {
		t.Fatal(err)
	}
	ap, wp, ip := promotion(s, "npm", "prod-npm", "api", "1.0.0", api), promotion(s, "npm", "prod-npm", "web", "1.0.0", web), img.promotion(t, s)
	fp := FilePromotion{From: "gen", To: "prod-gen", Path: f.Path, ToPath: f.Path, Expect: f, Actor: "promoter", Time: t0.Add(time.Hour)}
	return r, ReleasePromotion{ReleaseID: r.ID, Actor: "promoter", Time: t0.Add(time.Hour), Units: []ReleaseUnit{{File: &fp}, {Hosted: &ap}, {Hosted: &wp}, {OCI: &ip}}}
}

func testReleasePromote(t *testing.T, s Store) {
	ctx := context.Background()
	r, p := releaseOf(t, s)
	res, err := s.PromoteRelease(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	for i, u := range res.Units {
		if u.Unchanged || u.Promotion.ID == 0 || res.Record.Targets[i] != (ReleaseTarget{p.Units[i].To(), u.Promotion.ID}) {
			t.Errorf("unit %d = %+v, record %+v", i, u, res.Record.Targets[i])
		}
	}
	for _, repo := range []string{"prod-npm", "prod-gen"} {
		if fs, err := s.ListHostedFiles(ctx, HostedFileFilter{Repo: repo}); err != nil || len(fs) != map[string]int{"prod-npm": 2, "prod-gen": 1}[repo] {
			t.Errorf("%s holds %v, %v", repo, fs, err)
		}
	}
	if d, err := s.GetOCITag(ctx, "prod", "app", "1.0"); err != nil || OCIDigestVersion(d) != r.Entries[3].Version {
		t.Errorf("prod's tag = %s, %v", d, err)
	}
	if c, err := s.GetHostedClaim(ctx, "prod-npm", "web"); err != nil || c.ClaimedBy != "promoter" {
		t.Errorf("claim = %+v, %v", c, err)
	}
	if log, err := s.ListPromotions(ctx, PromotionFilter{}); err != nil || len(log) != 4 {
		t.Errorf("log = %v, %v", log, err)
	}
	got, err := s.GetRelease(ctx, "suite", "1")
	if err != nil || len(got.Promotions) != 1 || !reflect.DeepEqual(got.Promotions[0], res.Record) || res.Record.ID == 0 {
		t.Errorf("recorded %+v, %v; want %+v", got.Promotions, err, res.Record)
	}

	// Again: nothing to do, and nothing recorded. The image's target is as the
	// first promotion left it, not as p judged it.
	p.Units[3].OCI.Judged = OCITargetState{}
	again, err := s.PromoteRelease(ctx, p)
	if err != nil || again.Record.ID != 0 || slices.ContainsFunc(again.Units, func(u ReleaseUnitResult) bool { return !u.Unchanged || u.Promotion.ID != 0 }) {
		t.Errorf("again = %+v, %v", again, err)
	}
	// What was deleted since comes back, alone.
	if _, err := s.DeleteHostedVersion(ctx, "prod-npm", "web", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	third, err := s.PromoteRelease(ctx, p)
	if err != nil || third.Record.ID == 0 || third.Units[2].Unchanged || !third.Units[1].Unchanged {
		t.Errorf("third = %+v, %v", third, err)
	}
	if got, err := s.GetRelease(ctx, "suite", "1"); err != nil || len(got.Promotions) != 2 || got.Promotions[0].ID != third.Record.ID {
		t.Errorf("promotions = %+v, %v", got.Promotions, err)
	}
	p.ReleaseID = 99
	if _, err := s.PromoteRelease(ctx, p); !errors.Is(err, ErrNotFound) {
		t.Errorf("no such release = %v", err)
	}
}

// testReleaseAllOrNothing: whatever is wrong with one unit, no unit is
// promoted.
func testReleaseAllOrNothing(t *testing.T, s Store) {
	ctx := context.Background()
	_, p := releaseOf(t, s)
	nothing := func(what string) {
		t.Helper()
		log, err := s.ListPromotions(ctx, PromotionFilter{})
		if err != nil || len(log) != 0 {
			t.Errorf("%s: log = %v, %v", what, log, err)
		}
		for _, repo := range []string{"prod-npm", "prod-gen"} {
			if fs, err := s.ListHostedFiles(ctx, HostedFileFilter{Repo: repo, Prefix: "web/"}); err != nil || slices.ContainsFunc(fs, func(f HostedFile) bool { return f.CreatedBy == "ci" && f.Name == "web" }) {
				t.Errorf("%s: %s holds %v, %v", what, repo, fs, err)
			}
		}
		if _, err := s.GetOCITag(ctx, "prod", "app", "1.0"); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: prod has the tag: %v", what, err)
		}
		if _, err := s.GetHostedClaim(ctx, "prod-npm", "api"); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: a claim is left: %v", what, err)
		}
		if r, err := s.GetRelease(ctx, "suite", "1"); err != nil || len(r.Promotions) != 0 {
			t.Errorf("%s: recorded %v, %v", what, r.Promotions, err)
		}
	}
	unit := func(err error) int {
		if ue := (*ReleaseUnitError)(nil); errors.As(err, &ue) {
			return ue.Index
		}
		return -1
	}
	quota := func(limit int64) {
		p.Units[1].Hosted.MaxBytes, p.Units[2].Hosted.MaxBytes = limit, limit
	}
	// Each version fits alone, both do not.
	quota(5)
	var qe *QuotaError
	if _, err := s.PromoteRelease(ctx, p); !errors.As(err, &qe) || qe.Repo != "prod-npm" {
		t.Errorf("over quota = %v", err)
	}
	nothing("quota")
	quota(0)
	ns := map[string]int64{"web": 1}
	p.Units[0].File.NamespaceMaxBytes = ns
	if _, err := s.PromoteRelease(ctx, p); HostedNamespace("web/1.zip") == "web" && !errors.As(err, &qe) {
		t.Errorf("over a namespace quota = %v", err)
	}
	nothing("namespace quota")
	p.Units[0].File.NamespaceMaxBytes = nil

	publishForPromotion(t, s, "prod-npm", "web", "1.0.0", "someone", t0, "web/-/web-1.0.0.tgz", "different")
	var ee *ExistsError
	if _, err := s.PromoteRelease(ctx, p); !errors.As(err, &ee) || unit(err) != 2 {
		t.Errorf("version held = %v", err)
	}
	nothing("held")
	if _, err := s.DeleteHostedVersion(ctx, "prod-npm", "web", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	p.Units[3].OCI.Judged = OCITargetState{Tags: []OCITargetTag{{Tag: "1.0", Digest: blob.Sum([]byte("x"))}}}
	if _, err := s.PromoteRelease(ctx, p); !errors.Is(err, ErrTargetChanged) || unit(err) != 3 {
		t.Errorf("image target changed = %v", err)
	}
	nothing("target changed")
	p.Units[3].OCI.Judged = OCITargetState{}
	putGeneric(t, s, "web/1.zip", "rebuilt")
	if _, err := s.PromoteRelease(ctx, p); !errors.Is(err, ErrSourceChanged) {
		t.Errorf("source changed = %v", err)
	}
	nothing("source changed")
	putGeneric(t, s, "web/1.zip", "zip")
	if _, err := s.DeleteHostedVersion(ctx, "npm", "web", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PromoteRelease(ctx, p); !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrSourceChanged) {
		t.Errorf("source gone = %v", err)
	}
	nothing("source gone")
}

// testReleaseSharedImage: two tags of one image, judged against the same
// target, do not see each other's writes as a change.
func testReleaseSharedImage(t *testing.T, s Store) {
	ctx := context.Background()
	img := pushOCIImage(t, s, "one")
	idx := img.index
	if _, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: idx, Refs: []OCIRef{{OCIRefManifest, img.platform.Digest}}, Tag: "latest", MoveTag: true, Actor: "ci", Time: t0}); err != nil {
		t.Fatal(err)
	}
	one, two := imageArtifact("", "1.0"), imageArtifact("", "latest")
	one.Repo, two.Repo = "staging", "staging"
	r := putRelease(t, s, newRelease("app", "1", one, two))
	judged := OCITargetState{Manifests: []OCITargetManifest{{Digest: idx.Digest}}, Links: []OCITargetLink{{Digest: img.layer}},
		Tags: []OCITargetTag{{Tag: "1.0"}, {Tag: "latest"}}, Referrers: []OCITargetList{{Of: idx.Digest, Limit: 10}}}
	a, b := img.promotion(t, s), img.promotion(t, s)
	b.Version, b.Tags[1].Tag = "latest", "latest"
	a.Judged, b.Judged = judged, judged
	res, err := s.PromoteRelease(ctx, ReleasePromotion{ReleaseID: r.ID, Units: []ReleaseUnit{{OCI: &a}, {OCI: &b}}, Actor: "promoter", Time: t0})
	if err != nil || res.Units[0].Unchanged || res.Units[1].Unchanged {
		t.Fatalf("PromoteRelease = %+v, %v", res, err)
	}
	for _, tag := range []string{"1.0", "latest"} {
		if d, err := s.GetOCITag(ctx, "prod", "app", tag); err != nil || d != idx.Digest {
			t.Errorf("tag %s = %s, %v", tag, d, err)
		}
	}
}

// testReleasePinned: only what the release pins is promoted under its name.
func testReleasePinned(t *testing.T, s Store) {
	ctx := context.Background()
	_, p := releaseOf(t, s)
	v2 := publishForPromotion(t, s, "npm", "web", "2.0.0", "ci", t0, "web/-/web-2.0.0.tgz", "web2")
	other := promotion(s, "npm", "prod-npm", "web", "2.0.0", v2)
	rebuilt := publishForPromotion(t, s, "elsewhere", "api", "1.0.0", "ci", t0, "api/-/api-1.0.0.tgz", "rebuilt")
	changed := promotion(s, "npm", "prod-npm", "api", "1.0.0", rebuilt)
	move := *p.Units[2].Hosted
	move.Move = true
	chain := *p.Units[2].Hosted
	chain.To = "gen"
	for name, units := range map[string][]ReleaseUnit{
		"fewer":           p.Units[:3],
		"another version": {p.Units[0], p.Units[1], {Hosted: &other}, p.Units[3]},
		"other bytes":     {p.Units[0], {Hosted: &changed}, p.Units[2], p.Units[3]},
		"another order":   {p.Units[0], p.Units[2], p.Units[1], p.Units[3]},
		"a move":          {p.Units[0], p.Units[1], {Hosted: &move}, p.Units[3]},
		"twice":           {p.Units[0], p.Units[1], p.Units[1], p.Units[3]},
		"a source":        {p.Units[0], p.Units[1], {Hosted: &chain}, p.Units[3]},
		"nothing in one":  {p.Units[0], p.Units[1], {}, p.Units[3]},
		"none":            nil,
	} {
		q := p
		q.Units = units
		if _, err := s.PromoteRelease(ctx, q); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if log, err := s.ListPromotions(ctx, PromotionFilter{}); err != nil || len(log) != 0 {
		t.Errorf("log = %v, %v", log, err)
	}
}

// testReleasePromoteConcurrent: releases that share versions, promoted at
// once, in and against each other's order, copy each version once.
func testReleasePromoteConcurrent(t *testing.T, s Store) {
	ctx := context.Background()
	const versions, each = 6, 4
	var as []BuildArtifact
	var units []ReleaseUnit
	for i := range versions {
		name := fmt.Sprintf("p%d", i)
		fs := publishForPromotion(t, s, "npm", name, "1.0.0", "ci", t0, name+"/-/a.tgz", name)
		p := promotion(s, "npm", []string{"prod-b", "prod-a"}[i%2], name, "1.0.0", fs)
		as, units = append(as, npmArtifact("npm", name, "1.0.0")), append(units, ReleaseUnit{Hosted: &p})
	}
	one, two := putRelease(t, s, newRelease("one", "1", as...)), putRelease(t, s, newRelease("two", "1", as[2:]...))
	var wg sync.WaitGroup
	errs := make([]error, 3*each)
	for i := range each {
		wg.Go(func() {
			_, errs[3*i] = s.PromoteRelease(ctx, ReleasePromotion{ReleaseID: one.ID, Units: units, Actor: "a", Time: t0})
		})
		wg.Go(func() {
			_, errs[3*i+1] = s.PromoteRelease(ctx, ReleasePromotion{ReleaseID: two.ID, Units: units[2:], Actor: "b", Time: t0})
		})
		wg.Go(func() {
			_, err := s.PromoteHosted(ctx, *units[i].Hosted)
			if ee := (*ExistsError)(nil); !errors.As(err, &ee) {
				errs[3*i+2] = err
			}
		})
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("request %d: %v", i, err)
		}
	}
	if log, err := s.ListPromotions(ctx, PromotionFilter{}); err != nil || len(log) != versions {
		t.Errorf("%d promotions logged, %v; want %d", len(log), err, versions)
	}
	for _, r := range []string{"one", "two"} {
		if got, err := s.GetRelease(ctx, r, "1"); err != nil || len(got.Promotions) != 1 {
			t.Errorf("release %s has promotions %+v, %v", r, got.Promotions, err)
		}
	}
}

// TestPostgresReleaseEvents: each version has its event, and the release one
// after them.
func TestPostgresReleaseEvents(t *testing.T) {
	pg, f := newWebhookStore(t)
	s := autoPin(pg)
	_, p := releaseOf(t, s)
	f.take()
	if _, err := s.PromoteRelease(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	es := f.take()
	if len(es) != 5 {
		t.Fatalf("events = %+v", es)
	}
	for _, e := range es[:4] {
		if e.Type != EventPromoted {
			t.Errorf("event = %+v", e)
		}
	}
	if e := es[4]; e.Type != EventReleasePromoted || e.Name != "suite" || e.Version != "1" || e.Actor != "promoter" ||
		!slices.Equal(e.Repos, []string{"prod", "prod-gen", "prod-npm", "gen", "npm", "staging"}) {
		t.Errorf("event = %+v", e)
	}
	p.Units[3].OCI.Judged = OCITargetState{}
	if _, err := s.PromoteRelease(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	if es := f.take(); len(es) != 0 {
		t.Errorf("a promotion that did nothing has events %+v", es)
	}
}
