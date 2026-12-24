package meta

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/coord"
)

// TestPostgresPromotions runs the promotion conformance suite against
// Postgres.
func TestPostgresPromotions(t *testing.T) {
	testDSN(t)
	for name, fn := range PromotionConformance {
		t.Run(name, func(t *testing.T) { t.Parallel(); fn(t, autoPin(newTestPostgres(t))) })
	}
}

// publishForPromotion publishes version of name in repo with files (by
// path and content), as actor at, and returns the files as stored.
func publishForPromotion(t *testing.T, s Store, repo, name, version, actor string, at time.Time, files ...string) []HostedFile {
	t.Helper()
	var fs []HostedFile
	for i := 0; i+1 < len(files); i += 2 {
		fs = append(fs, hostedFile(files[i], files[i+1]))
	}
	_, err := s.PutHosted(context.Background(), HostedPublish{Repo: repo, Name: name,
		Version:  &HostedVersion{Version: version, Metadata: []byte(`{"name": "` + name + `", "version": "` + version + `"}`), Deprecated: "old"},
		Files:    fs,
		DistTags: map[string]string{"latest": version},
		Claim:    true, Redeploy: true, Actor: actor, Time: at})
	if err != nil {
		t.Fatalf("publish %s %s %s: %v", repo, name, version, err)
	}
	got, err := s.ListHostedFiles(context.Background(), HostedFileFilter{Repo: repo, Name: name})
	if err != nil {
		t.Fatal(err)
	}
	var out []HostedFile
	for _, f := range got {
		if f.Version == version {
			out = append(out, f)
		}
	}
	return out
}

// promotion is a promotion of version of name from from to to that
// expects the files expect and the source version row as s holds it now
// (none when it holds none).
func promotion(s Store, from, to, name, version string, expect []HostedFile) HostedPromotion {
	v, _ := s.GetHostedVersion(context.Background(), from, name, version)
	return HostedPromotion{From: from, To: to, Name: name, Version: version, Expect: expect, ExpectVersion: v,
		Claim: true, Actor: "promoter", Time: t0.Add(time.Hour)}
}

func testPromotions(t *testing.T, s Store) {
	ctx := context.Background()
	if ps, err := s.ListPromotions(ctx, PromotionFilter{}); err != nil || ps == nil || len(ps) != 0 {
		t.Fatalf("empty log = %v, %v", ps, err)
	}
	src := publishForPromotion(t, s, "staging", "@acme/lib", "1.0.0", "ci", t0, "@acme/lib/-/lib-1.0.0.tgz", "tarball")

	res, err := s.PromoteHosted(ctx, promotion(s, "staging", "prod", "@acme/lib", "1.0.0", src))
	if err != nil {
		t.Fatal(err)
	}
	p := res.Promotion
	if p.ID == 0 || p.From != "staging" || p.To != "prod" || p.Name != "@acme/lib" || p.Version != "1.0.0" || p.Move || p.Replaced ||
		p.Actor != "promoter" || !p.Time.Equal(us(t0.Add(time.Hour))) || len(p.Files) != 1 ||
		p.Files[0].Path != src[0].Path || p.Files[0].Digest != src[0].Digest || p.Files[0].Size != src[0].Size {
		t.Errorf("promotion = %+v", p)
	}
	if len(res.Superseded) != 0 || len(res.Removed) != 0 {
		t.Errorf("superseded %v, removed %v", res.Superseded, res.Removed)
	}
	if res.Version.Repo != "prod" || res.Version.Version != "1.0.0" || len(res.Files) != 1 || res.Files[0].Repo != "prod" {
		t.Errorf("result version %+v files %+v", res.Version, res.Files)
	}

	// The copy keeps the source's rows: metadata, deprecation, publish
	// time and publisher, for the version and its files.
	v, err := s.GetHostedVersion(ctx, "prod", "@acme/lib", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if !sameJSON(t, v.Metadata, []byte(`{"name": "@acme/lib", "version": "1.0.0"}`)) || v.Deprecated != "old" ||
		!v.CreatedAt.Equal(us(t0)) || v.CreatedBy != "ci" {
		t.Errorf("promoted version = %+v", v)
	}
	f, err := s.GetHostedFile(ctx, "prod", src[0].Path)
	if err != nil {
		t.Fatal(err)
	}
	if f.Name != "@acme/lib" || f.Version != "1.0.0" || f.Digest != src[0].Digest || f.Size != src[0].Size ||
		f.ContentType != src[0].ContentType || !slices.Equal(f.SHA1, src[0].SHA1) || !slices.Equal(f.SHA512, src[0].SHA512) ||
		!f.CreatedAt.Equal(us(t0)) || f.CreatedBy != "ci" {
		t.Errorf("promoted file = %+v", f)
	}
	// The target claims the name; the source keeps everything, dist-tags
	// are not copied.
	if c, err := s.GetHostedClaim(ctx, "prod", "@acme/lib"); err != nil || c.ClaimedBy != "promoter" {
		t.Errorf("claim = %+v, %v", c, err)
	}
	if tags, err := s.GetHostedDistTags(ctx, "prod", "@acme/lib"); err != nil || len(tags) != 0 {
		t.Errorf("target dist-tags = %v, %v", tags, err)
	}
	if _, err := s.GetHostedVersion(ctx, "staging", "@acme/lib", "1.0.0"); err != nil {
		t.Errorf("source version after a copy: %v", err)
	}
	if tags, _ := s.GetHostedDistTags(ctx, "staging", "@acme/lib"); tags["latest"] != "1.0.0" {
		t.Errorf("source dist-tags = %v", tags)
	}

	// Without Claim, no claim; a second package into a third repository.
	other := publishForPromotion(t, s, "staging", "other", "2.0", "ci", t0, "other/2.0/a.whl", "a", "other/2.0/b.tar.gz", "b")
	np := promotion(s, "staging", "qa", "other", "2.0", other)
	np.Claim = false
	if _, err := s.PromoteHosted(ctx, np); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetHostedClaim(ctx, "qa", "other"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unclaimed promotion claimed: %v", err)
	}
	if fs, _ := s.ListHostedFiles(ctx, HostedFileFilter{Repo: "qa"}); !slices.Equal(paths(fs), []string{"other/2.0/a.whl", "other/2.0/b.tar.gz"}) {
		t.Errorf("qa files = %v", paths(fs))
	}

	// The log, newest first, filtered by repository (either side), name
	// and cursor, and limited.
	all, err := s.ListPromotions(ctx, PromotionFilter{})
	if err != nil || len(all) != 2 || all[0].Name != "other" || all[1].Name != "@acme/lib" {
		t.Fatalf("log = %+v, %v", all, err)
	}
	if len(all[0].Files) != 2 || all[0].Files[0].Path != "other/2.0/a.whl" || all[0].Files[1].Digest != other[1].Digest {
		t.Errorf("logged files = %+v", all[0].Files)
	}
	if !all[1].Time.Equal(us(t0.Add(time.Hour))) || all[1].Actor != "promoter" {
		t.Errorf("logged = %+v", all[1])
	}
	for _, tc := range []struct {
		f    PromotionFilter
		want []string
	}{
		{PromotionFilter{Repo: "staging"}, []string{"other", "@acme/lib"}},
		{PromotionFilter{Repo: "prod"}, []string{"@acme/lib"}},
		{PromotionFilter{Repo: "qa"}, []string{"other"}},
		{PromotionFilter{Repo: "nowhere"}, nil},
		{PromotionFilter{Name: "@acme/lib"}, []string{"@acme/lib"}},
		{PromotionFilter{Repo: "qa", Name: "@acme/lib"}, nil},
		{PromotionFilter{BeforeID: all[0].ID}, []string{"@acme/lib"}},
		{PromotionFilter{Limit: 1}, []string{"other"}},
		{PromotionFilter{Readable: []string{"staging", "prod"}}, []string{"@acme/lib"}},
		{PromotionFilter{Readable: []string{"staging", "prod"}, Limit: 1}, []string{"@acme/lib"}},
		{PromotionFilter{Readable: []string{"staging", "prod", "qa"}}, []string{"other", "@acme/lib"}},
		{PromotionFilter{Readable: []string{"prod"}}, nil},
		{PromotionFilter{Readable: []string{"staging"}}, nil},
		{PromotionFilter{Readable: []string{"staging", "prod"}, Repo: "qa"}, nil},
		{PromotionFilter{Readable: []string{}}, nil},
		{PromotionFilter{Readable: []string{"\xff"}}, nil},
		{PromotionFilter{Repo: "bad\x00"}, nil},
		{PromotionFilter{Name: "\xff"}, nil},
	} {
		got, err := s.ListPromotions(ctx, tc.f)
		if err != nil || got == nil {
			t.Errorf("%+v: %v, %v", tc.f, got, err)
			continue
		}
		var names []string
		for _, p := range got {
			names = append(names, p.Name)
		}
		if !slices.Equal(names, tc.want) {
			t.Errorf("%+v = %v, want %v", tc.f, names, tc.want)
		}
	}
}

func testPromotionMove(t *testing.T, s Store) {
	ctx := context.Background()
	src := publishForPromotion(t, s, "staging", "lib", "1.0.0", "ci", t0, "lib/-/lib-1.0.0.tgz", "one")
	publishForPromotion(t, s, "staging", "lib", "1.1.0", "ci", t0, "lib/-/lib-1.1.0.tgz", "two")
	if err := s.SetHostedDistTag(ctx, "staging", "lib", "stable", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	p := promotion(s, "staging", "prod", "lib", "1.0.0", src)
	p.Move = true
	res, err := s.PromoteHosted(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Promotion.Move || !slices.Equal(paths(res.Removed), []string{"lib/-/lib-1.0.0.tgz"}) {
		t.Errorf("move = %+v", res)
	}
	// The source loses the version, its file and the tags naming it; its
	// other version stays.
	if _, err := s.GetHostedVersion(ctx, "staging", "lib", "1.0.0"); !errors.Is(err, ErrNotFound) {
		t.Errorf("moved version still in source: %v", err)
	}
	if _, err := s.GetHostedFile(ctx, "staging", "lib/-/lib-1.0.0.tgz"); !errors.Is(err, ErrNotFound) {
		t.Errorf("moved file still in source: %v", err)
	}
	if tags, _ := s.GetHostedDistTags(ctx, "staging", "lib"); tags["stable"] != "" || tags["latest"] != "1.1.0" {
		t.Errorf("source tags = %v", tags)
	}
	if _, err := s.GetHostedVersion(ctx, "staging", "lib", "1.1.0"); err != nil {
		t.Errorf("other version: %v", err)
	}
	if _, err := s.GetHostedFile(ctx, "prod", "lib/-/lib-1.0.0.tgz"); err != nil {
		t.Errorf("moved file not in target: %v", err)
	}
	log, _ := s.ListPromotions(ctx, PromotionFilter{Repo: "prod"})
	if len(log) != 1 || !log[0].Move {
		t.Errorf("log = %+v", log)
	}
	// A second move finds nothing to move.
	if _, err := s.PromoteHosted(ctx, p); !errors.Is(err, ErrNotFound) {
		t.Errorf("move again: %v, want ErrNotFound", err)
	}
}

func testPromotionConflicts(t *testing.T, s Store) {
	ctx := context.Background()
	src := publishForPromotion(t, s, "staging", "pkg", "1.0", "ci", t0, "pkg/1.0/a.whl", "new-a", "pkg/1.0/b.whl", "new-b")
	// The target holds the version already, with another file set.
	old := publishForPromotion(t, s, "prod", "pkg", "1.0", "old-ci", t0.Add(-time.Hour), "pkg/1.0/a.whl", "old-a", "pkg/1.0/c.whl", "old-c")

	// Without Redeploy: an *ExistsError naming the version, nothing
	// written, no log row.
	_, err := s.PromoteHosted(ctx, promotion(s, "staging", "prod", "pkg", "1.0", src))
	var exists *ExistsError
	if !errors.As(err, &exists) || !errors.Is(err, ErrConflict) || exists.Repo != "prod" || exists.Version != "1.0" || exists.Path != "" {
		t.Fatalf("existing version: %v", err)
	}
	if fs, _ := s.ListHostedFiles(ctx, HostedFileFilter{Repo: "prod"}); !slices.Equal(paths(fs), paths(old)) || fs[0].Digest != old[0].Digest {
		t.Errorf("a refused promotion wrote: %v", paths(fs))
	}
	if log, _ := s.ListPromotions(ctx, PromotionFilter{}); len(log) != 0 {
		t.Errorf("a refused promotion was logged: %+v", log)
	}

	// With Redeploy: the version takes the source's values and files;
	// c.whl, which the source lacks, is superseded.
	p := promotion(s, "staging", "prod", "pkg", "1.0", src)
	p.Redeploy = true
	res, err := s.PromoteHosted(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Promotion.Replaced || !slices.Equal(paths(res.Superseded), []string{"pkg/1.0/c.whl"}) {
		t.Errorf("redeploy = %+v", res)
	}
	fs, _ := s.ListHostedFiles(ctx, HostedFileFilter{Repo: "prod"})
	if !slices.Equal(paths(fs), []string{"pkg/1.0/a.whl", "pkg/1.0/b.whl"}) || fs[0].Digest != src[0].Digest || fs[0].CreatedBy != "ci" {
		t.Errorf("redeployed files = %+v", fs)
	}
	if v, _ := s.GetHostedVersion(ctx, "prod", "pkg", "1.0"); v.CreatedBy != "ci" || !v.CreatedAt.Equal(us(t0)) {
		t.Errorf("redeployed version = %+v", v)
	}

	// A file path the target holds under another version: an
	// *ExistsError naming the path without Redeploy; replaced with it.
	taken := publishForPromotion(t, s, "staging", "other", "1.0", "ci", t0, "shared/path.bin", "mine")
	publishForPromotion(t, s, "prod2", "squatter", "9.9", "x", t0, "shared/path.bin", "theirs")
	_, err = s.PromoteHosted(ctx, promotion(s, "staging", "prod2", "other", "1.0", taken))
	if !errors.As(err, &exists) || exists.Path != "shared/path.bin" {
		t.Fatalf("taken path: %v", err)
	}
	if _, err := s.GetHostedVersion(ctx, "prod2", "other", "1.0"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a refused promotion left its version: %v", err)
	}
	if _, err := s.GetHostedClaim(ctx, "prod2", "other"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a refused promotion left its claim: %v", err)
	}
	p = promotion(s, "staging", "prod2", "other", "1.0", taken)
	p.Redeploy = true
	if res, err := s.PromoteHosted(ctx, p); err != nil || !res.Promotion.Replaced {
		t.Fatalf("redeploy over a taken path = %+v, %v", res, err)
	}
	if f, _ := s.GetHostedFile(ctx, "prod2", "shared/path.bin"); f.Name != "other" || f.Digest != taken[0].Digest {
		t.Errorf("taken path now = %+v", f)
	}
}

func testPromotionValidation(t *testing.T, s Store) {
	ctx := context.Background()
	src := publishForPromotion(t, s, "staging", "lib", "1.0.0", "ci", t0, "lib/-/lib-1.0.0.tgz", "one")
	good := promotion(s, "staging", "prod", "lib", "1.0.0", src)
	for name, mod := range map[string]func(p *HostedPromotion){
		"no from":         func(p *HostedPromotion) { p.From = "" },
		"no to":           func(p *HostedPromotion) { p.To = "" },
		"no name":         func(p *HostedPromotion) { p.Name = "" },
		"no version":      func(p *HostedPromotion) { p.Version = "" },
		"no actor":        func(p *HostedPromotion) { p.Actor = "" },
		"same repository": func(p *HostedPromotion) { p.To = p.From },
		"no time":         func(p *HostedPromotion) { p.Time = time.Time{} },
		"bad name":        func(p *HostedPromotion) { p.Name = "a\x00b" },
		"bad actor":       func(p *HostedPromotion) { p.Actor = "\xff" },
		"empty path":      func(p *HostedPromotion) { p.Expect = []HostedFile{{}} },
		"bad path":        func(p *HostedPromotion) { p.Expect = []HostedFile{{Path: "a\x00"}} },
		"path twice":      func(p *HostedPromotion) { p.Expect = []HostedFile{src[0], src[0]} },
	} {
		p := good
		mod(&p)
		if _, err := s.PromoteHosted(ctx, p); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}

	// A missing source version.
	missing := good
	missing.Version = "9.9.9"
	if _, err := s.PromoteHosted(ctx, missing); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing version: %v", err)
	}

	// The source files differ from what the caller judged: a digest, a
	// size, a missing file, an extra file. Nothing is written.
	changed := func(mod func([]HostedFile) []HostedFile) HostedPromotion {
		p := good
		p.Expect = mod(slices.Clone(src))
		return p
	}
	for name, p := range map[string]HostedPromotion{
		"digest": changed(func(fs []HostedFile) []HostedFile { fs[0].Digest = hostedFile("x", "other").Digest; return fs }),
		"size":   changed(func(fs []HostedFile) []HostedFile { fs[0].Size++; return fs }),
		"fewer":  changed(func([]HostedFile) []HostedFile { return nil }),
		"more":   changed(func(fs []HostedFile) []HostedFile { return append(fs, hostedFile("lib/-/extra.tgz", "x")) }),
		"path":   changed(func(fs []HostedFile) []HostedFile { fs[0].Path = "lib/-/renamed.tgz"; return fs }),
	} {
		_, err := s.PromoteHosted(ctx, p)
		if !errors.Is(err, ErrSourceChanged) || !errors.Is(err, ErrConflict) {
			t.Errorf("%s: %v, want ErrSourceChanged", name, err)
		}
	}
	if _, err := s.GetHostedVersion(ctx, "prod", "lib", "1.0.0"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a refused promotion wrote the version: %v", err)
	}
	if _, err := s.GetHostedClaim(ctx, "prod", "lib"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a refused promotion claimed the name: %v", err)
	}
	if !strings.Contains(ErrSourceChanged.Error(), "changed") {
		t.Errorf("ErrSourceChanged = %v", ErrSourceChanged)
	}
}

func testPromotionConcurrent(t *testing.T, s Store) {
	ctx := context.Background()
	src := publishForPromotion(t, s, "staging", "lib", "1.0.0", "ci", t0, "lib/-/lib-1.0.0.tgz", "one")

	// Two promotions of the same version into the same repository: one
	// winner, the other an *ExistsError, one log row.
	const n = 8
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := range n {
		wg.Go(func() { _, errs[i] = s.PromoteHosted(ctx, promotion(s, "staging", "prod", "lib", "1.0.0", src)) })
	}
	wg.Wait()
	wins := 0
	for _, err := range errs {
		var exists *ExistsError
		switch {
		case err == nil:
			wins++
		case !errors.As(err, &exists):
			t.Errorf("loser: %v, want an *ExistsError", err)
		}
	}
	if wins != 1 {
		t.Errorf("%d winners, want 1", wins)
	}
	if log, _ := s.ListPromotions(ctx, PromotionFilter{}); len(log) != 1 {
		t.Errorf("%d log rows, want 1", len(log))
	}

	// Promotions in opposite directions and a delete of the source racing
	// a move: every outcome is a clean success or a clean error.
	a := publishForPromotion(t, s, "east", "pkg", "1.0", "ci", t0, "pkg/1.0/a.whl", "a")
	b := publishForPromotion(t, s, "west", "pkg", "1.0", "ci", t0, "pkg/1.0/a.whl", "a")
	var e1, e2, e3 error
	wg.Go(func() {
		p := promotion(s, "east", "west", "pkg", "1.0", a)
		p.Redeploy = true
		_, e1 = s.PromoteHosted(ctx, p)
	})
	wg.Go(func() {
		p := promotion(s, "west", "east", "pkg", "1.0", b)
		p.Redeploy, p.Move = true, true
		_, e2 = s.PromoteHosted(ctx, p)
	})
	wg.Go(func() { _, e3 = s.DeleteHostedVersion(ctx, "east", "pkg", "1.0") })
	wg.Wait()
	for i, err := range []error{e1, e2, e3} {
		if err != nil && !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrConflict) {
			t.Errorf("racer %d: %v", i, err)
		}
	}
}

// testPromotionJudgedRow checks that the version row copied is the one
// judged: a deprecation or a byte-identical redeploy (same files, new
// publish time) between the judgement and the promotion is
// ErrSourceChanged, and nothing is written.
func testPromotionJudgedRow(t *testing.T, s Store) {
	ctx := context.Background()
	src := publishForPromotion(t, s, "staging", "lib", "1.0.0", "ci", t0, "lib/-/lib-1.0.0.tgz", "one")
	for name, change := range map[string]func(){
		"deprecated": func() {
			if err := s.SetHostedDeprecated(ctx, "staging", "lib", "1.0.0", "use 2"); err != nil {
				t.Fatal(err)
			}
		},
		"redeployed": func() {
			publishForPromotion(t, s, "staging", "lib", "1.0.0", "someone", t0.Add(time.Minute), "lib/-/lib-1.0.0.tgz", "one")
		},
	} {
		p := promotion(s, "staging", "prod", "lib", "1.0.0", src)
		change()
		if _, err := s.PromoteHosted(ctx, p); !errors.Is(err, ErrSourceChanged) {
			t.Errorf("%s: %v, want ErrSourceChanged", name, err)
		}
	}
	if _, err := s.GetHostedVersion(ctx, "prod", "lib", "1.0.0"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a refused promotion wrote the version: %v", err)
	}
	// Judged again, it promotes.
	if _, err := s.PromoteHosted(ctx, promotion(s, "staging", "prod", "lib", "1.0.0", src)); err != nil {
		t.Errorf("promotion of the current row: %v", err)
	}
}

// testPromotionForget checks that a promotion creating or replacing the
// target's copy removes the cached decisions of the coordinates it names,
// under every rule set, and keeps those of other versions: a decision
// cached before the target held the version was reached on other bytes.
func testPromotionForget(t *testing.T, s Store) {
	ctx := context.Background()
	c := mustCoord(t, "npm:lib@1.0.0")
	other := mustCoord(t, "npm:lib@2.0.0")
	put := func(cs ...coord.Coordinates) {
		for _, c := range cs {
			for _, hash := range []string{"rules-a", "rules-b"} {
				if err := s.PutDecision(ctx, Decision{Coordinates: c, RuleSetHash: hash, Verdict: "deny", Reason: "young",
					DecidedAt: t0, ExpiresAt: t0.Add(24 * time.Hour)}); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	cached := func(c coord.Coordinates, hash string) bool {
		_, err := s.GetDecision(ctx, c, hash, t0.Add(time.Hour))
		return err == nil
	}
	put(c, other)
	src := publishForPromotion(t, s, "staging", "lib", "1.0.0", "ci", t0, "lib/-/lib-1.0.0.tgz", "one")
	p := promotion(s, "staging", "prod", "lib", "1.0.0", src)
	p.Forget, p.Redeploy = []coord.Coordinates{c}, true
	if _, err := s.PromoteHosted(ctx, p); err != nil {
		t.Fatal(err)
	}
	if cached(c, "rules-a") || cached(c, "rules-b") {
		t.Error("a promotion that created the target's copy kept decisions cached before it existed")
	}
	put(c)
	if _, err := s.PromoteHosted(ctx, p); err != nil {
		t.Fatal(err)
	}
	if cached(c, "rules-a") || cached(c, "rules-b") {
		t.Error("a replacing promotion kept the decisions of the version")
	}
	if !cached(other, "rules-a") {
		t.Error("a replacing promotion forgot another version's decisions")
	}
	bad := p
	bad.Forget = []coord.Coordinates{{Ecosystem: "npm", Name: "lib"}}
	if _, err := s.PromoteHosted(ctx, bad); !errors.Is(err, ErrInvalid) {
		t.Errorf("forget without a version: %v", err)
	}
}

func TestPromotedFilesJSON(t *testing.T) {
	in := []PromotedFile{{Path: "a/b.tgz", Digest: hostedFile("a", "x").Digest, Size: 1}}
	b, err := encodePromotedFiles(in)
	if err != nil {
		t.Fatal(err)
	}
	out, err := decodePromotedFiles(b)
	if err != nil || !slices.Equal(out, in) {
		t.Errorf("round trip = %+v, %v", out, err)
	}
	if empty, err := encodePromotedFiles(nil); err != nil || string(empty) != "[]" {
		t.Errorf("no files = %s, %v", empty, err)
	}
	for _, bad := range []string{`{`, `[{"sha256":"zz"}]`} {
		if _, err := decodePromotedFiles([]byte(bad)); err == nil {
			t.Errorf("decode %s succeeded", bad)
		}
	}
}
