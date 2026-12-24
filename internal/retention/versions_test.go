package retention

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"path"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// agree checks that every way to judge the units of block is the same: the
// dry run's would_delete, the delete run's deletes, and each unit's own
// conditional delete, which must refuse on its own what the plan keeps. build
// makes the same content for a block each time; plan returns its units, and
// kind is the kind of unit to compare. It returns what was deleted, sorted, as
// "name version".
func agree(t *testing.T, block config.RepositoryRetention, kind string, build func(*config.RepositoryRetention) *env, plan func(*env, *planner) []unit) []string {
	t.Helper()
	names := func(items []meta.RetentionItem) []string {
		var out []string
		for _, it := range items {
			if it.Kind == kind {
				out = append(out, it.Name+" "+it.Version)
			}
		}
		return sorted(out...)
	}
	e := build(&block)
	dry := names(e.items(e.mustRun(meta.RetentionModeDryRun, false).ID, meta.RetentionWouldDelete))
	if got := e.versionsLeft(kind); len(got) != len(build(&block).versionsLeft(kind)) {
		t.Fatalf("%+v: the dry run deleted", block)
	}
	rep := e.apply()
	deleted := names(e.items(rep.ID, meta.RetentionDeleted))
	if !slices.Equal(dry, deleted) || len(e.items(rep.ID, meta.RetentionKeptOnRecheck)) != 0 {
		t.Errorf("%+v:\ndry run %v\ndeleted %v\nkept on recheck %v", block, dry, deleted, e.items(rep.ID, meta.RetentionKeptOnRecheck))
	}

	// Under the lock alone: what the plan keeps is refused, then what it
	// nominates goes.
	e = build(&block)
	run := &Run{r: e.r, ctx: t.Context(), asOf: e.clk.Now(), since: e.clk.Now().Add(-365 * day)}
	units := plan(e, run.planner(e.repos[0]))
	var locked []string
	for _, nominated := range []bool{false, true} {
		for _, u := range units {
			if u.kind != kind || u.nominated() != nominated || u.apply == nil {
				continue
			}
			err := u.apply(t.Context())
			var kept *meta.RetentionKeptError
			switch {
			case err == nil:
				locked = append(locked, u.name+" "+u.version)
			case !errors.As(err, &kept):
				t.Fatal(err)
			}
		}
	}
	if locked = sorted(locked...); !slices.Equal(locked, deleted) {
		t.Errorf("%+v:\nunder the lock %v\ndeleted        %v", block, locked, deleted)
	}
	return deleted
}

// versionsLeft lists what the first repository holds of kind.
func (e *env) versionsLeft(kind string) []string {
	if kind == meta.RetentionKindTag {
		return e.tags("app")
	}
	var out []string
	for _, name := range []string{"app", "lib"} {
		for _, v := range e.versions(e.repos[0].Name, name) {
			out = append(out, name+" "+v)
		}
	}
	return out
}

// globAny is a second reading of the patterns for versions without a slash.
func globAny(patterns []string, v string) bool {
	if len(patterns) == 0 {
		return true
	}
	return slices.ContainsFunc(patterns, func(p string) bool {
		ok, err := path.Match(p, v)
		return err == nil && ok
	})
}

// TestVersionsAgree checks versions alone and combined with every other key
// that selects or ranks versions, over random content: the plan, the dry run
// and the re-check under the lock agree with each other and with a separate
// reading of the rules, and the block deletes a subset of what it deletes
// without the key.
func TestVersionsAgree(t *testing.T) {
	type published struct {
		name, version string
		age           time.Duration
	}
	rng := rand.New(rand.NewPCG(492, 1)) //nolint:gosec // Reproducible test content.
	deletes := 0
	for round := range 6 {
		var content []published
		for _, name := range []string{"app", "lib"} {
			for i := range 14 {
				v := fmt.Sprintf("%d.%d.0", 1+i/7, i%7) + []string{"", "-nightly.1", "-rc.1", "-dev", "+nightly"}[rng.IntN(5)]
				content = append(content, published{name, v, time.Duration(2+rng.IntN(60)) * day})
			}
		}
		// The tag protects one version of each package, which still counts.
		tagged := func(p published) bool { return p == content[0] || p == content[14] }
		build := func(b *config.RepositoryRetention) *env {
			c := *b
			e := newEnv(t, hostedRepo("staging", config.FormatNPM, &c))
			for _, p := range content {
				var tags []string
				if tagged(p) {
					tags = []string{"latest"}
				}
				e.publish("staging", p.name, p.version, p.age, tags...)
			}
			return e
		}
		plan := func(_ *env, p *planner) []unit {
			var out []unit
			for _, name := range []string{"app", "lib"} {
				if !p.inScope(name) {
					continue
				}
				us, err := p.planHostedPackage(t.Context(), name)
				if err != nil {
					t.Fatal(err)
				}
				out = append(out, us...)
			}
			return out
		}
		for _, base := range []config.RepositoryRetention{{KeepLast: 1}, {KeepLast: 3}, {OlderThan: days(20)}, {KeepLast: 2, OlderThan: days(20)}, {KeepLast: 2, Order: config.RetentionOrderVersion}} {
			for _, versions := range [][]string{nil, {"*-nightly*"}, {"1.*", "*-dev"}, {"none"}, {"*"}} {
				for _, typ := range []string{"", config.RetentionPrerelease, config.RetentionRelease} {
					for _, packages := range [][]string{nil, {"li*"}} {
						b := base
						b.Versions, b.ReleaseType, b.Packages = versions, typ, packages
						var want []string
						for _, name := range []string{"app", "lib"} {
							if !globAny(packages, name) {
								continue
							}
							var judged []published
							for _, p := range content {
								// Of these versions a '-' alone makes a pre-release.
								pre := strings.Contains(p.version, "-")
								if p.name == name && globAny(versions, p.version) && (typ == "" || pre == (typ == config.RetentionPrerelease)) {
									judged = append(judged, p)
								}
							}
							newer := func(a, b published) bool {
								if a.age != b.age {
									return a.age < b.age
								}
								return a.version > b.version
							}
							if b.Order != "" {
								// Versions of a package differ in major.minor, one digit each.
								newer = func(a, b published) bool { return a.version[:3] > b.version[:3] }
							}
							for _, p := range judged {
								n := 0
								for _, q := range judged {
									if q != p && newer(q, p) {
										n++
									}
								}
								if n >= max(b.KeepLast, 1) && !tagged(p) && p.age > b.OlderThan.Std() {
									want = append(want, name+" "+p.version)
								}
							}
						}
						got := agree(t, b, meta.RetentionKindVersion, build, plan)
						if !slices.Equal(got, sorted(want...)) {
							t.Fatalf("round %d, %+v:\ndeleted %v\nwant    %v", round, b, got, want)
						}
						deletes += len(got)
						wide := b
						wide.Versions = nil
						e := build(&wide)
						all := e.items(e.mustRun(meta.RetentionModeDryRun, false).ID, meta.RetentionWouldDelete)
						for _, d := range got {
							if !slices.ContainsFunc(all, func(it meta.RetentionItem) bool { return it.Name+" "+it.Version == d }) {
								t.Errorf("%+v deletes %s, which the block without versions keeps", b, d)
							}
						}
					}
				}
			}
		}
	}
	if deletes == 0 {
		t.Error("no block deleted anything")
	}
}

// TestVersionsAgreeOCI is TestVersionsAgree for tags.
func TestVersionsAgreeOCI(t *testing.T) {
	tags := []string{"pr-1", "v1", "pr-2", "latest", "pr-3", "main-1", "v2", "pr-4", "main-2", "pr-5"}
	build := func(b *config.RepositoryRetention) *env {
		c := *b
		e := ociEnv(t, &c, "v*")
		for i, tag := range tags {
			e.push("oci", "app", "m-"+tag, tag, time.Duration(30-i)*day, blob.Digest{})
		}
		return e
	}
	plan := func(e *env, p *planner) []unit {
		img, err := e.store.RetentionOCIImage(t.Context(), "oci", "app")
		if err != nil {
			t.Fatal(err)
		}
		return p.planOCIImage("app", img)
	}
	for _, keep := range []int{1, 2, 4} {
		for _, untagged := range []int{0, 7} {
			for _, versions := range [][]string{nil, {"pr-*"}, {"pr-*", "v1"}, {"main-*", "latest"}, {"sha256:*"}, {"none"}} {
				b := config.RepositoryRetention{KeepLastTags: keep, UntaggedAfter: days(untagged), Versions: versions,
					Protect: config.RetentionProtect{Tags: []string{"latest"}}}
				var judged, want []string // newest first
				for _, tag := range slices.Backward(tags) {
					if globAny(versions, tag) && tag != "latest" && !strings.HasPrefix(tag, "v") {
						judged = append(judged, tag)
					}
				}
				for _, tag := range judged[min(keep, len(judged)):] {
					want = append(want, "app "+tag)
				}
				if got := agree(t, b, meta.RetentionKindTag, build, plan); !slices.Equal(got, sorted(want...)) {
					t.Errorf("%+v deleted %v, want %v", b, got, want)
				}
				// The manifests that go are those of the tags that went.
				e := build(&b)
				e.apply()
				left := len(tags)
				if untagged > 0 {
					left -= len(want)
				}
				if n := len(e.manifests("app")); n != left {
					t.Errorf("%+v left %d manifests, want %d", b, n, left)
				}
			}
		}
	}
}

// nightlies has nightly versions of one package between its releases, oldest
// first, one a day from 60 days ago.
func nightlies(t *testing.T, b *config.RepositoryRetention) *env {
	t.Helper()
	e := newEnv(t, hostedRepo("nightly", config.FormatNPM, b))
	for i, v := range []string{"1.0.0-nightly.1", "1.0.0", "1.1.0-nightly.1", "1.1.0-nightly.2", "1.1.0", "1.2.0-rc.1", "1.2.0-nightly.1", "1.2.0"} {
		var tags []string
		if v == "1.2.0" {
			tags = []string{"latest"}
		}
		e.publish("nightly", "app", v, time.Duration(60-i)*day, tags...)
	}
	return e
}

// TestVersionsRecheck: the conditional delete counts the matching versions
// only, so one that moved back into keep_last since the plan stays, however
// many others are newer.
func TestVersionsRecheck(t *testing.T) {
	for name, b := range map[string]config.RepositoryRetention{
		"versions":          {Versions: []string{"*-nightly*"}, KeepLast: 2},
		"with release_type": {Versions: []string{"*-nightly*", "1.?.0"}, ReleaseType: config.RetentionPrerelease, KeepLast: 2},
		"with packages":     {Versions: []string{"*-nightly*"}, Packages: []string{"a*"}, KeepLast: 2},
	} {
		t.Run(name, func(t *testing.T) {
			e := nightlies(t, &b)
			rep := e.race(meta.RetentionKindVersion, "1.1.0-nightly.1", func() {
				if _, err := e.store.DeleteHostedVersion(t.Context(), "nightly", "app", "1.2.0-nightly.1"); err != nil {
					t.Fatal(err)
				}
			})
			if got := keptReasons(t, e, rep); !slices.Contains(got, "1.1.0-nightly.1 rank") {
				t.Errorf("kept on recheck = %v", got)
			}
			if left := e.versions("nightly", "app"); !slices.Contains(left, "1.1.0-nightly.1") || !slices.Contains(left, "1.1.0-nightly.2") {
				t.Errorf("left %v", left)
			}
		})
	}
}

func TestVersionsRecheckOCI(t *testing.T) {
	e := ociEnv(t, &config.RepositoryRetention{Versions: []string{"pr-*"}, KeepLastTags: 1})
	for i, tag := range []string{"pr-1", "pr-2", "main-1", "main-2"} {
		e.push("oci", "app", tag, tag, time.Duration(20-i)*day, blob.Digest{})
	}
	rep := e.race(meta.RetentionKindTag, "pr-1", func() {
		if _, err := e.store.DeleteOCITag(t.Context(), "oci", "app", "pr-2"); err != nil {
			t.Fatal(err)
		}
	})
	if got := keptReasons(t, e, rep); !slices.Equal(got, []string{"pr-1 rank"}) {
		t.Errorf("kept on recheck = %v", got)
	}
}

func TestVersionsExplain(t *testing.T) {
	const none = "versions: none of the patterns matches"
	e := nightlies(t, &config.RepositoryRetention{Versions: []string{"none", "*-nightly*"}, KeepLast: 3})
	oci := ociEnv(t, &config.RepositoryRetention{Versions: []string{"pr-*"}, KeepLastTags: 1})
	sig := "sha256-" + blob.Sum(nil).Hex() + ".sig"
	for i, tag := range []string{"pr-1", "pr-2", "main", sig} {
		oci.push("oci", "app", tag, tag, time.Duration(20-i)*day, blob.Digest{})
	}
	for _, tc := range []struct {
		e                *env
		repo, version    string
		decision, reason string
		rank             int
	}{
		{e, "nightly", "1.0.0", DecisionKeep, none, 0},
		{e, "nightly", "1.2.0-rc.1", DecisionKeep, none, 0},
		{e, "nightly", "1.2.0-nightly.1", DecisionKeep, "", 1},
		{e, "nightly", "1.0.0-nightly.1", DecisionDelete, "older than min_age; keep_last 3: rank 4; versions *-nightly*", 4},
		{oci, "oci", "main", DecisionKeep, none, 0},
		{oci, "oci", sig, DecisionKeep, "", 0},
		{oci, "oci", "pr-1", DecisionDelete, "older than min_age; keep_last_tags 1: rank 2; versions pr-*", 2},
	} {
		x, err := tc.e.r.Explain(t.Context(), tc.repo, "app", tc.version)
		if err != nil || len(x) != 1 {
			t.Fatalf("%s: %+v, %v", tc.version, x, err)
		}
		if got := x[0]; got.Decision != tc.decision || got.Reason != tc.reason || got.Rank != tc.rank {
			t.Errorf("%s = %+v", tc.version, got)
		}
	}
}

func TestVersionsProtectionsAndArming(t *testing.T) {
	b := &config.RepositoryRetention{KeepLast: 1, Protect: config.RetentionProtect{Versions: []string{"1.1.0-nightly.1"}}}
	e := nightlies(t, b)
	plain := e.r.armHash(e.repos[0])
	e.mustRun(meta.RetentionModeDryRun, false)
	e.clk.Advance(2 * day)
	e.cfg.MaxDeleteFraction = 0.01 // the brake: arming is reported, nothing deleted
	e.build()
	if !e.armedNow("nightly") {
		t.Fatal("the unchanged block is not armed")
	}
	b.Versions = []string{"*-nightly*"}
	if e.r.armHash(e.repos[0]) == plain || e.armedNow("nightly") {
		t.Error("adding versions kept the block armed")
	}
	if err := e.store.SetHostedDistTag(t.Context(), "nightly", "app", "canary", "1.1.0-nightly.2"); err != nil {
		t.Fatal(err)
	}
	e.apply()
	if got := e.versions("nightly", "app"); len(got) != 7 || slices.Contains(got, "1.0.0-nightly.1") {
		t.Errorf("left %v, want all but 1.0.0-nightly.1", got)
	}

	// What validation refuses deletes nothing here either.
	alone := nightlies(t, &config.RepositoryRetention{Versions: []string{"*"}})
	alone.apply()
	if got := alone.versions("nightly", "app"); len(got) != 8 {
		t.Errorf("versions alone left %v", got)
	}
}

// TestVersionsSnapshotBuilds: keep_snapshot_builds trims the builds of the
// matching SNAPSHOT versions only, with a version criterion and alone.
func TestVersionsSnapshotBuilds(t *testing.T) {
	for _, tc := range []struct {
		versions []string
		keepLast int
		want     []string
	}{
		{nil, 0, []string{"snapshot_build 1.0-20261101.120000-1"}},
		{[]string{"1.*"}, 0, []string{"snapshot_build 1.0-20261101.120000-1"}},
		{[]string{"0.*"}, 0, nil},
		{[]string{"0.*"}, 1, []string{"version 0.8"}},
		{[]string{"*-SNAPSHOT"}, 1, []string{"snapshot_build 1.0-20261101.120000-1", "version 0.9-SNAPSHOT"}},
	} {
		e := newEnv(t, hostedRepo("snapshots", config.FormatMaven, &config.RepositoryRetention{Versions: tc.versions, KeepLast: tc.keepLast, KeepSnapshotBuilds: 1}))
		e.deployFiles("0.8", 300*day, "com/acme/app/0.8/app-0.8.jar")
		e.deployFiles("0.9-SNAPSHOT", 200*day, "com/acme/app/0.9-SNAPSHOT/app-0.9-SNAPSHOT.jar")
		e.deployFiles("1.0-SNAPSHOT", 5*day, buildFiles(1)...)
		e.deployFiles("1.0-SNAPSHOT", 4*day, buildFiles(2)...)
		var gone []string
		for _, it := range e.items(e.apply().ID, meta.RetentionDeleted) {
			gone = append(gone, it.Kind+" "+it.Version)
		}
		if !slices.Equal(sorted(gone...), sorted(tc.want...)) {
			t.Errorf("%v, keep_last %d: deleted %v, want %v", tc.versions, tc.keepLast, gone, tc.want)
		}
	}
}

// TestVersionsSlashes: a Composer branch may have slashes, which only "**"
// spans.
func TestVersionsSlashes(t *testing.T) {
	for pattern, want := range map[string][]string{
		"dev-*":          {"dev-main"},
		"dev-feature/**": {"dev-feature/a", "dev-feature/b/c"},
	} {
		e := newEnv(t, hostedRepo("php", config.FormatComposer, &config.RepositoryRetention{Versions: []string{pattern}, KeepLast: 1}))
		for i, v := range []string{"dev-main", "dev-feature/a", "dev-feature/b/c", "dev-old", "dev-feature/z"} {
			e.publish("php", "acme/app", v, time.Duration(20-i)*day)
		}
		var gone []string
		for _, it := range e.items(e.apply().ID, meta.RetentionDeleted) {
			gone = append(gone, it.Version)
		}
		if !slices.Equal(sorted(gone...), want) {
			t.Errorf("%s deleted %v, want %v", pattern, gone, want)
		}
	}
}
