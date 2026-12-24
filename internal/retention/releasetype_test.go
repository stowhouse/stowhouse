package retention

import (
	"slices"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

func TestReleaseType(t *testing.T) {
	const pre, rel = config.RetentionPrerelease, config.RetentionRelease
	for format, versions := range map[string]map[string]string{
		config.FormatNPM: {
			"1.0.0": rel, "1.0.0+rc.1": rel, "1.0.0-rc.1": pre, "1.0.0-0": pre, "0.0.0-next-20261224": pre,
			"1.0": "", "1.0.0rc1": "", "latest": "", "": "",
		},
		config.FormatPyPI: {
			"1.0": rel, "1.0.post1": rel, "1.0+cu118": rel, "2!1.0": rel,
			"1.0a1": pre, "1.0b2": pre, "1.0rc1": pre, "1.0-preview-1": pre, "1.0.dev3": pre, "1.0.post1.dev2": pre, "1.0rc1.post1": pre,
			"1.0-jre": "", "2004d-x": "",
		},
		config.FormatGo: {
			"v1.0.0": rel, "v2.0.0+incompatible": rel, "v1.0.0-beta.1": pre, "v0.0.0-20261127120000-0123456789ab": pre, "v1": "",
		},
		config.FormatCargo: {"1.0.0": rel, "1.0.0-alpha": pre, "1.0": ""},
		config.FormatHelm:  {"1.0.0": rel, "1.0.0-alpha": pre, "1.0": ""},
		config.FormatMaven: {
			"1.0": rel, "1.0.Final": rel, "1.0-sp1": rel,
			"1.0-SNAPSHOT": pre, "1.0-20261127.120000-3": pre, "1.0-alpha-1": pre, "1.0-beta1": pre, "2.0.0-M1": pre, "1.0-RC2": pre, "1.0-cr1": pre,
			"1.0b2": pre, "1.0.a1": pre, "1.0.0.M12": pre, "1.0-M1-SNAPSHOT": pre, "1.0-feature-x-SNAPSHOT": pre, "1.0-3b9d1f0-SNAPSHOT": pre,
			"33.0-jre": "", "1.0-dev": "", "1.0 x": "", "": "",
			// Commit hashes and build numbers, and a qualifier beside an unknown one.
			"1.4.2-3b9d1f0": "", "2.3.1-a1f3c9d": "", "1.4.2-c0ffee1": "", "1.4.2-12b4567": "", "1.4.2-b123456": "", "1.4.2-3b9": "",
			"1.0-a1b2": "", "1.0-jdk8-b12": "", "2.3.0-b170127.1453": "", "1.0-rc1-jre": "", "1.0-android-beta-1": "",
		},
		config.FormatGeneric: {"1.0.0": ""},
		config.FormatApt:     {"1.0~rc1": ""},
		config.FormatRPM:     {"1.0~rc1": ""},
		config.FormatAPK:     {"1.0_rc1-r0.x86_64": ""},
		config.FormatOCI:     {"1.0.0": ""},
	} {
		for v, want := range versions {
			typ, unknown := releaseType(format, v)
			if typ != want || (unknown == "") != (want != "") {
				t.Errorf("releaseType(%s, %q) = %q, %q, want %q", format, v, typ, unknown, want)
			}
		}
		// Validation accepts the key for the formats this knows, no other.
		repo := hostedRepo("r", format, &config.RepositoryRetention{OlderThan: days(1), ReleaseType: pre})
		if format == config.FormatOCI {
			repo.Retention = &config.RepositoryRetention{KeepLastTags: 1, ReleaseType: pre}
		}
		known, _ := releaseType(format, "1.0.0")
		if err := config.ValidateRetention(repo); (err == nil) != (known != "") {
			t.Errorf("ValidateRetention of a hosted %s repository = %v, a release type known = %v", format, err, known != "")
		}
	}
}

// mixed has releases and pre-releases of one package, oldest first, one a
// day from 60 days ago, and a version that is not semver. No dist-tag but
// the last release's "latest" protects any.
func mixed(t *testing.T, b *config.RepositoryRetention) *env {
	t.Helper()
	e := newEnv(t, hostedRepo("staging", config.FormatNPM, b))
	for i, v := range []string{"nightly", "1.0.0", "2.0.0-rc.1", "1.1.0", "2.0.0-rc.2", "2.0.0-rc.3", "2.0.0", "3.0.0-rc.1", "2.1.0"} {
		var tags []string
		if v == "2.1.0" {
			tags = []string{"latest"}
		}
		e.publish("staging", "app", v, time.Duration(60-i)*day, tags...)
	}
	return e
}

func sorted(s ...string) []string {
	slices.Sort(s)
	return s
}

func TestReleaseTypeKeepsTheOther(t *testing.T) {
	for name, tc := range map[string]struct {
		block   config.RepositoryRetention
		deleted []string
	}{
		// Releases do not count: rc.2, rc.3 and 3.0.0-rc.1 are the newest
		// three pre-releases.
		"prerelease keep_last":         {config.RepositoryRetention{ReleaseType: "prerelease", KeepLast: 3}, []string{"2.0.0-rc.1"}},
		"prerelease keep_last and age": {config.RepositoryRetention{ReleaseType: "prerelease", KeepLast: 1, OlderThan: days(55)}, []string{"2.0.0-rc.1", "2.0.0-rc.2"}},
		// Without keep_last the newest of the type stays, as keep_last: 1.
		"prerelease older_than": {config.RepositoryRetention{ReleaseType: "prerelease", OlderThan: days(1)}, []string{"2.0.0-rc.1", "2.0.0-rc.2", "2.0.0-rc.3"}},
		"prerelease unused_for": {config.RepositoryRetention{ReleaseType: "prerelease", UnusedFor: days(7)}, []string{"2.0.0-rc.1", "2.0.0-rc.2", "2.0.0-rc.3"}},
		"prerelease by version": {config.RepositoryRetention{ReleaseType: "prerelease", KeepLast: 2, Order: "version"}, []string{"2.0.0-rc.1", "2.0.0-rc.2"}},
		"release keep_last":     {config.RepositoryRetention{ReleaseType: "release", KeepLast: 2}, []string{"1.0.0", "1.1.0"}},
		"release older_than":    {config.RepositoryRetention{ReleaseType: "release", OlderThan: days(1)}, []string{"1.0.0", "1.1.0", "2.0.0"}},
		// What validation refuses deletes nothing here either.
		"release_type alone": {config.RepositoryRetention{ReleaseType: "prerelease"}, nil},
		"unknown type":       {config.RepositoryRetention{ReleaseType: "beta", KeepLast: 1}, nil},
		// Without the key every version counts, "nightly" included.
		"unset": {config.RepositoryRetention{KeepLast: 3}, []string{"nightly", "1.0.0", "2.0.0-rc.1", "1.1.0", "2.0.0-rc.2", "2.0.0-rc.3"}},
	} {
		t.Run(name, func(t *testing.T) {
			e := mixed(t, &tc.block)
			before := e.versions("staging", "app")
			e.apply()
			after := e.versions("staging", "app")
			var gone []string
			for _, v := range before {
				if !slices.Contains(after, v) {
					gone = append(gone, v)
				}
			}
			if want := sorted(tc.deleted...); !slices.Equal(sorted(gone...), want) {
				t.Fatalf("deleted %v, want %v", gone, want)
			}
		})
	}
}

// TestReleaseTypeOnlyNarrows checks ADR 0040's AND rule: a block with
// release_type deletes a subset of what it deletes without it.
func TestReleaseTypeOnlyNarrows(t *testing.T) {
	for _, b := range []config.RepositoryRetention{
		{KeepLast: 1}, {KeepLast: 2}, {KeepLast: 4}, {OlderThan: days(1)}, {KeepLast: 2, OlderThan: days(56)}, {KeepLast: 2, Order: "version"},
	} {
		all := mixed(t, &b)
		all.apply()
		kept := all.versions("staging", "app")
		for _, typ := range []string{config.RetentionPrerelease, config.RetentionRelease} {
			nb := b
			nb.ReleaseType = typ
			e := mixed(t, &nb)
			e.apply()
			got := e.versions("staging", "app")
			for _, v := range kept {
				if !slices.Contains(got, v) {
					t.Errorf("%+v deletes %s, which the block without release_type keeps", nb, v)
				}
			}
		}
	}
}

func TestReleaseTypeProtections(t *testing.T) {
	e := newEnv(t, hostedRepo("staging", config.FormatNPM, &config.RepositoryRetention{ReleaseType: "prerelease", KeepLast: 1,
		Protect: config.RetentionProtect{Versions: []string{"1.0.0-rc.2"}}}))
	e.publish("staging", "app", "1.0.0-rc.1", 9*day, "next")
	e.publish("staging", "app", "1.0.0-rc.2", 8*day)
	e.publish("staging", "app", "1.0.0-rc.3", 7*day)
	e.publish("staging", "app", "1.0.0", 6*day, "latest")
	e.publish("staging", "app", "1.1.0-rc.1", 2*time.Hour)
	e.publish("staging", "app", "1.1.0-rc.2", time.Hour)
	e.apply()
	// rc.1 is tagged, rc.2 protected, 1.1.0-rc.1 younger than min_age.
	if got := e.versions("staging", "app"); len(got) != 5 || slices.Contains(got, "1.0.0-rc.3") {
		t.Fatalf("kept %v, want all but 1.0.0-rc.3", got)
	}
}

func TestReleaseTypeMaven(t *testing.T) {
	names := []string{"1.0-SNAPSHOT", "1.0-RC1", "1.0", "1.0-jre", "1.1-SNAPSHOT", "1.1", "1.2-SNAPSHOT", "1.2"}
	for typ, want := range map[string][]string{
		"prerelease": {"1.0", "1.0-jre", "1.1", "1.2", "1.2-SNAPSHOT"},
		"release":    {"1.0-RC1", "1.0-SNAPSHOT", "1.0-jre", "1.1-SNAPSHOT", "1.2", "1.2-SNAPSHOT"},
	} {
		e := newEnv(t, hostedRepo("libs", config.FormatMaven, &config.RepositoryRetention{ReleaseType: typ, KeepLast: 1}))
		for i, v := range names {
			e.publish("libs", "com.acme:app", v, time.Duration(20-i)*day)
		}
		e.apply()
		if got := e.versions("libs", "com.acme:app"); !slices.Equal(sorted(got...), sorted(want...)) {
			t.Errorf("%s kept %v, want %v", typ, got, want)
		}
	}
}

func TestReleaseTypeExplain(t *testing.T) {
	e := mixed(t, &config.RepositoryRetention{ReleaseType: "prerelease", KeepLast: 3})
	x, err := e.r.Explain(t.Context(), "staging", "app", "")
	if err != nil {
		t.Fatal(err)
	}
	byVersion := map[string]Explanation{}
	for _, ex := range x {
		byVersion[ex.Version] = ex
	}
	for v, want := range map[string]Explanation{
		"nightly": {Decision: DecisionKeep, Reason: "release_type prerelease: the version does not parse as Semantic Versioning, so it is neither a prerelease nor a release"},
		"1.0.0":   {Decision: DecisionKeep, Reason: "release_type prerelease: the version is a release"},
		// Ranked among the pre-releases.
		"3.0.0-rc.1": {Decision: DecisionKeep, Rank: 1},
		"2.0.0-rc.1": {Decision: DecisionDelete, Rank: 4, Reason: "older than min_age; keep_last 3: rank 4; release_type prerelease"},
	} {
		got := byVersion[v]
		if got.Decision != want.Decision || got.Reason != want.Reason || got.Rank != want.Rank {
			t.Errorf("%s = %+v, want %+v", v, got, want)
		}
	}
}

// TestReleaseTypeRecheck checks that the conditional delete counts the
// pre-releases only: a newer one deleted since the plan keeps the version
// that moved back into keep_last, however many releases are newer.
func TestReleaseTypeRecheck(t *testing.T) {
	e := mixed(t, &config.RepositoryRetention{ReleaseType: "prerelease", KeepLast: 3})
	rep := e.race(meta.RetentionKindVersion, "2.0.0-rc.1", func() {
		if _, err := e.store.DeleteHostedVersion(t.Context(), "staging", "app", "3.0.0-rc.1"); err != nil {
			t.Fatal(err)
		}
	})
	if got := keptReasons(t, e, rep); !slices.Equal(got, []string{"2.0.0-rc.1 rank"}) {
		t.Errorf("kept on recheck = %v", got)
	}
}

func TestReleaseTypeRearms(t *testing.T) {
	e := mixed(t, &config.RepositoryRetention{KeepLast: 1})
	hashes := map[string]bool{}
	for _, typ := range []string{"", config.RetentionPrerelease, config.RetentionRelease} {
		e.repos[0].Retention.ReleaseType = typ
		hashes[e.r.armHash(e.repos[0])] = true
	}
	if len(hashes) != 3 {
		t.Errorf("%d arming hashes for three release types", len(hashes))
	}
	// An armed block that gains the key is only reported on.
	e.repos[0].Retention.ReleaseType = ""
	e.mustRun(meta.RetentionModeDryRun, false)
	e.clk.Advance(2 * day)
	if !e.armedNow("staging") {
		t.Fatal("the unchanged block is not armed")
	}
	e.repos[0].Retention.ReleaseType = config.RetentionPrerelease
	if e.armedNow("staging") {
		t.Error("adding release_type kept the block armed")
	}
}

// TestReleaseTypeSnapshotBuilds checks that keep_snapshot_builds goes on
// trimming the builds of the SNAPSHOT versions the version criteria keep.
func TestReleaseTypeSnapshotBuilds(t *testing.T) {
	b := &config.RepositoryRetention{ReleaseType: "prerelease", KeepLast: 1, KeepSnapshotBuilds: 1}
	e := newEnv(t, hostedRepo("snapshots", config.FormatMaven, b))
	e.deployFiles("0.8", 300*day, "com/acme/app/0.8/app-0.8.jar")
	e.deployFiles("0.9-SNAPSHOT", 200*day, "com/acme/app/0.9-SNAPSHOT/app-0.9-SNAPSHOT.jar")
	e.deployFiles("0.9", 100*day, "com/acme/app/0.9/app-0.9.jar")
	e.deployFiles("1.0-SNAPSHOT", 5*day, buildFiles(1)...)
	e.deployFiles("1.0-SNAPSHOT", 4*day, buildFiles(2)...)
	rep := e.apply()
	if got := e.versions("snapshots", snapName); !slices.Equal(sorted(got...), []string{"0.8", "0.9", "1.0-SNAPSHOT"}) {
		t.Errorf("kept %v", got)
	}
	var gone []string
	for _, it := range e.items(rep.ID, meta.RetentionDeleted) {
		gone = append(gone, it.Kind+" "+it.Version)
	}
	if want := []string{"snapshot_build 1.0-20261101.120000-1", "version 0.9-SNAPSHOT"}; !slices.Equal(sorted(gone...), want) {
		t.Errorf("deleted %v, want %v", gone, want)
	}
}
