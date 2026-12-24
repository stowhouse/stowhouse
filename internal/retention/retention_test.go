package retention

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

func boolp(b bool) *bool { return &b }

func days(n int) config.Duration { return config.Duration(time.Duration(n) * day) }

// npmStaging has 30 versions, one a day, 1.0.0 the oldest; "latest" names
// the newest.
func npmStaging(t *testing.T, b *config.RepositoryRetention) *env {
	t.Helper()
	e := newEnv(t, hostedRepo("staging", config.FormatNPM, b))
	for i := range 30 {
		v := fmt.Sprintf("1.0.%02d", i)
		var tags []string
		if i == 29 {
			tags = []string{"latest"}
		}
		e.publish("staging", "app", v, time.Duration(60-i)*day, tags...)
	}
	return e
}

func TestHostedKeepLast(t *testing.T) {
	e := npmStaging(t, &config.RepositoryRetention{KeepLast: 5})
	rep := e.apply()
	if got := e.versions("staging", "app"); !slices.Equal(got, []string{"1.0.25", "1.0.26", "1.0.27", "1.0.28", "1.0.29"}) {
		t.Fatalf("kept %v", got)
	}
	s := summary(t, rep, "staging")
	if s.Considered != 30 || s.Delete != 25 || s.Deleted != 25 || s.Protected != 0 || s.Bytes == 0 || s.DryRun {
		t.Errorf("summary = %+v", s)
	}
	if n := len(e.items(rep.ID, meta.RetentionDeleted)); n != 25 {
		t.Errorf("%d deleted items", n)
	}
	if ev := e.auditEvents(meta.ActionRetentionDelete); len(ev) != 25 || !strings.Contains(ev[0]["reason"].(string), "keep_last 5: rank") ||
		!strings.Contains(ev[0]["reason"].(string), "files: app/-/app-") {
		t.Errorf("audit = %d events, first %v", len(ev), ev)
	}
	if ev := e.auditEvents(meta.ActionRetentionRun); len(ev) != 1 || ev[0]["principal"] != "alice" {
		t.Errorf("run audit = %v", ev)
	}
	if m := e.metrics(); !strings.Contains(m, `stowhouse_retention_deleted_units_total{repo="staging",kind="version"} 25`) ||
		!strings.Contains(m, `stowhouse_retention_runs_total{mode="delete",result="success"} 1`) {
		t.Errorf("metrics:\n%s", m)
	}
}

func TestHostedNewestNeverDeleted(t *testing.T) {
	// older_than alone keeps the newest version of every package.
	e := npmStaging(t, &config.RepositoryRetention{OlderThan: days(1), Protect: config.RetentionProtect{DistTags: &config.RetentionDistTags{Tags: []string{}}}})
	e.apply()
	if got := e.versions("staging", "app"); !slices.Equal(got, []string{"1.0.29"}) {
		t.Fatalf("kept %v", got)
	}
}

func TestHostedCriteriaAND(t *testing.T) {
	// Outside the newest 5 and older than 45 days: both must agree.
	e := npmStaging(t, &config.RepositoryRetention{KeepLast: 5, OlderThan: days(45)})
	e.apply()
	got := e.versions("staging", "app")
	// 1.0.00 to 1.0.14 are older than 45 days and outside the newest 5.
	if len(got) != 15 || got[0] != "1.0.15" {
		t.Fatalf("kept %d versions from %s: %v", len(got), got[0], got)
	}
}

func TestHostedOlderThan(t *testing.T) {
	e := npmStaging(t, &config.RepositoryRetention{OlderThan: days(40)})
	e.apply()
	if got := e.versions("staging", "app"); len(got) != 10 || got[0] != "1.0.20" {
		t.Fatalf("kept %v", got)
	}
}

func TestHostedUnusedFor(t *testing.T) {
	e := npmStaging(t, &config.RepositoryRetention{UnusedFor: days(7)})
	e.touch("staging", "app", "1.0.03", 2*day)
	e.apply()
	got := e.versions("staging", "app")
	// 1.0.03 is used; versions published within 7 days count as used.
	if !slices.Contains(got, "1.0.03") || slices.Contains(got, "1.0.04") || !slices.Contains(got, "1.0.29") || slices.Contains(got, "1.0.22") {
		t.Fatalf("kept %v", got)
	}
}

func TestHostedTrackingStartCountsAsUse(t *testing.T) {
	e := npmStaging(t, &config.RepositoryRetention{UnusedFor: days(7)})
	e.store.SetAccessTrackingSince(e.clk.Now().Add(-3 * day))
	rep := e.apply()
	if got := e.versions("staging", "app"); len(got) != 30 {
		t.Fatalf("history before tracking was treated as unused: kept %d", len(got))
	}
	if s := summary(t, rep, "staging"); s.Delete != 0 {
		t.Errorf("summary = %+v", s)
	}
}

func TestMinAgeFloor(t *testing.T) {
	e := newEnv(t, hostedRepo("staging", config.FormatNPM, &config.RepositoryRetention{KeepLast: 1}))
	e.publish("staging", "app", "1.0.0", 2*time.Hour)
	e.publish("staging", "app", "1.0.1", time.Hour, "latest")
	e.apply()
	if got := e.versions("staging", "app"); len(got) != 2 {
		t.Fatalf("min_age did not keep young versions: %v", got)
	}
	e.clk.Advance(day)
	e.apply()
	if got := e.versions("staging", "app"); !slices.Equal(got, []string{"1.0.1"}) {
		t.Fatalf("kept %v", got)
	}
}

func TestProtectDistTags(t *testing.T) {
	for name, tc := range map[string]struct {
		protect *config.RetentionDistTags
		want    []string
	}{
		"all":  {nil, []string{"1.0.00", "1.0.01", "1.0.29"}},
		"list": {&config.RetentionDistTags{Tags: []string{"stable"}}, []string{"1.0.00", "1.0.29"}},
		"none": {&config.RetentionDistTags{Tags: []string{}}, []string{"1.0.29"}},
	} {
		t.Run(name, func(t *testing.T) {
			e := npmStaging(t, &config.RepositoryRetention{KeepLast: 1, Protect: config.RetentionProtect{DistTags: tc.protect}})
			if err := e.store.SetHostedDistTag(t.Context(), "staging", "app", "stable", "1.0.00"); err != nil {
				t.Fatal(err)
			}
			if err := e.store.SetHostedDistTag(t.Context(), "staging", "app", "beta", "1.0.01"); err != nil {
				t.Fatal(err)
			}
			rep := e.apply()
			if got := e.versions("staging", "app"); !slices.Equal(got, tc.want) {
				t.Fatalf("kept %v, want %v", got, tc.want)
			}
			prot := e.items(rep.ID, meta.RetentionProtected)
			if len(prot) != len(tc.want)-1 {
				t.Errorf("protected items = %+v", prot)
			}
			for _, it := range prot {
				if !strings.HasPrefix(it.Reason, "dist-tag ") {
					t.Errorf("protected by %q", it.Reason)
				}
			}
		})
	}
}

func TestProtectComputedLatest(t *testing.T) {
	// Without a "latest" tag, the version npm computes is protected as if
	// tagged.
	e := newEnv(t, hostedRepo("staging", config.FormatNPM, &config.RepositoryRetention{KeepLast: 1}))
	e.publish("staging", "app", "2.0.0", 10*day)
	e.publish("staging", "app", "1.9.9", 5*day) // a backport, newest by publish time
	rep := e.apply()
	if got := e.versions("staging", "app"); len(got) != 2 {
		t.Fatalf("kept %v", got)
	}
	if prot := e.items(rep.ID, meta.RetentionProtected); len(prot) != 1 || prot[0].Reason != "computed latest" {
		t.Errorf("protected = %+v", prot)
	}
}

func TestProtectPromoted(t *testing.T) {
	e := newEnv(t,
		hostedRepo("staging", config.FormatNPM, &config.RepositoryRetention{KeepLast: 1, Protect: config.RetentionProtect{DistTags: &config.RetentionDistTags{Tags: []string{}}}}),
		hostedRepo("prod", config.FormatNPM, &config.RepositoryRetention{KeepLast: 1, Protect: config.RetentionProtect{DistTags: &config.RetentionDistTags{Tags: []string{}}}}))
	for i := range 4 {
		e.publish("staging", "app", fmt.Sprintf("1.0.%d", i), time.Duration(40-i)*day)
	}
	e.promote("staging", "prod", "app", "1.0.0", 30*day)
	e.promote("staging", "prod", "app", "1.0.1", 30*day)
	e.publish("prod", "app", "1.0.9", 2*day)
	e.apply()
	// Staging keeps its newest; the promoted-out versions are not protected
	// there. Prod keeps every promoted version.
	if got := e.versions("staging", "app"); !slices.Equal(got, []string{"1.0.3"}) {
		t.Errorf("staging kept %v", got)
	}
	if got := e.versions("prod", "app"); !slices.Equal(got, []string{"1.0.0", "1.0.1", "1.0.9"}) {
		t.Errorf("prod kept %v", got)
	}
}

func TestPromotedAgeRestarts(t *testing.T) {
	// protect.promoted: false still measures age from the promotion.
	b := &config.RepositoryRetention{OlderThan: days(10), Protect: config.RetentionProtect{Promoted: boolp(false), DistTags: &config.RetentionDistTags{Tags: []string{}}}}
	e := newEnv(t, hostedRepo("staging", config.FormatNPM, nil), hostedRepo("prod", config.FormatNPM, b))
	e.publish("staging", "app", "1.0.0", 100*day)
	e.publish("prod", "app", "0.9.0", 100*day)
	e.publish("prod", "app", "2.0.0", 50*day)
	e.promote("staging", "prod", "app", "1.0.0", 2*day)
	e.apply()
	if got := e.versions("prod", "app"); !slices.Equal(got, []string{"1.0.0", "2.0.0"}) {
		t.Fatalf("prod kept %v", got)
	}
}

func TestProtectPackagesAndVersions(t *testing.T) {
	b := &config.RepositoryRetention{KeepLast: 1, Packages: []string{"@acme/*"},
		Protect: config.RetentionProtect{Packages: []string{"@acme/core"}, Versions: []string{"1.0.0"}}}
	e := newEnv(t, hostedRepo("staging", config.FormatNPM, b))
	for _, n := range []string{"@acme/core", "@acme/lib", "other"} {
		e.publish("staging", n, "1.0.0", 10*day)
		e.publish("staging", n, "1.0.1", 9*day)
		e.publish("staging", n, "1.0.2", 8*day, "latest")
	}
	rep := e.apply()
	if got := e.versions("staging", "@acme/core"); len(got) != 3 {
		t.Errorf("protected package lost versions: %v", got)
	}
	if got := e.versions("staging", "@acme/lib"); !slices.Equal(got, []string{"1.0.0", "1.0.2"}) {
		t.Errorf("@acme/lib kept %v", got)
	}
	if got := e.versions("staging", "other"); len(got) != 3 {
		t.Errorf("out-of-scope package touched: %v", got)
	}
	reasons := map[string]int{}
	for _, it := range e.items(rep.ID, meta.RetentionProtected) {
		reasons[strings.Fields(it.Reason)[0]]++
	}
	if reasons["package"] != 2 || reasons["version"] != 1 {
		t.Errorf("protections = %v", reasons)
	}
	if s := summary(t, rep, "staging"); s.Considered != 6 {
		t.Errorf("considered %d, want the 6 in scope", s.Considered)
	}
}

func TestPyPIHosted(t *testing.T) {
	e := newEnv(t, hostedRepo("py", config.FormatPyPI, &config.RepositoryRetention{KeepLast: 2}))
	for i := range 4 {
		e.publish("py", "lib", fmt.Sprintf("0.%d", i), time.Duration(10-i)*day)
	}
	e.apply()
	if got := e.versions("py", "lib"); !slices.Equal(got, []string{"0.2", "0.3"}) {
		t.Fatalf("kept %v", got)
	}
}

// TestKeepLastByVersion checks order: version ranks a package's versions
// by semver (npm) or PEP 440 (PyPI) rather than by publish time, in the
// plan and in the conditional delete's re-check alike: a backport
// published last is not among the newest, and a version that does not
// parse ranks below every one that does.
func TestKeepLastByVersion(t *testing.T) {
	t.Run("npm", func(t *testing.T) {
		e := newEnv(t, hostedRepo("staging", config.FormatNPM, &config.RepositoryRetention{KeepLast: 2, Order: config.RetentionOrderVersion}))
		for i, v := range []string{"1.0.0", "2.0.0", "10.0.0-rc.1", "2.1.0", "not-semver", "1.4.9"} {
			var tags []string
			if v == "2.1.0" {
				// Tagged, so the test's stand-in for npm's computed latest
				// (the greatest string) protects nothing.
				tags = []string{"latest"}
			}
			e.publish("staging", "lib", v, time.Duration(10-i)*day, tags...)
		}
		e.apply()
		if got := e.versions("staging", "lib"); !slices.Equal(got, []string{"10.0.0-rc.1", "2.1.0"}) {
			t.Fatalf("kept %v, want the two highest versions", got)
		}
	})
	t.Run("publish order by default", func(t *testing.T) {
		e := newEnv(t, hostedRepo("staging", config.FormatNPM, &config.RepositoryRetention{KeepLast: 2}))
		for i, v := range []string{"1.0.0", "2.0.0", "2.1.0", "1.4.9"} {
			e.publish("staging", "lib", v, time.Duration(10-i)*day)
		}
		e.apply()
		if got := e.versions("staging", "lib"); !slices.Equal(got, []string{"2.1.0", "1.4.9"}) {
			t.Fatalf("kept %v, want the two published last", got)
		}
	})
	t.Run("pypi", func(t *testing.T) {
		e := newEnv(t, hostedRepo("py", config.FormatPyPI, &config.RepositoryRetention{KeepLast: 2, Order: config.RetentionOrderVersion}))
		for i, v := range []string{"1.10", "1", "1.post1", "1rc1", "0.9"} {
			e.publish("py", "lib", v, time.Duration(10-i)*day)
		}
		e.apply()
		if got := e.versions("py", "lib"); !slices.Equal(got, []string{"1.10", "1.post1"}) {
			t.Fatalf("kept %v, want 1.10 and 1.post1", got)
		}
	})
}

func TestVersionNewer(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	vt := func(v string, after time.Duration) meta.VersionTime {
		return meta.VersionTime{Version: v, CreatedAt: t0.Add(after)}
	}
	newer := versionNewer(config.FormatNPM)
	for _, tc := range []struct {
		a, b meta.VersionTime
		want bool
	}{
		{vt("1.10.0", 0), vt("1.9.0", time.Hour), true},
		{vt("1.0.0", 0), vt("1.0.0-rc.1", time.Hour), true},
		{vt("0.0.1", 0), vt("garbage", time.Hour), true},
		{vt("garbage", time.Hour), vt("0.0.1", 0), false},
		{vt("1.0.0+b", time.Hour), vt("1.0.0+a", 0), true},
		{vt("1.0.0+a", 0), vt("1.0.0+b", time.Hour), false},
		{vt("zzz", 0), vt("yyy", time.Hour), false},
	} {
		if got := newer(tc.a, tc.b); got != tc.want {
			t.Errorf("newer(%v, %v) = %v, want %v", tc.a.Version, tc.b.Version, got, tc.want)
		}
	}
	if !versionNewer(config.FormatPyPI)(vt("1.0.post1", 0), vt("1.0", time.Hour)) {
		t.Error("pypi: 1.0.post1 does not rank above 1.0")
	}
}

// Hosted rpm versions ([epoch:]version-release.arch, ADR 0050) go
// through the generic hosted-version path.
func TestRPMHosted(t *testing.T) {
	e := newEnv(t, hostedRepo("rpms", config.FormatRPM, &config.RepositoryRetention{KeepLast: 2}))
	for i, v := range []string{"1.0-1.el9.x86_64", "1.1-1.el9.x86_64", "1:0.9-1.el9.x86_64", "1:1.0-2.el9.x86_64"} {
		e.publish("rpms", "hello", v, time.Duration(10-i)*day)
	}
	e.apply()
	if got := e.versions("rpms", "hello"); !slices.Equal(got, []string{"1:0.9-1.el9.x86_64", "1:1.0-2.el9.x86_64"}) {
		t.Fatalf("kept %v", got)
	}
}

// A hosted rpm repository's uploaded updateinfo and comps are each a
// package (named by the path) with one version, "current" (ADR 0050's
// amendment), which retention keeps as a package's newest version
// however old and unused it is.
func TestRPMHostedKeepsUploadedMetadata(t *testing.T) {
	e := newEnv(t, hostedRepo("rpms", config.FormatRPM, &config.RepositoryRetention{KeepLast: 1,
		OlderThan: config.Duration(30 * day), UnusedFor: config.Duration(90 * day)}))
	for _, name := range []string{"repodata/updateinfo.xml", "repodata/comps.xml"} {
		e.publish("rpms", name, "current", 400*day)
	}
	e.apply()
	for _, name := range []string{"repodata/updateinfo.xml", "repodata/comps.xml"} {
		if got := e.versions("rpms", name); !slices.Equal(got, []string{"current"}) {
			t.Errorf("%s: kept %v", name, got)
		}
	}
}

func TestGenericKeepLastPerDirectory(t *testing.T) {
	e := newEnv(t, hostedRepo("gen", config.FormatGeneric, &config.RepositoryRetention{KeepLast: 2,
		Protect: config.RetentionProtect{Packages: []string{"nightly/keep.zip"}}}))
	for i := range 4 {
		e.putFile("gen", fmt.Sprintf("nightly/%d.zip", i), time.Duration(10-i)*day)
		e.putFile("gen", fmt.Sprintf("release/%d.zip", i), time.Duration(10-i)*day)
	}
	e.putFile("gen", "nightly/keep.zip", 30*day)
	e.putFile("gen", "top.zip", 30*day)
	rep := e.apply()
	files, err := e.store.ListHostedFiles(t.Context(), meta.HostedFileFilter{Repo: "gen"})
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, f := range files {
		paths = append(paths, f.Path)
	}
	want := []string{"nightly/2.zip", "nightly/3.zip", "nightly/keep.zip", "release/2.zip", "release/3.zip", "top.zip"}
	if !slices.Equal(paths, want) {
		t.Fatalf("kept %v, want %v", paths, want)
	}
	if s := summary(t, rep, "gen"); s.Deleted != 4 || s.Protected != 1 {
		t.Errorf("summary = %+v", s)
	}
}

func TestGenericOlderThanAndUnused(t *testing.T) {
	e := newEnv(t, hostedRepo("gen", config.FormatGeneric, &config.RepositoryRetention{OlderThan: days(20), UnusedFor: days(7)}))
	e.putFile("gen", "a.zip", 30*day)
	e.putFile("gen", "b.zip", 30*day)
	e.putFile("gen", "c.zip", 10*day)
	e.touch("gen", "b.zip", "", day)
	e.apply()
	files, _ := e.store.ListHostedFiles(t.Context(), meta.HostedFileFilter{Repo: "gen"})
	if len(files) != 2 || files[0].Path != "b.zip" || files[1].Path != "c.zip" {
		t.Fatalf("kept %+v", files)
	}
}

// TestGenericPromoted: a promoted file keeps its upload time, and ages from
// its last promotion.
func TestGenericPromoted(t *testing.T) {
	e := newEnv(t, hostedRepo("gen", config.FormatGeneric, nil), hostedRepo("prod", config.FormatGeneric, &config.RepositoryRetention{OlderThan: days(20)}))
	for path, age := range map[string]time.Duration{"old.zip": 25 * day, "new.zip": 5 * day} {
		e.putFile("gen", path, 40*day)
		f, err := e.store.GetHostedFile(t.Context(), "gen", path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.store.PromoteHostedFile(t.Context(), meta.FilePromotion{From: "gen", To: "prod", Path: path, ToPath: path, Expect: f, Actor: "ci", Time: e.clk.Now().Add(-age)}); err != nil {
			t.Fatal(err)
		}
	}
	e.apply()
	files, _ := e.store.ListHostedFiles(t.Context(), meta.HostedFileFilter{Repo: "prod"})
	if len(files) != 1 || files[0].Path != "new.zip" {
		t.Fatalf("kept %+v", files)
	}
}

func TestGenericPrunesSearch(t *testing.T) {
	e := newEnv(t, hostedRepo("gen", config.FormatGeneric, &config.RepositoryRetention{OlderThan: days(20)}))
	e.putFile("gen", "a.zip", 30*day)
	if err := e.store.PutSearchEntry(t.Context(), meta.SearchEntry{Repo: "gen", Name: "a.zip", Ecosystem: "generic", UpdatedAt: e.clk.Now()}); err != nil {
		t.Fatal(err)
	}
	e.apply()
	if hits, err := e.store.SearchPackages(t.Context(), meta.SearchQuery{Repos: []string{"gen"}, Text: "", Limit: 10}); err != nil || len(hits) != 0 {
		t.Errorf("search still finds the deleted file: %+v, %v", hits, err)
	}
}

func TestProxyUnusedFor(t *testing.T) {
	e := newEnv(t, proxyRepo("npmjs", config.FormatNPM, &config.RepositoryRetention{UnusedFor: days(30),
		Protect: config.RetentionProtect{Versions: []string{"0.1.0"}}}))
	e.cache("npmjs", "npm", "left-pad", "1.0.0", "left-pad-1.0.0.tgz", 100*day)
	e.cache("npmjs", "npm", "left-pad", "1.1.0", "left-pad-1.1.0.tgz", 100*day)
	e.cache("npmjs", "npm", "left-pad", "0.1.0", "left-pad-0.1.0.tgz", 100*day)
	e.cache("npmjs", "npm", "fresh", "1.0.0", "fresh-1.0.0.tgz", 5*day)
	e.touch("npmjs", "left-pad", "1.1.0", 3*day)
	rep := e.apply()
	if _, err := e.store.GetArtifact(t.Context(), meta.ArtifactKey{Repo: "npmjs", Coordinates: coordOf("npm", "left-pad", "1.0.0"), Filename: "left-pad-1.0.0.tgz"}); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("unused version kept: %v", err)
	}
	for _, k := range []struct{ name, version, file string }{{"left-pad", "1.1.0", "left-pad-1.1.0.tgz"}, {"left-pad", "0.1.0", "left-pad-0.1.0.tgz"}, {"fresh", "1.0.0", "fresh-1.0.0.tgz"}} {
		if _, err := e.store.GetArtifact(t.Context(), meta.ArtifactKey{Repo: "npmjs", Coordinates: coordOf("npm", k.name, k.version), Filename: k.file}); err != nil {
			t.Errorf("%s@%s deleted: %v", k.name, k.version, err)
		}
	}
	if s := summary(t, rep, "npmjs"); s.Deleted != 1 || s.Protected != 1 || s.Considered != 4 {
		t.Errorf("summary = %+v", s)
	}
}

func TestOCIProxyNameWide(t *testing.T) {
	// An OCI proxy keeps an image's content while any of it is used.
	e := newEnv(t, proxyRepo("hub", config.FormatOCI, &config.RepositoryRetention{UnusedFor: days(30)}))
	m := blob.Sum([]byte("manifest")).String()
	layer := blob.Sum([]byte("layer")).String()
	e.cache("hub", "oci", "library/nginx", m, "manifest", 100*day)
	e.cache("hub", "oci", "library/nginx", layer, "blob", 100*day)
	e.cache("hub", "oci", "library/old", layer, "blob", 100*day)
	e.touch("hub", "library/nginx", m, day)
	e.apply()
	left, _ := e.store.RetentionCachedVersions(t.Context(), "hub", "library/nginx")
	gone, _ := e.store.RetentionCachedVersions(t.Context(), "hub", "library/old")
	if len(left) != 2 || len(gone) != 0 {
		t.Fatalf("nginx kept %d, old kept %d", len(left), len(gone))
	}
}

func TestProxyAuditPerPackage(t *testing.T) {
	e := newEnv(t, proxyRepo("npmjs", config.FormatNPM, &config.RepositoryRetention{UnusedFor: days(30), Audit: config.RetentionAuditPerPackage}))
	for i := range 3 {
		e.cache("npmjs", "npm", "lib", fmt.Sprintf("1.%d.0", i), fmt.Sprintf("lib-1.%d.0.tgz", i), 100*day)
	}
	e.cache("npmjs", "npm", "other", "1.0.0", "other-1.0.0.tgz", 100*day)
	rep := e.apply()
	ev := e.auditEvents(meta.ActionRetentionDelete)
	if len(ev) != 2 || ev[0]["name"] != "lib" || !strings.Contains(ev[0]["reason"].(string), "deleted 3 cached versions, 3 files, 21 bytes") {
		t.Fatalf("audit = %v", ev)
	}
	if n := len(e.items(rep.ID, meta.RetentionDeleted)); n != 4 {
		t.Errorf("per-unit detail in history: %d items", n)
	}
}

func coordOf(eco, name, version string) coord.Coordinates {
	return coord.Coordinates{Ecosystem: eco, Name: name, Version: version}
}
