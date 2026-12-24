package retention

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/metrics"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

const (
	snapName = "com.acme:app"
	snapDir  = "com/acme/app/1.0-SNAPSHOT/"
)

// buildFiles are the paths of timestamped build n of com.acme:app
// 1.0-SNAPSHOT: a POM, a jar and a sources jar, as one deploy uploads.
func buildFiles(n int) []string {
	stem := fmt.Sprintf("%sapp-1.0-202611%02d.120000-%d", snapDir, n, n)
	return []string{stem + "-sources.jar", stem + ".jar", stem + ".pom"}
}

// pomOf is a POM of packaging ("" leaves the element out: a jar), unique
// to what.
func pomOf(packaging, what string) string {
	if packaging != "" {
		packaging = "<packaging>" + packaging + "</packaging>"
	}
	return `<?xml version="1.0"?><project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion>` +
		`<dependencies><dependency><packaging>ear</packaging></dependency></dependencies>` +
		packaging + `<description>` + what + `</description></project>`
}

// deployFiles adds paths to version of com.acme:app in repo "snapshots"
// age ago, each in a request of its own as Maven deploys them. A POM is
// one of a jar project.
func (e *env) deployFiles(version string, age time.Duration, paths ...string) {
	e.t.Helper()
	for _, p := range paths {
		content := p + age.String()
		if strings.HasSuffix(p, ".pom") {
			content = pomOf("", content)
			e.blobs.put(content)
		}
		e.deployContent(version, age, p, content)
	}
}

// deployContent adds one file holding content at path, age ago.
func (e *env) deployContent(version string, age time.Duration, path, content string) {
	e.t.Helper()
	files := []meta.HostedFile{fileOf(path, content)}
	testutil.PinFiles(e.t, e.store, files)
	_, err := e.store.PutHosted(e.t.Context(), meta.HostedPublish{Repo: "snapshots", Name: snapName,
		Version: &meta.HostedVersion{Version: version}, AddToVersion: true, Files: files, Claim: true, Redeploy: true,
		Actor: "ci", Time: e.clk.Now().Add(-age)})
	if err != nil {
		e.t.Fatalf("deploy %s: %v", path, err)
	}
}

// snapshots is a hosted Maven repository holding builds 1 to n of
// com.acme:app 1.0-SNAPSHOT, build i deployed n-i+2 days ago.
func snapshots(t *testing.T, b *config.RepositoryRetention, n int) *env {
	t.Helper()
	e := newEnv(t, hostedRepo("snapshots", config.FormatMaven, b))
	for i := 1; i <= n; i++ {
		e.deployFiles("1.0-SNAPSHOT", time.Duration(n-i+2)*day, buildFiles(i)...)
	}
	return e
}

// snapshotPaths are the stored files of 1.0-SNAPSHOT, by path.
func (e *env) snapshotPaths() []string {
	e.t.Helper()
	fs, err := e.store.ListHostedFiles(e.t.Context(), meta.HostedFileFilter{Repo: "snapshots", Name: snapName, Limit: 10000})
	if err != nil {
		e.t.Fatal(err)
	}
	var out []string
	for _, f := range fs {
		if f.Version == "1.0-SNAPSHOT" {
			out = append(out, f.Path)
		}
	}
	return out
}

func buildVersion(n int) string { return fmt.Sprintf("1.0-202611%02d.120000-%d", n, n) }

func itemVersions(items []meta.RetentionItem) []string {
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = it.Kind + " " + it.Version
	}
	slices.Sort(out)
	return out
}

// After N+2 deploys N builds remain: the exit criterion of MVN-3.
func TestSnapshotBuildsKeepNewest(t *testing.T) {
	e := snapshots(t, &config.RepositoryRetention{KeepSnapshotBuilds: 3}, 5)
	// A non-unique file and a release are no timestamped builds.
	e.deployFiles("1.0-SNAPSHOT", 30*day, snapDir+"app-1.0-SNAPSHOT.jar")
	e.deployFiles("0.9", 300*day, "com/acme/app/0.9/app-0.9.jar")
	e.deployFiles("0.8", 400*day, "com/acme/app/0.8/app-0.8.jar")
	rep := e.apply()
	want := slices.Concat([]string{snapDir + "app-1.0-SNAPSHOT.jar"}, buildFiles(3), buildFiles(4), buildFiles(5))
	slices.Sort(want)
	if got := e.snapshotPaths(); !slices.Equal(got, want) {
		t.Errorf("files left = %v, want %v", got, want)
	}
	if got := e.versions("snapshots", snapName); len(got) != 3 {
		t.Errorf("versions = %v: keep_snapshot_builds alone judges no version", got)
	}
	deleted := itemVersions(e.items(rep.ID, meta.RetentionDeleted))
	if want := []string{"snapshot_build " + buildVersion(1), "snapshot_build " + buildVersion(2)}; !slices.Equal(deleted, want) {
		t.Errorf("deleted items = %v, want %v", deleted, want)
	}
	if s := summary(t, rep, "snapshots"); s.Deleted != 2 || s.Considered != 8 || s.Protected != 0 {
		t.Errorf("summary = %+v", s)
	}
	events := e.auditEvents(meta.ActionRetentionDelete)
	if len(events) != 2 {
		t.Fatalf("audit events = %v", events)
	}
	reason, _ := events[0]["reason"].(string)
	if !strings.Contains(reason, "keep_snapshot_builds 3: build rank") || !strings.Contains(reason, ".pom") {
		t.Errorf("audit reason = %q", reason)
	}
	if !strings.Contains(reason, "; kind snapshot_build") || events[0]["kind"] != meta.RetentionKindSnapshotBuild {
		t.Errorf("audit event does not name the unit kind: %v", events[0])
	}
	if !strings.Contains(e.metrics(), `kind="snapshot_build"`) {
		t.Error("deleted metric does not name the kind")
	}
	// A second run finds nothing more.
	if s := summary(t, e.apply(), "snapshots"); s.Delete != 0 {
		t.Errorf("second run = %+v", s)
	}
}

// Builds rank by build number, not by when they were stored, as the
// version's metadata picks its newest; one younger than min_age stays.
func TestSnapshotBuildsOrderAndMinAge(t *testing.T) {
	e := newEnv(t, hostedRepo("snapshots", config.FormatMaven, &config.RepositoryRetention{KeepSnapshotBuilds: 1}))
	e.deployFiles("1.0-SNAPSHOT", 2*day, buildFiles(3)...)
	e.deployFiles("1.0-SNAPSHOT", 5*day, buildFiles(1)...)
	e.deployFiles("1.0-SNAPSHOT", 10*time.Minute, buildFiles(2)...) // stored last, but build 2
	rep := e.apply()
	want := slices.Concat(buildFiles(2), buildFiles(3))
	slices.Sort(want)
	if got := e.snapshotPaths(); !slices.Equal(got, want) {
		t.Errorf("files left = %v, want %v", got, want)
	}
	if s := summary(t, rep, "snapshots"); s.Deleted != 1 {
		t.Errorf("summary = %+v", s)
	}
}

// A SNAPSHOT version the version criteria delete goes whole; its builds
// are planned only when it stays.
func TestSnapshotBuildsWithVersionCriteria(t *testing.T) {
	e := snapshots(t, &config.RepositoryRetention{KeepLast: 1, KeepSnapshotBuilds: 1}, 2)
	e.deployFiles("2.0-SNAPSHOT", 12*time.Hour+time.Minute, "com/acme/app/2.0-SNAPSHOT/app-2.0-20261201.120000-1.jar")
	rep, err := e.run(meta.RetentionModeDryRun, false)
	if err != nil {
		t.Fatal(err)
	}
	got := itemVersions(e.items(rep.ID, meta.RetentionWouldDelete))
	if want := []string{"version 1.0-SNAPSHOT"}; !slices.Equal(got, want) {
		t.Errorf("would delete = %v, want %v", got, want)
	}
	if len(e.snapshotPaths()) != 6 {
		t.Error("a dry run deleted")
	}
}

func TestSnapshotBuildsDryRunAndExplain(t *testing.T) {
	e := snapshots(t, &config.RepositoryRetention{KeepSnapshotBuilds: 2, Protect: config.RetentionProtect{Packages: []string{"org.kept:*"}}}, 3)
	rep, err := e.run(meta.RetentionModeDryRun, false)
	if err != nil {
		t.Fatal(err)
	}
	got := itemVersions(e.items(rep.ID, meta.RetentionWouldDelete))
	if want := []string{"snapshot_build " + buildVersion(1)}; !slices.Equal(got, want) {
		t.Errorf("would delete = %v, want %v", got, want)
	}
	if len(e.snapshotPaths()) != 9 {
		t.Error("a dry run deleted")
	}
	x, err := e.r.Explain(t.Context(), "snapshots", snapName, "")
	if err != nil || len(x) != 4 {
		t.Fatalf("Explain = %+v, %v", x, err)
	}
	by := map[string]Explanation{}
	for _, ex := range x {
		by[ex.Version] = ex
	}
	if ex := by["1.0-SNAPSHOT"]; ex.Kind != meta.RetentionKindVersion || ex.Decision != DecisionKeep {
		t.Errorf("version = %+v", ex)
	}
	if ex := by[buildVersion(1)]; ex.Kind != meta.RetentionKindSnapshotBuild || ex.Decision != DecisionDelete || ex.Rank != 3 || ex.Bytes == 0 {
		t.Errorf("build 1 = %+v", ex)
	}
	if ex := by[buildVersion(3)]; ex.Decision != DecisionKeep || ex.Rank != 1 {
		t.Errorf("build 3 = %+v", ex)
	}
}

// A protected package keeps its builds.
func TestSnapshotBuildsProtectedPackage(t *testing.T) {
	e := snapshots(t, &config.RepositoryRetention{KeepSnapshotBuilds: 1, Protect: config.RetentionProtect{Packages: []string{"com.acme:*"}}}, 3)
	if s := summary(t, e.apply(), "snapshots"); s.Deleted != 0 || len(e.snapshotPaths()) != 9 {
		t.Errorf("summary = %+v, files = %v", s, e.snapshotPaths())
	}
}

// A kept build deleted between plan and apply keeps the build the plan
// nominated: fewer than N would remain.
func TestRaceSnapshotNewerBuildDeleted(t *testing.T) {
	e := snapshots(t, &config.RepositoryRetention{KeepSnapshotBuilds: 1}, 2)
	rep := e.race(meta.RetentionKindSnapshotBuild, buildVersion(1), func() {
		for _, p := range buildFiles(2) {
			if _, err := e.store.DeleteHostedFile(t.Context(), "snapshots", p); err != nil {
				t.Fatal(err)
			}
		}
	})
	if got := e.snapshotPaths(); !slices.Equal(got, buildFiles(1)) {
		t.Fatalf("files left = %v", got)
	}
	if got := keptReasons(t, e, rep); !slices.Equal(got, []string{buildVersion(1) + " " + meta.KeptRank}) {
		t.Errorf("kept = %v", got)
	}
}

// A file of the build redeployed between plan and apply keeps the build.
func TestRaceSnapshotFileReplaced(t *testing.T) {
	e := snapshots(t, &config.RepositoryRetention{KeepSnapshotBuilds: 1}, 2)
	rep := e.race(meta.RetentionKindSnapshotBuild, buildVersion(1), func() {
		e.deployFiles("1.0-SNAPSHOT", 0, buildFiles(1)[1])
	})
	if got := e.snapshotPaths(); len(got) != 6 {
		t.Fatalf("files left = %v", got)
	}
	if got := keptReasons(t, e, rep); !slices.Equal(got, []string{buildVersion(1) + " " + meta.KeptChanged}) {
		t.Errorf("kept = %v", got)
	}
}

// A version with more files than one plan reads is left alone: a partial
// inventory nominates nothing.
func TestSnapshotBuildsOverflowKeeps(t *testing.T) {
	old := maxSnapshotFiles
	maxSnapshotFiles = 4
	t.Cleanup(func() { maxSnapshotFiles = old })
	e := snapshots(t, &config.RepositoryRetention{KeepSnapshotBuilds: 1}, 2)
	if s := summary(t, e.apply(), "snapshots"); s.Delete != 0 || len(e.snapshotPaths()) != 6 {
		t.Errorf("summary = %+v, files = %v", s, e.snapshotPaths())
	}
}

// Other versions' files do not count toward the bound: the listing is of
// the SNAPSHOT version's own directory.
func TestSnapshotBuildsScopedToVersion(t *testing.T) {
	old := maxSnapshotFiles
	maxSnapshotFiles = 7
	t.Cleanup(func() { maxSnapshotFiles = old })
	e := snapshots(t, &config.RepositoryRetention{KeepSnapshotBuilds: 1}, 2)
	for i := range 10 {
		e.deployFiles("0.9", 300*day, fmt.Sprintf("com/acme/app/0.9/app-0.9-c%d.jar", i))
	}
	if s := summary(t, e.apply(), "snapshots"); s.Deleted != 1 || !slices.Equal(e.snapshotPaths(), buildFiles(2)) {
		t.Errorf("summary = %+v, files = %v", s, e.snapshotPaths())
	}
}

// A build still being deployed (its first file just stored) does not
// count toward the builds kept: the last complete build stays.
func TestSnapshotBuildsDeployInProgress(t *testing.T) {
	e := snapshots(t, &config.RepositoryRetention{KeepSnapshotBuilds: 1}, 2)
	e.deployFiles("1.0-SNAPSHOT", time.Minute, buildFiles(3)[2]) // the POM only
	rep := e.apply()
	want := append(buildFiles(2), buildFiles(3)[2])
	slices.Sort(want)
	if got := e.snapshotPaths(); !slices.Equal(got, want) {
		t.Errorf("files left = %v, want %v", got, want)
	}
	if s := summary(t, rep, "snapshots"); s.Deleted != 1 {
		t.Errorf("summary = %+v", s)
	}
}

// A deploy abandoned after its first file settles like any build, but it
// holds no jar: the last build with one stays, or the version's metadata
// would name no jar at all. Only what both newer builds cover goes.
func TestSnapshotBuildsAbandonedDeploy(t *testing.T) {
	e := newEnv(t, hostedRepo("snapshots", config.FormatMaven, &config.RepositoryRetention{KeepSnapshotBuilds: 1}))
	e.deployFiles("1.0-SNAPSHOT", 6*day, buildFiles(1)...)
	e.deployFiles("1.0-SNAPSHOT", 5*day, buildFiles(2)...)
	e.deployFiles("1.0-SNAPSHOT", 3*day, buildFiles(3)[2]) // the POM only, days ago
	rep := e.apply()
	want := append(buildFiles(2), buildFiles(3)[2])
	slices.Sort(want)
	if got := e.snapshotPaths(); !slices.Equal(got, want) {
		t.Errorf("files left = %v, want %v", got, want)
	}
	if s := summary(t, rep, "snapshots"); s.Deleted != 1 {
		t.Errorf("summary = %+v", s)
	}
	// A file kind the newer builds dropped keeps the newest build that
	// has it.
	e.deployFiles("1.0-SNAPSHOT", 2*day, buildFiles(4)[1:]...) // jar and POM, no sources
	e.apply()
	want = append(buildFiles(2), buildFiles(4)[1:]...)
	slices.Sort(want)
	if got := e.snapshotPaths(); !slices.Equal(got, want) {
		t.Errorf("files left after build 4 = %v, want %v", got, want)
	}
}

// One file of a kept build deleted between plan and apply keeps the build
// the plan nominated: its file of that kind would be the last.
func TestRaceSnapshotNewerFileDeleted(t *testing.T) {
	e := snapshots(t, &config.RepositoryRetention{KeepSnapshotBuilds: 1}, 2)
	rep := e.race(meta.RetentionKindSnapshotBuild, buildVersion(1), func() {
		if _, err := e.store.DeleteHostedFile(t.Context(), "snapshots", buildFiles(2)[1]); err != nil {
			t.Fatal(err)
		}
	})
	if got := e.snapshotPaths(); len(got) != 5 {
		t.Fatalf("files left = %v", got)
	}
	if got := keptReasons(t, e, rep); !slices.Equal(got, []string{buildVersion(1) + " " + meta.KeptRank}) {
		t.Errorf("kept = %v", got)
	}
}

// buildPath is the path of the file of build n with tail ("-sources.jar",
// ".pom").
func buildPath(n int, tail string) string {
	return fmt.Sprintf("%sapp-1.0-202611%02d.120000-%d%s", snapDir, n, n, tail)
}

// Two deploys that each stopped part way do not add up to a build: a POM
// without its jar and a jar without its POM, both settled long ago, would
// each hold a kind of the last complete build, which would then go and
// leave the version with nothing a client can resolve. The POM says what
// its build holds, so neither counts.
func TestSnapshotBuildsPartialBuildsDoNotCombine(t *testing.T) {
	e := newEnv(t, hostedRepo("snapshots", config.FormatMaven, &config.RepositoryRetention{KeepSnapshotBuilds: 1}))
	e.deployFiles("1.0-SNAPSHOT", 6*day, buildFiles(1)...)
	e.deployFiles("1.0-SNAPSHOT", 5*day, buildFiles(2)[2])     // the POM only
	e.deployFiles("1.0-SNAPSHOT", 3*day, buildFiles(3)[:2]...) // the jars, no POM
	if s := summary(t, e.apply(), "snapshots"); s.Delete != 0 || len(e.snapshotPaths()) != 6 {
		t.Errorf("summary = %+v, files = %v", s, e.snapshotPaths())
	}
	// The next complete build lets all three go.
	e.deployFiles("1.0-SNAPSHOT", 2*day, buildFiles(4)...)
	if s := summary(t, e.apply(), "snapshots"); s.Deleted != 3 || !slices.Equal(e.snapshotPaths(), buildFiles(4)) {
		t.Errorf("summary = %+v, files = %v", s, e.snapshotPaths())
	}
}

// What a complete build holds is read from its POM's packaging: a pom
// project is complete with its POM, a war project with its war, a
// packaging Maven does not define with any file beside the POM; a jar
// project's POM beside a war is not a build.
func TestSnapshotBuildsPackaging(t *testing.T) {
	for name, tc := range map[string]struct {
		packaging string
		tails     []string
		deleted   int64
	}{
		"pom":            {"pom", []string{".pom"}, 2},
		"war":            {"war", []string{".pom", ".war", "-classes.jar"}, 2},
		"war, no war":    {"war", []string{".pom", "-classes.jar"}, 0},
		"jar by default": {"", []string{".pom", ".jar"}, 2},
		"jar, a war":     {"jar", []string{".pom", ".war"}, 0},
		"plugin":         {"maven-plugin", []string{".pom", ".jar"}, 2},
		"custom":         {"aar", []string{".pom", ".aar"}, 2},
		"custom, bare":   {"aar", []string{".pom", ".pom.asc", ".module", "-sources.jar"}, 0},
		"a property":     {"${packaging.type}", []string{".pom", ".jar"}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, hostedRepo("snapshots", config.FormatMaven, &config.RepositoryRetention{KeepSnapshotBuilds: 1}))
			for n := 1; n <= 3; n++ {
				for _, tail := range tc.tails {
					p := buildPath(n, tail)
					content := p
					if tail == ".pom" {
						content = pomOf(tc.packaging, p)
						e.blobs.put(content)
					}
					e.deployContent("1.0-SNAPSHOT", time.Duration(5-n)*day, p, content)
				}
			}
			if s := summary(t, e.apply(), "snapshots"); s.Deleted != tc.deleted {
				t.Errorf("summary = %+v, want %d deleted; files = %v", s, tc.deleted, e.snapshotPaths())
			}
		})
	}
}

// A POM that cannot be read counts for nothing: one that is not stored,
// one that is not a POM, and any POM when the run has no blob store.
func TestSnapshotBuildsUnreadablePOM(t *testing.T) {
	for name, prepare := range map[string]func(e *env){
		"not stored": func(e *env) { e.blobs.m = map[blob.Digest]string{} },
		"not a POM": func(e *env) {
			for n := 2; n <= 3; n++ {
				e.deployContent("1.0-SNAPSHOT", 2*day, buildFiles(n)[2], "<html>")
				e.blobs.put("<html>")
			}
		},
		"no blob store": func(e *env) {
			r, err := New(Options{Config: e.cfg, Store: e.x, Repositories: func() []config.Repository { return e.repos },
				Latest: pickLatest, Audit: e.rec, Metrics: NewMetrics(metrics.NewRegistry()), Now: e.clk.Now})
			if err != nil {
				t.Fatal(err)
			}
			e.r = r
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := snapshots(t, &config.RepositoryRetention{KeepSnapshotBuilds: 1}, 3)
			prepare(e)
			if s := summary(t, e.apply(), "snapshots"); s.Delete != 0 || len(e.snapshotPaths()) != 9 {
				t.Errorf("summary = %+v, files = %v", s, e.snapshotPaths())
			}
		})
	}
}

// A plan reads the POMs of the builds it counts, not of every build: the
// newest keep_snapshot_builds complete builds cover the rest.
func TestSnapshotBuildsReadFewPOMs(t *testing.T) {
	e := snapshots(t, &config.RepositoryRetention{KeepSnapshotBuilds: 2}, 12)
	if s := summary(t, e.apply(), "snapshots"); s.Deleted != 10 {
		t.Fatalf("summary = %+v", s)
	}
	if e.blobs.reads != 2 {
		t.Errorf("POM reads = %d, want 2", e.blobs.reads)
	}
}
