package retention

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// record records a build of the artifacts.
func (e *env) record(name, number string, as ...meta.BuildArtifact) {
	e.t.Helper()
	b := meta.Build{Name: name, Number: number, Artifacts: as, CreatedAt: e.clk.Now(), CreatedBy: "ci"}
	if _, created, err := e.store.PutBuild(e.t.Context(), b, meta.BuildClaim{Repo: "r", Package: name}); err != nil || !created {
		e.t.Fatalf("record %s %s: %v, %v", name, number, created, err)
	}
}

// TestProtectBuilds keeps the versions and files of the last builds of each
// name, and says so.
func TestProtectBuilds(t *testing.T) {
	block := func() *config.RepositoryRetention {
		return &config.RepositoryRetention{KeepLast: 1, Protect: config.RetentionProtect{Builds: 2}}
	}
	npm := func(name, version string) meta.BuildArtifact {
		return meta.BuildArtifact{Repo: "npm", Ecosystem: config.FormatNPM, Name: name, Version: version}
	}
	file := func(path string) meta.BuildArtifact {
		return meta.BuildArtifact{Repo: "gen", Ecosystem: config.FormatGeneric, Name: path}
	}
	e := newEnv(t, hostedRepo("npm", config.FormatNPM, block()), hostedRepo("gen", config.FormatGeneric, block()))
	for i, v := range []string{"1.0.0", "2.0.0", "3.0.0", "4.0.0", "5.0.0"} {
		e.publish("npm", "web", v, days(50-i).Std())
		e.putFile("gen", "web/"+v, days(50-i).Std())
	}
	// Builds 2 and 3 of web are its last two; nightly's only one is too.
	e.record("web", "1", npm("web", "1.0.0"), file("web/1.0.0"))
	e.record("web", "2", npm("web", "2.0.0"), file("web/2.0.0"))
	e.record("web", "3", npm("web", "2.0.0"))
	e.record("nightly", "1", npm("web", "3.0.0"))
	rep := e.apply()
	if got := e.versions("npm", "web"); !slices.Equal(got, []string{"2.0.0", "3.0.0", "5.0.0"}) {
		t.Errorf("versions = %v", got)
	}
	files, err := e.store.ListHostedFiles(t.Context(), meta.HostedFileFilter{Repo: "gen"})
	if err != nil || len(files) != 2 || files[0].Path != "web/2.0.0" || files[1].Path != "web/5.0.0" {
		t.Errorf("files = %+v, %v", files, err)
	}
	if s := summary(t, rep, "npm"); s.Deleted != 2 {
		t.Errorf("summary = %+v", s)
	}
	x, err := e.r.Explain(t.Context(), "npm", "web", "2.0.0")
	if err != nil || len(x) != 1 || !strings.Contains(x[0].Protection, "last 2 builds") {
		t.Errorf("Explain = %+v, %v", x, err)
	}
	// Without the key a record keeps nothing.
	e.repos[0].Retention.Protect.Builds = 0
	e.apply()
	if got := e.versions("npm", "web"); !slices.Equal(got, []string{"5.0.0"}) {
		t.Errorf("without the protection = %v", got)
	}
	// Builds that cannot be read are not taken for none.
	e.x.setFail("RecentBuildUnits", errors.New("down"))
	if _, err := e.r.Explain(t.Context(), "npm", "web", ""); err == nil {
		t.Error("Explain without the builds")
	}
	if _, err := e.run(meta.RetentionModeDelete, true); err == nil {
		t.Error("a run without the builds succeeded")
	}
	if got, err := e.store.ListHostedFiles(t.Context(), meta.HostedFileFilter{Repo: "gen"}); err != nil || len(got) != 2 {
		t.Errorf("files deleted without the builds: %+v, %v", got, err)
	}
}

func (x *exclusive) RecentBuildUnits(ctx context.Context, repo string, last int) ([]meta.BuildUnit, error) {
	if err := x.failing("RecentBuildUnits"); err != nil {
		return nil, err
	}
	return x.Store.RecentBuildUnits(ctx, repo, last)
}

// TestProtectBuildsOCI keeps a recorded image, its tag, platforms and
// signature.
func TestProtectBuildsOCI(t *testing.T) {
	e := ociEnv(t, &config.RepositoryRetention{KeepLastTags: 1, UntaggedAfter: days(7), Protect: config.RetentionProtect{Builds: 1}})
	child := e.push("oci", "app", "child", "", 40*day, blob.Digest{})
	index := e.push("oci", "app", "index", "b1", 40*day, blob.Digest{}, meta.OCIRef{Kind: meta.OCIRefManifest, Digest: child})
	sig := e.push("oci", "app", "sig", "", 40*day, index)
	untagged := e.push("oci", "app", "untagged", "", 40*day, blob.Digest{})
	old := e.push("oci", "app", "old", "b0", 41*day, blob.Digest{})
	e.push("oci", "app", "new", "b2", 30*day, blob.Digest{})
	image := func(version, tag string) meta.BuildArtifact {
		return meta.BuildArtifact{Repo: "oci", Ecosystem: config.FormatOCI, Name: "app", Version: version, Tag: tag}
	}
	e.record("app", "1", image("", "b1"), image(meta.OCIDigestVersion(untagged), ""))
	rep := e.apply()
	if got := e.tags("app"); !slices.Equal(got, []string{"b1", "b2"}) {
		t.Errorf("tags = %v", got)
	}
	left := e.manifests("app")
	for _, d := range []blob.Digest{child, index, sig, untagged} {
		if !has(left, d) {
			t.Errorf("manifest %s of the build is gone", d)
		}
	}
	if has(left, old) {
		t.Error("an image of no build stayed")
	}
	var protected []string
	for _, it := range e.items(rep.ID, meta.RetentionProtected) {
		protected = append(protected, it.Version+": "+it.Reason)
	}
	if len(protected) != 1 || !strings.Contains(protected[0], "last 1 builds") {
		t.Errorf("protected = %q", protected)
	}
	e.record("app", "2", image("", "b2"))
	e.apply()
	if got := e.tags("app"); !slices.Equal(got, []string{"b2"}) || has(e.manifests("app"), index) {
		t.Errorf("after the next build: tags %v", got)
	}
}
