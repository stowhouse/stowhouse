package bundle

import (
	"slices"
	"testing"

	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/sbom"
)

// TestApplyPageLicenceSources: a page is judged by the licence in a Maven
// version's POM, with the parent from the target, and rules that read
// SBOMs are built with them.
func TestApplyPageLicenceSources(t *testing.T) {
	ps := newPageSource(t)
	tg := newTarget(t, importConfig(t, map[string]string{"mit": "type: licence, licence: {allow: [MIT], on_unknown: deny, sources: [pom, sbom]}"},
		map[string]string{"mvn-internal": "policy: [mit]"}))
	version := func(artifact, pom string) *record.HostedVersion {
		dir := "com/acme/" + artifact + "/1.0/" + artifact + "-1.0"
		files := []meta.HostedFile{ps.file(dir+".jar", "jar of "+artifact), ps.file(dir+".pom", "<project>"+pom+"</project>")}
		for i := range files {
			files[i].CreatedAt, files[i].CreatedBy = t0, "erin"
		}
		return record.FromHostedVersion(meta.HostedVersion{Repo: "mvn-internal", Name: "com.acme:" + artifact, Version: "1.0",
			Metadata: []byte(`{}`), CreatedAt: t0, CreatedBy: "erin"}, files)
	}
	o := tg.pageOptions()
	o.Engines = PolicyEngines(tg.store, nil, sbom.NewLicenceFacts(tg.store, tg.blobs))
	apply := func(recs ...record.Record) []string {
		t.Helper()
		rep, err := ApplyPage(t.Context(), o, ps.page(t, tg, "mvn-internal", recs...))
		if err != nil {
			t.Fatal(err)
		}
		var refused []string
		for _, r := range rep.Refusals {
			refused = append(refused, r.Rule)
		}
		return refused
	}
	child := version("child", "<parent><groupId>com.acme</groupId><artifactId>parent</artifactId><version>1.0</version></parent>")
	if got := apply(child); !slices.Equal(got, []string{"mit"}) {
		t.Errorf("a version before its parent: refused by %v", got)
	}
	if got := apply(version("parent", "<licenses><license><name>The MIT License</name></license></licenses>")); len(got) != 0 {
		t.Errorf("the parent: refused by %v", got)
	}
	if got := apply(child); len(got) != 0 {
		t.Errorf("a version after its parent: refused by %v", got)
	}
	if got := apply(version("gpl", "<licenses><license><name>GPL-3.0-only</name></license></licenses>")); !slices.Equal(got, []string{"mit"}) {
		t.Errorf("GPL: refused by %v", got)
	}
	// Without the SBOMs, a rule that names them is an error, not a rule
	// that ignores them.
	repo := config.Repository{}
	for _, r := range tg.cfg.Repositories {
		if r.Name == "mvn-internal" {
			repo = r
		}
	}
	if _, err := PolicyEngines(tg.store, nil)(tg.cfg, repo); err == nil {
		t.Error("an engine was built without SBOMs")
	}
}
