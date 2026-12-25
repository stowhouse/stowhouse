package migrate

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// TestPlace reads the paths each product keeps files under.
func TestPlace(t *testing.T) {
	hex := strings.Repeat("ab", 32)
	for _, tc := range []struct {
		format, product string
		f               SourceFile
		// want is "generated", "unsupported", or the unit and the place
		// in the target.
		want string
	}{
		{config.FormatNPM, "nexus", SourceFile{Path: "@acme/ui/-/ui-1.0.0.tgz"}, "@acme/ui 1.0.0 @acme/ui/-/ui-1.0.0.tgz"},
		{config.FormatNPM, "artifactory", SourceFile{Path: "@acme/ui/-/@acme/ui-1.0.0.tgz"}, "@acme/ui 1.0.0 @acme/ui/-/ui-1.0.0.tgz"},
		{config.FormatNPM, "artifactory", SourceFile{Path: ".npm/ui/package.json"}, "generated"},
		{config.FormatNPM, "nexus", SourceFile{Path: "ui"}, "generated"},
		{config.FormatNPM, "nexus", SourceFile{Path: "../x/-/x-1.0.0.tgz"}, "unsupported"},
		{config.FormatPyPI, "nexus", SourceFile{Path: "packages/acme-tools/1.0/acme_tools-1.0-py3-none-any.whl", Name: "acme-tools", Version: "1.0"},
			"acme-tools 1 *"},
		{config.FormatPyPI, "artifactory", SourceFile{Path: "acme-tools/1.0/acme_tools-1.0.tar.gz"}, "acme-tools 1 *"},
		{config.FormatPyPI, "artifactory", SourceFile{Path: ".pypi/simple.html"}, "generated"},
		{config.FormatPyPI, "nexus", SourceFile{Path: "packages/a/1/a-1.egg", Name: "a", Version: "1"}, "unsupported"},
		{config.FormatMaven, "nexus", SourceFile{Path: "org/acme/lib/1.0/lib-1.0.jar"}, "org.acme:lib 1.0 org/acme/lib/1.0/lib-1.0.jar"},
		{config.FormatMaven, "nexus", SourceFile{Path: "org/acme/lib/1.0/lib-1.0.jar.sha1"}, "generated"},
		{config.FormatMaven, "nexus", SourceFile{Path: "org/acme/lib/maven-metadata.xml"}, "generated"},
		{config.FormatMaven, "nexus", SourceFile{Path: "notes.txt"}, "unsupported"},
		{config.FormatGo, "artifactory", SourceFile{Path: "github.com/!acme/lib/@v/v1.0.0.zip"}, "github.com/Acme/lib v1.0.0 github.com/!acme/lib/@v/v1.0.0.zip"},
		{config.FormatGo, "nexus", SourceFile{Path: "github.com/!acme/lib/@v/list"}, "generated"},
		{config.FormatCargo, "nexus", SourceFile{Path: "crates/a-b/1.0.0/download", Name: "a-b", Version: "1.0.0"}, "a-b 1.0.0 *"},
		{config.FormatCargo, "artifactory", SourceFile{Path: "crates/a-b/a-b-1.0.0-rc.1.crate"}, "a-b 1.0.0-rc.1 *"},
		{config.FormatCargo, "nexus", SourceFile{Path: "config.json"}, "generated"},
		{config.FormatOCI, "nexus", SourceFile{Path: "v2/team/app/manifests/1.0"}, "team/app 1.0"},
		{config.FormatOCI, "nexus", SourceFile{Path: "v2/team/app/manifests/sha256:" + hex}, "team/app sha256:" + hex},
		{config.FormatOCI, "nexus", SourceFile{Path: "v2/-/blobs/sha256:" + hex}, "generated"},
		{config.FormatOCI, "nexus", SourceFile{Path: "v2/Team/manifests/1.0"}, "unsupported"},
		{config.FormatOCI, "artifactory", SourceFile{Path: "team/app/1.0/list.manifest.json"}, "team/app 1.0"},
		{config.FormatOCI, "artifactory", SourceFile{Path: "team/app/sha256:" + hex + "/manifest.json"}, "team/app sha256:" + hex},
		{config.FormatOCI, "artifactory", SourceFile{Path: "team/app/1.0/sha256__" + hex}, "generated"},
		{config.FormatApt, "nexus", SourceFile{Path: "dists/noble/InRelease"}, "generated"},
		{config.FormatApt, "nexus", SourceFile{Path: "pool/a/a_1.dsc"}, "unsupported"},
		{config.FormatRPM, "nexus", SourceFile{Path: "el9/repodata/repomd.xml"}, "generated"},
		{config.FormatRPM, "nexus", SourceFile{Path: "README"}, "unsupported"},
		{config.FormatHelm, "nexus", SourceFile{Path: "index.yaml"}, "generated"},
		{config.FormatHelm, "nexus", SourceFile{Path: "README"}, "unsupported"},
		{config.FormatConda, "artifactory", SourceFile{Path: "linux-64/web-1.0-0.conda"}, "web 1.0-0.linux-64 linux-64/web-1.0-0.conda"},
		{config.FormatConda, "nexus", SourceFile{Path: "main/noarch/web-1.0-0.tar.bz2"}, "web 1.0-0.noarch noarch/web-1.0-0.tar.bz2"},
		{config.FormatConda, "artifactory", SourceFile{Path: "noarch/repodata.json.bz2"}, "generated"},
		{config.FormatConda, "nexus", SourceFile{Path: "main/noarch/current_repodata.json"}, "generated"},
		{config.FormatConda, "artifactory", SourceFile{Path: "web-1.0-0.conda"}, "unsupported"},
		{config.FormatConda, "artifactory", SourceFile{Path: "noarch/Web-1.0-0.conda"}, "unsupported"},
		{config.FormatAnsible, "artifactory", SourceFile{Path: "corp/tools/corp-tools-1.2.0.tar.gz"}, "corp.tools 1.2.0 download/corp-tools-1.2.0.tar.gz"},
		{config.FormatAnsible, "artifactory", SourceFile{Path: "corp-tools-2.0.0-rc.1.tar.gz"}, "corp.tools 2.0.0-rc.1 download/corp-tools-2.0.0-rc.1.tar.gz"},
		{config.FormatAnsible, "artifactory", SourceFile{Path: ".ansible/index.json"}, "generated"},
		{config.FormatAnsible, "artifactory", SourceFile{Path: "corp/Tools-1.2.0.tar.gz"}, "unsupported"},
		{config.FormatAnsible, "artifactory", SourceFile{Path: "roles/corp.role-1.0.tar.gz"}, "unsupported"},
		{config.FormatHex, "artifactory", SourceFile{Path: "tarballs/plug-1.15.0.tar"}, "plug 1.15.0 tarballs/plug-1.15.0.tar"},
		{config.FormatHex, "artifactory", SourceFile{Path: "/plug/plug-1.15.0-rc.1.tar"}, "plug 1.15.0-rc.1 tarballs/plug-1.15.0-rc.1.tar"},
		{config.FormatHex, "artifactory", SourceFile{Path: "packages/plug"}, "generated"},
		{config.FormatHex, "artifactory", SourceFile{Path: "names"}, "generated"},
		{config.FormatHex, "artifactory", SourceFile{Path: "tarballs/Plug-1.15.tar"}, "unsupported"},
		{config.FormatHex, "artifactory", SourceFile{Path: "docs/plug-1.15.0.tar.gz"}, "unsupported"},
		{config.FormatCRAN, "nexus", SourceFile{Path: "src/contrib/data.table_1.15-4.tar.gz"}, "data.table 1.15-4 src/contrib/data.table_1.15-4.tar.gz"},
		{config.FormatCRAN, "nexus", SourceFile{Path: "/src/contrib/Archive/A3/A3_0.9.tar.gz"}, "A3 0.9 src/contrib/A3_0.9.tar.gz"},
		{config.FormatCRAN, "artifactory", SourceFile{Path: "bin/windows/contrib/4.4/Rcpp_1.0.12.zip"}, "Rcpp 1.0.12_windows-4.4 bin/windows/contrib/4.4/Rcpp_1.0.12.zip"},
		{config.FormatCRAN, "artifactory", SourceFile{Path: "bin/macosx/big-sur-arm64/contrib/4.4/Rcpp_1.0.12.tgz"}, "Rcpp 1.0.12_macosx.big-sur-arm64-4.4 bin/macosx/big-sur-arm64/contrib/4.4/Rcpp_1.0.12.tgz"},
		{config.FormatCRAN, "artifactory", SourceFile{Path: "src/contrib/PACKAGES.gz"}, "generated"},
		{config.FormatCRAN, "artifactory", SourceFile{Path: "src/contrib/PACKAGES.rds"}, "generated"},
		{config.FormatCRAN, "artifactory", SourceFile{Path: "web/packages/Rcpp/index.html"}, "unsupported"},
		{config.FormatCRAN, "artifactory", SourceFile{Path: "src/contrib/Rcpp_1.0.12.zip"}, "unsupported"},
	} {
		p := layouts[tc.format](tc.product, config.Repository{Name: "r", Format: tc.format, Type: config.TypeHosted}.WithDefaults()).place(tc.f)
		got := strings.TrimSpace(p.name + " " + p.version + " " + p.target)
		switch {
		case p.generated:
			got = "generated"
		case p.unsupported != "":
			got = "unsupported"
		case p.image != nil:
			got = p.name + " " + p.image.ref
		}
		if want, prefix := strings.CutSuffix(tc.want, "*"); got != want && (!prefix || p.target == "" || !strings.HasPrefix(got, want)) {
			t.Errorf("%s %s %q = %q (%s), want %q", tc.product, tc.format, tc.f.Path, got, p.unsupported, tc.want)
		}
	}
}

// TestFormatsHaveLayouts: a format a source maps is one whose content is
// replayed, and every reason is stated.
func TestFormatsHaveLayouts(t *testing.T) {
	for product, table := range map[string]map[string]FormatMapping{"nexus": nexusFormats, "artifactory": artifactoryFormats} {
		for name, m := range table {
			if m.Format == "" && m.Reason == "" || m.Format != "" && layouts[m.Format] == nil {
				t.Errorf("%s %q maps to %+v, which has no layout or reason", product, name, m)
			}
		}
	}
	if m := lookupFormat(nexusFormats, "conan"); m.Format != "" || m.Reason == "" {
		t.Errorf("an unknown format maps to %+v", m)
	}
}

// TestInconsistentSources: a version whose index, archive or sibling
// disagree is refused, and the others of the repository arrive.
func TestInconsistentSources(t *testing.T) {
	eachProduct(t, func(t *testing.T, nexus bool) {
		w := newWorld(t, nexus)
		// The source's packument does not know a tarball.
		w.src.Put(t, "npm-hosted", fakeupstream.LegacyFile{Path: "leftpad/-/leftpad-9.0.0.tgz", Body: []byte("x"), Name: "leftpad", Version: "9.0.0"})
		// A crate's index states another checksum.
		cargo := fakeupstream.NewCargo(t)
		cargo.Add(t, "Acme_Core", "0.1.0", nil, published)
		w.src.SetDoc("cargo-hosted", "ac/me/acme-util", fmt.Appendf(nil, `{"name":"acme-util","vers":"0.2.0","deps":[],"cksum":"%s","features":{},"yanked":false}`+"\n", strings.Repeat("0", 64)))
		// A go.mod beside a zip is another one.
		w.src.Put(t, "go-hosted", fakeupstream.LegacyFile{Path: "acme.example/lib/@v/v1.1.0.mod", Body: []byte("module evil.example/x\n"), Name: "acme.example/lib", Version: "v1.1.0"})
		// A chart that is none.
		w.src.Put(t, "helm-hosted", fakeupstream.LegacyFile{Path: "junk-1.0.0.tgz", Body: []byte("junk"), Name: "junk", Version: "1.0.0"})
		// A package in two channels, one whose two files disagree, and one that is none.
		web := fakeupstream.CondaPackage{Name: "old-tool", Version: "1.0", Build: "0", Subdir: "noarch"}
		w.src.Put(t, "conda-hosted", fakeupstream.LegacyFile{Path: "other/linux-64/web-1.0-0.conda", Body: []byte("x")},
			fakeupstream.LegacyFile{Path: "noarch/old-tool-1.0-0.conda", Body: fakeupstream.CondaFile(t, web)}, fakeupstream.LegacyFile{Path: "noarch/junk-1.0-0.conda", Body: []byte("junk")})
		tg := newTarget(t, testutil.NewStore(), "")
		o := tg.options(w.src, nexus, ClientOptions{})
		o.Apply = true
		rep := tg.run(o)
		for repo, n := range map[string][2]int64{"npm-hosted": {3, 1}, "cargo-hosted": {1, 1}, "go-hosted": {1, 1}, "helm-hosted": {2, 1}} {
			if c := rep.repo(t, repo).Content; c.Copied != n[0] || c.Failed != n[1] {
				t.Errorf("%s: %+v, want %d copied, %d failed", repo, c, n[0], n[1])
			}
		}
	})
}

// TestCrateSpellings: two crates that cargo takes for one are not both
// stored, within a run or across runs.
func TestCrateSpellings(t *testing.T) {
	src := fakeupstream.NewNexus(t)
	for _, n := range []string{"acme-core", "acme_core"} {
		repo := strings.ReplaceAll(n, "_", "-") + map[bool]string{true: "2"}[strings.Contains(n, "_")]
		src.AddRepo(repo, "cargo", "hosted", nil)
		up := fakeupstream.NewCargo(t)
		up.Add(t, n, "0.1.0", nil, published)
		src.PutCargo(t, repo, up)
	}
	tg := newTarget(t, testutil.NewStore(), "")
	o := tg.options(src, true, ClientOptions{})
	o.Apply, o.Repos = true, []string{"acme-core"}
	tg.run(o)
	o.Repos, o.Map = []string{"acme-core2"}, map[string]string{"acme-core2": "acme-core"}
	if c := tg.run(o).repo(t, "acme-core2").Content; c.Conflicts != 1 || c.Copied != 0 {
		t.Errorf("%+v %+v", c, tg.items)
	}
}
