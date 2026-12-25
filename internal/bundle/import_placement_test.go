package bundle

import (
	"errors"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// TestMisplacedFile: every format a hosted version may go into keeps a
// version's files where its handler serves them as that package; a path
// that spells another package is misplaced.
func TestMisplacedFile(t *testing.T) {
	for _, tc := range []struct {
		format, name, version, path string
		misplaced                   bool
	}{
		{config.FormatMaven, "com.acme:lib", "1.0", "com/acme/lib/1.0/lib-1.0.jar", false},
		{config.FormatMaven, "com.acme:lib", "1.0", "com/acme/lib/1.0/other-1.0.jar", true},
		{config.FormatNPM, "@acme/pkg", "1.0.0", "@acme/pkg/-/pkg-1.0.0.tgz", false},
		{config.FormatNPM, "free", "1.0.0", "@acme/pkg/-/pkg-1.0.0.tgz", true},
		{config.FormatPyPI, "lib", "1", "lib/1.0.0/lib-1.0.0.tar.gz", false},
		{config.FormatPyPI, "free", "1", "acme/1.0.0/acme-1.0.0.tar.gz", true},
		{config.FormatApt, "hello", "1:1.0-1", "pool/main/h/hello/hello_1.0-1_amd64.deb", false},
		{config.FormatApt, "free", "1.0-1", "pool/main/h/hello/hello_1.0-1_amd64.deb", true},
		{config.FormatRPM, "hello", "1.0-1.noarch", "Packages/h/hello-1.0-1.noarch.rpm", false},
		{config.FormatRPM, "free", "1.0-1.noarch", "Packages/h/hello-1.0-1.noarch.rpm", true},
		{config.FormatRPM, config.RPMUpdateinfoFile, config.RPMMetadataVersion, config.RPMUpdateinfoFile, false},
		{config.FormatRPM, config.RPMUpdateinfoFile, config.RPMMetadataVersion, "Packages/e/evil-1.0-1.noarch.rpm", true},
		{config.FormatHelm, "web", "1.0.0", "charts/web/web-1.0.0.tgz", false},
		{config.FormatHelm, "web", "1.0.0", "charts/web/web-1.0.0.tgz.prov", false},
		{config.FormatHelm, "free", "1.0.0", "charts/web/web-1.0.0.tgz", true},
		{config.FormatHelm, "web", "2.0.0", "charts/web/web-1.0.0.tgz", true},
		{config.FormatAPK, "web", "1.0-r0.x86_64", "x86_64/web-1.0-r0.apk", false},
		{config.FormatAPK, "free", "1.0-r0.x86_64", "x86_64/web-1.0-r0.apk", true},
		{config.FormatAPK, "web", "1.0-r1.x86_64", "x86_64/web-1.0-r0.apk", true},
		{config.FormatAPK, "web", "1.0-r0.aarch64", "x86_64/web-1.0-r0.apk", true},
		{config.FormatConda, "web", "1.0-0.linux-64", "linux-64/web-1.0-0.conda", false},
		{config.FormatConda, "web", "1.0-0.linux-64", "linux-64/web-1.0-0.tar.bz2", false},
		{config.FormatConda, "free", "1.0-0.linux-64", "linux-64/web-1.0-0.conda", true},
		{config.FormatConda, "web", "1.0-1.linux-64", "linux-64/web-1.0-0.conda", true},
		{config.FormatConda, "web", "1.0-0.win-64", "linux-64/web-1.0-0.conda", true},
		{config.FormatRubyGems, "web", "1.0-java", "gems/web-1.0-java.gem", false},
		{config.FormatRubyGems, "free", "1.0", "gems/web-1.0.gem", true},
		{config.FormatRubyGems, "web", "1.0", "gems/web-1.0-java.gem", true},
		{config.FormatRubyGems, "web", "1.0", "web-1.0.gem", true},
		{config.FormatTerraform, "a/web", "1.0.0", "v1/providers/a/web/1.0.0/terraform-provider-web_1.0.0_linux_amd64.zip", false},
		{config.FormatTerraform, "a/net/aws", "1.0.0", "v1/modules/a/net/aws/1.0.0/module.zip", false},
		{config.FormatTerraform, "a/free", "1.0.0", "v1/providers/a/web/1.0.0/terraform-provider-web_1.0.0_linux_amd64.zip", true},
		{config.FormatTerraform, "a/web", "1.0.1", "v1/providers/a/web/1.0.0/terraform-provider-web_1.0.0_linux_amd64.zip", true},
		{config.FormatComposer, "a/web", "1.0.0", "dists/a/web/1.0.0.zip", false},
		{config.FormatComposer, "a/web", "1.0.1", "dists/a/web/1.0.0.zip", true},
		{config.FormatComposer, "a/web", "1.0.0", "dists/a/free/1.0.0.zip", true},
		{config.FormatComposer, "a/web", "1.0.0", "p2/a/web.json", true},
		{config.FormatCRAN, "web", "1.0-2", "src/contrib/web_1.0-2.tar.gz", false},
		{config.FormatCRAN, "web", "1.0-2_windows-4.4", "bin/windows/contrib/4.4/web_1.0-2.zip", false},
		{config.FormatCRAN, "web", "1.0-2_macosx.big-sur-arm64-4.4", "bin/macosx/big-sur-arm64/contrib/4.4/web_1.0-2.tgz", false},
		{config.FormatCRAN, "web", "1.0-2", "bin/windows/contrib/4.4/web_1.0-2.zip", true},
		{config.FormatCRAN, "web", "1.0-2_windows-4.3", "bin/windows/contrib/4.4/web_1.0-2.zip", true},
		{config.FormatCRAN, "web", "1.0-3", "src/contrib/web_1.0-2.tar.gz", true},
		{config.FormatCRAN, "other", "1.0-2", "src/contrib/web_1.0-2.tar.gz", true},
		{config.FormatCRAN, "web", "1.0-2", "src/contrib/Archive/web/web_1.0-2.tar.gz", true},
		{config.FormatCRAN, "web", "1.0-2", "src/contrib/PACKAGES", true},
		{config.FormatHex, "web", "1.0.0", "tarballs/web-1.0.0.tar", false},
		{config.FormatHex, "web", "1.0.1", "tarballs/web-1.0.0.tar", true},
		{config.FormatHex, "other", "1.0.0", "tarballs/web-1.0.0.tar", true},
		{config.FormatHex, "web", "1.0.0", "packages/web", true},
		{config.FormatAnsible, "corp.web", "1.0.0", "download/corp-web-1.0.0.tar.gz", false},
		{config.FormatAnsible, "corp.web", "1.0.1", "download/corp-web-1.0.0.tar.gz", true},
		{config.FormatAnsible, "corp.web", "1.0.0", "download/corp-free-1.0.0.tar.gz", true},
		{config.FormatAnsible, "corp.web", "1.0.0", "api/v3/collections/corp/web/", true},
		{config.FormatAnsible, "corp_web", "1.0.0", "download/corp-web-1.0.0.tar.gz", true},
		{config.FormatConan, "web", "1.0#0123456789abcdef0123456789abcdef", "v2/conans/web/1.0/_/_/revisions/0123456789abcdef0123456789abcdef/files/conanfile.py", false},
		{config.FormatConan, "web", "1.0#0123456789abcdef0123456789abcdef", "v2/conans/web/1.0/_/_/revisions/0123456789abcdef0123456789abcdef/packages/0123456789abcdef0123456789abcdef/revisions/0123456789abcdef0123456789abcdef/files/conan_package.tgz", false},
		{config.FormatConan, "a/b/web", "1.0#0123456789abcdef0123456789abcdef", "v2/conans/web/1.0/_/_/revisions/0123456789abcdef0123456789abcdef/files/conanfile.py", true},
		{config.FormatConan, "web", "1.1#0123456789abcdef0123456789abcdef", "v2/conans/web/1.0/_/_/revisions/0123456789abcdef0123456789abcdef/files/conanfile.py", true},
		{config.FormatConan, "web", "1.0", "v2/conans/web/1.0/_/_/revisions/0123456789abcdef0123456789abcdef/files/conanfile.py", true},
		{config.FormatTerraform, "a/web", "1.0.0", "v1/providers/A/web/1.0.0/terraform-provider-web_1.0.0_linux_amd64.zip", true},
		{config.FormatHuggingFace, "acme/bert", "main", "acme/bert/resolve/main/onnx/model.onnx", false},
		{config.FormatHuggingFace, "datasets/acme/reviews", "v1", "datasets/acme/reviews/resolve/v1/data.parquet", false},
		{config.FormatHuggingFace, "acme/free", "main", "acme/bert/resolve/main/config.json", true},
		{config.FormatHuggingFace, "acme/bert", "v2", "acme/bert/resolve/main/config.json", true},
		{config.FormatHuggingFace, "acme/bert", "main", "acme/bert/resolve/main/../../other/resolve/main/config.json", true},
		{config.FormatHuggingFace, "acme", "main", "acme/bert/resolve/main/config.json", true},
		{config.FormatHuggingFace, "acme/bert", "main", "acme/bert/resolve/main/", true},
		{config.FormatGitLFS, "acme/app", strings.Repeat("ab", 32), "acme/app/objects/" + strings.Repeat("ab", 32), false},
		{config.FormatGitLFS, "acme/free", strings.Repeat("ab", 32), "acme/app/objects/" + strings.Repeat("ab", 32), true},
		{config.FormatGitLFS, "acme/app", strings.Repeat("cd", 32), "acme/app/objects/" + strings.Repeat("ab", 32), true},
		{config.FormatGitLFS, "acme/app", "1.0", "acme/app/objects/1.0", true},
		{config.FormatGitLFS, "acme/app/objects", strings.Repeat("ab", 32), "acme/app/objects/objects/" + strings.Repeat("ab", 32), true},
		{config.FormatNuGet, "acme.core", "1.0.0", "v3/flatcontainer/acme.core/1.0.0/acme.core.1.0.0.nupkg", false},
		{config.FormatNuGet, "free", "1.0.0", "v3/flatcontainer/acme.core/1.0.0/acme.core.1.0.0.nupkg", true},
		{config.FormatNuGet, "acme.core", "2.0.0", "v3/flatcontainer/acme.core/1.0.0/acme.core.1.0.0.nupkg", true},
		{config.FormatNuGet, "Acme.Core", "1.0.0", "v3/flatcontainer/Acme.Core/1.0.0/Acme.Core.1.0.0.nupkg", true},
		{config.FormatNuGet, "acme.core", "1.0", "v3/flatcontainer/acme.core/1.0/acme.core.1.0.nupkg", true},
	} {
		if got := misplacedFile(tc.format, tc.name, tc.version, tc.path); got != tc.misplaced {
			t.Errorf("misplacedFile(%s, %q, %q, %q) = %v, want %v", tc.format, tc.name, tc.version, tc.path, got, tc.misplaced)
		}
	}
	// The preflight judges a bundle's versions by each of these formats
	// before it knows the repository's: each must be checked.
	for _, f := range placedFormats {
		if !misplacedFile(f, "name", "1", "nowhere") {
			t.Errorf("no file of a hosted %s version is misplaced", f)
		}
	}
}

// pypiVersion is a hosted_version record of release 1 of project free in
// pypi-internal with one file at path, stored in the source.
func (s *source) pypiVersion(path string) *record.HostedVersion {
	f := s.file(path, "a distribution at "+path)
	f.CreatedAt, f.CreatedBy = t0, "erin"
	return record.FromHostedVersion(meta.HostedVersion{Repo: "pypi-internal", Name: "free", Version: "1",
		Metadata: []byte(`{}`), CreatedAt: t0, CreatedBy: "erin"}, []meta.HostedFile{f})
}

// TestApplyPageRefusesMisplacedPyPIFile: the PyPI handler serves,
// authorizes and judges the file at "<project>/<version>/<file>" as a
// file of that project, so a release whose file lies at another project's
// path is refused; the same file under its own project is written.
func TestApplyPageRefusesMisplacedPyPIFile(t *testing.T) {
	ps := newPageSource(t)
	tg := newTarget(t, importConfig(t, nil, nil))
	for name, rec := range map[string]*record.HostedVersion{
		"another project":         ps.pypiVersion("acme/1.0.0/acme-1.0.0.tar.gz"),
		"another project's file":  ps.pypiVersion("free/1.0.0/acme-1.0.0.tar.gz"),
		"another release":         ps.pypiVersion("free/2.0.0/free-2.0.0.tar.gz"),
		"not a distribution file": ps.pypiVersion("free/1.0.0/free-1.0.0.exe"),
	} {
		if err := rec.Validate(); err != nil {
			t.Fatalf("%s: the record itself is invalid: %v", name, err)
		}
		_, err := ApplyPage(t.Context(), tg.pageOptions(), ps.page(t, tg, "pypi-internal", rec))
		if !errors.Is(err, ErrPage) || !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: ApplyPage = %v, want ErrPage and ErrInvalid", name, err)
		}
	}
	if u, err := tg.store.GetUsage(t.Context(), "pypi-internal"); err != nil || u.Files != 0 {
		t.Errorf("usage %+v, %v after refused pages", u, err)
	}
	p := ps.page(t, tg, "pypi-internal", ps.pypiVersion("free/1.0.0/free-1.0.0.tar.gz"))
	p.SkipPublishPolicy = true
	if _, err := ApplyPage(t.Context(), tg.pageOptions(), p); err != nil {
		t.Fatal(err)
	}
	if _, err := tg.store.GetHostedFile(t.Context(), "pypi-internal", "free/1.0.0/free-1.0.0.tar.gz"); err != nil {
		t.Errorf("free was not written: %v", err)
	}
}

// TestImportRefusesMisplacedPyPIFile is the same for a bundle: the
// preflight refuses it before anything of it is written.
func TestImportRefusesMisplacedPyPIFile(t *testing.T) {
	s := newSource(t)
	s.repos = append(s.repos, config.Repository{Name: "pypi-internal", Format: config.FormatPyPI, Type: config.TypeHosted})
	s.generic("ok/first", "first")
	f := s.file("acme/1.0.0/acme-1.0.0.tar.gz", "an sdist")
	if _, err := s.store.PutHosted(t.Context(), meta.HostedPublish{Repo: "pypi-internal", Name: "free",
		Version: &meta.HostedVersion{Version: "1", Metadata: []byte(`{}`)}, Files: []meta.HostedFile{f}, Actor: "erin", Time: t0}); err != nil {
		t.Fatal(err)
	}
	b, _ := s.export(s.opts())
	tg := newTarget(t, importConfig(t, nil, nil))
	opts := tg.opts(s.pub)
	opts.OnConflict, opts.SkipPublishPolicy = ConflictSkip, true
	if _, err := tg.importBytes(b, opts); !errors.Is(err, ErrPreflight) || !errors.Is(err, ErrInvalid) {
		t.Fatalf("import = %v, want ErrPreflight and ErrInvalid", err)
	}
	if u, err := tg.store.GetUsage(t.Context(), "pypi-internal"); err != nil || u.Files != 0 || tg.held("ok/first") {
		t.Errorf("usage %+v, %v, ok/first held %v after a refused bundle", u, err, tg.held("ok/first"))
	}
}
