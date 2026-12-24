package format

import (
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
)

func TestCountsAsDownload(t *testing.T) {
	for _, tt := range []struct {
		ecosystem, file string
		want            bool
	}{
		{config.FormatNPM, "@a/b/-/b-1.0.0.tgz", true},
		{config.FormatCargo, "serde-1.0.0.crate", true},
		{config.FormatGeneric, "dist/app.pom", true},
		{config.FormatOCI, "sha256:abc", true},
		{config.FormatMaven, "org/a/lib/1.0/lib-1.0.jar", true},
		{config.FormatMaven, "org/a/lib/1.0/lib-1.0-tests.jar", true},
		{config.FormatMaven, "org/a/app/1.0/app-1.0.war", true},
		{config.FormatMaven, "org/a/lib/1.0/lib-1.0.pom", false},
		{config.FormatMaven, "org/a/lib/1.0/lib-1.0.module", false},
		{config.FormatMaven, "org/a/lib/1.0/lib-1.0.jar.asc", false},
		{config.FormatMaven, "org/a/lib/1.0/lib-1.0.jar.sigstore.json", false},
		{config.FormatMaven, "org/a/lib/1.0/lib-1.0-sources.jar", false},
		{config.FormatMaven, "org/a/lib/1.0/lib-1.0-javadoc.jar", false},
		{config.FormatGo, "v1.0.0.zip", true},
		{config.FormatGo, "v1.0.0.mod", false},
		{config.FormatPyPI, "lib/1/lib-1-py3-none-any.whl", true},
		{config.FormatPyPI, "lib/1/lib-1.tar.gz", true},
		{config.FormatPyPI, "lib/1/lib-1-py3-none-any.whl.metadata", false},
		{config.FormatHelm, "app-1.0.0.tgz", true},
		{config.FormatHelm, "app-1.0.0.tgz.prov", false},
		{config.FormatRubyGems, "gems/app-1.0.gem", true},
		{config.FormatAPK, "x86_64/app-1.0-r0.apk", true},
		{config.FormatConda, "linux-64/app-1.0-0.conda", true},
		{config.FormatConda, "linux-64/app-1.0-0.tar.bz2", true},
		{config.FormatTerraform, "terraform-provider-web_1.0.0_linux_amd64.zip", true},
		{config.FormatTerraform, "v1/modules/a/net/aws/1.0.0/module.tar.gz", true},
		{config.FormatTerraform, "terraform-provider-web_1.0.0_linux_amd64_SHA256SUMS#ab", false},
		{config.FormatComposer, "dists/a/web/1.0.0.zip", true},
		{config.FormatComposer, "p2/a/web.json", false},
		{config.FormatConan, "v2/conans/web/1.0/_/_/revisions/ab/files/conanfile.py", true},
		{config.FormatConan, "files/conanfile.py", true},
		{config.FormatConan, "files/metadata/conanfile.py", false},
		{config.FormatConan, "files/conanmanifest.txt", false},
		{config.FormatConan, "packages/cd/revisions/ef/files/conan_package.tgz", false},
		{config.FormatApt, "pool/main/h/hello_1_amd64.deb", true},
		{config.FormatApt, "pool/main/h/hello_1.dsc", true},
		{config.FormatApt, "pool/main/h/hello_1.orig.tar.gz", false},
		{config.FormatRPM, "Packages/hello-1-1.x86_64.rpm", true},
		{config.FormatRPM, "repodata/comps.xml", false},
	} {
		if got := CountsAsDownload(tt.ecosystem, tt.file); got != tt.want {
			t.Errorf("CountsAsDownload(%s, %s) = %t, want %t", tt.ecosystem, tt.file, got, tt.want)
		}
	}
}

func TestByteRangeLast(t *testing.T) {
	for header, want := range map[string]bool{"bytes=0-": true, "bytes=5-9": true, "bytes=9-9": true, "bytes=0-100": true, "bytes=0-8": false, "bytes=0-0": false} {
		br, ok, satisfiable := ParseByteRange(header, 10)
		if !ok || !satisfiable || br.Last() != want {
			t.Errorf("%s: Last = %t (%t, %t), want %t", header, br.Last(), ok, satisfiable, want)
		}
	}
}
