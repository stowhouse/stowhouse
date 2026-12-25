package osv

import (
	"testing"

	"github.com/stowhouse/stowhouse/internal/meta"
)

func TestFromPURL(t *testing.T) {
	ecos := []string{"npm", "PyPI", "Go", "Maven", "RubyGems", "Packagist", "NuGet", "crates.io",
		"Debian:12", "Ubuntu:22.04:LTS", "Ubuntu:23.10", "Alpine:v3.19"}
	for _, tc := range []struct {
		purl string
		want Package
	}{
		{"pkg:npm/%40babel/core@7.0.0", Package{"npm", "@babel/core", "7.0.0"}},
		{"pkg:npm/left-pad@1.3.0", Package{"npm", "left-pad", "1.3.0"}},
		{"pkg:pypi/django@4.2?extension=whl", Package{"PyPI", "django", "4.2"}},
		{"pkg:golang/github.com/BurntSushi/toml@v1.3.2", Package{"Go", "github.com/BurntSushi/toml", "v1.3.2"}},
		{"pkg:golang/stdlib@1.22.1", Package{"Go", "stdlib", "1.22.1"}},
		{"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar", Package{"Maven", "org.apache.logging.log4j:log4j-core", "2.14.1"}},
		{"pkg:gem/rack@2.2.3", Package{"RubyGems", "rack", "2.2.3"}},
		{"pkg:composer/symfony/http-kernel@5.4.0", Package{"Packagist", "symfony/http-kernel", "5.4.0"}},
		{"pkg:nuget/Newtonsoft.Json@12.0.1", Package{"NuGet", "Newtonsoft.Json", "12.0.1"}},
		{"pkg:cargo/time@0.1.0", Package{"crates.io", "time", "0.1.0"}},
		{"pkg:deb/debian/libssl3@3.0.11-1~deb12u2?arch=amd64&distro=debian-12&upstream=openssl", Package{"Debian:12", "openssl", "3.0.11-1~deb12u2"}},
		{"pkg:deb/debian/libc6@2.36-9%2Bdeb12u4?distro=debian-12.5&upstream=glibc%402.36-9", Package{"Debian:12", "glibc", "2.36-9"}},
		{"pkg:deb/debian/bash@5.2-1?distro=debian-12&epoch=1", Package{"Debian:12", "bash", "1:5.2-1"}},
		{"pkg:deb/ubuntu/curl@7.81.0-1ubuntu1.15?distro=ubuntu-22.04", Package{"Ubuntu:22.04:LTS", "curl", "7.81.0-1ubuntu1.15"}},
		{"pkg:deb/ubuntu/curl@8.2.1-1ubuntu3?distro=ubuntu-23.10", Package{"Ubuntu:23.10", "curl", "8.2.1-1ubuntu3"}},
		{"pkg:apk/alpine/libcrypto3@3.1.4-r5?arch=x86_64&distro=alpine-3.19.1&upstream=openssl", Package{"Alpine:v3.19", "openssl", "3.1.4-r5"}},
		{"pkg:apk/alpine/musl@1.2.4-r2?distro=3.19.0", Package{"Alpine:v3.19", "musl", "1.2.4-r2"}},
	} {
		if got, ok := FromPURL(tc.purl, ecos); !ok || got != tc.want {
			t.Errorf("FromPURL(%q) = %+v, %v; want %+v", tc.purl, got, ok, tc.want)
		}
	}
	for _, purl := range []string{
		"", "npm/left-pad@1.0.0", "pkg:npm/left-pad", "pkg:npm/@1.0.0", "pkg:npm/left-pad@",
		"pkg:generic/thing@1", "pkg:oci/app@sha256:abc",
		"pkg:deb/debian/libssl3@3.0.11",                    // no release
		"pkg:deb/debian/libssl3@3.0.11?distro=debian-11",   // a release that is not synced
		"pkg:deb/debian/libssl3@3.0.11?distro=debian-12:x", // no release name
		"pkg:apk/alpine/musl@1.2.4-r2?distro=alpine-3",
		"pkg:apk/wolfi/musl@1.2.4-r2?distro=wolfi-1",
		"pkg:maven/only-artifact@1.0", "pkg:npm/%zz@1",
		"pkg:deb/debian/x@1?distro=%zz",
	} {
		if got, ok := FromPURL(purl, ecos); ok {
			t.Errorf("FromPURL(%q) = %+v, want none", purl, got)
		}
	}
	if _, ok := FromPURL("pkg:npm/left-pad@1.3.0", []string{"PyPI"}); ok {
		t.Error("an ecosystem that is not synced named a package")
	}
}

// TestDistributionOrders holds Affected to the distributions' version
// orders: dpkg's for Debian and Ubuntu, apk's for Alpine.
func TestDistributionOrders(t *testing.T) {
	fixed := func(v string) []meta.Range {
		return []meta.Range{{Type: RangeEcosystem, Events: []meta.Event{{Introduced: "0"}, {Fixed: v}}}}
	}
	for _, tc := range []struct {
		eco, fixed, v string
		want          bool
	}{
		// deb-version(7): '~' sorts before everything, the end included.
		{"Debian:12", "3.0.11-1~deb12u2", "3.0.11-1~deb12u1", true},
		{"Debian:12", "3.0.11-1~deb12u2", "3.0.11-1~deb12u2", false},
		{"Debian:12", "3.0.11-1", "3.0.11-1~deb12u2", true},
		{"Debian:12", "1:1.0-1", "2.0-1", true}, // An epoch outranks the version.
		{"Debian:12", "1.10-1", "1.9-1", true},  // Numbers compare as numbers.
		{"Ubuntu:22.04:LTS", "7.81.0-1ubuntu1.16", "7.81.0-1ubuntu1.15", true},
		{"Ubuntu:22.04:LTS", "7.81.0-1ubuntu1.16", "7.81.0-1ubuntu1.16", false},
		// apk: a pre-release suffix sorts before the release, -r is the revision.
		{"Alpine:v3.19", "3.1.4-r5", "3.1.4-r4", true},
		{"Alpine:v3.19", "3.1.4-r5", "3.1.4-r10", false},
		{"Alpine:v3.19", "1.2.4-r0", "1.2.4_rc1-r0", true},
		{"Alpine:v3.19", "1.2.4_rc1-r0", "1.2.4-r0", false},
	} {
		got, err := Affected(tc.eco, nil, fixed(tc.fixed), tc.v)
		if err != nil || got != tc.want {
			t.Errorf("Affected(%s, fixed %s, %s) = %v, %v; want %v", tc.eco, tc.fixed, tc.v, got, err, tc.want)
		}
	}
	if _, err := Affected("Debian:12", nil, fixed("1.0"), ""); err == nil {
		t.Error("an empty Debian version compared without an error")
	}
	if _, err := Affected("Rocky Linux:9", nil, fixed("1.0"), "0.9"); err == nil {
		t.Error("a distribution without an order compared without an error")
	}
}
