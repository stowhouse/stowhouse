package evaluate

import (
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
)

func TestParseItem(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		in   string
		want Item
	}{
		{"npm:left-pad@1.3.0", Item{Coordinates: coord.Coordinates{Ecosystem: "npm", Name: "left-pad", Version: "1.3.0"}}},
		{"npm:@types/node@22.0.0", Item{Coordinates: coord.Coordinates{Ecosystem: "npm", Name: "@types/node", Version: "22.0.0"}}},
		{"pypi:requests@2.32.3#requests-2.32.3-py3-none-any.whl",
			Item{Coordinates: coord.Coordinates{Ecosystem: "pypi", Name: "requests", Version: "2.32.3"}, File: "requests-2.32.3-py3-none-any.whl"}},
		{"apt:curl@8.5.0#pool/main/c/curl/curl_8.5.0_amd64.deb",
			Item{Coordinates: coord.Coordinates{Ecosystem: "apt", Name: "curl", Version: "8.5.0"}, File: "pool/main/c/curl/curl_8.5.0_amd64.deb"}},
		// Only the first '#' parts the file from the version.
		{"composer:a/b@dev-main#abc#def", Item{Coordinates: coord.Coordinates{Ecosystem: "composer", Name: "a/b", Version: "dev-main"}, File: "abc#def"}},
		// A digest's colon and a Maven name's are not the ecosystem's.
		{"oci:library/alpine@sha256:4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6c8c44de311d1",
			Item{Coordinates: coord.Coordinates{Ecosystem: "oci", Name: "library/alpine", Version: "sha256:4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6c8c44de311d1"}}},
		{"maven:org.apache.commons:commons-lang3@3.17.0", Item{Coordinates: coord.Coordinates{Ecosystem: "maven", Name: "org.apache.commons:commons-lang3", Version: "3.17.0"}}},
	} {
		got, err := ParseItem(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("ParseItem(%q) = %+v, %v; want %+v", tc.in, got, err, tc.want)
			continue
		}
		if s := got.String(); s != tc.in {
			t.Errorf("ParseItem(%q).String() = %q, want the input back", tc.in, s)
		}
	}
	for _, in := range []string{
		"",
		"#file",
		"npm:left-pad",          // No version: nothing to evaluate.
		"npm:left-pad#file",     // Nor with a file.
		"npm:@types/node",       // The '@' is the scope's.
		"npm:left-pad@",         // An empty version.
		"npm:left-pad@1.3.0#",   // An empty file.
		"left-pad@1.3.0",        // No ecosystem.
		"npm:left pad@1.3.0",    // White space.
		"npm:left-pad@1.3.0\n",  // A line end.
		"NPM:left-pad@1.3.0",    // Ecosystems are lower case.
		"npm:left-pad@1.3.0@2",  // Two versions.
		"npm:left-pad@1\x00#x",  // A control character.
		"npm:left-pad@\xff#x",   // Not UTF-8.
		"#npm:left-pad@1.3.0",   // The file first.
		"npm:#left-pad@1.3.0",   // A '#' in the name.
		"npm:left-pad#x@1.3.0",  // The version after the file.
		"npm:left-pad@1.3.0 #x", // A space before the file.
	} {
		if i, err := ParseItem(in); !errors.Is(err, coord.ErrInvalid) {
			t.Errorf("ParseItem(%q) = %+v, %v; want coord.ErrInvalid", in, i, err)
		}
	}
}

func item(t *testing.T, s string) Item {
	t.Helper()
	i, err := ParseItem(s)
	if err != nil {
		t.Fatalf("ParseItem(%q): %v", s, err)
	}
	return i
}

// TestItemPath: the file an install of a version downloads, below the mount
// of a repository of its format.
func TestItemPath(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ item, want string }{
		{"npm:left-pad@1.3.0", "left-pad/-/left-pad-1.3.0.tgz"},
		{"npm:@types/node@22.0.0", "@types/node/-/node-22.0.0.tgz"},
		// The proxy protocol's escaping of capitals.
		{"go:github.com/Azure/go-autorest@v14.2.0+incompatible", "github.com/!azure/go-autorest/@v/v14.2.0+incompatible.zip"},
		{"go:golang.org/x/net@v0.30.0", "golang.org/x/net/@v/v0.30.0.zip"},
		{"cargo:serde@1.0.210", "api/v1/crates/serde/1.0.210/download"},
		{"maven:org.apache.commons:commons-lang3@3.17.0", "org/apache/commons/commons-lang3/3.17.0/commons-lang3-3.17.0.jar"},
		{"maven:org.apache.commons:commons-lang3@3.17.0#commons-lang3-3.17.0-sources.jar", "org/apache/commons/commons-lang3/3.17.0/commons-lang3-3.17.0-sources.jar"},
		{"helm:nginx@1.2.3", "charts/nginx/nginx-1.2.3.tgz"},
		// As the registry spells an id and a version.
		{"nuget:Newtonsoft.Json@13.0", "v3/flatcontainer/newtonsoft.json/13.0.0/newtonsoft.json.13.0.0.nupkg"},
		{"oci:library/alpine@3.20", "library/alpine/manifests/3.20"},
		{"oci:library/alpine@sha256:4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6c8c44de311d1",
			"library/alpine/manifests/sha256:4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6c8c44de311d1"},
		{"apt:curl@8.5.0#pool/main/c/curl/curl_8.5.0_amd64.deb", "pool/main/c/curl/curl_8.5.0_amd64.deb"},
		{"apt:curl@8.5.0#pool/a b/x.deb", "pool/a%20b/x.deb"},
		{"rpm:bash@5.2#Packages/b/bash-5.2.x86_64.rpm", "Packages/b/bash-5.2.x86_64.rpm"},
		{"apk:busybox@1.36.1-r2#v3.20/main/x86_64/busybox-1.36.1-r2.apk", "v3.20/main/x86_64/busybox-1.36.1-r2.apk"},
		{"rubygems:rails@7.1.3", "gems/rails-7.1.3.gem"},
		{"rubygems:nokogiri@1.16.0-x86_64-linux", "gems/nokogiri-1.16.0-x86_64-linux.gem"},
		// A provider's zip for the platform most have, or the one named.
		{"terraform:hashicorp/aws@5.0.0", "v1/providers/hashicorp/aws/5.0.0/terraform-provider-aws_5.0.0_linux_amd64.zip"},
		{"terraform:Hashicorp/AWS@5.0.0", "v1/providers/hashicorp/aws/5.0.0/terraform-provider-aws_5.0.0_linux_amd64.zip"},
		{"terraform:hashicorp/aws@5.0.0#terraform-provider-aws_5.0.0_linux_arm.zip", "v1/providers/hashicorp/aws/5.0.0/terraform-provider-aws_5.0.0_linux_arm.zip"},
		{"terraform:hashicorp/consul/aws@0.1.0", "v1/modules/hashicorp/consul/aws/0.1.0/module.tar.gz"},
		{"composer:monolog/monolog@3.5.0", "dists/monolog/monolog/3.5.0.zip"},
		{"composer:Monolog/Monolog@3.5.0", "dists/monolog/monolog/3.5.0.zip"},
		{"composer:monolog/monolog@dev-main", "dists/monolog/monolog/dev-main.zip"},
		{"conan:zlib@1.3.1", "v2/conans/zlib/1.3.1/_/_/latest"},
		{"ansible:community.general@8.0.0", "download/community-general-8.0.0.tar.gz"},
		{"cran:ggplot2@3.5.0", "src/contrib/ggplot2_3.5.0.tar.gz"},
		{"hex:phoenix@1.7.10", "tarballs/phoenix-1.7.10.tar"},
		{"pub:http@1.2.0", "packages/http/versions/1.2.0.tar.gz"},
		{"swift:Apple.Swift-NIO@2.60.0", "apple/swift-nio/2.60.0.zip"},
		// A project by its normalized name.
		{"pypi:Requests@2.32.3#requests-2.32.3-py3-none-any.whl", "files/requests/2.32.3/requests-2.32.3-py3-none-any.whl"},
		{"pypi:requests@2.32.3#requests-2.32.3.tar.gz", "files/requests/2.32.3/requests-2.32.3.tar.gz"},
	} {
		got, ok := item(t, tc.item).path()
		if !ok || got != tc.want {
			t.Errorf("%s: path %q, %t; want %q", tc.item, got, ok, tc.want)
		}
	}
}

// TestItemPathStaysBelowTheMount: no name, version or file makes a path
// that leaves the repository: it has no path, or one whose segments, read
// as the server reads them, are none of "." and "..".
func TestItemPathStaysBelowTheMount(t *testing.T) {
	t.Parallel()
	for _, s := range []string{
		"npm:..@1.0.0",
		"npm:@a/..@1",
		"npm:left-pad@1.0.0/../../x",
		"npm:@types%2fnode@1.0.0",
		"go:example.com/../x@v1.0.0",
		"go:example.com/x@../v1",
		"go:example.com/x@v1.0.0/../../../y",
		"cargo:..@1.0.0",
		"cargo:serde@..",
		"cargo:a/b@1.0.0",
		"cargo:%2e%2e@1.0.0",
		"cargo:serde@1.0.0%2f..%2f..",
		"maven:org:a@1#../../x.jar",
		"maven:..:a@1",
		"maven:org:..@1",
		"maven:org:a@..",
		"maven:noartifact@1",
		"helm:../x@1.2.3",
		"helm:nginx@..",
		"helm:nginx@1/../../x",
		"nuget:..@1.0.0",
		"nuget:a@..",
		"oci:library/../x@1",
		"oci:..@1",
		"oci:a@..",
		"oci:a/%2e%2e/b@1",
		"apt:curl@8.5.0#../../etc/passwd",
		"apt:curl@8.5.0#pool/../../x.deb",
		"apt:curl@8.5.0#pool/./x.deb",
		"apt:curl@8.5.0#pool/%2e%2e/x.deb",
		"rpm:bash@5.2#./x.rpm",
		"rpm:bash@5.2#Packages/..",
		"apk:busybox@1.36.1-r2#../x.apk",
		"apk:..@1.36.1-r2",
		"conda:..@1.26.4-py312h_0",
		"conda:numpy@1.26.4-py312h_0#../x.conda",
		"rubygems:../rails@7.1.3",
		"rubygems:rails@../7",
		"terraform:hashicorp/aws@5.0.0#../../x.zip",
		"terraform:../aws@5.0.0",
		"terraform:hashicorp/aws@..",
		"composer:../monolog@3.5.0",
		"composer:monolog/monolog@../x",
		"conan:..@1.3.1",
		"conan:zlib@..",
		"ansible:../x.general@8.0.0",
		"ansible:community.general@..",
		"cran:..@1",
		"cran:ggplot2@../x",
		"hex:..@1",
		"hex:phoenix@../x",
		"pub:..@1",
		"pub:http@..",
		"swift:../x.y@1.0.0",
		"swift:apple.swift-nio@..",
		"pypi:requests@2.32.3#../x.whl",
		"pypi:requests@2.32.3#requests-2.32.3.tar.gz/../../x",
		"pypi:..@2.32.3#x-2.32.3.tar.gz",
		// An ecosystem no repository has.
		"unknown:x@1",
		"generic:x@1",
	} {
		i := item(t, s)
		p, ok := i.path()
		if !ok {
			continue
		}
		// As the server's mux and a handler read it: decoded once.
		for seg := range strings.SplitSeq(p, "/") {
			u, err := url.PathUnescape(seg)
			if err != nil {
				t.Errorf("%s: path %q has the segment %q, which does not unescape", s, p, seg)
				continue
			}
			if u == "." || u == ".." {
				t.Errorf("%s: path %q has the segment %q", s, p, seg)
			}
		}
		if strings.HasPrefix(p, "/") {
			t.Errorf("%s: path %q is not below the mount", s, p)
		}
	}
}

// TestItemPathNeedsWhatTheFormatNeeds: a version that names too little for
// its format's file has no path.
func TestItemPathNeedsWhatTheFormatNeeds(t *testing.T) {
	t.Parallel()
	for _, s := range []string{
		"pypi:requests@2.32.3",                  // Which file is asked of the index, not spelled.
		"pypi:requests@not-a-version#x.tar.gz",  // No PEP 440 release.
		"pypi:requests@2.32.3#numpy-1.0.tar.gz", // The file of another project.
		"apk:busybox@1.36.1-r2",                 // Where the branch and architecture are not known.
		"conda:numpy@1.26.4",                    // No build.
		"maven:commons-lang3@3.17.0",            // No group.
		"conan:zlib@1.3.1#abcdef0123",           // A revision that is none.
		"composer:monolog/monolog@3.5.0#abc123", // A commit of what is no branch.
		"go:example.com/x@1.0.0 ",               // Not parsed at all, below.
	} {
		i, err := ParseItem(s)
		if err != nil {
			continue
		}
		if p, ok := i.path(); ok {
			t.Errorf("%s: path %q, want none", s, p)
		}
	}
}

func TestItemCheck(t *testing.T) {
	t.Parallel()
	repo := func(format string) config.Repository {
		return config.Repository{Name: "the-" + format, Format: format, Type: config.TypeProxy}
	}
	for _, tc := range []struct {
		item, format string
		// want is "" for an item that can be asked, else a part of why not.
		want string
	}{
		{"npm:left-pad@1.3.0", config.FormatNPM, ""},
		{"npm:left-pad@1.3.0", config.FormatPyPI, "serves pypi packages"},
		{"pypi:requests@2.32.3", config.FormatNPM, "serves npm packages"},
		// A generic repository has no versions, whatever is asked.
		{"generic:file@1", config.FormatGeneric, "generic"},
		{"npm:left-pad@1.3.0", config.FormatGeneric, "generic"},

		// One file a version: naming it is a mistake worth telling.
		{"npm:left-pad@1.3.0#left-pad-1.3.0.tgz", config.FormatNPM, "leave '#left-pad-1.3.0.tgz' out"},
		{"go:golang.org/x/net@v0.30.0#x.zip", config.FormatGo, "leave '#x.zip' out"},
		{"cargo:serde@1.0.210#serde.crate", config.FormatCargo, "leave"},
		{"oci:library/alpine@3.20#layer", config.FormatOCI, "leave"},
		{"helm:nginx@1.2.3#nginx.tgz", config.FormatHelm, "leave"},
		{"nuget:a@1.0.0#a.nupkg", config.FormatNuGet, "leave"},
		{"rubygems:rails@7.1.3#rails.gem", config.FormatRubyGems, "leave"},

		// Several files a version: one may be named.
		{"maven:org:a@1", config.FormatMaven, ""},
		{"maven:org:a@1#a-1-sources.jar", config.FormatMaven, ""},
		{"pypi:requests@2.32.3", config.FormatPyPI, ""},
		{"pypi:requests@2.32.3#requests-2.32.3.tar.gz", config.FormatPyPI, ""},
		{"terraform:hashicorp/aws@5.0.0", config.FormatTerraform, ""},
		{"terraform:hashicorp/aws@5.0.0#terraform-provider-aws_5.0.0_linux_arm.zip", config.FormatTerraform, ""},
		{"conan:zlib@1.3.1#0123abcd", config.FormatConan, ""},
		{"apk:busybox@1.36.1-r2#v3.20/main/x86_64/busybox-1.36.1-r2.apk", config.FormatAPK, ""},
		{"apk:busybox@1.36.1-r2", config.FormatAPK, ""},

		// A version found by nothing but its file's path.
		{"apt:curl@8.5.0#pool/main/c/curl/curl_8.5.0_amd64.deb", config.FormatApt, ""},
		{"apt:curl@8.5.0", config.FormatApt, "name the package file"},
		{"rpm:bash@5.2#Packages/b/bash-5.2.x86_64.rpm", config.FormatRPM, ""},
		{"rpm:bash@5.2", config.FormatRPM, "name the package file"},

		// Only a branch moves, so only a branch has a commit.
		{"composer:monolog/monolog@3.5.0", config.FormatComposer, ""},
		{"composer:monolog/monolog@dev-main", config.FormatComposer, ""},
		{"composer:monolog/monolog@dev-main#abc123", config.FormatComposer, ""},
		{"composer:monolog/monolog@3.5.0#abc123", config.FormatComposer, "only a branch has a commit"},
	} {
		err := item(t, tc.item).check(repo(tc.format))
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s of a %s repository: %v, want it asked", tc.item, tc.format, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%s of a %s repository: %v, want a refusal with %q", tc.item, tc.format, err, tc.want)
		case err != nil && !strings.Contains(err.Error(), "the-"+tc.format) && !strings.Contains(err.Error(), tc.item):
			t.Errorf("%s of a %s repository: %q names neither the item nor the repository", tc.item, tc.format, err)
		}
	}
}

func TestMount(t *testing.T) {
	t.Parallel()
	if got := mount(config.Repository{Name: "npm-all", Format: config.FormatNPM}); got != "/repository/npm-all/" {
		t.Errorf("mount of an npm repository = %q", got)
	}
	// A registry is where its clients look for one.
	if got := mount(config.Repository{Name: "images", Format: config.FormatOCI}); !strings.HasPrefix(got, "/v2/") || !strings.Contains(got, "images") {
		t.Errorf("mount of an oci repository = %q, want it below /v2/", got)
	}
}
