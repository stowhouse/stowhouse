package vex_test

import (
	"flag"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/vex"
)

var update = flag.Bool("update", false, "rewrite the golden documents")

const sha = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

// golden has a statement of every status, and products with and without
// components.
func golden() vex.Document {
	at := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	app := vex.Product{PURL: "pkg:npm/%40acme/app@1.0.0", SHA256: sha, Subcomponents: []string{"pkg:npm/lodash@4.17.20", "pkg:npm/minimist@1.2.0"}}
	image := vex.Product{PURL: "pkg:oci/app@sha256:" + sha + "?repository_url=stow.example.com%2Fimages%2Fapp", SHA256: sha}
	return vex.Document{Author: "stowhouse at https://stow.example.com", Time: at, Statements: []vex.Statement{
		{Vulnerability: "CVE-2026-0001", Aliases: []string{"GHSA-aaaa-bbbb-cccc", "RUSTSEC-2026-0001"}, Status: vex.Affected,
			Action: "Risk accepted until 2027-01-31T00:00:00Z (waiver sec-1): not called", Products: []vex.Product{app, image}},
		{Vulnerability: "CVE-2026-0002", Status: vex.NotAffected, Justification: vex.CodeNotInExecutePath, Impact: "Never loaded",
			Timestamp: at.Add(-time.Hour), Products: []vex.Product{app}},
		{Vulnerability: "CVE-2026-0003", Status: vex.NotAffected, Justification: vex.CodeNotControllable, Products: []vex.Product{image}},
		{Vulnerability: "CVE-2026-0004", Status: vex.Fixed, Products: []vex.Product{image}},
		{Vulnerability: "GHSA-dddd-eeee-ffff", Status: vex.UnderInvestigation, Notes: "Range unreadable", Products: []vex.Product{image}},
	}}
}

// TestMarshalGolden holds the documents to testdata, which was checked with
// a JSON Schema validator against the schemas OpenVEX 0.2.0 and CycloneDX 1.6
// publish. After -update, check them again (testdata/README says how).
func TestMarshalGolden(t *testing.T) {
	for format, media := range map[string]string{vex.FormatOpenVEX: "application/openvex+json", vex.FormatCycloneDX: "application/vnd.cyclonedx+json"} {
		got, mt, err := golden().Marshal(format)
		if err != nil || mt != media {
			t.Fatalf("%s: %q, %v", format, mt, err)
		}
		file := "testdata/" + format + ".json"
		if *update {
			if err := os.WriteFile(file, got, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		want, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(want) {
			t.Errorf("%s = %s\nwant %s", format, got, want)
		}
	}
	if _, _, err := golden().Marshal("csaf"); err == nil {
		t.Error("an unknown format was written")
	}
	a, _, _ := golden().Marshal(vex.FormatOpenVEX)
	d := golden()
	d.Statements[0].Action = "else"
	b, _, _ := d.Marshal(vex.FormatOpenVEX)
	id := func(b []byte) string { return strings.SplitN(string(b), "\n", 4)[2] }
	if !strings.Contains(id(a), `"@id": "urn:uuid:`) || id(a) == id(b) {
		t.Errorf("two documents have the IDs %s and %s", id(a), id(b))
	}
}

// TestPURL compares with the package URL types' definitions.
func TestPURL(t *testing.T) {
	for _, c := range []struct{ coords, image, want string }{
		{"npm:@angular/animation@12.3.1", "", "pkg:npm/%40angular/animation@12.3.1"},
		{"pypi:Zope_Interface@5.0", "", "pkg:pypi/zope-interface@5.0"},
		{"go:github.com/Masterminds/semver@v1.5.0", "", "pkg:golang/github.com/masterminds/semver@v1.5.0"},
		{"cargo:rand@0.7.2+x", "", "pkg:cargo/rand@0.7.2%2Bx"},
		{"maven:org.apache:batik-anim@1.9.1", "", "pkg:maven/org.apache/batik-anim@1.9.1"},
		{"apt:attr@1:2.4.47-2+b1", "", "pkg:deb/attr@1:2.4.47-2%2Bb1"},
		{"rpm:centerim@1:4.22.10-1.el6.i686", "", "pkg:rpm/centerim@4.22.10-1.el6.i686?epoch=1"},
		{"conda:absl-py@0.4.1-py36h06a4308_0.linux-64", "", "pkg:conda/absl-py@0.4.1?build=py36h06a4308_0&subdir=linux-64"},
		{"helm:nginx@1.0.0", "", "pkg:helm/nginx@1.0.0"},
		{"nuget:newtonsoft.json@13.0.3", "", "pkg:nuget/newtonsoft.json@13.0.3"},
		{"oci:library/debian@sha256:244f", "docker.io/library/debian", "pkg:oci/debian@sha256:244f?repository_url=docker.io%2Flibrary%2Fdebian"},
		{"oci:library/debian@sha256:244f", "", "pkg:oci/debian@sha256:244f"},
		{"rubygems:ruby-advisory-db-check@0.12.4", "", "pkg:gem/ruby-advisory-db-check@0.12.4"},
		{"rubygems:nokogiri@1.18.0-x86_64-linux-gnu", "", "pkg:gem/nokogiri@1.18.0?platform=x86_64-linux-gnu"},
		{"composer:laravel/laravel@v5.5.0", "", "pkg:composer/laravel/laravel@v5.5.0"},
		{"apk:libstdc++@14.2.0-r6.x86_64", "", "pkg:apk/alpine/libstdc%2B%2B@14.2.0-r6?arch=x86_64"},
		{"huggingface:google-bert/bert-base-uncased@86b5e0934494bd15c9632b12f734a8a67f723594", "", "pkg:huggingface/google-bert/bert-base-uncased@86b5e0934494bd15c9632b12f734a8a67f723594"},
		{"huggingface:datasets/acme/reviews@main", "", "pkg:generic/datasets/acme/reviews@main"},
		{"gitlfs:acme/app@" + strings.Repeat("ab", 32), "", "pkg:generic/acme/app@" + strings.Repeat("ab", 32)},
		{"conan:zlib@1.3.1", "", "pkg:conan/zlib@1.3.1"},
		{"conan:zlib@1.3.1#0123456789abcdef0123456789abcdef", "", "pkg:conan/zlib@1.3.1?rrev=0123456789abcdef0123456789abcdef"},
		{"conan:acme/stable/zlib@1.3.1#0123456789abcdef0123456789abcdef", "", "pkg:conan/zlib@1.3.1?channel=stable&rrev=0123456789abcdef0123456789abcdef&user=acme"},
		{"conan:acme/_/zlib@1.3.1", "", "pkg:conan/zlib@1.3.1?user=acme"},
		{"terraform:hashicorp/aws@5.0.0", "", "pkg:generic/hashicorp/aws@5.0.0"},
		{"generic:a b/c", "", "pkg:generic/a%20b/c"},
	} {
		eco, rest, _ := strings.Cut(c.coords, ":")
		x := coord.Coordinates{Ecosystem: eco, Name: rest}
		if i := strings.LastIndexByte(rest, '@'); i > 0 {
			x.Name, x.Version = rest[:i], rest[i+1:]
		}
		if got := vex.PURL(x, c.image); got != c.want {
			t.Errorf("PURL(%s) = %s, want %s", c.coords, got, c.want)
		}
	}
	if got := vex.ComponentPURL("openssl", "3.0.1"); got != "pkg:generic/openssl@3.0.1" {
		t.Errorf("component = %s", got)
	}
}
