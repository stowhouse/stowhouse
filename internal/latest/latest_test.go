package latest

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

var t0 = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

// put is one stored version: its files' paths, "" of them for the one a
// version of the format has.
type put struct {
	version string
	files   []string
	yanked  string
}

// seed stores the versions in repo, each a minute after the one before.
func seed(t *testing.T, s *testutil.Store, repo, name string, tags map[string]string, puts ...put) {
	t.Helper()
	for i, p := range puts {
		pub := meta.HostedPublish{Repo: repo, Name: name, Actor: "ci", Time: t0.Add(time.Duration(i) * time.Minute),
			Version: &meta.HostedVersion{Version: p.version, Metadata: []byte(`{}`), Deprecated: p.yanked}}
		for tag, v := range tags {
			if v == p.version {
				pub.DistTags = map[string]string{tag: v}
			}
		}
		files := p.files
		if files == nil {
			files = []string{name + "/" + p.version + ".file"}
		}
		for _, f := range files {
			d := blob.Sum([]byte(f))
			pub.Files = append(pub.Files, meta.HostedFile{Path: f, Digest: d, Size: 1, SHA1: make([]byte, 20), Pin: testutil.PinBlob(t, s, d)})
		}
		if _, err := s.PutHosted(t.Context(), pub); err != nil {
			t.Fatal(err)
		}
	}
}

func hostedRepo(format string) config.Repository {
	return config.Repository{Name: "r", Format: format, Type: config.TypeHosted}
}

func versions(vs ...string) []put {
	out := make([]put, len(vs))
	for i, v := range vs {
		out[i] = put{version: v}
	}
	return out
}

// TestNewest: each format's own order, not the text's nor the order of
// publishing, and what it calls a prerelease.
func TestNewest(t *testing.T) {
	const yes = true
	for _, tc := range []struct {
		what, format string
		puts         []put
		tags         map[string]string
		q            Query
		// want is a version, or, in quotes of an error, part of its text.
		want string
		err  string
	}{
		{what: "npm by number", format: config.FormatNPM, puts: versions("1.10.0", "1.9.0", "1.2.0"), want: "1.10.0"},
		{what: "npm without prereleases", format: config.FormatNPM, puts: versions("1.0.0", "2.0.0-rc.1"), want: "1.0.0"},
		{what: "npm with prereleases", format: config.FormatNPM, puts: versions("1.0.0", "2.0.0-rc.1"), q: Query{Prerelease: yes}, want: "2.0.0-rc.1"},
		{what: "npm's latest tag", format: config.FormatNPM, puts: versions("1.0.0", "2.0.0"), tags: map[string]string{"latest": "1.0.0", "next": "2.0.0"}, want: "1.0.0"},
		{what: "npm's latest tag on a prerelease", format: config.FormatNPM, puts: versions("1.0.0-rc.1"), tags: map[string]string{"latest": "1.0.0-rc.1"}, want: "1.0.0-rc.1"},
		{what: "npm's latest tag, prereleases asked for", format: config.FormatNPM, puts: versions("1.0.0", "2.0.0"), tags: map[string]string{"latest": "1.0.0"}, q: Query{Prerelease: yes}, want: "2.0.0"},
		{what: "npm's latest tag outside the prefix", format: config.FormatNPM, puts: versions("1.0.0", "1.1.0", "2.0.0"), tags: map[string]string{"latest": "2.0.0"}, q: Query{Prefix: "1"}, want: "1.1.0"},
		{what: "npm deprecated", format: config.FormatNPM, puts: []put{{version: "1.0.0"}, {version: "1.1.0", yanked: "broken"}}, want: "1.0.0"},
		{what: "npm all deprecated", format: config.FormatNPM, puts: []put{{version: "1.0.0", yanked: "old"}, {version: "1.1.0", yanked: "broken"}}, want: "1.1.0"},
		{what: "npm only prereleases", format: config.FormatNPM, puts: versions("1.0.0-a", "1.0.0-b"), err: "only prereleases, the newest 1.0.0-b"},

		{what: "PyPI by number", format: config.FormatPyPI, puts: versions("1.10", "1.9", "1.9.post1"), want: "1.10"},
		{what: "PyPI epoch", format: config.FormatPyPI, puts: versions("1!0.1", "2026.1"), want: "1!0.1"},
		{what: "PyPI without prereleases", format: config.FormatPyPI, puts: versions("1", "2rc1", "2.dev1"), want: "1"},
		{what: "PyPI with prereleases", format: config.FormatPyPI, puts: versions("1", "2rc1", "2.dev1"), q: Query{Prerelease: yes}, want: "2rc1"},
		{what: "PyPI post release", format: config.FormatPyPI, puts: versions("1.post1", "1"), want: "1.post1"},
		{what: "PyPI prefix with zeros", format: config.FormatPyPI, puts: versions("1", "1.1", "2"), q: Query{Prefix: "1.0"}, want: "1"},

		{what: "Cargo without yanked", format: config.FormatCargo, puts: []put{{version: "1.0.0"}, {version: "1.0.1", yanked: "yanked"}}, want: "1.0.0"},
		{what: "Cargo never yanked", format: config.FormatCargo, puts: []put{{version: "1.0.1", yanked: "yanked"}}, q: Query{Prerelease: yes}, err: "yanked"},

		{what: "Go", format: config.FormatGo, puts: []put{{version: "v1.2.0", files: []string{"m/@v/v1.2.0.mod", "m/@v/v1.2.0.zip"}},
			{version: "v1.3.0-rc.1", files: []string{"m/@v/v1.3.0-rc.1.zip"}},
			{version: "v1.3.1-0.20260102030405-0123456789ab", files: []string{"m/@v/v1.3.1.zip"}}}, want: "v1.2.0"},
		{what: "Go prerelease before a pseudo-version", format: config.FormatGo, puts: []put{{version: "v1.3.0-rc.1", files: []string{"m/@v/v1.3.0-rc.1.zip"}},
			{version: "v1.3.1-0.20260102030405-0123456789ab", files: []string{"m/@v/v1.3.1.zip"}}}, q: Query{Prerelease: yes}, want: "v1.3.0-rc.1"},
		{what: "Go only pseudo-versions", format: config.FormatGo, puts: []put{{version: "v0.0.0-20260102030405-0123456789ab", files: []string{"m/@v/v0.zip"}}}, q: Query{Prerelease: yes}, want: "v0.0.0-20260102030405-0123456789ab"},

		{what: "Helm", format: config.FormatHelm, puts: versions("0.9.0", "0.10.0", "0.11.0-beta"), want: "0.10.0"},

		{what: "NuGet", format: config.FormatNuGet, puts: versions("1.9.0", "1.10.0", "1.10.0.1", "2.0.0-beta.1"), want: "1.10.0.1"},
		{what: "NuGet without unlisted", format: config.FormatNuGet, puts: []put{{version: "1.0.0"}, {version: "1.0.1", yanked: "unlisted"}}, want: "1.0.0"},
		{what: "NuGet all unlisted", format: config.FormatNuGet, puts: []put{{version: "1.0.1", yanked: "unlisted"}}, q: Query{Prerelease: yes}, err: "unlisted"},

		{what: "Debian", format: config.FormatApt, puts: aptPuts("1.0~rc1-1", "1.0-1", "1.0-1+deb12u1", "0.9-10"), want: "1.0-1+deb12u1"},
		{what: "Debian epoch", format: config.FormatApt, puts: aptPuts("1:0.1-1", "9.0-1"), want: "1:0.1-1"},
		{what: "Debian's tilde is no prerelease", format: config.FormatApt, puts: aptPuts("1.0~rc1-1", "0.9-1"), want: "1.0~rc1-1"},

		{what: "rpm", format: config.FormatRPM, puts: rpmPuts("1.10-1.el9.x86_64", "1.9-1.el9.x86_64", "1.10-2.el9.noarch"), want: "1.10-2.el9"},
		{what: "rpm epoch", format: config.FormatRPM, puts: rpmPuts("1:0.1-1.x86_64", "9-1.x86_64"), want: "1:0.1-1"},

		{what: "apk", format: config.FormatAPK, puts: apkPuts("1.10-r1.x86_64", "1.9-r5.x86_64", "1.10_rc1-r9.x86_64", "1.10-r0.noarch"), want: "1.10-r1"},
		{what: "apk patch level", format: config.FormatAPK, puts: apkPuts("1.10_p1-r0.x86_64", "1.10-r3.x86_64"), want: "1.10_p1-r0"},
		{what: "conda", format: config.FormatConda, puts: condaPuts("1.10-h1_0.linux-64", "1.9-h1_1.linux-64", "1.10a1-h1_0.linux-64"), want: "1.10"},
		{what: "conda epoch and post", format: config.FormatConda, puts: condaPuts("1!0.1-0.noarch", "1!0.1.post1-0.noarch", "9.0-0.noarch"), want: "1!0.1.post1"},
		{what: "conda's dev is no prerelease", format: config.FormatConda, puts: condaPuts("2.0dev1-0.noarch", "1.0-0.noarch"), want: "2.0dev1"},
		{what: "conda prefix", format: config.FormatConda, puts: condaPuts("1.10-1.noarch", "2.0-1.noarch"), q: Query{Prefix: "1"}, want: "1.10"},

		{what: "RubyGems", format: config.FormatRubyGems, puts: gemPuts("1.10-java", "1.9", "2.0.rc1"), want: "1.10"},
		{what: "RubyGems prerelease", format: config.FormatRubyGems, puts: gemPuts("1.10", "2.0.0.pre.1-x86_64-linux"), q: Query{Prerelease: yes}, want: "2.0.0.pre.1"},
		{what: "RubyGems prefix", format: config.FormatRubyGems, puts: gemPuts("1.10", "2.0"), q: Query{Prefix: "1"}, want: "1.10"},

		{what: "Composer", format: config.FormatComposer, puts: versions("v1.10.0", "1.9.0", "2.0.0-RC1", "dev-main", "3.x-dev"), want: "v1.10.0"},
		{what: "Composer prerelease", format: config.FormatComposer, puts: versions("1.9.0", "2.0.0-RC1", "2.0.0-beta3"), q: Query{Prerelease: yes}, want: "2.0.0-RC1"},
		{what: "Composer patch", format: config.FormatComposer, puts: versions("1.9.0-p1", "1.9.0"), want: "1.9.0-p1"},

		{what: "Conan", format: config.FormatConan, puts: conanPuts("1.10#a", "1.9#a", "2.0-rc1#a"), want: "1.10#a"},
		{what: "Conan's newest revision", format: config.FormatConan, puts: conanPuts("1.10#b", "1.10#a", "1.9#c"), want: "1.10#a"},
		{what: "Conan prerelease", format: config.FormatConan, puts: conanPuts("1.10#a", "2.0-rc1#a"), q: Query{Prerelease: yes}, want: "2.0-rc1#a"},
		{what: "Conan prefix", format: config.FormatConan, puts: conanPuts("1.10#a", "2.0#a"), q: Query{Prefix: "1"}, want: "1.10#a"},

		{what: "not a version", format: config.FormatNPM, puts: versions("banana"), err: "order of npm versions"},
		{what: "a prefix is of whole numbers", format: config.FormatNPM, puts: versions("1.2.3", "1.20.0", "12.0.0"), q: Query{Prefix: "1.2"}, want: "1.2.3"},
		{what: "a prefix ending in a dot", format: config.FormatNPM, puts: versions("1.2.3", "1.20.0", "12.0.0"), q: Query{Prefix: "1."}, want: "1.20.0"},
		{what: "a prefix is not of Debian's epoch", format: config.FormatApt, puts: aptPuts("1:0.5-1", "1.2-1", "1:0.4-1"), q: Query{Prefix: "1"}, want: "1.2-1"},
		{what: "a prefix after Debian's epoch", format: config.FormatApt, puts: aptPuts("1:0.5-1", "1.2-1"), q: Query{Prefix: "0.5"}, want: "1:0.5-1"},
		{what: "a prefix with Debian's epoch", format: config.FormatApt, puts: aptPuts("1:0.5-1", "1:0.4-1", "0.4-2"), q: Query{Prefix: "1:0.4"}, want: "1:0.4-1"},
		{what: "a prefix is not of rpm's epoch", format: config.FormatRPM, puts: rpmPuts("1:0.5-1.noarch", "1.2-1.noarch"), q: Query{Prefix: "1"}, want: "1.2-1"},
		{what: "a prefix is not of PyPI's epoch", format: config.FormatPyPI, puts: versions("1!0.5", "1.2"), q: Query{Prefix: "1"}, want: "1.2"},
		{what: "a prefix with zeros after PyPI's epoch", format: config.FormatPyPI, puts: versions("1!2", "1.2"), q: Query{Prefix: "2.0"}, want: "1!2"},
		{what: "a prefix with PyPI's epoch", format: config.FormatPyPI, puts: versions("1!2", "2!2"), q: Query{Prefix: "1!2.0"}, want: "1!2"},
		{what: "a prefix is not of conda's epoch", format: config.FormatConda, puts: condaPuts("1!0.5-0.noarch", "1.2-0.noarch"), q: Query{Prefix: "1"}, want: "1.2"},
		{what: "no such prefix", format: config.FormatNPM, puts: versions("1.2.3"), q: Query{Prefix: "3"}, err: "starts with 3"},
		{what: "a prefix of prereleases", format: config.FormatNPM, puts: versions("1.2.3", "2.0.0-rc.1"), q: Query{Prefix: "2"}, err: "prerelease=true"},
	} {
		t.Run(tc.what, func(t *testing.T) {
			s, repo := testutil.NewStore(), hostedRepo(tc.format)
			if tc.format == config.FormatApt {
				repo.Apt = &config.AptSettings{Distributions: []string{"stable"}}
			}
			seed(t, s, repo.Name, "mm", tc.tags, tc.puts...)
			v, err := Find(t.Context(), s, repo, "mm", tc.q)
			if tc.err != "" {
				if !errors.Is(err, ErrNotFound) || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("= %+v, %v; want not found with %q", v, err, tc.err)
				}
				return
			}
			if err != nil || v.Version != tc.want || len(v.Files) != 1 {
				t.Fatalf("= %+v, %v; want %s with one file", v, err, tc.want)
			}
		})
	}
}

func aptPuts(vs ...string) []put {
	var out []put
	for _, v := range vs {
		_, noEpoch, ok := strings.Cut(v, ":")
		if !ok {
			noEpoch = v
		}
		out = append(out, put{version: v, files: []string{"pool/main/m/mm/mm_" + noEpoch + "_amd64.deb"}})
	}
	return out
}

func rpmPuts(vs ...string) []put {
	var out []put
	for _, v := range vs {
		out = append(out, put{version: v, files: []string{"Packages/m/m-" + v[strings.IndexByte(v, ':')+1:] + ".rpm"}})
	}
	return out
}

func apkPuts(vs ...string) []put {
	var out []put
	for _, v := range vs {
		i := strings.LastIndexByte(v, '.')
		out = append(out, put{version: v, files: []string{v[i+1:] + "/mm-" + v[:i] + ".apk"}})
	}
	return out
}

// conanPuts are recipe revisions, "<version>#<revision>", each with a binary.
func conanPuts(vs ...string) []put {
	var out []put
	for _, v := range vs {
		vers, rev, _ := strings.Cut(v, "#")
		dir := "v2/conans/mm/" + vers + "/_/_/revisions/" + rev
		out = append(out, put{version: v, files: []string{dir + "/files/conanfile.py", dir + "/files/conanmanifest.txt", dir + "/packages/x/revisions/y/files/conan_package.tgz"}})
	}
	return out
}

func condaPuts(vs ...string) []put {
	var out []put
	for _, v := range vs {
		build, subdir := v[:strings.LastIndexByte(v, '.')], v[strings.LastIndexByte(v, '.')+1:]
		out = append(out, put{version: v, files: []string{subdir + "/m-" + build + ".conda"}})
	}
	return out
}

func gemPuts(vs ...string) []put { return gemPutsOf("m", vs...) }

func gemPutsOf(name string, vs ...string) []put {
	var out []put
	for _, v := range vs {
		out = append(out, put{version: v, files: []string{"gems/" + name + "-" + v + ".gem"}})
	}
	return out
}

func fileNames(v Version) string {
	var out []string
	for _, f := range v.Files {
		out = append(out, f.FileName())
	}
	return strings.Join(out, " ")
}

// TestFiles: which files of the newest version are the candidates, and
// what a selector does.
func TestFiles(t *testing.T) {
	s := testutil.NewStore()
	mvn, snapshots, pypi, deb, dists, rpm, gomod, helm, conda, gems, tf, cpp := hostedRepo(config.FormatMaven), hostedRepo(config.FormatMaven), hostedRepo(config.FormatPyPI),
		hostedRepo(config.FormatApt), hostedRepo(config.FormatApt), hostedRepo(config.FormatRPM), hostedRepo(config.FormatGo), hostedRepo(config.FormatHelm), hostedRepo(config.FormatConda), hostedRepo(config.FormatRubyGems), hostedRepo(config.FormatTerraform), hostedRepo(config.FormatConan)
	for i, r := range []*config.Repository{&mvn, &snapshots, &pypi, &deb, &dists, &rpm, &gomod, &helm, &conda, &gems, &tf, &cpp} {
		r.Name = fmt.Sprintf("r%d-%s", i, r.Format)
	}
	snapshots.Maven = &config.MavenSettings{VersionPolicy: config.MavenSnapshot}
	deb.Apt = &config.AptSettings{Distributions: []string{"stable"}, Components: []string{"main", "extra"}}
	dists.Apt = &config.AptSettings{Distributions: []string{"bookworm", "trixie"}}

	at := func(dir string, files ...string) []string {
		for i := range files {
			files[i] = dir + "/" + files[i]
		}
		return files
	}
	seed(t, s, mvn.Name, "g:app", nil,
		put{version: "1.0", files: at("g/app/1.0", "app-1.0.jar", "app-1.0.pom", "app-1.0.war")},
		put{version: "1.1", files: at("g/app/1.1", "app-1.1.jar", "app-1.1.jar.asc", "app-1.1.pom", "app-1.1.module", "app-1.1-sources.jar", "app-1.1-linux.tar.gz")},
		put{version: "1.2-rc1", files: at("g/app/1.2-rc1", "app-1.2-rc1.jar")},
		put{version: "1.2-SNAPSHOT", files: at("g/app/1.2-SNAPSHOT",
			"app-1.2-20260101.000000-1.jar", "app-1.2-20260101.000000-1.pom", "app-1.2-20260101.000000-1-sources.jar",
			"app-1.2-20260102.000000-10.jar", "app-1.2-20260102.000000-10.pom", "app-1.2-20260101.120000-9.jar", "app-1.2-SNAPSHOT.jar")})
	seed(t, s, mvn.Name, "g:bom", nil, put{version: "3", files: at("g/bom/3", "bom-3.pom", "bom-3.pom.asc")})
	seed(t, s, snapshots.Name, "g:app", nil,
		put{version: "9.0", files: at("g/app/9.0", "app-9.0.jar")},
		put{version: "1.2-SNAPSHOT", files: at("g/app/1.2-SNAPSHOT", "app-1.2-SNAPSHOT.jar")})
	seed(t, s, pypi.Name, "six", nil,
		put{version: "1", files: at("six/1.0", "six-1.0.tar.gz", "six-1.0-py3-none-any.whl")},
		put{version: "2", files: at("six/2.0", "six-2.0-py3-none-any.whl")})
	seed(t, s, deb.Name, "tool", nil,
		put{version: "1.0-1", files: at("pool/main/t/tool", "tool_1.0-1_all.deb", "tool_1.0-1_arm64.deb")},
		put{version: "1.1-1", files: at("pool/main/t/tool", "tool_1.1-1_amd64.deb", "tool_1.1-1_arm64.deb", "tool_1.1-1.dsc", "tool_1.1.orig.tar.gz")},
		put{version: "1.2-1", files: at("pool/main/t/tool", "tool_1.2-1.dsc")},
		put{version: "9-1", files: at("pool/gone/t/tool", "tool_9-1_amd64.deb")})
	seed(t, s, dists.Name, "tool", nil,
		put{version: "1.0-1", files: at("pool/main/t/tool", "tool_1.0-1_amd64.deb")},
		put{version: "2.0-1", files: at("pool/trixie/main/t/tool", "tool_2.0-1_amd64.deb")})
	seed(t, s, rpm.Name, "tool", nil,
		put{version: "1.0-1.noarch", files: at("Packages/t", "tool-1.0-1.noarch.rpm")},
		put{version: "1.1-1.x86_64", files: at("Packages/t", "tool-1.1-1.x86_64.rpm")},
		put{version: "1.1-1.aarch64", files: at("Packages/t", "tool-1.1-1.aarch64.rpm")},
		put{version: "1.1-1.src", files: at("Packages/t", "tool-1.1-1.src.rpm")})
	seed(t, s, rpm.Name, config.RPMCompsFile, nil, put{version: config.RPMMetadataVersion, files: []string{config.RPMCompsFile}})
	seed(t, s, conda.Name, "tool", nil, put{version: "1.0-0.noarch", files: []string{"noarch/tool-1.0-0.tar.bz2"}},
		put{version: "1.1-h1_0.linux-64", files: at("linux-64", "tool-1.1-h1_0.conda", "tool-1.1-h1_0.tar.bz2")},
		put{version: "1.1-h2_1.linux-64", files: at("linux-64", "tool-1.1-h2_1.conda")},
		put{version: "1.1-h1_0.osx-arm64", files: at("osx-arm64", "tool-1.1-h1_0.conda")})
	seed(t, s, gems.Name, "tool", nil, gemPutsOf("tool", "0.9", "1.0", "1.1-java", "1.1-x86_64-linux", "2.0.rc1")...)
	seed(t, s, gomod.Name, "m", nil, put{version: "v1.0.0", files: at("m/@v", "v1.0.0.mod", "v1.0.0.zip")})
	seed(t, s, helm.Name, "c", nil, put{version: "1.0.0", files: at("charts/c", "c-1.0.0.tgz", "c-1.0.0.tgz.prov")})

	seed(t, s, cpp.Name, "mm", nil, conanPuts("1.0#a", "1.1#b")...)

	provider := func(v string, platforms ...string) put {
		p := put{version: v}
		for _, x := range platforms {
			p.files = append(p.files, "v1/providers/a/web/"+v+"/terraform-provider-web_"+v+"_"+x+".zip")
		}
		return p
	}
	seed(t, s, tf.Name, "a/web", nil, provider("1.9.0", "linux_amd64"), provider("1.10.0", "darwin_arm64", "linux_amd64"), provider("2.0.0-rc.1", "linux_amd64"))
	seed(t, s, tf.Name, "a/net/aws", nil, put{version: "1.0.0", files: []string{"v1/modules/a/net/aws/1.0.0/module.tar.gz"}})

	for _, tc := range []struct {
		repo config.Repository
		name string
		q    Query
		want string // the version and its files, or part of the error
		kind error
	}{
		{mvn, "g:app", Query{}, "1.1 app-1.1.jar", nil},
		{mvn, "g:app", Query{Extension: "pom"}, "1.1 app-1.1.pom", nil},
		{mvn, "g:app", Query{Extension: "jar.asc"}, "1.1 app-1.1.jar.asc", nil},
		{mvn, "g:app", Query{Classifier: "sources"}, "1.1 app-1.1-sources.jar", nil},
		{mvn, "g:app", Query{Classifier: "linux", Extension: "tar.gz"}, "1.1 app-1.1-linux.tar.gz", nil},
		{mvn, "g:app", Query{Extension: "war"}, "1.0 app-1.0.war", nil},
		{mvn, "g:app", Query{Extension: "ear"}, "no version of g:app has a file for extension=ear", ErrNotFound},
		{mvn, "g:app", Query{Prefix: "1.0"}, "1.0 app-1.0.jar app-1.0.war", nil},
		{mvn, "g:app", Query{File: "*.jar"}, "1.1 app-1.1-sources.jar app-1.1.jar", nil},
		{mvn, "g:app", Query{Prerelease: true}, "1.2-SNAPSHOT app-1.2-20260102.000000-10.jar", nil},
		{mvn, "g:app", Query{Prerelease: true, Classifier: "sources"}, "1.2-SNAPSHOT app-1.2-20260101.000000-1-sources.jar", nil},
		{mvn, "g:bom", Query{}, "3 bom-3.pom", nil},
		{cpp, "mm", Query{}, "1.1#b conanfile.py", nil},
		{cpp, "mm", Query{File: "conan_package.*"}, "1.1#b conan_package.tgz", nil},
		{snapshots, "g:app", Query{}, "only prereleases, the newest 1.2-SNAPSHOT", ErrNotFound},
		{snapshots, "g:app", Query{Prerelease: true}, "1.2-SNAPSHOT app-1.2-SNAPSHOT.jar", nil},

		{pypi, "six", Query{}, "2 six-2.0-py3-none-any.whl", nil},
		{pypi, "six", Query{File: "*.tar.gz"}, "1 six-1.0.tar.gz", nil},
		{pypi, "six", Query{Prefix: "1"}, "1 six-1.0-py3-none-any.whl six-1.0.tar.gz", nil},

		{deb, "tool", Query{}, "1.1-1 tool_1.1-1_amd64.deb tool_1.1-1_arm64.deb", nil},
		{deb, "tool", Query{Arch: "amd64"}, "1.1-1 tool_1.1-1_amd64.deb", nil},
		{deb, "tool", Query{Arch: "riscv64"}, "1.0-1 tool_1.0-1_all.deb", nil},
		{deb, "tool", Query{Arch: "source"}, "1.2-1 tool_1.2-1.dsc", nil},
		{deb, "tool", Query{File: "*.orig.tar.*"}, "1.1-1 tool_1.1.orig.tar.gz", nil},
		{deb, "tool", Query{File: "pool/main/t/tool/*_arm64.deb"}, "1.1-1 tool_1.1-1_arm64.deb", nil},
		{dists, "tool", Query{}, "bookworm, trixie", ErrInvalid},
		{dists, "tool", Query{Distribution: "sid"}, "sid is not one of", ErrInvalid},
		{dists, "tool", Query{Distribution: "bookworm"}, "1.0-1 tool_1.0-1_amd64.deb", nil},
		{dists, "tool", Query{Distribution: "trixie"}, "2.0-1 tool_2.0-1_amd64.deb", nil},

		{rpm, "tool", Query{}, "1.1-1 tool-1.1-1.aarch64.rpm tool-1.1-1.x86_64.rpm", nil},
		{rpm, "tool", Query{Arch: "x86_64"}, "1.1-1 tool-1.1-1.x86_64.rpm", nil},
		{rpm, "tool", Query{Arch: "s390x"}, "1.0-1 tool-1.0-1.noarch.rpm", nil},
		{rpm, "tool", Query{Arch: "src"}, "1.1-1 tool-1.1-1.src.rpm", nil},
		{rpm, config.RPMCompsFile, Query{}, "no version", ErrNotFound},

		{conda, "tool", Query{}, "1.1 tool-1.1-h1_0.conda tool-1.1-h2_1.conda tool-1.1-h1_0.conda", nil},
		{conda, "tool", Query{Arch: "osx-arm64"}, "1.1 tool-1.1-h1_0.conda", nil},
		{conda, "tool", Query{Arch: "linux-64", File: "*_1.conda"}, "1.1 tool-1.1-h2_1.conda", nil},
		{conda, "tool", Query{File: "*.tar.bz2"}, "1.1 tool-1.1-h1_0.tar.bz2", nil},
		{conda, "tool", Query{Arch: "win-64"}, "1.0 tool-1.0-0.tar.bz2", nil},

		{gems, "tool", Query{}, "1.1 tool-1.1-java.gem tool-1.1-x86_64-linux.gem", nil},
		{gems, "tool", Query{Arch: "java"}, "1.1 tool-1.1-java.gem", nil},
		{gems, "tool", Query{Arch: "arm64-darwin"}, "1.0 tool-1.0.gem", nil},

		{tf, "a/web", Query{}, "1.10.0 terraform-provider-web_1.10.0_darwin_arm64.zip terraform-provider-web_1.10.0_linux_amd64.zip", nil},
		{tf, "a/web", Query{Arch: "linux_amd64"}, "1.10.0 terraform-provider-web_1.10.0_linux_amd64.zip", nil},
		{tf, "a/web", Query{Arch: "linux_amd64", Prerelease: true}, "2.0.0-rc.1 terraform-provider-web_2.0.0-rc.1_linux_amd64.zip", nil},
		{tf, "a/net/aws", Query{}, "1.0.0 module.tar.gz", nil},

		{gomod, "m", Query{}, "v1.0.0 v1.0.0.zip", nil},
		{gomod, "m", Query{File: "*.mod"}, "v1.0.0 v1.0.0.mod", nil},
		{helm, "c", Query{}, "1.0.0 c-1.0.0.tgz", nil},
		{helm, "c", Query{File: "*.prov"}, "1.0.0 c-1.0.0.tgz.prov", nil},

		{helm, "missing", Query{}, "no package missing", ErrNotFound},
		{helm, "c", Query{Arch: "amd64"}, "arch is for apt, rpm, apk, conda, rubygems and terraform repositories", ErrInvalid},
		{helm, "c", Query{Extension: "tgz"}, "extension is for maven", ErrInvalid},
		{helm, "c", Query{Classifier: "x"}, "classifier is for maven", ErrInvalid},
		{rpm, "tool", Query{Distribution: "x"}, "distribution is for apt", ErrInvalid},
		{hostedRepo(config.FormatGeneric), "a/b", Query{}, "generic", ErrInvalid},
		{hostedRepo(config.FormatOCI), "a/b", Query{}, "tags have no order", ErrInvalid},
	} {
		v, err := Find(t.Context(), s, tc.repo, tc.name, tc.q)
		if tc.kind != nil {
			if !errors.Is(err, tc.kind) || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("%s of %s, %+v = %+v, %v; want %v with %q", tc.name, tc.repo.Name, tc.q, v, err, tc.kind, tc.want)
			}
			continue
		}
		if got := v.Version + " " + fileNames(v); err != nil || got != tc.want {
			t.Errorf("%s of %s, %+v = %q, %v; want %q", tc.name, tc.repo.Name, tc.q, got, err, tc.want)
		}
	}
}

// TestPick: one file is the download, several are named.
func TestPick(t *testing.T) {
	file := func(p string) File { return File{HostedFile: meta.HostedFile{Path: p}} }
	v := Version{Name: "six", Version: "1", Files: []File{file("six/1/a.whl")}}
	if f, err := v.Pick(hostedRepo(config.FormatPyPI)); err != nil || f.Path != "six/1/a.whl" {
		t.Errorf("one file = %+v, %v", f, err)
	}
	v.Files = append(v.Files, file("six/1/b.tar.gz"))
	if _, err := v.Pick(hostedRepo(config.FormatPyPI)); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "2 files to choose from: a.whl, b.tar.gz; choose one with file=") {
		t.Errorf("two files: %v", err)
	}
	for i := range 2 * maxNamed {
		v.Files = append(v.Files, file(fmt.Sprintf("six/1/%d", i)))
	}
	if _, err := v.Pick(hostedRepo(config.FormatRPM)); err == nil || !strings.Contains(err.Error(), " and 22 more; choose one with arch=") {
		t.Errorf("many files: %v", err)
	}
}

// countingStore counts the reads of files.
type countingStore struct {
	*testutil.Store
	files int
}

func (s *countingStore) ListHostedFiles(ctx context.Context, f meta.HostedFileFilter) ([]meta.HostedFile, error) {
	s.files++
	return s.Store.ListHostedFiles(ctx, f)
}

// TestManyVersions: of a package with thousands of versions the files of
// one are read, and once those of all when it lacks the file asked for.
func TestManyVersions(t *testing.T) {
	s := &countingStore{Store: testutil.NewStore()}
	puts := make([]put, 3000)
	for i := range puts {
		puts[i] = put{version: fmt.Sprintf("1.%d.0", i)}
	}
	puts[7].files = []string{"m/old.zip"}
	repo := hostedRepo(config.FormatNPM)
	seed(t, s.Store, repo.Name, "m", nil, puts...)
	if v, err := Find(t.Context(), s, repo, "m", Query{}); err != nil || v.Version != "1.2999.0" || s.files != 1 {
		t.Errorf("newest = %s, %v after %d reads of files", v.Version, err, s.files)
	}
	s.files = 0
	if v, err := Find(t.Context(), s, repo, "m", Query{File: "*.zip"}); err != nil || v.Version != "1.7.0" || fileNames(v) != "old.zip" || s.files != 2 {
		t.Errorf("a file of an old version = %s, %v after %d reads", v.Version, err, s.files)
	}
	s.files = 0
	if _, err := Find(t.Context(), s, repo, "m", Query{File: "*.tar"}); !errors.Is(err, ErrNotFound) || !strings.Contains(err.Error(), "no version of m has") || s.files != 2 {
		t.Errorf("a file no version has: %v after %d reads", err, s.files)
	}
}

// TestTooManyFiles: of a package with more files than are read at once,
// the newest versions are looked at, and the answer does not say that the
// others lack the file.
func TestTooManyFiles(t *testing.T) {
	s := &countingStore{Store: testutil.NewStore()}
	repo := hostedRepo(config.FormatMaven)
	puts := make([]put, 100)
	for i := range puts {
		v := fmt.Sprintf("1.%d", i)
		puts[i] = put{version: v, files: []string{fmt.Sprintf("g/m/%s/m-%s.jar", v, v)}}
	}
	puts[2].files = append(puts[2].files, "g/m/1.2/m-1.2.war")
	puts[90].files = append(puts[90].files, "g/m/1.90/m-1.90.ear")
	for i := range maxFiles {
		puts[1].files = append(puts[1].files, fmt.Sprintf("g/m/1.1/m-1.1-c%d.jar", i))
	}
	seed(t, s.Store, repo.Name, "g:m", nil, puts...)
	if v, err := Find(t.Context(), s, repo, "g:m", Query{Extension: "ear"}); err != nil || v.Version != "1.90" {
		t.Errorf("a file of a recent version = %s, %v", v.Version, err)
	}
	s.files = 0
	if _, err := Find(t.Context(), s, repo, "g:m", Query{Extension: "war"}); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "51 newest versions") || s.files != maxTried+2 {
		t.Errorf("a file of an older version: %v after %d reads", err, s.files)
	}
	if v, err := Find(t.Context(), s, repo, "g:m", Query{Extension: "war", Prefix: "1.2"}); err != nil || v.Version != "1.2" {
		t.Errorf("a file of a named line of versions = %s, %v", v.Version, err)
	}
}

// TestManyFiles: the files of a version are read page by page, up to a
// bound.
func TestManyFiles(t *testing.T) {
	s, repo := testutil.NewStore(), hostedRepo(config.FormatMaven)
	var files []string
	for i := range 2 * meta.DefaultArtifactLimit {
		files = append(files, fmt.Sprintf("g/a/1-SNAPSHOT/a-1-20260101.%06d-%d.jar", i%60, i+1))
	}
	seed(t, s, repo.Name, "g:a", nil, put{version: "1-SNAPSHOT", files: files})
	v, err := Find(t.Context(), s, repo, "g:a", Query{Prerelease: true})
	if err != nil || len(v.Files) != 1 || !strings.HasSuffix(v.Files[0].Path, "-2000.jar") {
		t.Errorf("= %s, %v; want build 2000's", fileNames(v), err)
	}
}

func TestParseQuery(t *testing.T) {
	q, err := parseQuery("prerelease=true&prefix=1.&file=%2A.whl&arch=amd64&distribution=sid&classifier=sources&extension=.jar")
	if want := (Query{Prerelease: true, Prefix: "1.", File: "*.whl", Arch: "amd64", Distribution: "sid", Classifier: "sources", Extension: "jar"}); err != nil || q != want {
		t.Errorf("= %+v, %v", q, err)
	}
	for raw, want := range map[string]string{
		"prereleases=true": "unknown parameter", "prerelease=yes": "true or false", "file=[": "not a pattern", "prefix=": "1 to",
		"arch=a&arch=b": "2 times", "prefix=" + strings.Repeat("1", maxParam+1): "1 to", "a=%zz": "cannot be read",
	} {
		if _, err := parseQuery(raw); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), want) {
			t.Errorf("%.40s: %v, want %q", raw, err, want)
		}
	}
}

func TestSorted(t *testing.T) {
	// Equal in the order: the one stored last.
	repo := hostedRepo(config.FormatMaven)
	rs, err := order(repo, "m", []meta.HostedVersionSummary{{Version: "1.0", CreatedAt: t0.Add(time.Hour)}, {Version: "1", CreatedAt: t0}, {Version: "1.0.0", CreatedAt: t0}}, "", Query{})
	var got []string
	for _, r := range rs {
		got = append(got, r.version)
	}
	if want := []string{"1.0", "1.0.0", "1"}; err != nil || !slices.Equal(got, want) {
		t.Errorf("= %v, %v; want %v", got, err, want)
	}
}
