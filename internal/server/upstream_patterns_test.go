package server

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// proxyCase is one format's runtime proxy repository "p" over a fake
// upstream, with the paths of a package its exclude pattern names and of
// one it does not.
type proxyCase struct {
	name string
	repo config.Repository
	// requests lists what the upstream was asked.
	requests func() []string
	// exclude keeps the package of refused out; include lets that of
	// allowed in.
	exclude, include string
	// coords are the audited coordinates (without a version) of refused.
	coords string
	// refused are paths of the excluded package, plain ones first: the
	// first cached of them are fetched before it is excluded. The rest are
	// other spellings of it.
	refused []string
	cached  int
	// unserved are further spellings, which the format may not know at all:
	// refused or not found.
	unserved []string
	// allowed are paths of another package, meta of no package.
	allowed, meta []string
	// group is whether the format has groups a runtime repository can be.
	group bool
}

func proxyCases(t *testing.T) []proxyCase {
	old := time.Date(2024, 3, 1, 12, 0, 0, 0, time.UTC)
	repo := func(format, url string) config.Repository {
		up := config.DefaultUpstream()
		up.URL, up.ArtifactHosts = url, []string{}
		return config.Repository{Name: "p", Format: format, Type: config.TypeProxy, Upstream: up}
	}
	npm := fakeupstream.NewNPM(t)
	npm.Add(t, "@acme/tool", "1.0.0", nil, old)
	npm.Add(t, "app-lib", "1.0.0", nil, old)
	pypi := fakeupstream.NewPyPI(t)
	pypi.Add(t, "acme-lib", "1.0.0", nil, old)
	pypi.Add(t, "app-lib", "1.0.0", nil, old)
	gomod := fakeupstream.NewGo(t)
	gomod.Add(t, "github.com/Acme/tool", "v1.0.0", map[string]string{"a.go": "package tool\n"}, old)
	goRepo := repo(config.FormatGo, gomod.URL)
	goRepo.Go = &config.GoSettings{SumDB: config.GoSumDB{Name: gomod.SumDBName, URL: gomod.SumDBURL, PublicKey: gomod.SumDBKey}}
	cargo := fakeupstream.NewCargo(t)
	cargo.Add(t, "acme_lib", "1.0.0", nil, old)
	cargo.Add(t, "app-lib", "1.0.0", nil, old)
	maven := fakeupstream.NewMaven(t)
	maven.Add(t, fakeupstream.MavenArtifact{Group: "com.acme", Artifact: "lib", Version: "1.0", Published: old})
	maven.Add(t, fakeupstream.MavenArtifact{Group: "org.example", Artifact: "lib", Version: "1.0", Published: old})
	oci := fakeupstream.NewOCI(t)
	img := oci.AddImage(t, "acme/tool", "v1", "linux/amd64")
	oci.AddImage(t, "app/lib", "v1", "linux/amd64")
	apt := fakeupstream.NewApt(t, fakeupstream.AptOptions{})
	apt.Add(t, "bookworm", "main", "acme-tool", "1.0-1", "amd64", nil)
	apt.Add(t, "bookworm", "main", "hello", "2.10-3", "amd64", nil)
	apt.Publish(t)
	aptRepo := repo(config.FormatApt, apt.URL)
	aptRepo.Apt = &config.AptSettings{Keys: []string{string(apt.Key.ArmoredPublicKey(t))}, Distributions: []string{"bookworm"}}
	rpm := fakeupstream.NewRPM(t, fakeupstream.RPMOptions{})
	rpm.Add(fakeupstream.RPMPackage{Name: "acme-tool", Version: "1.0", Release: "1.fc40", Arch: "noarch"})
	rpm.Add(fakeupstream.RPMPackage{Name: "hello", Version: "2.12", Release: "1.fc40", Arch: "noarch"})
	delta := fakeupstream.RPMDelta{Name: "acme-tool", Version: "1.0", Release: "1.fc40", Arch: "noarch", OldVersion: "0.9", OldRelease: "1.fc40"}
	rpm.AddDelta(delta)
	rpm.Publish(t)
	rpmRepo := repo(config.FormatRPM, rpm.URL)
	rpmRepo.RPM = &config.RPMSettings{Keys: []string{string(rpm.Key.ArmoredPublicKey(t))}, VerifyRepomd: true}
	helm := fakeupstream.NewHelm(t)
	helm.Add(t, fakeupstream.HelmEntry{Name: "acme-tool", Version: "1.0.0"})
	helm.Add(t, fakeupstream.HelmEntry{Name: "app-lib", Version: "1.0.0"})
	conda := fakeupstream.NewConda(t)
	conda.Add(t, fakeupstream.CondaPackage{Name: "acme-tool", Version: "1.0", Build: "0", Subdir: "linux-64"})
	conda.Add(t, fakeupstream.CondaPackage{Name: "app-lib", Version: "1.0", Build: "0", Subdir: "linux-64"})
	conda.AddOld(nil)
	alpine := fakeupstream.NewAPK(t)
	for _, n := range []string{"acme-tool", "app-lib"} {
		alpine.Add("v3.22/main/x86_64", fakeupstream.APKPackage{Name: n, Version: "1.0-r0", Arch: "x86_64"})
	}
	gems := fakeupstream.NewRubyGems(t)
	gems.Add(t, fakeupstream.Gem{Name: "acme-tool", Version: "1.0"})
	gems.Add(t, fakeupstream.Gem{Name: "app-lib", Version: "1.0"})
	tf := fakeupstream.NewTerraform(t)
	php := fakeupstream.NewComposer(t)
	galaxy := fakeupstream.NewGalaxy(t)
	galaxy.Add(t, "acme", "tool", "1.0.0", nil)
	galaxy.Add(t, "app", "lib", "1.0.0", nil)
	dart := fakeupstream.NewPub(t)
	spm := fakeupstream.NewSwift(t)
	spm.Add(t, "acme", "tool", "1.0.0", nil)
	spm.Add(t, "app", "lib", "1.0.0", nil)
	dart.Add(t, "acme_tool", "1.0.0", nil)
	dart.Add(t, "app_lib", "1.0.0", nil)
	cpp := fakeupstream.NewConan(t)
	toolRev, libRev := cpp.Release(t, "acme-tool/1.0", ""), cpp.Release(t, "app-lib/1.0", "")
	php.Add(t, "acme/tool", "1.0.0", nil)
	php.Add(t, "app/lib", "1.0.0", nil)
	tf.Add(t, "acme/tool", "1.0.0", "linux_amd64")
	tf.Add(t, "app/lib", "1.0.0", "linux_amd64")
	tfHost := "/" + strings.TrimPrefix(tf.URL, "http://")
	nuget := fakeupstream.NewNuGet(t)
	nuget.Add(t, fakeupstream.NuGetPackage{ID: "Acme.Tool", Version: "1.0.0", Published: old})
	nuget.Add(t, fakeupstream.NuGetPackage{ID: "App.Lib", Version: "1.0.0", Published: old})
	files := fakeupstream.NewFiles(t)
	files.Set("acme/v1/tool.tgz", "acme tool")
	files.Set("app/lib.tgz", "app lib")

	return []proxyCase{
		{
			name: "generic", repo: repo(config.FormatGeneric, files.URL), requests: files.Requests, group: true,
			exclude: "acme/**", include: "app/*", coords: "generic:acme/v1/tool.tgz",
			refused: []string{"/acme/v1/tool.tgz", "/%61cme/v1/tool.tgz", "/acme/v1/tool%2Etgz"}, cached: 1,
			allowed: []string{"/app/lib.tgz"},
		},
		{
			name: "npm", repo: repo(config.FormatNPM, npm.URL), requests: npm.Requests, group: true,
			exclude: "@acme/*", include: "app-*", coords: "npm:@acme/tool",
			refused: []string{"/@acme/tool", "/@acme/tool/-/tool-1.0.0.tgz", "/@acme%2ftool", "/%40acme%2Ftool", "/@acm%65/tool"}, cached: 2,
			allowed: []string{"/app-lib", "/app-lib/-/app-lib-1.0.0.tgz"}, meta: []string{"/-/ping"},
		},
		{
			name: "pypi", repo: repo(config.FormatPyPI, pypi.URL), requests: pypi.Requests, group: true,
			exclude: "acme-*", include: "app-*", coords: "pypi:acme-lib",
			refused: []string{
				"/simple/acme-lib/", "/files/acme-lib/1.0.0/acme_lib-1.0.0-py3-none-any.whl",
				"/simple/Acme_Lib/", "/simple/acme.lib/", "/simple/%61cme-lib/", "/simple/acme-lib",
			}, cached: 2,
			allowed: []string{"/simple/app-lib/"},
		},
		{
			name: "go", repo: goRepo, requests: gomod.Requests,
			// Another case than the module's, which GitHub ignores.
			exclude: "github.com/acme/**", include: "github.com/BurntSushi/*", coords: "go:github.com/Acme/tool",
			refused: []string{
				"/github.com/!acme/tool/@v/list", "/github.com/!acme/tool/@v/v1.0.0.zip", "/github.com/!acme/tool/@v/v1.0.0.info",
				"/github.com/!acme/tool/@latest", "/github.com/%21acme/tool/@v/v1.0.0.mod",
				"/sumdb/" + gomod.SumDBName + "/lookup/github.com/!acme/tool@v1.0.0",
			}, cached: 3,
			allowed: []string{"/github.com/!burnt!sushi/toml/@v/list", "/sumdb/" + gomod.SumDBName + "/lookup/github.com/!burnt!sushi/toml@v0.3.1"},
			meta:    []string{"/sumdb/" + gomod.SumDBName + "/supported"},
		},
		{
			name: "cargo", repo: repo(config.FormatCargo, cargo.URL), requests: cargo.Requests,
			exclude: "acme-*", include: "app-*", coords: "cargo:acme_lib",
			refused: []string{"/ac/me/acme_lib", "/api/v1/crates/acme_lib/1.0.0/download"}, cached: 2,
			unserved: []string{"/ac/me/%61cme_lib", "/ac/me/acme-lib"},
			allowed:  []string{"/ap/p-/app-lib"}, meta: []string{"/config.json"},
		},
		{
			name: "maven", repo: repo(config.FormatMaven, maven.URL), requests: maven.Requests, group: true,
			exclude: "com.acme:*", include: "org.example:*", coords: "maven:com.acme:lib",
			refused: []string{
				"/com/acme/lib/maven-metadata.xml", "/com/acme/lib/1.0/lib-1.0.jar", "/com/acme/lib/1.0/lib-1.0.pom",
				"/com/acme/lib/1.0/lib-1.0.jar.sha1",
			}, cached: 3,
			unserved: []string{"/com/%61cme/lib/1.0/lib-1.0.jar"},
			allowed:  []string{"/org/example/lib/maven-metadata.xml", "/org/example/lib/1.0/lib-1.0.jar"},
		},
		{
			name: "oci", repo: repo(config.FormatOCI, oci.URL), requests: oci.Requests, group: true,
			exclude: "acme/**", include: "app/*", coords: "oci:acme/tool",
			refused: []string{
				"/acme/tool/manifests/v1", "/acme/tool/tags/list", "/acme/tool/blobs/" + img.Blobs[0],
				"/acme/tool/manifests/" + img.Index, "/acme/tool/referrers/" + img.Index, "/%61cme/tool/manifests/v1",
			}, cached: 3,
			allowed: []string{"/app/lib/manifests/v1", "/app/lib/tags/list"},
		},
		{
			name: "apt", repo: aptRepo, requests: apt.Requests,
			exclude: "acme-*", include: "hello", coords: "apt:acme-tool",
			refused: []string{"/" + fakeupstream.DebPath("main", "acme-tool", "1.0-1", "amd64"),
				"/" + strings.Replace(fakeupstream.DebPath("main", "acme-tool", "1.0-1", "amd64"), "acme-tool_", "%61cme-tool_", 1)}, cached: 1,
			allowed: []string{"/" + fakeupstream.DebPath("main", "hello", "2.10-3", "amd64")},
			meta:    []string{"/dists/bookworm/InRelease", "/dists/bookworm/main/binary-amd64/Packages.gz"},
		},
		{
			name: "rpm", repo: rpmRepo, requests: rpm.Requests,
			exclude: "acme-*", include: "hello", coords: "rpm:acme-tool",
			refused: []string{"/" + fakeupstream.RPMPath("acme-tool", "1.0", "1.fc40", "noarch"), "/" + delta.Path()}, cached: 2,
			allowed: []string{"/" + fakeupstream.RPMPath("hello", "2.12", "1.fc40", "noarch")},
			meta:    []string{"/repodata/repomd.xml"},
		},
		{
			name: "helm", repo: repo(config.FormatHelm, helm.URL), requests: helm.Requests, group: true,
			exclude: "acme-*", include: "app-*", coords: "helm:acme-tool",
			refused: []string{"/charts/acme-tool/acme-tool-1.0.0.tgz", "/charts/%61cme-tool/acme-tool-1.0.0.tgz"}, cached: 1,
			allowed: []string{"/charts/app-lib/app-lib-1.0.0.tgz"}, meta: []string{"/index.yaml"},
		},
		{
			name: "conda", repo: repo(config.FormatConda, conda.URL), requests: conda.Requests, group: true,
			exclude: "acme-*", include: "app-*", coords: "conda:acme-tool",
			refused: []string{"/linux-64/acme-tool-1.0-0.conda", "/linux-64/%61cme-tool-1.0-0.conda"}, cached: 1,
			allowed: []string{"/linux-64/app-lib-1.0-0.conda"}, meta: []string{"/linux-64/repodata.json.zst", "/noarch/repodata.json"},
		},
		{
			name: "apk", repo: apkProxy(t, repo(config.FormatAPK, alpine.URL), alpine), requests: alpine.Requests, group: true,
			exclude: "acme-*", include: "app-*", coords: "apk:acme-tool",
			refused: []string{"/v3.22/main/x86_64/acme-tool-1.0-r0.apk", "/v3.22/main/x86_64/%61cme-tool-1.0-r0.apk"}, cached: 1,
			allowed: []string{"/v3.22/main/x86_64/app-lib-1.0-r0.apk"}, meta: []string{"/v3.22/main/x86_64/APKINDEX.tar.gz"},
		},
		{
			name: "rubygems", repo: repo(config.FormatRubyGems, gems.URL), requests: gems.Requests, group: true,
			exclude: "acme-*", include: "app-*", coords: "rubygems:acme-tool",
			refused: []string{"/gems/acme-tool-1.0.gem", "/gems/%61cme-tool-1.0.gem"}, cached: 1,
			allowed: []string{"/gems/app-lib-1.0.gem"}, meta: []string{"/versions", "/names", "/specs.4.8.gz"},
		},
		{
			name: "terraform", repo: repo(config.FormatTerraform, tf.URL), requests: tf.Requests, group: true,
			exclude: "acme/*", include: "app/*", coords: "terraform:acme/tool",
			refused: []string{
				"/v1/providers/acme/tool/versions", tfHost + "/acme/tool/index.json", "/v1/providers/acme/tool/1.0.0/download/linux/amd64",
				"/v1/providers/acme/tool/1.0.0/terraform-provider-tool_1.0.0_linux_amd64.zip", "/v1/providers/ACME/tool/versions", "/v1/providers/%61cme/tool/versions",
			}, cached: 4,
			allowed: []string{"/v1/providers/app/lib/versions", tfHost + "/app/lib/1.0.0.json"}, meta: []string{"/.well-known/terraform.json"},
		},
		{
			name: "composer", repo: repo(config.FormatComposer, php.URL), requests: php.Requests, group: true,
			exclude: "acme/*", include: "app/*", coords: "composer:acme/tool",
			refused: []string{
				"/p2/acme/tool.json", "/dists/acme/tool/1.0.0.zip",
				"/p2/Acme/Tool.json", "/p2/%61cme/tool.json", "/p2/acme/tool~dev.json",
			}, cached: 2,
			allowed: []string{"/p2/app/lib.json", "/dists/app/lib/1.0.0.zip"}, meta: []string{"/packages.json"},
		},
		{
			name: "swift", repo: repo(config.FormatSwift, spm.URL), requests: spm.Requests, group: true,
			exclude: "acme.*", include: "app.*", coords: "swift:acme.tool",
			refused: []string{
				"/acme/tool", "/acme/tool/1.0.0", "/acme/tool/1.0.0.zip", "/acme/tool/1.0.0/Package.swift", "/Acme/Tool", "/%61cme/tool.json",
			}, cached: 2,
			allowed: []string{"/app/lib", "/app/lib/1.0.0.zip"},
		},
		{
			name: "ansible", repo: repo(config.FormatAnsible, galaxy.URL), requests: galaxy.Requests, group: true,
			exclude: "acme.*", include: "app.*", coords: "ansible:acme.tool",
			refused: []string{
				"/api/v3/collections/acme/tool/versions/", "/download/acme-tool-1.0.0.tar.gz", "/api/v3/collections/acme/tool/",
				"/api/v3/collections/acme/tool/versions/1.0.0/", "/api/v3/collections/%61cme/tool/",
			}, cached: 2,
			allowed: []string{"/api/v3/collections/app/lib/versions/", "/download/app-lib-1.0.0.tar.gz"}, meta: []string{"/api/"},
		},
		{
			name: "pub", repo: repo(config.FormatPub, dart.URL), requests: dart.Requests, group: true,
			exclude: "acme_*", include: "app_*", coords: "pub:acme_tool",
			refused: []string{
				"/api/packages/acme_tool", "/api/packages/acme_tool/versions/1.0.0", "/packages/acme_tool/versions/1.0.0.tar.gz",
				"/api/archives/acme_tool-1.0.0.tar.gz", "/api/packages/acme_tool/advisories", "/api/packages/%61cme_tool",
			}, cached: 2,
			allowed: []string{"/api/packages/app_lib", "/packages/app_lib/versions/1.0.0.tar.gz"},
		},
		{
			name: "conan", repo: repo(config.FormatConan, cpp.URL), requests: cpp.Requests, group: true,
			exclude: "acme-*", include: "app-*", coords: "conan:acme-tool",
			refused: []string{
				"/v2/conans/acme-tool/1.0/_/_/latest", "/v2/conans/acme-tool/1.0/_/_/revisions/" + toolRev + "/files/conanfile.py", "/v2/conans/%61cme-tool/1.0/_/_/revisions",
			}, cached: 2,
			allowed: []string{"/v2/conans/app-lib/1.0/_/_/latest", "/v2/conans/app-lib/1.0/_/_/revisions/" + libRev + "/files/conanfile.py", "/v2/conans/search?q=app-lib/*"}, meta: []string{"/v1/ping"},
		},
		{
			name: "nuget", repo: repo(config.FormatNuGet, nuget.URL), requests: nuget.Requests, group: true,
			exclude: "acme.*", include: "app.*", coords: "nuget:acme.tool",
			refused: []string{
				"/v3/registration/acme.tool/index.json", "/v3/flatcontainer/acme.tool/index.json",
				"/v3/flatcontainer/acme.tool/1.0.0/acme.tool.1.0.0.nupkg", "/v3/registration/acme.tool/1.0.0.json",
				"/v3/registration/Acme.Tool/index.json", "/v3/flatcontainer/%61cme.tool/1.0/acme.tool.1.0.nupkg",
				"/v3/flatcontainer/acme.tool/1.0.0/acme.tool.nuspec",
			}, cached: 4,
			allowed: []string{"/v3/registration/app.lib/index.json", "/v3/flatcontainer/app.lib/1.0.0/app.lib.1.0.0.nupkg"},
			meta:    []string{"/index.json"},
		},
	}
}

// mount is the URL path of repository name of format.
func mount(format, name string) string {
	if format == config.FormatOCI {
		return "/v2/" + name
	}
	return "/repository/" + name
}

// refusedWith GETs path on r, which must be a 403 naming the upstream
// patterns.
func (r *running) refusedWith(t *testing.T, path, want string) {
	t.Helper()
	if code, body := r.get(t, path); code != http.StatusForbidden || !strings.Contains(body, "upstream patterns") || !strings.Contains(body, want) {
		t.Errorf("GET %s = %d %.300q, want 403 naming %q", path, code, body, want)
	}
}

// TestUpstreamPatterns: in every proxy format, a package that
// upstream.exclude names or upstream.include leaves out is refused with
// 403 in every spelling, also when it is cached and through a group,
// without a request upstream, and the refusal is audited. Everything else
// is served, and without patterns everything is.
func TestUpstreamPatterns(t *testing.T) {
	w := newWorld(t)
	for _, tc := range proxyCases(t) {
		t.Run(tc.name, func(t *testing.T) {
			cfg := w.configWith(t, "public", "auth: {anonymous_read: true}\n"+runtimeBlock(true))
			cfg.SigningKeys = apkSigningKeys
			r := start(t, fakeOptions(cfg, newFakeStore()))
			r.waitReady(t)
			ctx, svc, at := t.Context(), r.srv.Admin(), mount(tc.repo.Format, "p")
			dry := true // patterns are not policy: dry-run must not soften them
			tc.repo.DryRun = &dry
			created, err := svc.Create(ctx, "alice", tc.repo)
			if err != nil {
				t.Fatal(err)
			}
			for _, p := range append(append(tc.refused[:tc.cached:tc.cached], tc.allowed...), tc.meta...) {
				if code, body := r.get(t, at+p); code != http.StatusOK {
					t.Fatalf("without patterns: GET %s = %d %.300q", p, code, body)
				}
			}

			excluded := tc.repo.Clone()
			excluded.Upstream.Exclude = []string{tc.exclude}
			updated, err := svc.Update(ctx, "alice", "p", created.Version, excluded)
			if err != nil {
				t.Fatal(err)
			}
			before := len(tc.requests())
			for _, p := range tc.refused {
				r.refusedWith(t, at+p, "upstream.exclude")
			}
			for _, p := range tc.unserved {
				if code, body := r.get(t, at+p); code != http.StatusForbidden && code != http.StatusNotFound {
					t.Errorf("GET %s = %d %.300q", p, code, body)
				}
			}
			if tc.group {
				if _, err := svc.Create(ctx, "alice", config.Repository{Name: "g", Format: tc.repo.Format, Type: config.TypeGroup,
					Group: &config.Group{Members: []string{"p"}}, APK: apkSigning(tc.repo)}); err != nil {
					t.Fatal(err)
				}
				for _, p := range tc.refused {
					if code, body := r.get(t, mount(tc.repo.Format, "g")+p); code != http.StatusForbidden && code != http.StatusNotFound {
						t.Errorf("through the group: GET %s = %d %.300q", p, code, body)
					}
				}
				r.refusedWith(t, mount(tc.repo.Format, "g")+tc.refused[0], "upstream.exclude")
			}
			if got := tc.requests()[before:]; len(got) > 0 {
				t.Errorf("refused requests reached the upstream: %v", got)
			}
			audited := false
			for _, l := range r.audit.Lines(t) {
				coords, _ := l["coords"].(string)
				reason, _ := l["reason"].(string)
				if l["rule"] == config.RuleUpstreamPatterns && strings.HasPrefix(coords, tc.coords) {
					audited = l["decision"] == "deny" && l["repo"] == "p" && strings.Contains(reason, fmt.Sprintf("upstream.exclude %q", tc.exclude))
				}
			}
			if !audited {
				t.Errorf("no denial of %s audited:\n%s", tc.coords, r.audit)
			}
			for _, p := range append(tc.allowed[:len(tc.allowed):len(tc.allowed)], tc.meta...) {
				if code, body := r.get(t, at+p); code != http.StatusOK {
					t.Errorf("not excluded: GET %s = %d %.300q", p, code, body)
				}
			}

			included := tc.repo.Clone()
			included.Upstream.Include = []string{tc.include}
			if _, err := svc.Update(ctx, "alice", "p", updated.Version, included); err != nil {
				t.Fatal(err)
			}
			before = len(tc.requests())
			for _, p := range tc.refused {
				r.refusedWith(t, at+p, "upstream.include")
			}
			if got := tc.requests()[before:]; len(got) > 0 {
				t.Errorf("requests outside include reached the upstream: %v", got)
			}
			for _, p := range append(tc.allowed[:len(tc.allowed):len(tc.allowed)], tc.meta...) {
				if code, body := r.get(t, at+p); code != http.StatusOK {
					t.Errorf("included: GET %s = %d %.300q", p, code, body)
				}
			}
		})
	}
}
