package server

import (
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/evaluate"
	"github.com/stowhouse/stowhouse/internal/provenance"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// evaluated asks r about coords of repo.
func (r *running) evaluated(t *testing.T, token, repo string, fetch bool, coords ...string) []evaluate.Result {
	t.Helper()
	b, err := json.Marshal(map[string]any{"repo": repo, "coordinates": coords, "fetch": fetch})
	if err != nil {
		t.Fatal(err)
	}
	code, body := r.send(t, http.MethodPost, evaluate.Path, string(b), append(bearer(token), "Content-Type", "application/json")...)
	if code != http.StatusOK {
		t.Fatalf("evaluate %s %v = %d %s", repo, coords, code, body)
	}
	var out evaluate.Response
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Results) != len(coords) {
		t.Fatalf("%d results for %d coordinates", len(out.Results), len(coords))
	}
	return out.Results
}

// asked is one version of an evaluateCase: what an evaluation says of it,
// and the path a client downloads it from.
type askedVersion struct {
	coords, path string
	want         evaluate.Outcome
	rule         string // The rule that refuses.
	approval     string
	dryRun       string // The dry-run rule that would refuse.
}

type evaluateCase struct {
	format   string
	repo     config.Repository
	requests func() []string
	versions []askedVersion
	// approved is the version the approval names.
	approved string
	// group is whether the versions are also asked of a group.
	group bool
}

func evaluateCases(t *testing.T) []evaluateCase {
	old, now := time.Date(2024, 3, 1, 12, 0, 0, 0, time.UTC), time.Now()
	repo := func(format, url string) config.Repository {
		up := config.DefaultUpstream()
		up.URL, up.ArtifactHosts = url, []string{}
		policy := []string{"banned", "watch", "age"}
		switch format {
		case config.FormatGo, config.FormatHelm, config.FormatOCI, config.FormatApt, config.FormatConda, config.FormatTerraform, config.FormatAPK:
			// A minimum age counts from when stowhouse first saw a version
			// there, which would refuse all of them.
			policy = policy[:2]
		}
		return config.Repository{Name: format + "x", Format: format, Type: config.TypeProxy, Upstream: up, Policy: policy}
	}
	// The four versions every format has; path gives a name's download.
	four := func(format string, name func(string) string, version string, path func(string) string) []askedVersion {
		v := func(n string) (coords, p string) { return format + ":" + name(n) + "@" + version, path(name(n)) }
		var out []askedVersion
		for _, a := range []askedVersion{
			{coords: "good", want: evaluate.Allowed},
			{coords: "denied", want: evaluate.Refused, rule: "banned"},
			{coords: "approved", want: evaluate.Allowed, approval: format + "-ok"},
			{coords: "watched", want: evaluate.Allowed, dryRun: "watch"},
		} {
			a.coords, a.path = v(a.coords)
			out = append(out, a)
		}
		return out
	}
	names := []string{"good", "denied", "approved", "watched"}
	plain := func(n string) string { return n + "-lib" }

	npm := fakeupstream.NewNPM(t)
	pypi := fakeupstream.NewPyPI(t)
	gomod := fakeupstream.NewGo(t)
	cargo := fakeupstream.NewCargo(t)
	maven := fakeupstream.NewMaven(t)
	helm := fakeupstream.NewHelm(t)
	nuget := fakeupstream.NewNuGet(t)
	reg := fakeupstream.NewOCI(t)
	conda := fakeupstream.NewConda(t)
	gems := fakeupstream.NewRubyGems(t)
	tf := fakeupstream.NewTerraform(t)
	php := fakeupstream.NewComposer(t)
	dart := fakeupstream.NewPub(t)
	spm := fakeupstream.NewSwift(t)
	cpp := fakeupstream.NewConan(t)
	alpine := fakeupstream.NewAPK(t)
	apt := fakeupstream.NewApt(t, fakeupstream.AptOptions{})
	rpm := fakeupstream.NewRPM(t, fakeupstream.RPMOptions{})
	var approvedImage string
	cppRevs := map[string]string{}
	for _, n := range names {
		npm.Add(t, n+"-lib", "1.0.0", nil, old)
		pypi.Add(t, n+"-lib", "1.0.0", nil, old)
		gomod.Add(t, "example.com/"+n+"/Lib", "v1.0.0", map[string]string{"a.go": "package lib\n"}, old)
		cargo.Add(t, n+"-lib", "1.0.0", nil, old)
		maven.Add(t, fakeupstream.MavenArtifact{Group: "com." + n, Artifact: "lib", Version: "1.0", Published: old})
		helm.Add(t, fakeupstream.HelmEntry{Name: n + "-lib", Version: "1.0.0"})
		nuget.Add(t, fakeupstream.NuGetPackage{ID: n + "-lib", Version: "1.0.0", Published: old})
		if img := reg.AddImage(t, n+"/lib", "v1", "linux/amd64"); n == "approved" {
			approvedImage = img.Index
		}
		alpine.Add("x86_64", fakeupstream.APKPackage{Name: n + "-lib", Version: "1.0-r0", Arch: "x86_64"})
		conda.Add(t, fakeupstream.CondaPackage{Name: n + "-lib", Version: "1.0", Build: "h1_0", Subdir: "linux-64"})
		gems.Add(t, fakeupstream.Gem{Name: n + "-lib", Version: "1.0", Platform: "java", Created: old})
		tf.Add(t, "acme/"+n+"-lib", "1.0.0", "linux_amd64")
		php.Add(t, "acme/"+n+"-lib", "1.0.0", nil)
		dart.Add(t, n+"_lib", "1.0.0", nil)
		spm.Add(t, "acme", n+"-lib", "1.0.0", nil)
		cppRevs[n+"-lib"] = cpp.Release(t, n+"-lib/1.0", "")
		apt.Add(t, "bookworm", "main", n+"-lib", "1.0-1", "amd64", nil)
		rpm.Add(fakeupstream.RPMPackage{Name: n + "-lib", Version: "1.0", Release: "1.fc40", Arch: "noarch"})
	}
	apt.Publish(t)
	rpm.Publish(t)
	nuget.Add(t, fakeupstream.NuGetPackage{ID: "fresh-lib", Version: "1.0.0", Published: now})
	npm.Add(t, "fresh-lib", "1.0.0", nil, now)
	pypi.Add(t, "fresh-lib", "1.0.0", nil, now)
	cargo.Add(t, "fresh-lib", "1.0.0", nil, now)
	gems.Add(t, fakeupstream.Gem{Name: "fresh-lib", Version: "1.0", Created: now})
	php.Add(t, "acme/fresh-lib", "1.0.0", map[string]any{"published-time": now.Format(time.RFC3339)})
	php.Add(t, "acme/good-lib", "dev-main", nil)
	dart.Add(t, "fresh_lib", "1.0.0", map[string]any{"published": now.Format(time.RFC3339)})
	spm.Add(t, "acme", "fresh-lib", "1.0.0", map[string]any{"publishedAt": now.Format(time.RFC3339)})
	cppRevs["fresh-lib"] = cpp.Release(t, "fresh-lib/1.0", now.UTC().Format("2006-01-02T15:04:05.000000+00:00"))
	maven.Add(t, fakeupstream.MavenArtifact{Group: "com.fresh", Artifact: "lib", Version: "1.0", Published: now})

	goRepo := repo(config.FormatGo, gomod.URL)
	goRepo.Go = &config.GoSettings{SumDB: config.GoSumDB{Name: gomod.SumDBName, URL: gomod.SumDBURL, PublicKey: gomod.SumDBKey}}
	aptRepo := repo(config.FormatApt, apt.URL)
	aptRepo.Apt = &config.AptSettings{Keys: []string{string(apt.Key.ArmoredPublicKey(t))}, Distributions: []string{"bookworm"}}
	rpmRepo := repo(config.FormatRPM, rpm.URL)
	rpmRepo.RPM = &config.RPMSettings{Keys: []string{string(rpm.Key.ArmoredPublicKey(t))}, VerifyRepomd: true}

	fresh := func(coords, path string) askedVersion {
		return askedVersion{coords: coords, path: path, want: evaluate.Refused, rule: "age"}
	}
	missing := func(coords, path string) askedVersion {
		return askedVersion{coords: coords, path: path, want: evaluate.NotFound}
	}
	npmPath := func(n string) string { return "/" + n + "/-/" + n + "-1.0.0.tgz" }
	pypiPath := func(n string) string {
		return "/files/" + n + "/1.0.0/" + strings.ReplaceAll(n, "-", "_") + "-1.0.0-py3-none-any.whl"
	}
	goPath := func(n string) string { return "/" + strings.ReplaceAll(n, "L", "!l") + "/@v/v1.0.0.zip" }
	cargoPath := func(n string) string { return "/api/v1/crates/" + n + "/1.0.0/download" }
	mavenPath := func(n string) string {
		return "/" + strings.ReplaceAll(strings.TrimSuffix(n, ":lib"), ".", "/") + "/lib/1.0/lib-1.0.jar"
	}
	tfPath := func(n string) string {
		return "/v1/providers/" + n + "/1.0.0/" + fakeupstream.TerraformFile(n, "1.0.0", "linux_amd64")
	}
	spmPath := func(n string) string { return "/" + strings.Replace(n, ".", "/", 1) + "/1.0.0.zip" }
	dartPath := func(n string) string { return "/packages/" + n + "/versions/1.0.0.tar.gz" }
	phpPath := func(n string) string { return "/dists/" + n + "/1.0.0.zip" }
	phpMain := fakeupstream.ComposerCommit("acme/good-lib", "dev-main")
	cppPath := func(n string) string { return "/v2/conans/" + n + "/1.0/_/_/latest" }
	cppVersions := append(four("conan", plain, "1.0", cppPath), fresh("conan:fresh-lib@1.0", cppPath("fresh-lib")),
		askedVersion{coords: "conan:good-lib@1.0#" + cppRevs["good-lib"], path: "/v2/conans/good-lib/1.0/_/_/revisions/" + cppRevs["good-lib"] + "/files/conanfile.py", want: evaluate.Allowed},
		missing("conan:good-lib@1.0#"+cppRevs["fresh-lib"], "/v2/conans/good-lib/1.0/_/_/revisions/"+cppRevs["fresh-lib"]+"/files/conanfile.py"),
		missing("conan:good-lib@9.0", "/v2/conans/good-lib/9.0/_/_/latest"), missing("conan:absent@1.0", cppPath("absent")))
	nugetPath := func(n string) string { return "/v3/flatcontainer/" + n + "/1.0.0/" + n + ".1.0.0.nupkg" }
	aptVersions := four("apt", plain, "1.0-1", func(n string) string { return "/" + fakeupstream.DebPath("main", n, "1.0-1", "amd64") })
	rpmVersions := four("rpm", plain, "1.0-1.fc40.noarch", func(n string) string { return "/" + fakeupstream.RPMPath(n, "1.0", "1.fc40", "noarch") })
	for _, vs := range [][]askedVersion{aptVersions, rpmVersions} {
		for i := range vs {
			vs[i].coords += "#" + strings.TrimPrefix(vs[i].path, "/")
		}
	}
	return []evaluateCase{
		{format: "npm", approved: "1.0.0", repo: repo("npm", npm.URL), requests: npm.Requests, group: true,
			versions: append(four("npm", plain, "1.0.0", npmPath), fresh("npm:fresh-lib@1.0.0", npmPath("fresh-lib")),
				missing("npm:good-lib@9.0.0", "/good-lib/-/good-lib-9.0.0.tgz"), missing("npm:absent@1.0.0", npmPath("absent")))},
		{format: "pypi", approved: "1.0.0", repo: repo("pypi", pypi.URL), requests: pypi.Requests, group: true,
			versions: append(four("pypi", plain, "1.0.0", pypiPath), fresh("pypi:fresh-lib@1.0.0", pypiPath("fresh-lib")),
				missing("pypi:good-lib@9.0", "/files/good-lib/9.0/good_lib-9.0-py3-none-any.whl"))},
		{format: "go", approved: "v1.0.0", repo: goRepo, requests: gomod.Requests,
			versions: four("go", func(n string) string { return "example.com/" + n + "/Lib" }, "v1.0.0", goPath)},
		{format: "cargo", approved: "1.0.0", repo: repo("cargo", cargo.URL), requests: cargo.Requests,
			versions: append(four("cargo", plain, "1.0.0", cargoPath), fresh("cargo:fresh-lib@1.0.0", cargoPath("fresh-lib")),
				missing("cargo:good-lib@9.0.0", "/api/v1/crates/good-lib/9.0.0/download"))},
		{format: "maven", approved: "1.0", repo: repo("maven", maven.URL), requests: maven.Requests, group: true,
			versions: append(four("maven", func(n string) string { return "com." + n + ":lib" }, "1.0", mavenPath),
				fresh("maven:com.fresh:lib@1.0", mavenPath("com.fresh:lib")))},
		{format: "helm", approved: "1.0.0", repo: repo("helm", helm.URL), requests: helm.Requests, group: true,
			versions: append(four("helm", plain, "1.0.0", func(n string) string { return "/charts/" + n + "/" + n + "-1.0.0.tgz" }),
				missing("helm:good-lib@9.0.0", "/charts/good-lib/good-lib-9.0.0.tgz"))},
		{format: "conda", approved: "1.0-h1_0.linux-64", repo: repo("conda", conda.URL), requests: conda.Requests, group: true,
			versions: append(four("conda", plain, "1.0-h1_0.linux-64", func(n string) string { return "/linux-64/" + n + "-1.0-h1_0.conda" }),
				missing("conda:good-lib@9.0-h1_0.linux-64", "/linux-64/good-lib-9.0-h1_0.conda"),
				missing("conda:absent@1.0-h1_0.linux-64", "/linux-64/absent-1.0-h1_0.conda"))},
		{format: "apk", approved: "1.0-r0.x86_64", repo: apkProxy(t, repo("apk", alpine.URL), alpine), requests: alpine.Requests, group: true,
			versions: append(four("apk", plain, "1.0-r0.x86_64", func(n string) string { return "/x86_64/" + n + "-1.0-r0.apk" }),
				askedVersion{coords: "apk:good-lib@1.0-r0.x86_64#x86_64/good-lib-1.0-r0.apk", path: "/x86_64/good-lib-1.0-r0.apk", want: evaluate.Allowed},
				missing("apk:good-lib@1.0-r0.x86_64#x86_64/denied-lib-1.0-r0.apk", "/x86_64/good-lib-9.0-r0.apk"),
				missing("apk:good-lib@9.0-r0.x86_64", "/x86_64/good-lib-9.0-r0.apk"),
				missing("apk:absent@1.0-r0.x86_64", "/x86_64/absent-1.0-r0.apk"))},
		{format: "rubygems", approved: "1.0-java", repo: repo("rubygems", gems.URL), requests: gems.Requests, group: true,
			versions: append(four("rubygems", plain, "1.0-java", func(n string) string { return "/gems/" + n + "-1.0-java.gem" }),
				fresh("rubygems:fresh-lib@1.0", "/gems/fresh-lib-1.0.gem"),
				missing("rubygems:good-lib@1.0", "/gems/good-lib-1.0.gem"),
				missing("rubygems:absent@1.0", "/gems/absent-1.0.gem"))},
		{format: "terraform", approved: "1.0.0", repo: repo("terraform", tf.URL), requests: tf.Requests, group: true,
			versions: append(four("terraform", func(n string) string { return "acme/" + n + "-lib" }, "1.0.0", tfPath),
				missing("terraform:acme/good-lib@9.0.0", strings.ReplaceAll(tfPath("acme/good-lib"), "1.0.0", "9.0.0")),
				missing("terraform:acme/absent@1.0.0", tfPath("acme/absent")))},
		{format: "composer", approved: "1.0.0", repo: repo("composer", php.URL), requests: php.Requests, group: true,
			versions: append(four("composer", func(n string) string { return "acme/" + n + "-lib" }, "1.0.0", phpPath),
				fresh("composer:acme/fresh-lib@1.0.0", phpPath("acme/fresh-lib")),
				askedVersion{coords: "composer:acme/good-lib@dev-main#" + phpMain, path: "/dists/acme/good-lib/dev-main/" + phpMain + ".zip", want: evaluate.Allowed},
				missing("composer:acme/good-lib@9.0.0", "/dists/acme/good-lib/9.0.0.zip"),
				missing("composer:acme/absent@1.0.0", phpPath("acme/absent")))},
		{format: "pub", approved: "1.0.0", repo: repo("pub", dart.URL), requests: dart.Requests, group: true,
			versions: append(four("pub", func(n string) string { return n + "_lib" }, "1.0.0", dartPath),
				fresh("pub:fresh_lib@1.0.0", dartPath("fresh_lib")),
				missing("pub:good_lib@9.0.0", "/packages/good_lib/versions/9.0.0.tar.gz"),
				missing("pub:absent@1.0.0", dartPath("absent")))},
		{format: "swift", approved: "1.0.0", repo: repo("swift", spm.URL), requests: spm.Requests, group: true,
			versions: append(four("swift", func(n string) string { return "acme." + n + "-lib" }, "1.0.0", spmPath),
				fresh("swift:acme.fresh-lib@1.0.0", spmPath("acme.fresh-lib")),
				missing("swift:acme.good-lib@9.0.0", "/acme/good-lib/9.0.0.zip"),
				missing("swift:acme.absent@1.0.0", spmPath("acme.absent")))},
		{format: "conan", approved: "1.0#" + cppRevs["approved-lib"], repo: repo("conan", cpp.URL), requests: cpp.Requests, group: true, versions: cppVersions},
		{format: "nuget", approved: "1.0.0", repo: repo("nuget", nuget.URL), requests: nuget.Requests, group: true,
			versions: append(four("nuget", plain, "1.0.0", nugetPath), fresh("nuget:fresh-lib@1.0.0", nugetPath("fresh-lib")),
				missing("nuget:good-lib@9.0.0", "/v3/flatcontainer/good-lib/9.0.0/good-lib.9.0.0.nupkg"))},
		{format: "oci", approved: approvedImage, repo: repo("oci", reg.URL), requests: reg.Requests, group: true,
			versions: four("oci", func(n string) string { return n + "/lib" }, "v1", func(n string) string { return "/" + n + "/manifests/v1" })},
		{format: "apt", approved: "1.0-1", repo: aptRepo, requests: apt.Requests, versions: aptVersions},
		{format: "rpm", approved: "1.0-1.fc40.noarch", repo: rpmRepo, requests: rpm.Requests, versions: rpmVersions},
	}
}

// evaluateServer serves the cases, each also through a group where it can,
// under a rule that bans packages, a dry-run rule and a minimum age.
func evaluateServer(t *testing.T, cases []evaluateCase) (*running, *fakeStore) {
	t.Helper()
	w := newWorld(t)
	cfg := w.configWith(t, "public", writerAuth())
	cfg.SigningKeys = apkSigningKeys
	banned, watch := &config.PackageList{}, &config.PackageList{}
	age := config.Rule{Name: "age", Type: config.RuleMinAge, OnError: config.FailClosed}
	for _, r := range cfg.Policy.Rules {
		if r.Type == config.RuleMinAge {
			age.MinAge = r.MinAge
		}
	}
	for _, c := range cases {
		name := func(n string) string {
			switch c.format {
			case "go":
				return "example.com/" + n + "/Lib"
			case "maven":
				return "com." + n + ":lib"
			case "oci":
				return n + "/lib"
			case "terraform", "composer":
				return "acme/" + n + "-lib"
			case "swift":
				return "acme." + n + "-lib"
			case "pub":
				return n + "_lib"
			}
			return n + "-lib"
		}
		banned.Deny = append(banned.Deny, config.PackageListEntry{Ecosystem: c.format, Packages: []string{name("denied"), name("approved")}, Reason: "SEC-7"})
		watch.Deny = append(watch.Deny, config.PackageListEntry{Ecosystem: c.format, Packages: []string{name("watched")}})
		cfg.Policy.Approvals = append(cfg.Policy.Approvals, config.Approval{ID: c.format + "-ok", Repository: c.repo.Name, Package: name("approved"), Versions: []string{c.approved},
			Rules: []string{"banned"}, Reason: "reviewed", Expires: time.Now().Add(time.Hour)})
		cfg.Repositories = append(cfg.Repositories, c.repo)
		if c.group {
			cfg.Repositories = append(cfg.Repositories, config.Repository{Name: c.format + "all", Format: c.format, Type: config.TypeGroup,
				Group: &config.Group{Members: []string{c.repo.Name}}, APK: apkSigning(c.repo)})
		}
	}
	cfg.Policy.Rules = append(cfg.Policy.Rules, age,
		config.Rule{Name: "banned", Type: config.RulePackageList, OnError: config.FailClosed, Params: banned},
		config.Rule{Name: "watch", Type: config.RulePackageList, OnError: config.FailClosed, DryRun: true, Params: watch})
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	// As the first-seen minimum age of a Go module: refused, seen now.
	for _, c := range cases {
		if c.format == config.FormatGo {
			first := c.repo
			first.Name, first.Policy = "goage", []string{"age"}
			cfg.Repositories = append(cfg.Repositories, first)
		}
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	store := newFakeStore()
	r := start(t, fakeOptions(cfg, store))
	r.waitReady(t)
	return r, store
}

// check compares an evaluation of v with want.
func (v askedVersion) check(t *testing.T, stage string, got evaluate.Result) {
	t.Helper()
	if got.Outcome != v.want || got.Rule != v.rule || got.Coordinates != v.coords {
		t.Errorf("%s: %s = %+v, want %s by %q", stage, v.coords, got, v.want, v.rule)
		return
	}
	if v.approval != "" {
		i := slices.IndexFunc(got.Rules, func(r evaluate.Rule) bool { return r.Name == "banned" })
		if !slices.Equal(got.Approvals, []string{v.approval}) || i < 0 || got.Rules[i].Outcome != "deny" || got.Rules[i].Enforced || got.Rules[i].Approval != v.approval {
			t.Errorf("%s: %s: the approval is not shown: %+v", stage, v.coords, got)
		}
	}
	if v.dryRun != "" {
		i := slices.IndexFunc(got.Rules, func(r evaluate.Rule) bool { return r.Name == v.dryRun })
		if !slices.Equal(got.DryRunFindings, []string{v.dryRun}) || i < 0 || !got.Rules[i].DryRun || got.Rules[i].Enforced || got.Rules[i].Outcome != "deny" {
			t.Errorf("%s: %s: the dry-run finding is not shown: %+v", stage, v.coords, got)
		}
	}
}

// TestEvaluateAnswersAsADownload asks about versions of every format, in a
// proxy and through a group, before and after a client downloads them: the
// evaluation says what the download is answered, with the reason the
// client is told, and nothing is recorded of it.
func TestEvaluateAnswersAsADownload(t *testing.T) {
	for _, through := range []string{"proxy", "group"} {
		t.Run(through, func(t *testing.T) {
			cases := evaluateCases(t)
			r, store := evaluateServer(t, cases)
			for _, c := range cases {
				if through == "group" && !c.group {
					continue
				}
				t.Run(c.format, func(t *testing.T) {
					name := c.repo.Name
					if through == "group" {
						name = c.format + "all"
					}
					var coords []string
					for _, v := range c.versions {
						coords = append(coords, v.coords)
					}
					// Nothing cached, and no leave to fetch.
					before, asked, audited := store.Snapshot(true), len(c.requests()), r.audit.String()
					for i, got := range r.evaluated(t, tokenWriter, name, false, coords...) {
						if c.format == config.FormatGo {
							// None of its rules needs a fact.
							c.versions[i].check(t, "nothing cached", got)
						} else if got.Outcome != evaluate.Unknown || len(got.Missing) == 0 {
							t.Errorf("nothing cached: %s = %+v, want unknown", coords[i], got)
						}
					}
					if n := len(c.requests()); n != asked {
						t.Errorf("an evaluation without fetch asked the upstream: %v", c.requests()[asked:])
					}
					if after := store.Snapshot(true); after != before {
						t.Errorf("an evaluation without fetch wrote:\n%s", changedLines(before, after))
					}

					before = store.Snapshot(false)
					fetched := r.evaluated(t, tokenWriter, name, true, coords...)
					if after := store.Snapshot(false); after != before {
						t.Errorf("an evaluation with fetch wrote more than the cache:\n%s", changedLines(before, after))
					}
					for _, v := range c.versions {
						// An image is its manifest, a document.
						if c.format != config.FormatOCI && slices.ContainsFunc(c.requests()[asked:], func(p string) bool { return strings.HasSuffix(p, v.path[strings.LastIndex(v.path, "/"):]) }) {
							t.Errorf("an evaluation fetched the content of %s: %v", v.coords, c.requests()[asked:])
						}
					}
					before = store.Snapshot(true)
					cached := r.evaluated(t, tokenWriter, name, false, coords...)
					if after := store.Snapshot(true); after != before {
						t.Errorf("an evaluation from the cache wrote:\n%s", changedLines(before, after))
					}
					if after := r.audit.String(); after != audited {
						t.Errorf("an evaluation was audited:\n%s", strings.TrimPrefix(after, audited))
					}
					for i, v := range c.versions {
						v.check(t, "fetched", fetched[i])
						if v.want != evaluate.NotFound || cached[i].Outcome != evaluate.Unknown {
							v.check(t, "cached", cached[i])
						}
						code, body := r.get(t, mount(c.format, name)+v.path)
						want := map[evaluate.Outcome]int{evaluate.Allowed: 200, evaluate.Refused: 403, evaluate.NotFound: 404}[v.want]
						if code != want {
							t.Errorf("download of %s = %d %.300s, evaluated %s", v.coords, code, body, fetched[i].Outcome)
						}
						if v.want == evaluate.Refused {
							var s string
							if b, err := json.Marshal(fetched[i].Reason); err == nil {
								s = strings.Trim(string(b), `"`)
							}
							// An age grows between the two.
							s, _, _ = strings.Cut(s, " ago")
							if v.rule == "age" {
								s = "age"
							}
							if !strings.Contains(body, fetched[i].Reason) && !strings.Contains(body, s) {
								t.Errorf("the client is told %s, the evaluation says %q", body, fetched[i].Reason)
							}
						}
					}
					// Once more, now with decisions and content cached.
					for i, got := range r.evaluated(t, tokenWriter, name, true, coords...) {
						c.versions[i].check(t, "after the download", got)
					}
				})
			}
		})
	}
}

// changedLines returns the lines of after that are not in before.
func changedLines(before, after string) string {
	old := strings.Split(before, "\n")
	return strings.Join(slices.DeleteFunc(strings.Split(after, "\n"), func(l string) bool { return slices.Contains(old, l) }), "\n")
}

// TestEvaluateFirstSeen: a minimum age that counts from when stowhouse
// first saw a version is told for a version it has not seen, which the
// question does not make seen.
func TestEvaluateFirstSeen(t *testing.T) {
	r, store := evaluateServer(t, evaluateCases(t))
	const c = "go:example.com/good/Lib@v1.0.0"
	before := store.Snapshot(false)
	got := r.evaluated(t, tokenWriter, "goage", true, c)[0]
	if got.Outcome != evaluate.Refused || got.Rule != "age" || !strings.Contains(got.Reason, "first seen") {
		t.Errorf("evaluated %+v, want refused by its age from now", got)
	}
	if after := store.Snapshot(false); after != before {
		t.Errorf("the evaluation wrote:\n%s", changedLines(before, after))
	}
	if code, body := r.get(t, "/repository/goage/example.com/good/!lib/@v/v1.0.0.zip"); code != http.StatusForbidden || !strings.Contains(body, "first seen") {
		t.Errorf("download = %d %s", code, body)
	}
}

// TestEvaluateMavenSignature: the OpenPGP signature of a Maven file (ADR
// 0115) is checked over the file, so a question about one that is not in the
// cache is unknown, not allowed; once it is there, the answer is the
// download's.
func TestEvaluateMavenSignature(t *testing.T) {
	old, key := time.Date(2024, 3, 1, 12, 0, 0, 0, time.UTC), testutil.NewPGPKey(t)
	up := fakeupstream.NewMaven(t)
	direct := func(p string) []byte {
		resp, err := http.Get(up.URL + "/" + p) //nolint:gosec,noctx // The fake upstream.
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("%s = %d, %v", p, resp.StatusCode, err)
		}
		return b
	}
	for _, a := range []string{"signed", "unsigned"} {
		up.Add(t, fakeupstream.MavenArtifact{Group: "com.acme", Artifact: a, Version: "1.0", Published: old})
	}
	jar := fakeupstream.MavenFile("com.acme", "signed", "1.0", ".jar")
	up.SetFile(jar+".asc", key.DetachSign(t, direct(jar), true), old)

	w := newWorld(t)
	cfg := w.configWith(t, "public", writerAuth())
	u := config.DefaultUpstream()
	u.URL, u.ArtifactHosts = up.URL, []string{}
	cfg.Repositories = append(cfg.Repositories, config.Repository{Name: "mavensigned", Format: config.FormatMaven, Type: config.TypeProxy, Upstream: u, Policy: []string{"signed"}})
	cfg.Policy.Rules = append(cfg.Policy.Rules, config.Rule{Name: "signed", Type: provenance.RuleSignature, OnError: config.FailClosed, Params: &provenance.SignatureParams{
		PGP: &provenance.PGPParams{TrustedKeys: []provenance.PGPTrustedKeys{{Groups: []string{"com.acme"}, Keys: []string{string(key.ArmoredPublicKey(t))}}}}}})
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	r := start(t, fakeOptions(cfg, newFakeStore()))
	r.waitReady(t)
	for _, tc := range []struct {
		name string
		want evaluate.Outcome
		code int
	}{{"signed", evaluate.Allowed, http.StatusOK}, {"unsigned", evaluate.Refused, http.StatusForbidden}} {
		c := "maven:com.acme:" + tc.name + "@1.0"
		ask := func() evaluate.Result { return r.evaluated(t, tokenWriter, "mavensigned", true, c)[0] }
		if got := ask(); got.Outcome != evaluate.Unknown || len(got.Missing) == 0 || !strings.Contains(got.Missing[0], ".jar") {
			t.Errorf("%s, not cached: %+v", c, got)
		}
		p := "/repository/mavensigned/" + fakeupstream.MavenFile("com.acme", tc.name, "1.0", ".jar")
		if code, body := r.get(t, p, bearer(tokenWriter)...); code != tc.code {
			t.Fatalf("%s = %d %.200s", p, code, body)
		}
		if got := ask(); got.Outcome != tc.want {
			t.Errorf("%s, cached: %+v, want %s", c, got, tc.want)
		}
	}
}

const apkKeyEnv = "STOWHOUSE_SERVER_TEST_APK_KEY"

// apkSigningKeys has the key that apkProxy and apkSigning name.
var apkSigningKeys = config.SigningKeys{{Name: "alpine", KeyEnvs: []string{apkKeyEnv}, Repositories: []string{"*"}}}

// apkProxy makes r a proxy of up that signs the indexes it filters.
func apkProxy(t *testing.T, r config.Repository, up *fakeupstream.APK) config.Repository {
	t.Helper()
	t.Setenv(apkKeyEnv, fakeupstream.NewAPKKey(t, 1).PrivateKey(t))
	r.APK = &config.APKSettings{Keys: []string{up.Key.PublicKey(t)}, FilterIndex: true, SigningKey: "alpine"}
	return r
}

// apkSigning is the apk block of a group of r, nil for another format.
func apkSigning(r config.Repository) *config.APKSettings {
	if r.APK == nil {
		return nil
	}
	return &config.APKSettings{FilterIndex: true, SigningKey: r.APK.SigningKey}
}
