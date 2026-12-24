package policy

import (
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
)

func listRule(p config.PackageList) config.Rule {
	return config.Rule{Name: "list", Type: config.RulePackageList, OnError: config.FailClosed, Params: &p}
}

func entry(eco, pkg string, versions ...string) config.PackageListEntry {
	return config.PackageListEntry{Ecosystem: eco, Packages: []string{pkg}, Versions: versions}
}

func denying(es ...config.PackageListEntry) config.PackageList { return config.PackageList{Deny: es} }

func allowing(es ...config.PackageListEntry) config.PackageList { return config.PackageList{Allow: es} }

func TestPackageListRule(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	both := config.PackageList{
		Allow: []config.PackageListEntry{entry("npm", "@acme/*"), entry("npm", "left-pad", ">=1.0.0, <2.0.0", "=3.0.0")},
		Deny:  []config.PackageListEntry{{Ecosystem: "npm", Packages: []string{"@acme/bad", "left-pad"}, Versions: []string{"=1.2.0"}, Reason: "SEC-1"}},
	}
	for _, tc := range []struct {
		name    string
		params  config.PackageList
		c       coord.Coordinates
		verdict Verdict
		reason  string
	}{
		{"denied name", denying(entry("npm", "evil")), npm("evil", "1.0.0"), Deny, `name "evil" matches deny entry "evil"`},
		{"not denied", denying(entry("npm", "evil")), npm("good", "1.0.0"), Allow, "not on the deny list"},
		{"another ecosystem", denying(entry("pypi", "evil")), npm("evil", "1.0.0"), Allow, "not on the deny list"},
		{"denied version", denying(entry("npm", "evil", "=3.3.6")), npm("evil", "3.3.6"), Deny, "(versions =3.3.6)"},
		{"version outside", denying(entry("npm", "evil", "=3.3.6")), npm("evil", "3.3.5"), Allow, ""},
		{"numeric order", denying(entry("npm", "evil", "<1.10.0")), npm("evil", "1.9.0"), Deny, ""},
		{"unparseable version in a deny range", denying(entry("npm", "evil", "=3.3.6")), npm("evil", "3.3"), Deny, "cannot be compared"},
		{"unparseable version of another package", denying(entry("npm", "evil", "=3.3.6")), npm("good", "3.3"), Allow, ""},
		{"unparseable version without a range", denying(entry("npm", "evil")), npm("evil", "3.3"), Deny, ""},

		{"allowed", both, npm("@acme/tool", "0.1.0"), Allow, `matches allow entry "@acme/*"`},
		{"unlisted", both, npm("react", "18.0.0"), Deny, `name "react" is not on the allow list`},
		{"allowed first range", both, npm("left-pad", "1.3.0"), Allow, "(versions >=1.0.0, <2.0.0)"},
		{"allowed second range", both, npm("left-pad", "3.0.0"), Allow, ""},
		{"allowed name, other version", both, npm("left-pad", "2.0.0"), Deny, "in none of the entry's versions"},
		{"allowed name, unparseable version", both, npm("left-pad", "1.x"), Deny, "cannot be compared"},
		{"deny beats allow", both, npm("@acme/bad", "1.2.0"), Deny, "(SEC-1)"},
		{"deny beats allow with a range", both, npm("left-pad", "1.2.0"), Deny, "(SEC-1)"},
		{"allow list for another ecosystem", both, coord.Coordinates{Ecosystem: "cargo", Name: "x", Version: "1.0.0"}, Deny, "not on the allow list"},

		// Alternative spellings do not pass a deny, and do not borrow an
		// allow.
		{"npm case", denying(entry("npm", "@acme/evil")), npm("@Acme/Evil", "1.0.0"), Deny, ""},
		{"npm pattern case", denying(entry("npm", "JSONStream")), npm("jsonstream", "1.0.0"), Deny, ""},
		{"npm allow keeps case", allowing(entry("npm", "JSONStream")), npm("jsonstream", "1.0.0"), Deny, ""},
		{"npm star stays in its segment", denying(entry("npm", "*")), npm("@acme/tool", "1.0.0"), Allow, ""},
		{"npm double star", denying(entry("npm", "**")), npm("@acme/tool", "1.0.0"), Deny, ""},
		{"class as written", denying(entry("npm", "[^A-Z]*")), npm("evil", "1.0.0"), Deny, ""},
		{"pypi spelling", denying(entry("pypi", "acme-evil-lib")), coord.Coordinates{Ecosystem: "pypi", Name: "Acme_Evil..Lib", Version: "1"}, Deny, ""},
		{"pypi allow spelling", allowing(entry("pypi", "acme-lib")), coord.Coordinates{Ecosystem: "pypi", Name: "Acme.Lib", Version: "1"}, Allow, ""},
		{"pypi version spelling", denying(entry("pypi", "x", "=1.0.post1")), coord.Coordinates{Ecosystem: "pypi", Name: "x", Version: "1.0.0-1"}, Deny, ""},
		{"pypi local version denied", denying(entry("pypi", "x", "<=1.0")), coord.Coordinates{Ecosystem: "pypi", Name: "x", Version: "1.0+cu118"}, Deny, ""},
		{"pypi local version not allowed", allowing(entry("pypi", "x", "=1.0")), coord.Coordinates{Ecosystem: "pypi", Name: "x", Version: "1.0+cu118"}, Deny, ""},
		{"composer range", denying(entry("composer", "acme/*", "<2.10")), coord.Coordinates{Ecosystem: "composer", Name: "acme/web", Version: "v2.9.0"}, Deny, ""},
		{"composer above the range", denying(entry("composer", "acme/*", "<2.10")), coord.Coordinates{Ecosystem: "composer", Name: "acme/web", Version: "v2.10.0"}, Allow, ""},
		{"apk range", denying(entry("apk", "openssl", "<3.5.1-r0")), coord.Coordinates{Ecosystem: "apk", Name: "openssl", Version: "3.5.1_rc1-r2.x86_64"}, Deny, ""},
		{"apk above the range", denying(entry("apk", "openssl", "<3.5.1-r0")), coord.Coordinates{Ecosystem: "apk", Name: "openssl", Version: "3.5.10-r0.x86_64"}, Allow, ""},
		{"apk version of every architecture", denying(entry("apk", "openssl", "=3.5.1-r0")), coord.Coordinates{Ecosystem: "apk", Name: "openssl", Version: "3.5.1-r0.aarch64"}, Deny, ""},
		{"conan range", denying(entry("conan", "zlib", "<1.3")), coord.Coordinates{Ecosystem: "conan", Name: "zlib", Version: "1.2.13#0123456789abcdef0123456789abcdef"}, Deny, ""},
		{"conan above the range", denying(entry("conan", "zlib", "<1.3")), coord.Coordinates{Ecosystem: "conan", Name: "zlib", Version: "1.10#0123456789abcdef0123456789abcdef"}, Allow, ""},
		{"conan version in every revision", denying(entry("conan", "zlib", "=1.3")), coord.Coordinates{Ecosystem: "conan", Name: "zlib", Version: "1.3#0123456789abcdef0123456789abcdef"}, Deny, ""},
		{"cargo spelling", denying(entry("cargo", "evil-crate")), coord.Coordinates{Ecosystem: "cargo", Name: "Evil_Crate", Version: "1.0.0"}, Deny, ""},
		{"nuget spelling", denying(entry("nuget", "evil.lib", "<=1.0")), coord.Coordinates{Ecosystem: "nuget", Name: "Evil.Lib", Version: "1.0.0.0"}, Deny, ""},
		{"nuget four parts", denying(entry("nuget", "evil.lib", "<=1.0")), coord.Coordinates{Ecosystem: "nuget", Name: "evil.lib", Version: "1.0.0.1"}, Allow, ""},
		{"go case", denying(entry("go", "github.com/evil/mod", "<v1.5.0")), coord.Coordinates{Ecosystem: "go", Name: "github.com/Evil/Mod", Version: "v1.4.0"}, Deny, ""},
		{"go allow keeps case", allowing(entry("go", "github.com/acme/mod")), coord.Coordinates{Ecosystem: "go", Name: "github.com/Acme/mod", Version: "v1.4.0"}, Deny, ""},
		{"go major version is another module", denying(entry("go", "github.com/evil/mod")), coord.Coordinates{Ecosystem: "go", Name: "github.com/evil/mod/v2", Version: "v2.0.0"}, Allow, ""},
		{"go pattern for every major version", denying(entry("go", "github.com/evil/mod/**")), coord.Coordinates{Ecosystem: "go", Name: "github.com/evil/mod/v2", Version: "v2.0.0"}, Deny, ""},
		{"go pattern covers the first too", denying(entry("go", "github.com/evil/mod/**")), coord.Coordinates{Ecosystem: "go", Name: "github.com/evil/mod", Version: "v1.0.0"}, Deny, ""},
		{"go incompatible", denying(entry("go", "x.org/m", "=v2.0.0")), coord.Coordinates{Ecosystem: "go", Name: "x.org/m", Version: "v2.0.0+incompatible"}, Deny, ""},
		{"maven", denying(entry("maven", "org.apache.logging.log4j:*", "<2.17.1")), coord.Coordinates{Ecosystem: "maven", Name: "org.apache.logging.log4j:log4j-core", Version: "2.14.1"}, Deny, ""},
		{"maven fixed", denying(entry("maven", "org.apache.logging.log4j:*", "<2.17.1")), coord.Coordinates{Ecosystem: "maven", Name: "org.apache.logging.log4j:log4j-core", Version: "2.17.1"}, Allow, ""},
		{"maven case", denying(entry("maven", "org.evil:lib")), coord.Coordinates{Ecosystem: "maven", Name: "org.Evil:Lib", Version: "1"}, Deny, ""},
		// A timestamped build of a SNAPSHOT is denied as either spelling
		// and allowed as its SNAPSHOT version alone.
		{"maven snapshot build of a denied release range", denying(entry("maven", "org.x:lib", "<1.0")), coord.Coordinates{Ecosystem: "maven", Name: "org.x:lib", Version: "1.0-20261127.120000-3"}, Deny, ""},
		{"maven snapshot build denied as spelled", denying(entry("maven", "org.x:lib", "=1.0-20261127.120000-3")), coord.Coordinates{Ecosystem: "maven", Name: "org.x:lib", Version: "1.0-20261127.120000-3"}, Deny, ""},
		{"maven snapshot build outside", denying(entry("maven", "org.x:lib", "<1.0")), coord.Coordinates{Ecosystem: "maven", Name: "org.x:lib", Version: "1.1-20261127.120000-3"}, Allow, ""},
		{"maven snapshot build is not the release", allowing(entry("maven", "org.x:lib", ">=1.0")), coord.Coordinates{Ecosystem: "maven", Name: "org.x:lib", Version: "1.0-20261127.120000-3"}, Deny, ""},
		{"maven snapshot allowed", allowing(entry("maven", "org.x:lib", "=1.0-SNAPSHOT")), coord.Coordinates{Ecosystem: "maven", Name: "org.x:lib", Version: "1.0-20261127.120000-3"}, Allow, ""},
		{"oci", denying(entry("oci", "acme/evil")), coord.Coordinates{Ecosystem: "oci", Name: "acme/evil", Version: digest}, Deny, ""},
		{"oci library outside Docker Hub", denying(entry("oci", "alpine")), coord.Coordinates{Ecosystem: "oci", Name: "library/alpine", Version: digest}, Allow, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, _ := newTestEngine(t, newFakeStore(), &clock{t: t0}, 0, listRule(tc.params))
			res := mustEval(t, e, tc.c, nil)
			if res.Verdict != tc.verdict || !strings.Contains(res.Reason, tc.reason) {
				t.Errorf("%s = %s %q, want %s with %q", tc.c, res.Verdict, res.Reason, tc.verdict, tc.reason)
			}
		})
	}
}

// On a proxy of Docker Hub an official image is named by either of its two
// names.
func TestPackageListDockerHub(t *testing.T) {
	c := coord.Coordinates{Ecosystem: "oci", Name: "library/alpine", Version: "sha256:" + strings.Repeat("a", 64)}
	for _, name := range []string{"alpine", "library/alpine"} {
		for want, p := range map[Verdict]config.PackageList{Deny: denying(entry("oci", name)), Allow: allowing(entry("oci", name))} {
			e, err := New(Options{Repo: "hub", Rules: []config.Rule{listRule(p)}, Store: newFakeStore(), DockerHub: true})
			if err != nil {
				t.Fatal(err)
			}
			if res := mustEval(t, e, c, nil); res.Verdict != want {
				t.Errorf("pattern %q: %s %q, want %s", name, res.Verdict, res.Reason, want)
			}
		}
	}
}

// An unorderable version is refused even with on_error: fail-open, and the
// refusal is a decision like any other: cached.
func TestPackageListUnparseableIgnoresFailOpen(t *testing.T) {
	r := listRule(denying(entry("npm", "evil", "<2.0.0")))
	r.OnError = config.FailOpen
	e, _ := newTestEngine(t, newFakeStore(), &clock{t: t0}, time.Hour, r)
	for _, cached := range []bool{false, true} {
		if res := mustEval(t, e, npm("evil", "not-a-version"), nil); res.Verdict != Deny || res.FromCache != cached {
			t.Errorf("cached %v: %+v", cached, res)
		}
	}
}

func TestPackageListAllowOverridesNoOtherRule(t *testing.T) {
	e, _ := newTestEngine(t, newFakeStore(), &clock{t: t0}, 0, listRule(allowing(entry("npm", "fresh"))), minAgeRule(7*24*time.Hour))
	if res := mustEval(t, e, npm("fresh", "1.0.0"), published(t0.Add(-time.Hour), nil)); res.Verdict != Deny || res.Rule != "age" {
		t.Errorf("allow-listed but too new: %+v", res)
	}
}

// A listing drops exactly the denied versions, its cached decisions serve
// the downloads, and a publish and a promotion are judged as well.
func TestPackageListStages(t *testing.T) {
	ctx := t.Context()
	e, _ := newTestEngine(t, newFakeStore(), &clock{t: t0}, time.Hour, listRule(denying(entry("npm", "evil", ">=1.1.0, <1.3.0"))))
	cs := []coord.Coordinates{npm("evil", "1.0.0"), npm("evil", "1.1.0"), npm("evil", "1.2.9"), npm("evil", "1.3.0")}
	rs, err := e.EvaluateMany(ctx, cs, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i, refused := range []bool{false, true, true, false} {
		if rs[i].Refused() != refused {
			t.Errorf("listing: %s = %+v", cs[i], rs[i])
		}
		if res := mustEval(t, e, cs[i], nil); res.Refused() != refused || !res.FromCache {
			t.Errorf("download: %s = %+v", cs[i], res)
		}
	}
	if res, err := e.EvaluatePublish(ctx, VersionInfo{Coordinates: cs[1]}); err != nil || !res.Refused() {
		t.Errorf("publish = %+v, %v", res, err)
	}
	if res, err := e.EvaluatePromote(ctx, cs[1], nil); err != nil || !res.Refused() {
		t.Errorf("promote = %+v, %v", res, err)
	}
}

func TestPackageListDryRun(t *testing.T) {
	r := listRule(denying(entry("npm", "evil")))
	r.DryRun = true
	e, _ := newTestEngine(t, newFakeStore(), &clock{t: t0}, 0, r)
	if res := mustEval(t, e, npm("evil", "1.0.0"), nil); res.Refused() || !res.WouldRefuse() || !strings.Contains(res.Reason, "would deny") {
		t.Errorf("dry run: %+v", res)
	}
}

// Only an approval of the exact version passes a package-list refusal (ADR
// 0052); one of the name does not.
func TestPackageListApproval(t *testing.T) {
	src := &liveApprovals{}
	e := newApprovalEngine(t, newFakeStore(), &clock{t: t0}, src, listRule(denying(entry("npm", "evil"))))
	src.set(approval("by-name", "evil", nil, "list"))
	if res := mustEval(t, e, npm("evil", "1.0.0"), nil); !res.Refused() {
		t.Errorf("name approval let it through: %+v", res)
	}
	src.set(approval("exact", "evil", []string{"1.0.0"}, "list"))
	if res := mustEval(t, e, npm("evil", "1.0.0"), nil); res.Refused() {
		t.Errorf("version approval did not apply: %+v", res)
	}
	if res := mustEval(t, e, npm("evil", "1.0.1"), nil); !res.Refused() {
		t.Errorf("version approval covered another version: %+v", res)
	}
}

// Every parameter is part of the decision cache key.
func TestPackageListParametersKeyTheCache(t *testing.T) {
	store, clk := newFakeStore(), &clock{t: t0}
	seen := map[string]int{}
	for i, p := range []config.PackageList{
		denying(entry("npm", "evil")),
		denying(entry("npm", "evil2")),
		denying(entry("npm", "evil", "=1.0.0")),
		denying(entry("npm", "evil", "=1.0.1")),
		denying(entry("cargo", "evil")),
		denying(config.PackageListEntry{Ecosystem: "npm", Packages: []string{"evil"}, Reason: "why"}),
		allowing(entry("npm", "evil")),
	} {
		e, _ := newTestEngine(t, store, clk, time.Hour, listRule(p))
		if j, dup := seen[e.RuleSetHash()]; dup {
			t.Errorf("parameters %d and %d share a rule set hash", i, j)
		}
		seen[e.RuleSetHash()] = i
		if res := mustEval(t, e, npm("evil", "1.0.0"), nil); res.FromCache {
			t.Errorf("parameters %d answered from another configuration's decision: %+v", i, res)
		}
	}
}

func TestNewPackageListRejects(t *testing.T) {
	for name, params := range map[string]any{
		"no block":  nil,
		"bad range": &config.PackageList{Deny: []config.PackageListEntry{entry("npm", "x", "1")}},
		"oci range": &config.PackageList{Allow: []config.PackageListEntry{entry("oci", "x", "=1.0.0")}},
	} {
		if _, err := New(Options{Repo: "r", Store: newFakeStore(), Rules: []config.Rule{{Name: "l", Type: config.RulePackageList, OnError: config.FailClosed, Params: params}}}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
