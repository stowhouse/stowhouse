package osv

import (
	"errors"
	"testing"

	"github.com/stowhouse/stowhouse/internal/meta"
)

func TestNormalizeName(t *testing.T) {
	tests := []struct{ eco, in, want string }{
		{EcosystemPyPI, "Foo.Bar", "foo-bar"},
		{EcosystemPyPI, "foo__bar", "foo-bar"},
		{EcosystemPyPI, "foo-._bar", "foo-bar"},
		{EcosystemPyPI, "Django", "django"},
		{EcosystemPyPI, "a-", "a-"},
		{EcosystemPyPI, "_a", "-a"},
		{EcosystemNPM, "Foo.Bar", "Foo.Bar"},
		{EcosystemNPM, "@scope/pkg_x", "@scope/pkg_x"},
		{EcosystemCratesIO, "Inflector", "inflector"},
		{EcosystemCratesIO, "cfg_if", "cfg-if"},
		{EcosystemCratesIO, "Fast_Log-x", "fast-log-x"},
		{EcosystemGo, "github.com/BurntSushi/toml", "github.com/BurntSushi/toml"},
		{EcosystemMaven, "org.Example:Lib_X", "org.Example:Lib_X"},
		{EcosystemRubyGems, "RedCloth_x", "RedCloth_x"},
		{EcosystemPackagist, "Acme/Web_x", "acme/web_x"},
	}
	for _, tt := range tests {
		if got := NormalizeName(tt.eco, tt.in); got != tt.want {
			t.Errorf("NormalizeName(%q, %q) = %q, want %q", tt.eco, tt.in, got, tt.want)
		}
	}
}

func ev(kind, v string) meta.Event {
	switch kind {
	case "i":
		return meta.Event{Introduced: v}
	case "f":
		return meta.Event{Fixed: v}
	case "l":
		return meta.Event{LastAffected: v}
	default:
		return meta.Event{Limit: v}
	}
}

func rng(typ string, events ...meta.Event) meta.Range { return meta.Range{Type: typ, Events: events} }

func TestAffected(t *testing.T) {
	all := rng(RangeSemVer, ev("i", "0"))
	tests := []struct {
		name     string
		eco      string
		versions []string
		ranges   []meta.Range
		v        string
		want     bool
		wantErr  bool
	}{
		{"listed", EcosystemNPM, []string{"2.0.0", "99.99.99"}, nil, "2.0.0", true, false},
		{"not listed", EcosystemNPM, []string{"2.0.0"}, nil, "2.0.1", false, false},
		{"introduced zero matches all", EcosystemNPM, nil, []meta.Range{all}, "1.2.3", true, false},
		{"introduced zero matches unparseable", EcosystemNPM, nil, []meta.Range{all}, "not-a-version", true, false},
		{"introduced zero ecosystem pypi", EcosystemPyPI, nil, []meta.Range{rng(RangeEcosystem, ev("i", "0"))}, "1.0.post1", true, false},
		{"below fixed", EcosystemNPM, nil, []meta.Range{rng(RangeSemVer, ev("i", "0"), ev("f", "4.6.5"))}, "4.6.4", true, false},
		{"at fixed", EcosystemNPM, nil, []meta.Range{rng(RangeSemVer, ev("i", "0"), ev("f", "4.6.5"))}, "4.6.5", false, false},
		{"prerelease of fixed is affected", EcosystemNPM, nil, []meta.Range{rng(RangeSemVer, ev("i", "0"), ev("f", "4.6.5"))}, "4.6.5-rc.1", true, false},
		{"below introduced", EcosystemNPM, nil, []meta.Range{rng(RangeSemVer, ev("i", "1.2.0"), ev("f", "1.4.1"))}, "1.1.9", false, false},
		{"at introduced", EcosystemNPM, nil, []meta.Range{rng(RangeSemVer, ev("i", "1.2.0"), ev("f", "1.4.1"))}, "1.2.0", true, false},
		{"events out of order", EcosystemNPM, nil, []meta.Range{rng(RangeSemVer, ev("f", "1.4.1"), ev("i", "1.2.0"))}, "1.3.0", true, false},
		{"second window", EcosystemNPM, nil, []meta.Range{rng(RangeSemVer, ev("i", "1.0.0"), ev("f", "1.1.0"), ev("i", "2.0.0"), ev("f", "2.1.0"))}, "2.0.5", true, false},
		{"between windows", EcosystemNPM, nil, []meta.Range{rng(RangeSemVer, ev("i", "1.0.0"), ev("f", "1.1.0"), ev("i", "2.0.0"), ev("f", "2.1.0"))}, "1.5.0", false, false},
		{"at last affected", EcosystemNPM, nil, []meta.Range{rng(RangeSemVer, ev("i", "0"), ev("l", "3.0.0"))}, "3.0.0", true, false},
		{"above last affected", EcosystemNPM, nil, []meta.Range{rng(RangeSemVer, ev("i", "0"), ev("l", "3.0.0"))}, "3.0.1", false, false},
		{"at limit", EcosystemNPM, nil, []meta.Range{rng(RangeSemVer, ev("i", "1.0.0"), ev("x", "2.0.0"))}, "2.0.0", false, false},
		{"below limit", EcosystemNPM, nil, []meta.Range{rng(RangeSemVer, ev("i", "1.0.0"), ev("x", "2.0.0"))}, "1.9.0", true, false},
		{"npm ecosystem range uses semver", EcosystemNPM, nil, []meta.Range{rng(RangeEcosystem, ev("i", "1.9.0"), ev("f", "1.10.0"))}, "1.9.5", true, false},
		{"pypi pep440 order", EcosystemPyPI, nil, []meta.Range{rng(RangeEcosystem, ev("i", "1.0rc1"), ev("f", "1.0"))}, "1.0rc2", true, false},
		{"pypi final is fixed", EcosystemPyPI, nil, []meta.Range{rng(RangeEcosystem, ev("i", "1.0rc1"), ev("f", "1.0"))}, "1.0.0", false, false},
		{"pypi post release above fixed", EcosystemPyPI, nil, []meta.Range{rng(RangeEcosystem, ev("i", "0"), ev("f", "0.9.6"))}, "0.9.5.post1", true, false},
		{"pypi listed equal under pep440", EcosystemPyPI, []string{"1.0"}, nil, "1.0.0", true, false},
		{"pypi dev release below fixed", EcosystemPyPI, nil, []meta.Range{rng(RangeEcosystem, ev("i", "0"), ev("f", "0.3.17"))}, "0.3.17.dev2", true, false},
		{"git range ignored", EcosystemNPM, nil, []meta.Range{rng(RangeGit, ev("i", "0"))}, "1.0.0", false, false},
		{"unparseable version bounded range", EcosystemNPM, nil, []meta.Range{rng(RangeSemVer, ev("i", "1.0.0"))}, "latest", false, true},
		{"unparseable event", EcosystemNPM, nil, []meta.Range{rng(RangeSemVer, ev("i", "garbage"))}, "1.0.0", false, true},
		{"unknown range type", EcosystemNPM, nil, []meta.Range{rng("WEIRD", ev("i", "0"))}, "1.0.0", false, true},
		{"match wins over error", EcosystemNPM, nil, []meta.Range{rng("WEIRD", ev("i", "0")), all}, "1.0.0", true, false},
		// Hex: Semantic Versioning under either range type.
		{"hex below fixed", EcosystemHex, nil, []meta.Range{rng(RangeEcosystem, ev("i", "0"), ev("f", "1.10.0"))}, "1.9.5", true, false},
		{"hex at fixed", EcosystemHex, nil, []meta.Range{rng(RangeSemVer, ev("i", "0"), ev("f", "1.10.0"))}, "1.10.0", false, false},
		{"hex prerelease below fixed", EcosystemHex, nil, []meta.Range{rng(RangeEcosystem, ev("i", "0"), ev("f", "2.0.0"))}, "2.0.0-rc.1", true, false},
		{"ecosystem range unsupported eco", "Hackage", nil, []meta.Range{rng(RangeEcosystem, ev("i", "1.0.0"))}, "1.0.0", false, true},
		{"nuget semver range over four parts", EcosystemNuGet, nil, []meta.Range{rng(RangeSemVer, ev("i", "0"), ev("f", "1.0.1"))}, "1.0.0.7", true, false},
		{"nuget at fixed, spelled short", EcosystemNuGet, nil, []meta.Range{rng(RangeEcosystem, ev("i", "0"), ev("f", "2.0"))}, "2.0.0", false, false},
		{"nuget prerelease case", EcosystemNuGet, nil, []meta.Range{rng(RangeEcosystem, ev("i", "2.0.0-RC.1"))}, "2.0.0-rc.1", true, false},
		// Go: module versions have a "v" prefix, OSV's Go versions do not
		// (see testdata/recorded/Go).
		{"go below fixed pseudo-version", EcosystemGo, nil, []meta.Range{rng(RangeSemVer, ev("i", "0"), ev("f", "3.0.0-20220521103104-8f96da9f5d5e"))}, "v3.0.0-20220512140231-539c8e751b99", true, false},
		{"go at fixed pseudo-version", EcosystemGo, nil, []meta.Range{rng(RangeSemVer, ev("i", "0"), ev("f", "3.0.0-20220521103104-8f96da9f5d5e"))}, "v3.0.0-20220521103104-8f96da9f5d5e", false, false},
		{"go release above fixed", EcosystemGo, nil, []meta.Range{rng(RangeSemVer, ev("i", "0"), ev("f", "3.0.0-20220521103104-8f96da9f5d5e"))}, "v3.0.1", false, false},
		{"go v prefix in range", EcosystemGo, nil, []meta.Range{rng(RangeSemVer, ev("i", "1.2.0"), ev("f", "1.4.1"))}, "v1.3.0", true, false},
		{"go incompatible", EcosystemGo, nil, []meta.Range{rng(RangeSemVer, ev("i", "2.0.0"), ev("f", "2.1.0"))}, "v2.0.5+incompatible", true, false},
		{"go listed without v", EcosystemGo, []string{"1.0.0"}, nil, "v1.0.0", true, false},
		{"go ecosystem range", EcosystemGo, nil, []meta.Range{rng(RangeEcosystem, ev("i", "1.9.0"), ev("f", "1.10.0"))}, "v1.9.5", true, false},
		{"go malicious all versions", EcosystemGo, nil, []meta.Range{all}, "v0.0.0-20250101000000-abcdefabcdef", true, false},
		// crates.io: SemVer, versions as published.
		{"crates.io listed", EcosystemCratesIO, []string{"0.3.1"}, nil, "0.3.1", true, false},
		{"crates.io not listed", EcosystemCratesIO, []string{"0.3.1"}, nil, "0.3.2", false, false},
		{"crates.io below fixed", EcosystemCratesIO, nil, []meta.Range{rng(RangeSemVer, ev("i", "0.0.0-0"), ev("f", "0.9.0"))}, "0.8.30", true, false},
		{"crates.io at fixed", EcosystemCratesIO, nil, []meta.Range{rng(RangeSemVer, ev("i", "0.0.0-0"), ev("f", "0.9.0"))}, "0.9.0", false, false},
		{"crates.io ecosystem range", EcosystemCratesIO, nil, []meta.Range{rng(RangeEcosystem, ev("i", "1.0.0"), ev("f", "1.2.0"))}, "1.1.0-alpha.1", true, false},
		// RubyGems: Gem::Version's order. A gem built for a platform is the
		// version without it; an advisory may write its versions as SemVer.
		{"gem listed", EcosystemRubyGems, []string{"1.0"}, nil, "1.0.0-java", true, false},
		{"gem at fixed", EcosystemRubyGems, nil, []meta.Range{rng(RangeEcosystem, ev("i", "0"), ev("f", "1.16.2"))}, "1.16.2-x86_64-linux", false, false},
		{"gem below fixed", EcosystemRubyGems, nil, []meta.Range{rng(RangeEcosystem, ev("i", "0"), ev("f", "1.16.2"))}, "1.16.2.rc1-x86_64-linux", true, false},
		{"gem pre-release at introduced", EcosystemRubyGems, nil, []meta.Range{rng(RangeEcosystem, ev("i", "1.4.0-beta.1"), ev("f", "1.4.0-beta.2"))}, "1.4.0.beta.1", true, false},
		{"gem pre-release at fixed", EcosystemRubyGems, nil, []meta.Range{rng(RangeEcosystem, ev("i", "1.4.0-beta.1"), ev("f", "1.4.0-beta.2"))}, "1.4.0.beta.2", false, false},
		{"gem without a version", EcosystemRubyGems, nil, []meta.Range{rng(RangeEcosystem, ev("i", "1.0"))}, "x", false, true},
		// Maven: the POM reference's version order.
		{"maven listed", EcosystemMaven, []string{"1.0"}, nil, "1.0.0", true, false},
		{"maven ecosystem range", EcosystemMaven, nil, []meta.Range{rng(RangeEcosystem, ev("i", "2.0.0-M1"), ev("f", "2.10"))}, "2.9.RELEASE", true, false},
		{"maven at fixed", EcosystemMaven, nil, []meta.Range{rng(RangeEcosystem, ev("i", "0"), ev("f", "2.10"))}, "2.10.0", false, false},
		{"maven below introduced", EcosystemMaven, nil, []meta.Range{rng(RangeEcosystem, ev("i", "2.0.0-M1"), ev("f", "2.10"))}, "2.0.0-alpha1", false, false},
		// Packagist: Composer's order; a branch without a number is in no range.
		{"packagist below fixed", EcosystemPackagist, nil, []meta.Range{rng(RangeEcosystem, ev("i", "2.0.0"), ev("f", "2.10.0"))}, "v2.9.1", true, false},
		{"packagist at fixed", EcosystemPackagist, nil, []meta.Range{rng(RangeEcosystem, ev("i", "0"), ev("f", "2.10"))}, "v2.10.0", false, false},
		{"packagist beta of fixed", EcosystemPackagist, nil, []meta.Range{rng(RangeEcosystem, ev("i", "2.0.0"), ev("f", "2.10.0"))}, "2.10.0-beta2", true, false},
		{"packagist patch above fixed", EcosystemPackagist, nil, []meta.Range{rng(RangeEcosystem, ev("i", "2.0.0"), ev("f", "2.10.0"))}, "2.10.0-p1", false, false},
		{"packagist listed", EcosystemPackagist, []string{"v1.0"}, nil, "1.0.0", true, false},
		{"packagist branch", EcosystemPackagist, nil, []meta.Range{rng(RangeEcosystem, ev("i", "2.0.0"), ev("f", "2.10.0"))}, "dev-main#abc", false, true},
		// CRAN: R's order, where '-' separates as '.' does, under either range type.
		{"cran below fixed", EcosystemCRAN, nil, []meta.Range{rng(RangeEcosystem, ev("i", "0"), ev("f", "0.9-12"))}, "0.9.11", true, false},
		{"cran at fixed", EcosystemCRAN, nil, []meta.Range{rng(RangeEcosystem, ev("i", "0"), ev("f", "0.9-12"))}, "0.9.12", false, false},
		{"cran ten after nine", EcosystemCRAN, nil, []meta.Range{rng(RangeSemVer, ev("i", "1.9"), ev("f", "1.10"))}, "1.9.5", true, false},
		{"cran listed", EcosystemCRAN, []string{"1.0-1"}, nil, "1.0.1", true, false},
		{"cran not a version", EcosystemCRAN, nil, []meta.Range{rng(RangeEcosystem, ev("i", "0"), ev("f", "2.0"))}, "1.0_windows-4.4", false, true},
		{"empty", EcosystemNPM, nil, nil, "1.0.0", false, false},
		{"range without events", EcosystemNPM, nil, []meta.Range{rng(RangeSemVer)}, "1.0.0", false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Affected(tt.eco, tt.versions, tt.ranges, tt.v)
			if (err != nil) != tt.wantErr {
				t.Fatalf("error = %v, wantErr %v", err, tt.wantErr)
			}
			if got != tt.want {
				t.Fatalf("Affected = %v, want %v", got, tt.want)
			}
		})
	}
	if _, err := Affected("Hackage", nil, []meta.Range{rng(RangeEcosystem, ev("i", "1.0.0"))}, "1.0.0"); !errors.Is(err, ErrUnsupported) {
		t.Errorf("unsupported ecosystem error %v does not wrap ErrUnsupported", err)
	}
}
