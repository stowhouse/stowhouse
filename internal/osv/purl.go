package osv

import (
	"net/url"
	"slices"
	"strings"
)

// Package is a package version as OSV names it: what a component's package
// URL stands for in the records (ADR 0140).
type Package struct {
	// Ecosystem is the OSV ecosystem, with its release for a distribution
	// ("Debian:12").
	Ecosystem string
	// Name is the name the records use, not yet normalized (NormalizeName):
	// for a distribution's package the source package's.
	Name    string
	Version string
}

// purlEcosystems maps a package URL type to the OSV ecosystem of the
// language registries.
var purlEcosystems = map[string]string{
	"npm":      EcosystemNPM,
	"pypi":     EcosystemPyPI,
	"golang":   EcosystemGo,
	"cargo":    EcosystemCratesIO,
	"maven":    EcosystemMaven,
	"gem":      EcosystemRubyGems,
	"composer": EcosystemPackagist,
	"nuget":    EcosystemNuGet,
	"pub":      EcosystemPub,
	"cran":     EcosystemCRAN,
	"hex":      EcosystemHex,
}

// FromPURL returns the package the package URL purl names, as the records of
// one of ecosystems (the OSV ecosystems that are synced) would name it. ok is
// false for a URL that does not parse, has no version, is of a type OSV has
// no ecosystem for, or names a distribution release none of ecosystems is.
//
// A deb or apk URL names its distribution release in the distro qualifier
// ("debian-12", "ubuntu-22.04", "alpine-3.19.1"), and the source package,
// which is what the distributions' records are about, in upstream
// ("openssl", or "openssl@3.0.11-1" when its version differs from the
// binary package's). Without a distro qualifier nothing says which records
// apply, and the URL names no package.
func FromPURL(purl string, ecosystems []string) (p Package, ok bool) {
	rest, found := strings.CutPrefix(purl, "pkg:")
	if !found {
		return Package{}, false
	}
	rest, _, _ = strings.Cut(rest, "#")
	rest, query, _ := strings.Cut(rest, "?")
	rest = strings.TrimLeft(rest, "/")
	path, version, found := cutLast(rest, "@")
	if !found || version == "" {
		return Package{}, false
	}
	version, err := url.PathUnescape(version)
	if err != nil {
		return Package{}, false
	}
	segs := strings.Split(strings.Trim(path, "/"), "/")
	for i, s := range segs {
		if segs[i], err = url.PathUnescape(s); err != nil || segs[i] == "" {
			return Package{}, false
		}
	}
	if len(segs) < 2 {
		return Package{}, false
	}
	typ, segs := strings.ToLower(segs[0]), segs[1:]
	p.Version = version
	switch typ {
	case "deb", "apk":
		return distroPackage(typ, segs, version, query, ecosystems)
	case "maven":
		if len(segs) != 2 {
			return Package{}, false
		}
		p.Name = segs[0] + ":" + segs[1]
	case "golang":
		p.Name = strings.Join(segs, "/")
		// OSV writes Go versions without the "v" and names the standard
		// library "stdlib".
	default:
		p.Name = strings.Join(segs, "/")
	}
	p.Ecosystem = purlEcosystems[typ]
	if p.Ecosystem == "" || !slices.Contains(ecosystems, p.Ecosystem) {
		return Package{}, false
	}
	return p, true
}

// cutLast cuts s around the last sep.
func cutLast(s, sep string) (before, after string, found bool) {
	i := strings.LastIndex(s, sep)
	if i < 0 {
		return s, "", false
	}
	return s[:i], s[i+len(sep):], true
}

// distroPackage is FromPURL for a deb or apk URL, whose path after the type
// is segs.
func distroPackage(typ string, segs []string, version, query string, ecosystems []string) (Package, bool) {
	q, err := url.ParseQuery(query)
	if err != nil || len(segs) != 2 {
		return Package{}, false
	}
	p := Package{Name: segs[1], Version: version}
	if up := q.Get("upstream"); up != "" {
		name, v, _ := strings.Cut(up, "@")
		if p.Name = name; v != "" {
			p.Version = v
		}
	}
	if epoch := q.Get("epoch"); epoch != "" && !strings.Contains(p.Version, ":") {
		p.Version = epoch + ":" + p.Version
	}
	p.Ecosystem = distroEcosystem(typ, strings.ToLower(segs[0]), strings.ToLower(q.Get("distro")), ecosystems)
	return p, p.Ecosystem != "" && p.Name != ""
}

// distroEcosystem returns the one of ecosystems that is the release distro
// (a distro qualifier: "<id>-<version>", or the version alone) of the
// distribution vendor names, or "".
func distroEcosystem(typ, vendor, distro string, ecosystems []string) string {
	release := strings.TrimPrefix(distro, vendor+"-")
	if release == "" || strings.ContainsAny(release, ": ") {
		return ""
	}
	parts := strings.Split(release, ".")
	var want []string
	switch {
	case typ == "deb" && vendor == "debian":
		// "12", of "12" or "12.5".
		want = []string{PrefixDebian + ":" + parts[0]}
	case typ == "deb" && vendor == "ubuntu" && len(parts) >= 2:
		// "22.04", of "22.04" or "22.04.3". OSV says which are LTS.
		r := PrefixUbuntu + ":" + parts[0] + "." + parts[1]
		want = []string{r + ":LTS", r}
	case typ == "apk" && vendor == "alpine" && len(parts) >= 2:
		// "v3.19", of "3.19.1".
		want = []string{PrefixAlpine + ":v" + strings.TrimPrefix(parts[0], "v") + "." + parts[1]}
	}
	for _, w := range want {
		if slices.Contains(ecosystems, w) {
			return w
		}
	}
	return ""
}
