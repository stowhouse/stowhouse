package inspect

import (
	"strings"
)

// Package URL types of the components found.
const (
	typeDeb      = "deb"
	typeAPK      = "apk"
	typePyPI     = "pypi"
	typeNPM      = "npm"
	typeMaven    = "maven"
	typeGo       = "golang"
	typeGem      = "gem"
	typeNuGet    = "nuget"
	typeComposer = "composer"
)

// escape percent-encodes s as the package URL specification does:
// everything but unreserved characters and ":".
func escape(s string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := range len(s) {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("-._~:", c) >= 0 {
			b.WriteByte(c)
			continue
		}
		b.Write([]byte{'%', hex[c>>4], hex[c&15]})
	}
	return b.String()
}

// purl builds a package URL of typ for name (whose "/" separate the
// namespace from the name) at version, with qualifiers as key and value
// pairs in the order of their keys; a pair with an empty value is left out.
func purl(typ, name, version string, qualifiers ...string) string {
	parts := strings.Split(name, "/")
	for i, p := range parts {
		parts[i] = escape(p)
	}
	out := "pkg:" + typ + "/" + strings.Join(parts, "/") + "@" + escape(version)
	sep := "?"
	for i := 0; i+1 < len(qualifiers); i += 2 {
		if qualifiers[i+1] == "" {
			continue
		}
		out += sep + qualifiers[i] + "=" + escape(qualifiers[i+1])
		sep = "&"
	}
	return out
}

// distroPURL is the package URL of the dpkg or apk package c of an image
// whose distribution is o: pkg:deb/<id>/<name>@<version> with the
// architecture, the release ("debian-12") and, when the package is built
// from a source package of another name or version, that as upstream
// ("openssl", "glibc@2.36-9"). The vulnerability records of the
// distributions are about source packages of one release, so both are
// needed to match them. Without os-release the vendor is the type's own
// and no release is named.
func distroPURL(c Component, o *OS) string {
	vendor, distro := "debian", ""
	if c.Type == typeAPK {
		vendor = "alpine"
	}
	if o != nil && o.ID != "" {
		vendor = strings.ToLower(o.ID)
		if o.VersionID != "" {
			distro = vendor + "-" + o.VersionID
		}
	}
	upstream := ""
	switch {
	case c.source != "" && c.sourceVersion != "" && c.sourceVersion != c.Version:
		upstream = c.source + "@" + c.sourceVersion
	case c.source != "" && c.source != c.Name:
		upstream = c.source
	}
	return purl(c.Type, vendor+"/"+strings.ToLower(c.Name), c.Version, "arch", c.arch, "distro", distro, "upstream", upstream)
}

// pep503 normalizes a Python project name: lower case, runs of "-", "_" and
// "." as one "-".
func pep503(name string) string {
	var b strings.Builder
	sep := false
	for i := range len(name) {
		c := name[i]
		switch {
		case c == '-' || c == '_' || c == '.':
			sep = true
			continue
		case c >= 'A' && c <= 'Z':
			c += 'a' - 'A'
		}
		if sep && b.Len() > 0 {
			b.WriteByte('-')
		}
		sep = false
		b.WriteByte(c)
	}
	return b.String()
}
