package vex

import (
	"net/url"
	"strings"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/osv"
)

// escape percent-encodes s as the package URL specification does: everything
// but unreserved characters and ":".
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

// PURL returns the package URL of the version c, in the canonical form of its
// type. image is where clients pull c from when it is an OCI image, without
// its digest ("stow.example.com/images/app"), which the type wants beside the
// image's bare name; it may be "".
//
// Coordinates do not name the distribution a deb or an rpm is for, so neither
// does its URL. An apk's says Alpine, the only one its type is in use for. A format without a type of its own, terraform among them,
// gets a generic one.
func PURL(c coord.Coordinates, image string) string {
	typ, name, version := c.Ecosystem, c.Name, c.Version
	var qualifiers [][2]string // In the order of their keys.
	switch c.Ecosystem {
	case config.FormatPyPI:
		name = osv.NormalizeName(config.OSVEcosystem(config.FormatPyPI), name)
	case config.FormatGo:
		typ, name = "golang", strings.ToLower(name)
	case config.FormatMaven:
		name = strings.Replace(name, ":", "/", 1)
	case config.FormatApt:
		typ, name = "deb", strings.ToLower(name)
	case config.FormatRPM:
		if epoch, rest, ok := strings.Cut(version, ":"); ok {
			version, qualifiers = rest, [][2]string{{"epoch", epoch}}
		}
	case config.FormatNPM, config.FormatCargo, config.FormatHelm, config.FormatNuGet, config.FormatComposer, config.FormatPub, config.FormatCRAN, config.FormatHex:
	case config.FormatSwift:
		// The scope stands where the type wants the host and owner of a
		// source repository, which a registry's identifier does not name.
		name = strings.Replace(name, ".", "/", 1)
	case config.FormatConan:
		// The user and the channel are qualifiers: the namespace is for a
		// vendor.
		user, channel := "_", "_"
		if seg := strings.Split(name, "/"); len(seg) == 3 {
			user, channel, name = seg[0], seg[1], seg[2]
		}
		if channel != "_" {
			qualifiers = append(qualifiers, [2]string{"channel", channel})
		}
		v, rrev, _ := strings.Cut(version, "#")
		if version = v; rrev != "" {
			qualifiers = append(qualifiers, [2]string{"rrev", rrev})
		}
		if user != "_" {
			qualifiers = append(qualifiers, [2]string{"user", user})
		}
	case config.FormatAPK:
		// "<version>.<arch>".
		name = "alpine/" + strings.ToLower(name)
		if i := strings.LastIndexByte(version, '.'); i > 0 {
			version, qualifiers = version[:i], [][2]string{{"arch", version[i+1:]}}
		}
	case config.FormatRubyGems:
		typ = "gem"
		// "<version>-<platform>", no version having a "-" in it.
		if v, platform, ok := strings.Cut(version, "-"); ok {
			version, qualifiers = v, [][2]string{{"platform", platform}}
		}
	case config.FormatConda:
		// "<version>-<build>.<subdir>".
		if i := strings.LastIndexByte(version, '.'); i > 0 {
			if j := strings.LastIndexByte(version[:i], '-'); j > 0 {
				qualifiers = [][2]string{{"build", version[j+1 : i]}, {"subdir", version[i+1:]}}
				version = version[:j]
			}
		}
	case config.FormatOCI:
		if image != "" {
			qualifiers = [][2]string{{"repository_url", strings.ToLower(image)}}
		}
		name = strings.ToLower(name[strings.LastIndexByte(name, '/')+1:])
	case config.FormatHuggingFace:
		// The type is for models, at a commit; a dataset has none.
		if strings.HasPrefix(name, "datasets/") {
			typ = "generic"
		}
	default:
		typ = "generic"
	}
	parts := strings.Split(name, "/")
	for i, p := range parts {
		parts[i] = escape(p)
	}
	out := "pkg:" + typ + "/" + strings.Join(parts, "/")
	if version != "" {
		out += "@" + escape(version)
	}
	for i, q := range qualifiers {
		sep := "&"
		if i == 0 {
			sep = "?"
		}
		out += sep + q[0] + "=" + escape(q[1])
	}
	return out
}

// ComponentPURL returns the package URL of a component that has none, by its
// name and version alone.
func ComponentPURL(name, version string) string {
	return PURL(coord.Coordinates{Ecosystem: config.FormatGeneric, Name: name, Version: version}, "")
}

// splitPURL returns the parts of a package URL a component shows. One it
// cannot read is all name.
func splitPURL(purl string) (typ, group, name, version string) {
	rest, ok := strings.CutPrefix(purl, "pkg:")
	if !ok {
		return "", "", purl, ""
	}
	rest, _, _ = strings.Cut(rest, "#")
	rest, _, _ = strings.Cut(rest, "?")
	typ, rest, _ = strings.Cut(rest, "/")
	if i := strings.LastIndexByte(rest, '@'); i > 0 && rest[i-1] != '/' {
		rest, version = rest[:i], rest[i+1:]
	}
	if i := strings.LastIndexByte(rest, '/'); i >= 0 {
		group, rest = rest[:i], rest[i+1:]
	}
	un := func(s string) string {
		if u, err := url.PathUnescape(s); err == nil {
			return u
		}
		return s
	}
	if rest == "" {
		return typ, un(group), purl, un(version)
	}
	return typ, un(group), un(rest), un(version)
}
