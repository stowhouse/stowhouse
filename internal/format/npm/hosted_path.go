package npm

import (
	"net/url"
	"strings"
)

// Routes only a hosted repository serves.
const (
	routeWhoami routeKind = iota + routeKeys + 1
	routeDistTags
	routeDistTag
	routeSearch
)

// Paths every kind of repository answers.
const (
	whoamiPath = "/-/whoami"
	searchPath = "/-/v1/search"
)

// hostedRoute is a parsed hosted request path.
type hostedRoute struct {
	route
	// rev is the revision of a "/-rev/<rev>" suffix (npm's unpublish
	// requests), or "".
	rev string
	// tag is the dist-tag of routeDistTag.
	tag string
}

// parseHostedPath parses the escaped request path below a hosted
// repository's mount: every form parsePath accepts, plus
//
//	/<name>/-rev/<rev>                         packument (unpublish PUT, DELETE)
//	/<name>/-/<file>.tgz/-rev/<rev>            tarball (unpublish DELETE)
//	/-/whoami                                  the principal
//	/-/package/<name>/dist-tags                dist-tags
//	/-/package/<name>/dist-tags/<tag>          one dist-tag
//	/-/v1/search                               search (hosted and group)
//
// where <name> is "pkg", "@scope/pkg" or "@scope%2fpkg".
func parseHostedPath(escaped string) (hostedRoute, error) {
	var rt hostedRoute
	if base, rev, ok := strings.Cut(escaped, "/-rev/"); ok {
		r, err := url.PathUnescape(rev)
		if err != nil || r == "" || strings.ContainsAny(r, "/\\") {
			return rt, errBadPath
		}
		rt.rev, escaped = r, base
	}
	switch {
	case escaped == whoamiPath && rt.rev == "":
		rt.kind = routeWhoami
		return rt, nil
	case escaped == searchPath && rt.rev == "":
		rt.kind = routeSearch
		return rt, nil
	case strings.HasPrefix(escaped, "/-/package/") && rt.rev == "":
		return parseDistTagPath(strings.TrimPrefix(escaped, "/-/package/"))
	}
	base, err := parsePath(escaped)
	if err != nil || (base.kind == routePing && rt.rev != "") {
		return hostedRoute{}, errBadPath
	}
	rt.route = base
	return rt, nil
}

// parseDistTagPath parses "<name>/dist-tags[/<tag>]".
func parseDistTagPath(p string) (hostedRoute, error) {
	segs := strings.Split(p, "/")
	n := 1 // name segments: "pkg" or "@scope%2fpkg"
	if strings.HasPrefix(segs[0], "@") && !strings.Contains(strings.ToLower(segs[0]), "%2f") {
		n = 2 // "@scope/pkg"
	}
	if len(segs) <= n || len(segs) > n+2 || segs[n] != "dist-tags" {
		return hostedRoute{}, errBadPath
	}
	base, err := parsePath("/" + strings.Join(segs[:n], "/"))
	if err != nil || base.kind != routePackument {
		return hostedRoute{}, errBadPath
	}
	rt := hostedRoute{route: route{kind: routeDistTags, name: base.name}}
	if len(segs) == n+1 {
		return rt, nil
	}
	tag, err := url.PathUnescape(segs[n+1])
	if err != nil || !validTag(tag) {
		return hostedRoute{}, errBadPath
	}
	rt.kind, rt.tag = routeDistTag, tag
	return rt, nil
}

// maxTagLength bounds a dist-tag.
const maxTagLength = 128

// validTag reports whether tag is a usable dist-tag: 1 to maxTagLength
// bytes of printable ASCII other than "/", "\" and "%", so it is one URL
// path segment and a plain string everywhere it is shown. The npm registry
// also refuses tags that are versions; publish and the dist-tag API check
// that with isVersionTag.
func validTag(tag string) bool {
	if tag == "" || len(tag) > maxTagLength {
		return false
	}
	for i := 0; i < len(tag); i++ {
		if c := tag[i]; c <= ' ' || c >= 0x7f || c == '/' || c == '\\' || c == '%' {
			return false
		}
	}
	return true
}
