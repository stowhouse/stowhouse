package config

import (
	"fmt"
	pathpkg "path"
)

// OCIPrefix is the path under which oci repositories are served (ADR
// 0021): the distribution spec fixes "/v2/" at the root of the registry's
// host, so it is reserved like /repository/, and no other route (the
// metrics path) may take it.
const OCIPrefix = "/v2/"

// oci validates the format-specific constraints of r, an oci repository
// at path.
//
// Hosted, proxy and group oci repositories are served (a group's members
// are checked by group). The repository name is the first path component
// of every image name clients use ("host/<repo>/library/nginx"), so it
// must be a valid distribution-spec path component as well as a
// repository name: docker, crane and oras refuse references that are not.
func (v *validator) oci(path string, r *Repository) {
	if checkName(r.Name) == "" && !ValidOCIComponent(r.Name) {
		v.add(path+".name", "%q is not a valid OCI name component (lowercase letters and digits, separated by '.', '_', '__' or runs of '-'): clients address the repository as <host>/%s/<image>", r.Name, r.Name)
	}
	if r.OCI == nil {
		return
	}
	if len(r.OCI.ImmutableTags) > 0 && r.Type != TypeHosted {
		v.add(path+".oci.immutable_tags", "set only when type is %s", TypeHosted)
	}
	if r.OCI.IndexUpstreamSBOMs && r.Type != TypeProxy {
		v.add(path+".oci.index_upstream_sboms", "set only when type is %s: SBOMs pushed to a hosted repository are always indexed", TypeProxy)
	}
	for i, p := range r.OCI.ImmutableTags {
		if _, err := pathpkg.Match(p, ""); err != nil || p == "" {
			v.add(fmt.Sprintf("%s.oci.immutable_tags[%d]", path, i), "%q is not a tag pattern (path.Match syntax, \"*\" for every tag)", p)
		}
	}
}

// ValidOCIComponent reports whether s is one path component of an image
// name as the distribution spec defines it:
// [a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*.
func ValidOCIComponent(s string) bool {
	alnum := func(c byte) bool { return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' }
	i := 0
	for {
		// One run of letters and digits.
		start := i
		for i < len(s) && alnum(s[i]) {
			i++
		}
		if i == start {
			return false
		}
		if i == len(s) {
			return true
		}
		// One separator: ".", "_", "__" or a run of "-".
		switch s[i] {
		case '.':
			i++
		case '_':
			i++
			if i < len(s) && s[i] == '_' {
				i++
			}
		case '-':
			for i < len(s) && s[i] == '-' {
				i++
			}
		default:
			return false
		}
	}
}
