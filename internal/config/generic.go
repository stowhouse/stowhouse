package config

import (
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// DefaultGenericMaxArtifactBytes is the max_artifact_bytes a generic proxy
// gets when it sets none (or 0): 5 GiB. A raw upstream promises nothing
// about its files, so the largest one a request can make stowhouse store
// is bounded; an operator who proxies larger files raises it.
const DefaultGenericMaxArtifactBytes = 5 << 30

// maxGenericPathLen bounds a path of GenericSettings.Checksums: the
// longest path a generic repository serves (generic.MaxPathLen).
const maxGenericPathLen = 1024

// GenericSettings configures a generic proxy repository (ADR 0066). A
// path is a file's path below upstream.url, decoded, without a leading
// '/': the name that token paths and upstream.include match.
type GenericSettings struct {
	// Immutable are patterns (MatchPathPattern syntax) of paths whose
	// content never changes once published, such as release archives: a
	// cached copy is served for good, without asking upstream again and
	// however long upstream is down. Any other file is revalidated after
	// upstream.metadata_ttl.
	Immutable []string `yaml:"immutable,omitempty"`
	// Checksums pins files: the SHA-256 (64 lowercase hex digits) by path.
	// Content that does not match is neither cached nor served. A pinned
	// file is immutable.
	Checksums map[string]string `yaml:"checksums,omitempty"`
}

func (g *GenericSettings) clone() *GenericSettings {
	if g == nil {
		return nil
	}
	return &GenericSettings{Immutable: slices.Clone(g.Immutable), Checksums: maps.Clone(g.Checksums)}
}

// genericProxyPolicyMsg refuses policy rules on a generic proxy: accepted,
// they would look as if they protected something (ADR 0066).
const genericProxyPolicyMsg = "a generic proxy cannot have policy rules: its files have no version, which every rule judges, " +
	"so no rule would be applied; limit what it serves with upstream.include and upstream.exclude, and pin files with generic.checksums"

// genericSettings validates the generic block of r at path.
func (v *validator) genericSettings(path string, r *Repository) {
	g := r.Generic
	if g == nil {
		return
	}
	path += ".generic"
	switch {
	case r.Format != FormatGeneric:
		v.add(path, "set only when format is %s", FormatGeneric)
		return
	case r.Type != TypeProxy:
		v.add(path, "set only when type is %s", TypeProxy)
		return
	}
	for i, pat := range g.Immutable {
		p := fmt.Sprintf("%s.immutable[%d]", path, i)
		if msg := checkPathPattern(pat); msg != "" {
			v.add(p, "%s", msg)
		} else if slices.Index(g.Immutable, pat) < i {
			v.add(p, "%q is listed twice", pat)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(g.Checksums)) {
		if msg := checkGenericPath(name); msg != "" {
			v.add(path+".checksums", "%s", msg)
		}
		sum := g.Checksums[name]
		if b, err := hex.DecodeString(sum); err != nil || len(b) != 32 || strings.ToLower(sum) != sum {
			v.add(path+".checksums", "%q: %q is not a SHA-256 of 64 lowercase hex digits, as sha256sum prints it", name, sum)
		}
	}
}

// checkGenericPath returns "" if p is the path of a file a generic
// repository can serve, in the one form requests are compared in, and a
// message saying what is wrong otherwise: a pin on any other path would
// never apply.
func checkGenericPath(p string) string {
	switch {
	case len(p) > maxGenericPathLen:
		return fmt.Sprintf("path %.40q... is longer than %d bytes", p, maxGenericPathLen)
	case !isToken(p) || strings.Contains(p, `\`) || strings.Contains(p[1:], "@"):
		return fmt.Sprintf("path %q must be non-empty with no whitespace, control characters, '\\' or '@' after its first character", p)
	}
	for seg := range strings.SplitSeq(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Sprintf("path %q must be a file's path below upstream.url: no leading, trailing or doubled '/', and no \".\" or \"..\" segment", p)
		}
	}
	return ""
}
