package generic

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
)

// MaxPathLen bounds a file path, in bytes once unescaped.
const MaxPathLen = 1024

// ErrInvalidPath is wrapped by every error from ParsePath.
var ErrInvalidPath = errors.New("invalid path")

// Path is a parsed request path below a repository's mount.
type Path struct {
	// Name is the file's (or directory's) repository-relative path,
	// unescaped, without a leading or trailing '/'; "" for the root
	// directory.
	Name string
	// Dir is set when the request names a directory (its path ends in
	// '/', or is empty): a listing.
	Dir bool
}

// ParsePath parses escaped, the escaped request path after the mount
// "/repository/<name>/". Segments are unescaped one at a time, so an
// encoded '/' ("%2F") cannot add a segment. A path is refused when it has
// an empty segment (a leading, trailing-doubled or doubled '/'), a "." or
// ".." segment (also when encoded), a '\', a segment that does not
// unescape, more than MaxPathLen bytes, or anything coord.Coordinates do
// not allow in a name (whitespace, control characters, invalid UTF-8, '@'
// after the first byte). The limits of coordinates apply because the path
// is the name its audit events carry.
func ParsePath(escaped string) (Path, error) {
	if escaped == "" {
		return Path{Dir: true}, nil
	}
	if len(escaped) > 3*MaxPathLen {
		// Longer than any escaping of an acceptable path.
		return Path{}, fmt.Errorf("%w: longer than %d bytes", ErrInvalidPath, MaxPathLen)
	}
	trimmed, dir := strings.CutSuffix(escaped, "/")
	segs := strings.Split(trimmed, "/")
	for i, seg := range segs {
		if seg == "" {
			return Path{}, fmt.Errorf("%w: empty segment (a leading or doubled '/')", ErrInvalidPath)
		}
		s, err := url.PathUnescape(seg)
		switch {
		case err != nil:
			return Path{}, fmt.Errorf("%w: segment %q does not unescape", ErrInvalidPath, seg)
		case s == "." || s == "..":
			return Path{}, fmt.Errorf("%w: %q segment", ErrInvalidPath, s)
		case strings.ContainsAny(s, `/\`):
			return Path{}, fmt.Errorf("%w: segment %q contains an encoded '/' or a '\\'", ErrInvalidPath, seg)
		}
		segs[i] = s
	}
	name := strings.Join(segs, "/")
	if len(name) > MaxPathLen {
		return Path{}, fmt.Errorf("%w: longer than %d bytes", ErrInvalidPath, MaxPathLen)
	}
	if err := (coord.Coordinates{Ecosystem: config.FormatGeneric, Name: name}).Validate(); err != nil {
		return Path{}, fmt.Errorf("%w: %q has whitespace, control characters, invalid UTF-8 or an '@' after its first byte", ErrInvalidPath, name)
	}
	return Path{Name: name, Dir: dir}, nil
}

// String returns the path as a request names it: Name, with a trailing
// '/' for a directory other than the root.
func (p Path) String() string {
	if p.Dir && p.Name != "" {
		return p.Name + "/"
	}
	return p.Name
}
