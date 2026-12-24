package generic

import (
	"fmt"
	"net/url"
	"strings"
)

// ReplayPath checks that name, the unescaped path of a file another server
// stores, is one a hosted repository takes, and returns the Content-Type it
// is stored with: contentTyp when that is a media type, else
// DefaultContentType (ADR 0074).
func ReplayPath(name, contentTyp string) (string, error) {
	segs := strings.Split(name, "/")
	for i := range segs {
		segs[i] = url.PathEscape(segs[i])
	}
	p, err := ParsePath(strings.Join(segs, "/"))
	switch {
	case err != nil:
		return "", err
	case p.Dir || p.Name != name:
		return "", fmt.Errorf("%w: %q names a directory", ErrInvalidPath, name)
	}
	ct, err := contentType(contentTyp)
	if err != nil {
		ct = DefaultContentType
	}
	return ct, nil
}
