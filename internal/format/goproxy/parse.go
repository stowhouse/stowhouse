package goproxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// errMalformed is wrapped by errors for an upstream document that is not
// what the GOPROXY protocol says it is.
var errMalformed = errors.New("goproxy: malformed upstream document")

// Size limits on upstream documents and artifacts. A module zip and a
// go.mod file have the limits the go command enforces (modzip.MaxZipFile,
// modzip.MaxGoMod); the documents have generous bounds far above anything
// a real proxy sends, so a hostile upstream cannot make stowhouse hold an
// unbounded document in memory.
const (
	maxZipBytes  = 500 << 20
	maxModBytes  = 16 << 20
	maxInfoBytes = 64 << 10
	maxListBytes = 16 << 20
	// maxListVersions bounds the versions a list may name. The largest
	// real modules have a few thousand.
	maxListVersions = 100_000
)

// info is the JSON document the GOPROXY protocol serves for a version
// (.info) and for @latest. Fields other than Version and Time (Origin)
// are not passed on: stowhouse writes its own document.
type info struct {
	Version string    `json:"Version"`
	Time    time.Time `json:"Time"`
}

// parseInfo decodes an .info or @latest document. Version is required
// and must be valid UTF-8 without whitespace; Time may be absent (zero),
// which the min-age rule turns into its on_error outcome. Unknown fields
// are ignored, as the go command ignores them.
func parseInfo(b []byte) (info, error) {
	var raw struct {
		Version *string    `json:"Version"`
		Time    *time.Time `json:"Time"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return info{}, fmt.Errorf("%w: info: %w", errMalformed, err)
	}
	if raw.Version == nil || *raw.Version == "" {
		return info{}, fmt.Errorf("%w: info has no Version", errMalformed)
	}
	v := *raw.Version
	if !utf8.ValidString(v) || strings.ContainsFunc(v, isSpaceOrControl) {
		return info{}, fmt.Errorf("%w: info Version %q", errMalformed, v)
	}
	out := info{Version: v}
	if raw.Time != nil {
		out.Time = raw.Time.UTC()
	}
	return out, nil
}

// marshalInfo writes the .info document stowhouse serves for i.
func marshalInfo(i info) []byte {
	b, _ := json.Marshal(info{Version: i.Version, Time: i.Time.UTC()})
	return append(b, '\n')
}

// parseList splits an @v/list document into its versions, in document
// order: one per line, surrounding whitespace ignored, blank lines
// skipped, duplicates dropped. Versions that are not canonical for mod
// (see canonicalFor) are left out and counted in skipped; the go command
// would ignore them too. More than maxListVersions lines is an error.
func parseList(b []byte, mod string) (versions []string, skipped int, err error) {
	if !utf8.Valid(b) {
		return nil, 0, fmt.Errorf("%w: list is not UTF-8", errMalformed)
	}
	seen := map[string]bool{}
	lines := 0
	for line := range bytes.SplitSeq(b, []byte("\n")) {
		v := string(bytes.TrimSpace(line))
		if v == "" {
			continue
		}
		if lines++; lines > maxListVersions {
			return nil, 0, fmt.Errorf("%w: list names more than %d versions", errMalformed, maxListVersions)
		}
		switch {
		case seen[v]:
		case !canonicalFor(mod, v):
			skipped++
		default:
			seen[v] = true
			versions = append(versions, v)
		}
	}
	return versions, skipped, nil
}

// isSpaceOrControl reports whitespace and control characters, which no
// version contains.
func isSpaceOrControl(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }
