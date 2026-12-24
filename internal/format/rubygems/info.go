package rubygems

import (
	"bufio"
	"bytes"
	"cmp"
	"crypto/md5" //nolint:gosec // The index states it.
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// An info file has a line for each version of a gem:
//
//	<version>[-<platform>] <gem>:<requirement>&<requirement>,...|checksum:<sha256>,ruby:<requirement>,created_at:<time>

// indexHead ends the head of every file of the compact index.
const indexHead = "---\n"

// maxLineBytes bounds a line of an index. The longest on rubygems.org has
// 350 KB: the versions of sorbet-static.
const maxLineBytes = 8 << 20

// eachLine calls fn with every line of r, an index file, after its head,
// and head with those of the head. A nil head takes a file that has none.
func eachLine(r io.Reader, head, fn func(line []byte) error) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 256<<10), maxLineBytes)
	in := fn
	if head != nil {
		in = head
	}
	for sc.Scan() {
		line := sc.Bytes()
		switch {
		case string(line) == "---":
			in, head = fn, nil
			continue
		case len(line) == 0:
			continue
		}
		if err := in(line); err != nil {
			return err
		}
	}
	if errors.Is(sc.Err(), bufio.ErrTooLong) {
		return fmt.Errorf("%w: a line is longer than %d bytes", errMalformed, maxLineBytes)
	}
	if sc.Err() == nil && head != nil {
		return fmt.Errorf("%w: it has no line \"---\"", errMalformed)
	}
	return sc.Err()
}

// infoLine is a version in an info file.
type infoLine struct {
	token, raw string
	checksum   blob.Digest
	created    time.Time // zero when the file does not say
}

func (l infoLine) versionInfo(name string) policy.VersionInfo {
	g := gemRef{name, l.token}
	return policy.VersionInfo{
		Coordinates: g.coordinates(), Published: l.created, CountFromFirstSeen: l.created.IsZero(),
		ArtifactDigest: l.checksum.String(), ArtifactName: g.full() + gemExt,
	}
}

// info is a parsed info file.
type info struct {
	md5   [md5.Size]byte
	body  []byte
	lines []infoLine
	// dropped are lines of no use: without a version or a checksum, or of
	// a version that has one already.
	dropped int
}

func parseInfo(b []byte) (*info, error) {
	x := &info{md5: md5.Sum(b), body: b} //nolint:gosec // As above.
	seen := map[string]bool{}
	err := eachLine(bytes.NewReader(b), nil, func(raw []byte) error {
		l, ok := parseInfoLine(string(raw))
		if !ok || seen[l.token] {
			x.dropped++
			return nil
		}
		seen[l.token] = true
		x.lines = append(x.lines, l)
		return nil
	})
	return x, err
}

func parseInfoLine(raw string) (infoLine, bool) {
	l := infoLine{raw: raw}
	var rest string
	l.token, rest, _ = strings.Cut(raw, " ")
	if !validToken(l.token) || strings.ContainsAny(raw, "\r\x00") {
		return l, false
	}
	_, facts, ok := strings.Cut(rest, "|")
	if !ok {
		return l, false
	}
	for f := range strings.SplitSeq(facts, ",") {
		k, v, _ := strings.Cut(f, ":")
		switch k {
		case "checksum":
			d, err := blob.ParseHex(v)
			if err != nil || !l.checksum.IsZero() {
				return l, false
			}
			l.checksum = d
		case "created_at":
			// One that is no time counts as missing: from first sight.
			if t, err := time.Parse(time.RFC3339, v); err == nil {
				l.created = t
			}
		}
	}
	return l, !l.checksum.IsZero()
}

func (x *info) find(token string) *infoLine {
	for i := range x.lines {
		if x.lines[i].token == token {
			return &x.lines[i]
		}
	}
	return nil
}

// render returns the info file of the lines keep accepts, the upstream's
// own when that is all of it.
func (x *info) render(keep func(l *infoLine) bool) []byte {
	out := []byte(indexHead)
	n := 0
	for i := range x.lines {
		if keep(&x.lines[i]) {
			n++
			out = append(append(out, x.lines[i].raw...), '\n')
		}
	}
	if n == len(x.lines) && x.dropped == 0 {
		return x.body
	}
	return out
}

// renderInfoLine writes the line of a stored gem.
func renderInfoLine(b []byte, g *gemspec, checksum blob.Digest, created time.Time) []byte {
	b = append(append(b, g.ref().token...), ' ')
	n := 0
	deps := slices.Clone(g.Dependencies)
	slices.SortStableFunc(deps, func(a, b dependency) int { return cmp.Compare(a.Name, b.Name) })
	for _, d := range deps {
		if d.Development {
			continue
		}
		if n++; n > 1 {
			b = append(b, ',')
		}
		b = append(append(append(b, d.Name...), ':'), joinRequirement(d.Requirement)...)
	}
	b = append(append(b, "|checksum:"...), checksum.Hex()...)
	for _, r := range []struct {
		key string
		req []constraint
	}{{"ruby", g.RequiredRuby}, {"rubygems", g.RequiredRubygems}} {
		if !anyVersion(r.req) {
			b = append(append(append(append(b, ','), r.key...), ':'), joinRequirement(r.req)...)
		}
	}
	return append(created.UTC().AppendFormat(append(b, ",created_at:"...), time.RFC3339), '\n')
}

func joinRequirement(r []constraint) string {
	out := make([]string, 0, len(r))
	for _, c := range r {
		out = append(out, c.String())
	}
	slices.Sort(out)
	return strings.Join(out, "&")
}

// ListedVersions returns the versions, "<version>[-<platform>]", that b, an
// info file a repository served, lists.
func ListedVersions(b []byte) ([]string, error) {
	x, err := parseInfo(b)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(x.lines))
	for i, l := range x.lines {
		out[i] = l.token
	}
	return out, nil
}
