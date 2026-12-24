package rubygems

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/md5" //nolint:gosec // The index is made of them.
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/klauspost/compress/gzip"

	"github.com/stowhouse/stowhouse/internal/live"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/version"
)

// The versions file has a head and then a line for each time a gem was
// published:
//
//	created_at: <time>
//	---
//	<gem> <version>[-<platform>],-<yanked version>,... <md5 of info/<gem>>
//
// It grows at its end: a gem's versions are those of all its lines, less
// the ones a later token takes back with a '-', and its last line has the
// MD5 that counts. Now and then the registry writes it anew.

const createdAt = "created_at: "

// maxRestricted is how many catalogs for readers who may not see all gems
// are kept.
const maxRestricted = 4

// versionsLine is a line of a versions file.
type versionsLine struct {
	name, tokens, md5 []byte
}

func parseVersionsLine(line []byte) (l versionsLine, ok bool) {
	l.name, line, ok = bytes.Cut(line, []byte{' '})
	if !ok {
		return l, false
	}
	l.tokens, l.md5, ok = bytes.Cut(line, []byte{' '})
	return l, ok && len(l.name) <= maxNameLen && validName(string(l.name)) && len(l.md5) == 2*md5.Size && all(string(l.md5), isAlnum)
}

// eachToken calls fn with every version of tokens, taken back or not.
func (l versionsLine) eachToken(fn func(token []byte, yanked bool)) {
	for t := range bytes.SplitSeq(l.tokens, []byte{','}) {
		t, yanked := bytes.CutPrefix(t, []byte{'-'})
		if len(t) <= maxTokenLen && validToken(string(t)) {
			fn(t, yanked)
		}
	}
}

// catalog is a versions file as it is served.
type catalog struct {
	// head is the line that says when the file was begun, or "".
	head     string
	versions *document
	// names are the gems it lists a version of, sorted.
	names []string
	// withheld are the gems it leaves out for policy, sorted.
	withheld []string

	derived live.Value[derived]
}

// The marshalled indexes.
const (
	specsReleased = iota
	specsLatest
	specsPrerelease
	specsKinds
)

var specsFiles = [specsKinds]string{specsExt, "latest_" + specsExt, "prerelease_" + specsExt}

// derived are the documents that say again what a versions file does. No
// installation reads them, so they are made when one is asked for.
type derived struct {
	names *document
	specs [specsKinds]*document
}

// counter counts the versions gems have as lines of a versions file are
// read.
type counter map[string]int

func (c counter) add(l versionsLine) {
	n := 0
	l.eachToken(func(_ []byte, yanked bool) {
		if yanked {
			n--
		} else {
			n++
		}
	})
	if v, ok := c[string(l.name)]; ok {
		c[string(l.name)] = v + n
	} else {
		c[string(l.name)] = n
	}
}

// listed returns the names with a version, sorted.
func (c counter) listed() []string {
	out := make([]string, 0, len(c))
	for name, n := range c {
		if n > 0 {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// makeCatalog writes the catalog of the lines of parts, one versions file
// behind the other under the head of the first, that take returns. It
// returns nil for a line that is left out.
func makeCatalog(parts []io.Reader, take func(part int, l versionsLine, line []byte) []byte) (*catalog, error) {
	c := &catalog{}
	have := counter{}
	doc, err := newDocument(pathVersions, func(w io.Writer) error {
		started := false
		start := func() error {
			if started {
				return nil
			}
			started = true
			_, err := io.WriteString(w, c.head+indexHead)
			return err
		}
		for part, r := range parts {
			if err := eachLine(r, func(line []byte) error {
				if part == 0 && bytes.HasPrefix(line, []byte(createdAt)) {
					c.head = string(line) + "\n"
				}
				return nil
			}, func(line []byte) error {
				l, ok := parseVersionsLine(line)
				if !ok {
					return nil
				}
				if line = take(part, l, line); line == nil {
					return nil
				}
				if l, ok = parseVersionsLine(line); !ok {
					return fmt.Errorf("rubygems: wrote the line %.200q", line)
				}
				have.add(l)
				if err := start(); err != nil {
					return err
				}
				if _, err := w.Write(line); err != nil {
					return err
				}
				_, err := w.Write([]byte{'\n'})
				return err
			}); err != nil {
				return err
			}
		}
		return start()
	})
	if err != nil {
		return nil, err
	}
	c.versions, c.names = doc, have.listed()
	return c, nil
}

// wholly is a take that leaves nothing out.
func wholly(_ int, _ versionsLine, line []byte) []byte { return line }

// lister filters a versions file by what policy says of the gems in it.
//
// What it writes depends on nothing but the file and the verdicts, so
// every server writes the same, and a line comes out the same however the
// file grows after it: clients keep what they have of the served file and
// ask for the rest. Both hold only if a line of a gem with refused
// versions is written by what came before it.
type lister struct {
	excluded func(name string) bool
	screened *policy.Screened
	seen     map[string][]string // the refused versions of a gem so far
	had      counter
	buf      []byte
}

// take is makeCatalog's.
func (f *lister) take(_ int, l versionsLine, line []byte) []byte {
	if f.excluded(string(l.name)) {
		return nil
	}
	f.had.add(l)
	if f.screened.Names[string(l.name)] {
		return nil
	}
	refused := f.screened.Versions[string(l.name)]
	if len(refused) == 0 {
		return line
	}
	name := string(l.name)
	var kept []string
	l.eachToken(func(t []byte, yanked bool) {
		switch {
		case !refused[string(t)]:
			if yanked {
				kept = append(kept, "-"+string(t))
			} else {
				kept = append(kept, string(t))
			}
		case !yanked:
			f.seen[name] = append(f.seen[name], string(t))
		}
	})
	if len(kept) == 0 {
		return nil
	}
	sum := string(l.md5)
	if seen := f.seen[name]; len(seen) > 0 {
		sum = withoutMD5(sum, seen)
	}
	f.buf = fmt.Appendf(f.buf[:0], "%s %s %s", name, strings.Join(kept, ","), sum)
	return f.buf
}

// withoutMD5 stands in the versions file for the MD5 of an info file that
// is served without the versions refused. The file is not at hand: its
// real MD5 would take a request to the upstream for every such gem. A
// client that compares this one with the info file it has asks again,
// which costs it a conditional request and never misses a change.
func withoutMD5(sum string, refused []string) string {
	h := md5.Sum([]byte(sum + " without " + strings.Join(refused, ","))) //nolint:gosec // As above.
	return hex.EncodeToString(h[:])
}

// allVersions returns every version r, a versions file, ever listed of the
// gems in names, also those taken back: what is refused of a gem must not
// depend on what later lines say.
func allVersions(r io.Reader, names map[string]bool) (map[string][]string, error) {
	out := map[string][]string{}
	err := eachLine(r, func([]byte) error { return nil }, func(line []byte) error {
		l, ok := parseVersionsLine(line)
		if !ok || !names[string(l.name)] {
			return nil
		}
		l.eachToken(func(t []byte, yanked bool) {
			if !yanked {
				out[string(l.name)] = append(out[string(l.name)], string(t))
			}
		})
		return nil
	})
	for name, v := range out {
		slices.Sort(v)
		out[name] = slices.Compact(v)
	}
	return out, err
}

// checksums are the MD5s of the info files a versions file states, by a
// hash of the gem's name.
type checksums []nameSum

type nameSum struct {
	name uint64
	md5  [md5.Size]byte
}

func hashName(name []byte) uint64 {
	h := sha256.Sum256(name)
	return binary.BigEndian.Uint64(h[:])
}

func (c checksums) find(name string) (sum [md5.Size]byte, ok bool) {
	i, ok := slices.BinarySearchFunc(c, hashName([]byte(name)), func(s nameSum, h uint64) int { return cmp.Compare(s.name, h) })
	if ok {
		sum = c[i].md5
	}
	return sum, ok
}

// namesOf returns the gems of r, a versions file, sorted, and the MD5s it
// states.
func namesOf(r io.Reader) ([]string, checksums, error) {
	last := map[string][md5.Size]byte{}
	err := eachLine(r, func([]byte) error { return nil }, func(line []byte) error {
		if l, ok := parseVersionsLine(line); ok {
			var sum [md5.Size]byte
			_, _ = hex.Decode(sum[:], l.md5)
			last[string(l.name)] = sum
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	names, sums := make([]string, 0, len(last)), make(checksums, 0, len(last))
	for name, sum := range last {
		names, sums = append(names, name), append(sums, nameSum{hashName([]byte(name)), sum})
	}
	slices.Sort(names)
	slices.SortFunc(sums, func(a, b nameSum) int { return cmp.Compare(a.name, b.name) })
	return names, sums, nil
}

// withhold notes which of the gems that have versions in the file the
// catalog was made of are not in it.
func (c *catalog) withhold(had counter) {
	listed := make(map[string]bool, len(c.names))
	for _, n := range c.names {
		listed[n] = true
	}
	for _, n := range had.listed() {
		if !listed[n] {
			c.withheld = append(c.withheld, n)
		}
	}
}

// only returns c with the gems take accepts.
func (c *catalog) only(take func(name string) bool) (*catalog, error) {
	return makeCatalog([]io.Reader{c.versions.open()}, func(_ int, l versionsLine, line []byte) []byte {
		if !take(string(l.name)) {
			return nil
		}
		return line
	})
}

// restrict returns c, or a catalog of only the gems canRead allows when it
// lists others: a token scoped to paths lists what it may download.
func (c *catalog) restrict(ctx context.Context, kept *live.Recent[live.Value[catalog]], canRead func(name string) bool) (*catalog, error) {
	may := map[string]bool{}
	h := sha256.New()
	h.Write(c.versions.sha[:])
	for _, n := range c.names {
		if canRead(n) {
			may[n] = true
			_, _ = io.WriteString(h, "\x00"+n)
		}
	}
	if len(may) == len(c.names) {
		return c, nil
	}
	key := string(h.Sum(nil))
	l := kept.Get(key)
	out, err := l.Get(ctx, 0, nil, func(ctx context.Context, last *catalog) (*catalog, error) {
		if last != nil {
			return last, nil
		}
		var out *catalog
		err := building(ctx, builds, func() (err error) {
			out, err = c.only(func(name string) bool { return may[name] })
			return err
		})
		return out, err
	})
	if err != nil {
		kept.Drop(key)
		return nil, err
	}
	kept.Keep(key, l)
	return out, nil
}

// derive returns the documents made of c.
func (c *catalog) derive(ctx context.Context) (*derived, error) {
	return c.derived.Get(ctx, 0, nil, func(ctx context.Context, last *derived) (*derived, error) {
		if last != nil {
			return last, nil
		}
		var out *derived
		err := building(ctx, builds, func() (err error) {
			out, err = c.makeDerived()
			return err
		})
		return out, err
	})
}

// spec is an entry of a marshalled index.
type spec struct{ version, platform string }

func (c *catalog) makeDerived() (*derived, error) {
	names, err := newDocument(pathNames, func(w io.Writer) error {
		_, err := io.WriteString(w, indexHead)
		for _, n := range c.names {
			if err == nil {
				_, err = io.WriteString(w, n+"\n")
			}
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	have := make(map[string][]string, len(c.names))
	if err := eachLine(c.versions.open(), func([]byte) error { return nil }, func(line []byte) error {
		l, ok := parseVersionsLine(line)
		if !ok {
			return nil
		}
		v := have[string(l.name)]
		// The versions of a line share their memory.
		tokens := string(l.tokens)
		for t := range strings.SplitSeq(tokens, ",") {
			t, yanked := strings.CutPrefix(t, "-")
			switch {
			case !validToken(t):
			case yanked:
				v = slices.DeleteFunc(v, func(have string) bool { return have == t })
			default:
				v = append(v, t)
			}
		}
		have[string(l.name)] = v
		return nil
	}); err != nil {
		return nil, err
	}
	var kinds [specsKinds]map[string][]spec
	for i := range kinds {
		kinds[i] = map[string][]spec{}
	}
	for name, tokens := range have {
		sortSpecs(name, tokens, &kinds)
	}
	out := &derived{names: names}
	for i := range kinds {
		if out.specs[i], err = newDocument("specs", func(w io.Writer) error { return writeSpecs(w, kinds[i]) }); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// sortSpecs puts the versions of a gem into the indexes they belong in.
func sortSpecs(name string, tokens []string, kinds *[specsKinds]map[string][]spec) {
	type newest struct {
		s spec
		v version.RubyGems
	}
	latest := map[string]newest{}
	for _, t := range tokens {
		var s spec
		s.version, s.platform, _ = SplitVersion(t)
		v, err := version.ParseRubyGems(s.version)
		if err != nil {
			continue
		}
		if v.Prerelease() {
			kinds[specsPrerelease][name] = append(kinds[specsPrerelease][name], s)
			continue
		}
		kinds[specsReleased][name] = append(kinds[specsReleased][name], s)
		if n, ok := latest[s.platform]; !ok || v.Compare(n.v) > 0 {
			latest[s.platform] = newest{s, v}
		}
	}
	for _, n := range latest {
		kinds[specsLatest][name] = append(kinds[specsLatest][name], n.s)
	}
	slices.SortFunc(kinds[specsLatest][name], func(a, b spec) int { return cmp.Compare(a.platform, b.platform) })
}

// writeSpecs writes a marshalled index: an array of
// [name, Gem::Version, platform], gzip compressed.
func writeSpecs(w io.Writer, specs map[string][]spec) error {
	zw := gzip.NewWriter(w)
	bw := bufio.NewWriter(zw)
	names := make([]string, 0, len(specs))
	total := 0
	for n, s := range specs {
		if len(s) > 0 {
			names, total = append(names, n), total+len(s)
		}
	}
	slices.Sort(names)
	m := newMarshalWriter()
	m.array(total)
	// Values that repeat are written once and linked to: gem keeps the
	// whole in memory. Every array, string and version has a number, in
	// the order they are written.
	objects := 1
	shared := func(at map[string]int, s string) {
		if i, ok := at[s]; ok {
			m.link(i)
			return
		}
		at[s] = objects
		objects++
		m.string(s)
	}
	platforms := map[string]int{}
	for _, name := range names {
		own := map[string]int{}
		for _, s := range specs[name] {
			m.array(3)
			objects++
			shared(own, name)
			m.version(s.version)
			objects += 3 // the version, its array and its string
			shared(platforms, s.platform)
		}
		if _, err := bw.Write(m.b); err != nil {
			return err
		}
		m.b = m.b[:0]
	}
	if _, err := bw.Write(m.b); err != nil {
		return err
	}
	if err := bw.Flush(); err != nil {
		return err
	}
	return zw.Close()
}
