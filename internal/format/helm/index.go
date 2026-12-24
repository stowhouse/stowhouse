package helm

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/version"
)

// Bounds on an index. The largest public ones are some tens of MiB with
// some tens of thousands of versions.
const (
	// maxIndexBytes bounds an upstream index.yaml.
	maxIndexBytes = 64 << 20
	// maxEntryBytes bounds one version's entry, and one line.
	maxEntryBytes = 1 << 20
	// maxEntries bounds the versions of an index.
	maxEntries = 200_000
	// maxTreeBytes bounds an index that is parsed as one YAML tree, which
	// takes many times its size in memory: one whose layout splitYAML does
	// not know.
	maxTreeBytes = 4 << 20
	// maxAnnotationKey bounds an annotation's name. YAML allows an
	// implicit key 1024 characters, so a longer one would make the whole
	// index unreadable to a YAML parser.
	maxAnnotationKey = 512
	// maxDropExamples is how many unusable entries a log line names.
	maxDropExamples = 5
)

// licenceAnnotation is the Chart.yaml annotation that states a chart's
// licence (Artifact Hub's convention); Chart.yaml has no field for it.
const licenceAnnotation = "artifacthub.io/license"

// chartMeta is a Chart.yaml as an index repeats it: the fields of Helm's
// chart.Metadata, and no others.
type chartMeta struct {
	Name         string            `json:"name" yaml:"name"`
	Home         string            `json:"home,omitempty" yaml:"home"`
	Sources      []string          `json:"sources,omitempty" yaml:"sources"`
	Version      string            `json:"version" yaml:"version"`
	Description  string            `json:"description,omitempty" yaml:"description"`
	Keywords     []string          `json:"keywords,omitempty" yaml:"keywords"`
	Maintainers  []maintainer      `json:"maintainers,omitempty" yaml:"maintainers"`
	Icon         string            `json:"icon,omitempty" yaml:"icon"`
	APIVersion   string            `json:"apiVersion" yaml:"apiVersion"`
	Condition    string            `json:"condition,omitempty" yaml:"condition"`
	Tags         string            `json:"tags,omitempty" yaml:"tags"`
	AppVersion   string            `json:"appVersion,omitempty" yaml:"appVersion"`
	Deprecated   bool              `json:"deprecated,omitempty" yaml:"deprecated"`
	Annotations  map[string]string `json:"annotations,omitempty" yaml:"annotations"`
	KubeVersion  string            `json:"kubeVersion,omitempty" yaml:"kubeVersion"`
	Dependencies []dependency      `json:"dependencies,omitempty" yaml:"dependencies"`
	Type         string            `json:"type,omitempty" yaml:"type"`
}

type maintainer struct {
	Name  string `json:"name,omitempty" yaml:"name"`
	Email string `json:"email,omitempty" yaml:"email"`
	URL   string `json:"url,omitempty" yaml:"url"`
}

type dependency struct {
	Name       string   `json:"name" yaml:"name"`
	Version    string   `json:"version,omitempty" yaml:"version"`
	Repository string   `json:"repository" yaml:"repository"`
	Condition  string   `json:"condition,omitempty" yaml:"condition"`
	Tags       []string `json:"tags,omitempty" yaml:"tags"`
	Enabled    bool     `json:"enabled,omitempty" yaml:"enabled"`
	Alias      string   `json:"alias,omitempty" yaml:"alias"`
}

// licences is the declared licence, or nil.
func (m *chartMeta) licences() []string {
	if l := strings.TrimSpace(m.Annotations[licenceAnnotation]); l != "" {
		return []string{l}
	}
	return nil
}

// indexEntry is one version in an index.
type indexEntry struct {
	chartMeta `yaml:",inline"`

	URLs    []string `json:"urls" yaml:"urls"`
	Created string   `json:"created,omitempty" yaml:"created"`
	Digest  string   `json:"digest,omitempty" yaml:"digest"`
}

// release is one version of a chart as stowhouse lists it.
type release struct {
	version string
	sem     version.SemVer
	// line is the version's entry in the served index, as JSON.
	line []byte
	// digest is the SHA-256 the entry states, zero when it states none.
	digest blob.Digest
	// url is where the upstream index says the archive is, as the
	// resolver made it; "" in a hosted repository's index.
	url      string
	created  time.Time
	licences []string
}

// chart is the versions of one chart, newest first.
type chart struct {
	name     string
	releases []release
}

func (c *chart) find(vers string) *release {
	for i := range c.releases {
		if c.releases[i].version == vers {
			return &c.releases[i]
		}
	}
	return nil
}

// index is a parsed index, its charts by name.
type index struct {
	// id names the content the index was read from.
	id        string
	charts    []chart
	generated string
}

func (x *index) find(name string) *chart {
	i, ok := slices.BinarySearchFunc(x.charts, name, func(c chart, n string) int { return cmp.Compare(c.name, n) })
	if !ok {
		return nil
	}
	return &x.charts[i]
}

// indexBuilder collects the usable entries of an index and counts the
// others.
type indexBuilder struct {
	// resolve returns the URL to fetch one of an entry's urls from, and
	// whether the repository may fetch it. "" is a URL no repository
	// fetches.
	resolve func(ref string) (abs string, allowed bool)

	charts    map[string]*chart
	generated string
	entries   int
	dropped   int
	examples  []string
}

func newIndexBuilder(resolve func(string) (string, bool)) *indexBuilder {
	return &indexBuilder{resolve: resolve, charts: map[string]*chart{}}
}

// drop counts an entry the index is served without.
func (b *indexBuilder) drop(name string, format string, args ...any) {
	b.dropped++
	if len(b.examples) < maxDropExamples {
		if len(name) > 100 {
			name = name[:100]
		}
		b.examples = append(b.examples, fmt.Sprintf("%q: ", name)+fmt.Sprintf(format, args...))
	}
}

func (b *indexBuilder) count() error {
	if b.entries++; b.entries > maxEntries {
		return fmt.Errorf("%w: more than %d versions", errMalformed, maxEntries)
	}
	return nil
}

// add takes e, an entry listed under name, unless it is unusable: one
// stowhouse could not serve, verify or judge.
func (b *indexBuilder) add(name string, e *indexEntry) {
	sem, ok := parseVersion(e.Version)
	switch {
	case !validName(name):
		b.drop(name, "not a chart name")
		return
	case e.Name != name:
		b.drop(name, "the entry's name is %.100q", e.Name)
		return
	case !ok:
		b.drop(name, "version %.100q is not SemVer 2", e.Version)
		return
	}
	r := release{version: e.Version, sem: sem, licences: e.licences()}
	if s := strings.TrimPrefix(e.Digest, "sha256:"); s != "" {
		d, err := blob.ParseDigest("sha256:" + strings.ToLower(s))
		if err != nil || d.IsZero() {
			b.drop(name, "version %s has a digest that is not a SHA-256", e.Version)
			return
		}
		r.digest = d
	}
	if b.resolve != nil {
		for _, u := range e.URLs {
			abs, allowed := b.resolve(u)
			if abs == "" {
				continue
			}
			if r.url == "" || allowed {
				r.url = abs
			}
			if allowed {
				break
			}
		}
		if r.url == "" {
			b.drop(name, "version %s has no http or https URL", e.Version)
			return
		}
	}
	e.Digest, e.URLs = "", []string{chartPath(name, e.Version)}
	if !r.digest.IsZero() {
		e.Digest = r.digest.Hex()
	}
	if t, err := time.Parse(time.RFC3339Nano, e.Created); err == nil {
		r.created = t
	} else {
		e.Created = ""
	}
	if e.APIVersion == "" {
		e.APIVersion = "v1" // as Helm reads it
	}
	for k := range e.Annotations {
		if len(k) > maxAnnotationKey {
			delete(e.Annotations, k)
		}
	}
	line, err := json.Marshal(e)
	if err != nil {
		b.drop(name, "version %s: %v", e.Version, err)
		return
	}
	r.line = yamlSafe(line)
	c := b.charts[name]
	if c == nil {
		c = &chart{name: name}
		b.charts[name] = c
	}
	c.releases = append(c.releases, r)
}

// finish sorts the index. Of two entries for one version the first stays.
func (b *indexBuilder) finish(id string) *index {
	x := &index{id: id}
	if _, err := time.Parse(time.RFC3339Nano, b.generated); err == nil {
		x.generated = b.generated
	}
	newest := func(a, b release) int {
		return cmp.Or(b.sem.Compare(a.sem), cmp.Compare(a.version, b.version))
	}
	for _, c := range b.charts {
		// A hosted repository's chart may be one of an index in use, which
		// is sorted and must not be written to.
		sorted := true
		for i := 1; i < len(c.releases) && sorted; i++ {
			sorted = newest(c.releases[i-1], c.releases[i]) < 0
		}
		if !sorted {
			slices.SortStableFunc(c.releases, newest)
			c.releases = slices.CompactFunc(c.releases, func(a, b release) bool { return a.version == b.version })
		}
		x.charts = append(x.charts, *c)
	}
	slices.SortFunc(x.charts, func(a, b chart) int { return cmp.Compare(a.name, b.name) })
	return x
}

// yamlSafe escapes in b, a JSON document, the characters JSON allows raw
// in a string and YAML does not, so that the document is both.
func yamlSafe(b []byte) []byte {
	unsafe := func(r rune) bool {
		return r >= 0x7f && r <= 0x9f || r == 0xfeff || r == 0xfffe || r == 0xffff
	}
	if bytes.IndexFunc(b, unsafe) < 0 {
		return b
	}
	out := make([]byte, 0, len(b)+64)
	for len(b) > 0 {
		r, n := utf8.DecodeRune(b)
		if unsafe(r) {
			out = fmt.Appendf(out, `\u%04x`, r)
		} else {
			out = append(out, b[:n]...)
		}
		b = b[n:]
	}
	return out
}

// parseIndex reads the index.yaml in r, size bytes, into b.
//
// An index is not handed to a YAML parser whole: a tree of a 20 MiB index
// takes hundreds of MiB, and aliases let a small document stand for an
// enormous one. It is split into its entries by layout, each bounded and
// parsed alone, with aliases refused. A document that is JSON (which some
// servers write, stowhouse among them) is split as JSON.
func parseIndex(r io.Reader, size int64, b *indexBuilder) error {
	if size > maxTreeBytes {
		br := bufio.NewReaderSize(r, 64<<10)
		var err error
		if startsJSON(br) {
			err = splitJSON(br, b)
		} else {
			err = splitYAML(br, b)
		}
		if err != nil {
			return err
		}
		// To the end, where the reader checks the content's digest.
		if _, err := io.Copy(io.Discard, br); err != nil {
			return fmt.Errorf("helm: reading index.yaml: %w", err)
		}
		return nil
	}
	doc, err := io.ReadAll(io.LimitReader(r, maxTreeBytes+1))
	if err != nil {
		return fmt.Errorf("helm: reading index.yaml: %w", err)
	}
	split := splitYAML
	if startsJSON(bufio.NewReader(bytes.NewReader(doc))) {
		split = func(r *bufio.Reader, b *indexBuilder) error {
			err := splitJSON(r, b)
			if _, syntax := errors.AsType[*jsontext.SyntacticError](err); syntax {
				return fmt.Errorf("%w: %w", err, errLayout) // YAML's flow style, perhaps
			}
			return err
		}
	}
	entries := b.entries
	err = split(bufio.NewReader(bytes.NewReader(doc)), b)
	if errors.Is(err, errLayout) {
		*b = *newIndexBuilder(b.resolve)
		b.entries = entries
		return parseTree(doc, b)
	}
	return err
}

// startsJSON reports whether r's first character that is not white space
// is '{'.
func startsJSON(r *bufio.Reader) bool {
	head, _ := r.Peek(1024)
	head = bytes.TrimLeft(head, " \t\r\n")
	return len(head) > 0 && head[0] == '{'
}

// splitJSON reads an index that is a JSON object.
func splitJSON(r io.Reader, b *indexBuilder) error {
	dec := jsontext.NewDecoder(r)
	bad := func(err error) error { return fmt.Errorf("%w: %w", errMalformed, err) }
	expect := func(want jsontext.Kind) error {
		t, err := dec.ReadToken()
		if err != nil {
			return bad(err)
		}
		if t.Kind() != want {
			return fmt.Errorf("%w: unexpected %s", errMalformed, t.Kind())
		}
		return nil
	}
	if err := expect('{'); err != nil {
		return err
	}
	for dec.PeekKind() != '}' {
		key, err := dec.ReadToken()
		if err != nil {
			return bad(err)
		}
		name := key.String()
		if name != "entries" || dec.PeekKind() == 'n' {
			v, err := dec.ReadValue()
			if err != nil {
				return bad(err)
			}
			if name == "generated" && len(v) < 100 {
				_ = json.Unmarshal(v, &b.generated)
			}
			continue
		}
		if err := expect('{'); err != nil {
			return err
		}
		for dec.PeekKind() != '}' {
			key, err := dec.ReadToken()
			if err != nil {
				return bad(err)
			}
			name := key.String()
			if dec.PeekKind() == 'n' {
				_ = dec.SkipValue()
				continue
			}
			if err := expect('['); err != nil {
				return err
			}
			for dec.PeekKind() != ']' {
				v, err := dec.ReadValue()
				if err != nil {
					return bad(err)
				}
				if err := b.count(); err != nil {
					return err
				}
				var e indexEntry
				if len(v) > maxEntryBytes {
					b.drop(name, "an entry is larger than %d bytes", maxEntryBytes)
				} else if err := json.Unmarshal(v, &e); err != nil {
					b.drop(name, "%v", err)
				} else {
					b.add(name, &e)
				}
			}
			if err := expect(']'); err != nil {
				return err
			}
		}
		if err := expect('}'); err != nil {
			return err
		}
	}
	if err := expect('}'); err != nil {
		return err
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: content after the JSON object", errMalformed)
	}
	return nil
}

// errLayout is wrapped, with errMalformed, by splitYAML's error for a
// document that may be valid YAML but is not laid out as every known
// program writes an index.
var errLayout = errors.New("not laid out as helm repo index writes it")

// yamlKey matches a line that is a mapping key: the key, plain or quoted
// without escapes, and what follows its ':'.
var yamlKey = regexp.MustCompile(`^(?:"([^"\\]*)"|'([^']*)'|([A-Za-z0-9_][A-Za-z0-9_.+-]*))[ \t]*:(?:[ \t]+(.*))?$`)

// parseKey returns the key a line's text (without indentation) starts
// and the value after it on the line, without a comment.
func parseKey(text string) (key, value string, ok bool) {
	m := yamlKey.FindStringSubmatch(text)
	if m == nil {
		return "", "", false
	}
	value = strings.TrimSpace(m[4])
	if strings.HasPrefix(value, "#") {
		value = ""
	} else if i := strings.Index(value, " #"); i >= 0 {
		value = strings.TrimSpace(value[:i])
	}
	return m[1] + m[2] + m[3], value, true
}

// emptyValue reports whether v, the value on a key's own line, leaves the
// key empty or its content to the lines below.
func emptyValue(v string) bool {
	return v == "" || v == "[]" || v == "{}" || v == "null" || v == "~"
}

// splitYAML reads an index in YAML's block style, line by line:
//
//	apiVersion: v1
//	entries:
//	  alpine:
//	  - name: alpine
//	    ...
//	generated: "2026-01-01T00:00:00Z"
//
// Keys at the left margin are the document's, keys at the first
// indentation below entries are charts, and each "- " below a chart
// starts an entry, which runs until a line indented no deeper than its
// dash. Everything else wraps errLayout.
func splitYAML(r *bufio.Reader, b *indexBuilder) error {
	layout := func(n int, what string) error {
		return fmt.Errorf("%w: line %d: %s: %w", errMalformed, n, what, errLayout)
	}
	var (
		started   bool // a key of the document was read
		inEntries bool
		seen      bool   // the entries key was read
		chartName string // the chart whose entries follow
		open      bool   // chartName may have entries
		chartAt   = -1   // indentation of chart names
		itemAt    = -1   // indentation of the chart's dashes
		item      []byte // the entry being read, its dash made a space
		tooLarge  bool
	)
	flush := func() error {
		if item == nil {
			return nil
		}
		if err := b.count(); err != nil {
			return err
		}
		if tooLarge {
			b.drop(chartName, "an entry is larger than %d bytes", maxEntryBytes)
		} else {
			addYAML(b, chartName, item)
		}
		item, tooLarge = nil, false
		return nil
	}
	for n := 1; ; n++ {
		line, err := readLine(r)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		text := strings.TrimLeft(string(line), " ")
		at := len(line) - len(text)
		blank := strings.TrimSpace(text) == ""
		if item != nil && (blank || at > itemAt) {
			if tooLarge = tooLarge || len(item)+len(line) >= maxEntryBytes; !tooLarge {
				item = append(append(item, line...), '\n')
			}
			continue
		}
		if blank || text[0] == '#' {
			continue
		}
		dash := text == "-" || strings.HasPrefix(text, "- ")
		if at == 0 && !dash {
			if err := flush(); err != nil {
				return err
			}
			if text == "..." {
				break
			}
			if rest, ok := strings.CutPrefix(text, "---"); ok && !started && (strings.TrimSpace(rest) == "" || strings.HasPrefix(strings.TrimSpace(rest), "#")) {
				continue
			}
			key, value, ok := parseKey(text)
			if !ok {
				return layout(n, "not a key")
			}
			started, inEntries = true, key == "entries"
			switch {
			case inEntries && (seen || !emptyValue(value)):
				return layout(n, "entries is given twice or on one line")
			case inEntries:
				seen = true
			case key == "generated":
				b.generated = strings.Trim(value, `"'`)
			}
			continue
		}
		if !started {
			return layout(n, "indented before the first key")
		}
		if !inEntries {
			continue
		}
		if dash && open && at >= chartAt && (itemAt < 0 || at == itemAt) {
			if err := flush(); err != nil {
				return err
			}
			itemAt = at
			item = append(append(make([]byte, 0, 1024), line...), '\n')
			item[at] = ' '
			tooLarge = len(item) > maxEntryBytes
			continue
		}
		if err := flush(); err != nil {
			return err
		}
		key, value, ok := parseKey(text)
		switch {
		case dash || !ok || !emptyValue(value):
			return layout(n, "neither a chart name nor an entry of one")
		case chartAt >= 0 && at != chartAt:
			return layout(n, "unexpected indentation")
		}
		chartAt, itemAt, chartName, open = at, -1, key, value == ""
	}
	if err := flush(); err != nil {
		return err
	}
	if !started {
		return layout(1, "empty")
	}
	return nil
}

// readLine returns the next line without its end, and io.EOF after the
// last one.
func readLine(r *bufio.Reader) ([]byte, error) {
	var line []byte
	for {
		part, err := r.ReadSlice('\n')
		line = append(line, part...)
		if len(line) > maxEntryBytes {
			return nil, fmt.Errorf("%w: a line is longer than %d bytes", errMalformed, maxEntryBytes)
		}
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF):
			if len(line) == 0 {
				return nil, io.EOF
			}
		case err != nil:
			return nil, fmt.Errorf("helm: reading index.yaml: %w", err)
		}
		return bytes.TrimRight(line, "\r\n"), nil
	}
}

// addYAML adds the entry in doc, one YAML mapping, to b.
func addYAML(b *indexBuilder, name string, doc []byte) {
	var e indexEntry
	if err := decodeYAML(doc, &e); err != nil {
		b.drop(name, "%v", err)
		return
	}
	b.add(name, &e)
}

// decodeYAML decodes doc, one small YAML document, into v. Aliases are
// refused: Helm's own files have none, and expanding them is how a few
// hundred bytes of YAML become gigabytes.
func decodeYAML(doc []byte, v any) error {
	var n yaml.Node
	if err := yaml.Unmarshal(doc, &n); err != nil {
		return err
	}
	if hasAlias(&n) {
		return errAlias
	}
	return n.Decode(v)
}

var errAlias = errors.New("YAML aliases are not accepted")

func hasAlias(n *yaml.Node) bool {
	return n.Kind == yaml.AliasNode || slices.ContainsFunc(n.Content, hasAlias)
}

// parseTree reads an index of any layout, at most maxTreeBytes, as one
// YAML tree.
func parseTree(doc []byte, b *indexBuilder) error {
	var top struct {
		Generated string                 `yaml:"generated"`
		Entries   map[string][]yaml.Node `yaml:"entries"`
	}
	var n yaml.Node
	switch err := yaml.Unmarshal(doc, &n); {
	case err != nil:
		return fmt.Errorf("%w: %w", errMalformed, err)
	case len(n.Content) != 1 || n.Content[0].Kind != yaml.MappingNode:
		return fmt.Errorf("%w: it is not a YAML mapping", errMalformed)
	case hasAlias(&n):
		return fmt.Errorf("%w: %w", errMalformed, errAlias)
	}
	if err := n.Decode(&top); err != nil {
		return fmt.Errorf("%w: entries is not a mapping of charts to lists", errMalformed)
	}
	b.generated = top.Generated
	for name, items := range top.Entries {
		for i := range items {
			if err := b.count(); err != nil {
				return err
			}
			var e indexEntry
			if err := items[i].Decode(&e); err != nil {
				b.drop(name, "%v", err)
				continue
			}
			b.add(name, &e)
		}
	}
	return nil
}
