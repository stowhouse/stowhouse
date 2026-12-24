package rubygems

import (
	"archive/tar"
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// A .gem file is a tar file of metadata.gz, the gemspec as YAML,
// data.tar.gz, the files, and checksums.yaml.gz. The YAML says of its
// values which Ruby class each has. It is read as a tree, of which only
// known classes are accepted and nothing is made but strings.

// errGem is wrapped by the errors that are about a gem, not about the blob
// store it is read from.
var errGem = errors.New("not a gem that can be stored")

func badGem(f string, args ...any) error {
	return fmt.Errorf("%w: %w", errGem, fmt.Errorf(f, args...))
}

// Bounds of what is read of a gem.
const (
	// maxGemspecYAML bounds a gemspec, which lists every file of the gem,
	// and maxGemspecNodes the values in it.
	maxGemspecYAML  = 8 << 20
	maxGemspecNodes = 400_000
	// maxGemspecRead bounds what is read of the values, repeated ones too.
	maxGemspecRead = 2 * maxGemspecYAML
	// constraintCost is what one constraint counts for beside its text: the
	// memory it is kept in.
	constraintCost = 32
	maxChecksums   = 64 << 10
	maxGemEntries  = 64
	// maxStored bounds what is stored of a gemspec.
	maxStored = 1 << 20

	metadataFile  = "metadata.gz"
	dataFile      = "data.tar.gz"
	checksumsFile = "checksums.yaml.gz"
)

// constraint is one condition of a requirement, such as ">= 1.0".
type constraint struct {
	Op      string `json:"op"`
	Version string `json:"version"`
}

func (c constraint) String() string { return c.Op + " " + c.Version }

// anyVersion is the requirement every version meets.
func anyVersion(r []constraint) bool {
	return len(r) == 0 || len(r) == 1 && r[0] == constraint{Op: ">=", Version: "0"}
}

// dependency is another gem that a gem needs.
type dependency struct {
	Name        string       `json:"name"`
	Requirement []constraint `json:"requirement"`
	Development bool         `json:"development,omitempty"`
}

func (d dependency) kind() string {
	if d.Development {
		return "development"
	}
	return "runtime"
}

// gemspec is what stowhouse keeps of a gem's specification: a hosted
// version's metadata.
type gemspec struct {
	Name                 string            `json:"name"`
	Version              string            `json:"version"`
	Platform             string            `json:"platform,omitempty"`
	Date                 string            `json:"date,omitempty"`
	Summary              string            `json:"summary,omitempty"`
	Description          string            `json:"description,omitempty"`
	Homepage             string            `json:"homepage,omitempty"`
	Authors              []string          `json:"authors,omitempty"`
	Email                []string          `json:"email,omitempty"`
	Licences             []string          `json:"licenses,omitempty"`
	Metadata             map[string]string `json:"metadata,omitempty"`
	Dependencies         []dependency      `json:"dependencies,omitempty"`
	RequiredRuby         []constraint      `json:"required_ruby_version,omitempty"`
	RequiredRubygems     []constraint      `json:"required_rubygems_version,omitempty"`
	RubygemsVersion      string            `json:"rubygems_version,omitempty"`
	SpecificationVersion int               `json:"specification_version,omitempty"`
}

func (g *gemspec) platform() string { return cmp.Or(g.Platform, AnyPlatform) }

func (g *gemspec) ref() gemRef { return gemRef{name: g.Name, token: token(g.Version, g.platform())} }

// date is the day the gem was built, or the one gem takes for unknown.
func (g *gemspec) date() time.Time {
	if t, err := time.Parse(time.DateOnly, g.Date); err == nil && t.Year() >= 1900 {
		return t
	}
	return time.Date(1980, 1, 2, 0, 0, 0, 0, time.UTC)
}

func sortedKeys(m map[string]string) []string { return slices.Sorted(maps.Keys(m)) }

// yamlTags are the classes gem permits in a gemspec (Gem::SafeYAML).
var yamlTags = []string{
	"!ruby/object:Gem::Specification", "!ruby/object:Gem::Version", "!ruby/object:Gem::Version::Requirement",
	"!ruby/object:Gem::Requirement", "!ruby/object:Gem::Dependency", "!ruby/object:Gem::Platform",
	"!binary", "!str", "!", "",
}

// specReader reads values out of a gemspec's YAML and keeps the first
// error.
type specReader struct {
	err error
	// spent is how much was read, in bytes and values.
	spent int
}

// spend counts what is about to be read, and reports whether to go on. An
// alias stands for a value of any size, as often as the gemspec repeats it,
// so the size of the YAML does not bound what is read of it.
func (r *specReader) spend(n int) bool {
	if r.spent += n + 1; r.spent > maxGemspecRead {
		r.fail("its gemspec repeats values until they are more than %d bytes", maxGemspecRead)
	}
	return r.err == nil
}

func (r *specReader) fail(f string, args ...any) {
	if r.err == nil {
		r.err = badGem(f, args...)
	}
}

// check walks the tree once, aliases aside.
func (r *specReader) check(n *yaml.Node, left *int) {
	if *left--; *left < 0 {
		r.fail("its gemspec has more than %d values", maxGemspecNodes)
		return
	}
	if !strings.HasPrefix(n.Tag, "!!") && !slices.Contains(yamlTags, n.Tag) {
		r.fail("its gemspec has a value of the class %.100q", n.Tag)
	}
	for i, c := range n.Content {
		if n.Kind == yaml.MappingNode && i%2 == 0 {
			r.checkKey(resolve(c))
		}
		if r.err != nil {
			return
		}
		r.check(c, left)
	}
}

// checkKey refuses a key that gem reads as something else than its text: one
// that merges another mapping in, or is encoded. gem build writes neither.
func (r *specReader) checkKey(k *yaml.Node) {
	switch {
	case k == nil || k.Kind != yaml.ScalarNode:
		r.fail("its gemspec has a key that is not a string")
	case k.Value == "<<" || k.Tag == "!!binary" || k.Tag == "!binary":
		r.fail("its gemspec has the key %.100q, which is merged or encoded", k.Value)
	}
}

// resolve follows an alias, which cannot be to another.
func resolve(n *yaml.Node) *yaml.Node {
	if n != nil && n.Kind == yaml.AliasNode {
		return n.Alias
	}
	return n
}

// field returns the value of key in the mapping n, nil if it has none: the
// last one, as gem does.
func (r *specReader) field(n *yaml.Node, key string) *yaml.Node {
	n = resolve(n)
	if n == nil || n.Kind != yaml.MappingNode || !r.spend(len(n.Content)) {
		return nil
	}
	for i := len(n.Content) - 2; i >= 0; i -= 2 {
		if resolve(n.Content[i]).Value == key {
			return resolve(n.Content[i+1])
		}
	}
	return nil
}

// str returns the scalar n as a string, "" for null or none.
func (r *specReader) str(n *yaml.Node, what string) string {
	n = resolve(n)
	switch {
	case n == nil || n.Tag == "!!null":
		return ""
	case n.Kind != yaml.ScalarNode:
		r.fail("the gemspec's %s is not a string", what)
		return ""
	case !r.spend(len(n.Value)):
		return ""
	}
	s := n.Value
	if n.Tag == "!!binary" || n.Tag == "!binary" {
		b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(s), ""))
		if err != nil {
			r.fail("the gemspec's %s is not base64", what)
			return ""
		}
		s = string(b)
	}
	// PostgreSQL stores no NUL.
	return strings.ReplaceAll(strings.ToValidUTF8(s, "\uFFFD"), "\x00", "")
}

// list returns the strings of n, which may also be one string.
func (r *specReader) list(n *yaml.Node, what string) []string {
	n = resolve(n)
	if n == nil {
		return nil
	}
	items := []*yaml.Node{n}
	if n.Kind == yaml.SequenceNode {
		items = n.Content
	}
	var out []string
	for _, c := range items {
		if r.err != nil {
			return nil
		}
		if s := r.str(c, what); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// version returns the version n is, an object or in old gemspecs a string.
func (r *specReader) version(n *yaml.Node, what string) string {
	n = resolve(n)
	if n != nil && n.Kind == yaml.MappingNode {
		n = r.field(n, "version")
	}
	v := strings.TrimSpace(r.str(n, what))
	if !validRequired(v) {
		r.fail("the gemspec's %s is %.100q, which is no version", what, v)
	}
	return v
}

var operators = []string{"=", "!=", ">", "<", ">=", "<=", "~>"}

func (r *specReader) requirement(n *yaml.Node, what string) []constraint {
	reqs := r.field(n, "requirements")
	if reqs == nil {
		return nil
	}
	if reqs.Kind != yaml.SequenceNode {
		r.fail("the gemspec's %s has no list of requirements", what)
		return nil
	}
	var out []constraint
	for _, c := range reqs.Content {
		if !r.spend(constraintCost) {
			return nil
		}
		c = resolve(c)
		if c.Kind != yaml.SequenceNode || len(c.Content) != 2 {
			r.fail("the gemspec's %s has a requirement that is not an operator and a version", what)
			return nil
		}
		op := r.str(c.Content[0], what)
		if !slices.Contains(operators, op) {
			r.fail("the gemspec's %s has the operator %.20q", what, op)
			return nil
		}
		// The gem's own way to write that any version will do.
		out = append(out, constraint{Op: op, Version: r.version(c.Content[1], what)})
	}
	return out
}

func (r *specReader) platform(n *yaml.Node) string {
	n = resolve(n)
	if n == nil || n.Kind != yaml.MappingNode {
		return cmp.Or(r.str(n, "platform"), AnyPlatform)
	}
	var parts []string
	for _, k := range []string{"cpu", "os", "version"} {
		if s := r.str(r.field(n, k), "platform"); s != "" {
			parts = append(parts, s)
		}
	}
	return cmp.Or(strings.Join(parts, "-"), AnyPlatform)
}

func (r *specReader) dependencies(n *yaml.Node) []dependency {
	if n == nil || n.Tag == "!!null" {
		return nil
	}
	if n.Kind != yaml.SequenceNode {
		r.fail("the gemspec's dependencies are not a list")
		return nil
	}
	var out []dependency
	for _, c := range n.Content {
		req := r.field(c, "requirement")
		if req == nil {
			req = r.field(c, "version_requirements")
		}
		if req == nil { // of 2007
			req = r.field(c, "version_requirement")
		}
		d := dependency{Name: r.str(r.field(c, "name"), "dependency"), Development: strings.TrimPrefix(r.str(r.field(c, "type"), "dependency"), ":") == "development"}
		if d.Requirement = r.requirement(req, "dependency "+d.Name); len(d.Requirement) == 0 {
			d.Requirement = []constraint{{Op: ">=", Version: "0"}}
		}
		if !validName(d.Name) {
			r.fail("the gemspec has a dependency named %.100q", d.Name)
		}
		if r.err != nil {
			return nil
		}
		out = append(out, d)
	}
	return out
}

// parseGemspec reads the YAML of a gemspec.
func parseGemspec(b []byte) (*gemspec, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return nil, badGem("its gemspec is not YAML: %w", err)
	}
	r := &specReader{}
	left := maxGemspecNodes
	r.check(&doc, &left)
	if r.err != nil {
		return nil, r.err
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Tag != yamlTags[0] || doc.Content[0].Kind != yaml.MappingNode {
		return nil, badGem("its metadata is not a Gem::Specification")
	}
	root := doc.Content[0]
	str := func(key string) string { return r.str(r.field(root, key), key) }
	g := &gemspec{
		Name: str("name"), Version: r.version(r.field(root, "version"), "version"), Platform: r.platform(r.field(root, "platform")),
		Summary: str("summary"), Description: str("description"), Homepage: str("homepage"),
		Authors: r.list(r.field(root, "authors"), "authors"), Email: r.list(r.field(root, "email"), "email"), Licences: r.list(r.field(root, "licenses"), "licenses"),
		Dependencies:     r.dependencies(r.field(root, "dependencies")),
		RequiredRuby:     r.requirement(r.field(root, "required_ruby_version"), "required_ruby_version"),
		RequiredRubygems: r.requirement(r.field(root, "required_rubygems_version"), "required_rubygems_version"),
		RubygemsVersion:  str("rubygems_version"),
	}
	if d := str("date"); len(d) >= len(time.DateOnly) {
		g.Date = d[:len(time.DateOnly)]
	}
	if g.SpecificationVersion = 4; str("specification_version") == "3" {
		g.SpecificationVersion = 3
	}
	if m := r.field(root, "metadata"); m != nil && m.Kind == yaml.MappingNode {
		g.Metadata = map[string]string{}
		for i := 0; i+1 < len(m.Content); i += 2 {
			g.Metadata[r.str(m.Content[i], "metadata")] = r.str(m.Content[i+1], "metadata")
		}
	}
	if g.Platform == AnyPlatform {
		g.Platform = ""
	}
	return g, r.err
}

// checkStorable returns why g cannot be stored in a hosted repository, or
// nil. Names and platforms that rubygems.org would refuse today are
// refused, as gem itself warns of them.
func (g *gemspec) checkStorable() error {
	switch {
	case !validName(g.Name) || strings.Trim(g.Name[:1], "._-") == "" || !strings.ContainsFunc(g.Name, isLetter):
		return badGem("the name %.200q: a gem's name has letters, digits, '.', '_' and '-', a letter at least, and does not start with one of the signs", g.Name)
	case !validVersion(g.Version):
		return badGem("the version %.200q: a gem's version has numbers and letters between dots and starts with a number", g.Version)
	case !validPlatform(g.platform()):
		return badGem("the platform %.200q", g.Platform)
	}
	return nil
}

// marshal returns g as a hosted version's metadata.
func (g *gemspec) marshal() ([]byte, error) {
	b, err := json.Marshal(g)
	if err == nil && len(b) > maxStored {
		err = badGem("its gemspec, without the names of its files, has more than %d bytes", maxStored)
	}
	return b, err
}

// storedGemspec reads a hosted version's metadata.
func storedGemspec(metadata []byte) (*gemspec, error) {
	g := &gemspec{}
	if err := json.Unmarshal(metadata, g); err != nil {
		return nil, fmt.Errorf("rubygems: stored metadata: %w", err)
	}
	return g, nil
}

// StoredLicences returns the licences a hosted version's metadata
// declares.
func StoredLicences(metadata []byte) []string {
	g, err := storedGemspec(metadata)
	if err != nil {
		return nil
	}
	return g.Licences
}

// gzipped reads the gzip file in r, of which limit bytes are the most it
// may hold.
func gzipped(r io.Reader, what string, limit int64) ([]byte, error) {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return nil, badGem("its %s: %w", what, err)
	}
	b, err := io.ReadAll(io.LimitReader(zr, limit+1))
	switch {
	case err != nil:
		return nil, badGem("its %s: %w", what, err)
	case int64(len(b)) > limit:
		return nil, badGem("its %s holds more than %d bytes", what, limit)
	}
	return b, nil
}

type sums struct{ sha256, sha512 string }

// readGem reads the gem in r and checks it as gem does before it installs
// one: it holds no file twice, has its content, and its files have the
// checksums it states.
func readGem(r io.Reader) (*gemspec, error) {
	src := &sourceReader{r: r}
	g, err := readGemFrom(src)
	if src.err != nil {
		return nil, src.err
	}
	return g, err
}

// checkEntry refuses what is not a file as gem packs it. A sparse one above
// all: archive/tar returns its holes as zeros, exabytes of them for a header
// of a few bytes, where any other entry ends with the gem.
func checkEntry(hdr *tar.Header) error {
	if hdr.Typeflag != tar.TypeReg {
		return badGem("%.100q in it is not a regular file", hdr.Name)
	}
	for k := range hdr.PAXRecords {
		if strings.HasPrefix(k, "GNU.sparse.") {
			return badGem("%.100q in it is a sparse file", hdr.Name)
		}
	}
	return nil
}

func readGemFrom(r io.Reader) (*gemspec, error) {
	var meta, checksums []byte
	files := map[string]sums{}
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, badGem("a gem is a tar file: %w", err)
		}
		if _, dup := files[hdr.Name]; dup {
			return nil, badGem("it holds %.100q twice", hdr.Name)
		}
		if len(files) >= maxGemEntries {
			return nil, badGem("it holds more than %d files", maxGemEntries)
		}
		if err := checkEntry(hdr); err != nil {
			return nil, err
		}
		h256, h512 := sha256.New(), sha512.New()
		body := io.TeeReader(tr, io.MultiWriter([]io.Writer{h256, h512}...))
		switch hdr.Name {
		case metadataFile:
			meta, err = gzipped(body, metadataFile, maxGemspecYAML)
		case checksumsFile:
			checksums, err = gzipped(body, checksumsFile, maxChecksums)
		}
		if err != nil {
			return nil, err
		}
		if _, err := io.Copy(io.Discard, body); err != nil {
			return nil, badGem("a gem is a tar file: %w", err)
		}
		files[hdr.Name] = sums{sumOf(h256), sumOf(h512)}
	}
	if meta == nil {
		return nil, badGem("it holds no %s", metadataFile)
	}
	if _, ok := files[dataFile]; !ok {
		return nil, badGem("it holds no %s", dataFile)
	}
	if checksums != nil {
		if err := checkSums(checksums, files); err != nil {
			return nil, err
		}
	}
	return parseGemspec(meta)
}

// maxPeek is how much of an upload is read before it is known which gem it
// is: its metadata.gz is the first file in it.
const maxPeek = 2 << 20

// peekGem reads the gemspec at the start of r, and returns what it read of
// r. The rest of the gem is not looked at.
func peekGem(r io.Reader) (*gemspec, []byte, error) {
	var read bytes.Buffer
	src := &sourceReader{r: r}
	g, err := func() (*gemspec, error) {
		tr := tar.NewReader(io.TeeReader(io.LimitReader(src, maxPeek), &read))
		hdr, err := tr.Next()
		switch {
		case err != nil:
			return nil, badGem("a gem is a tar file: %w", err)
		case hdr.Name != metadataFile:
			return nil, badGem("its first file is %.100q and not %s, as of a gem built long ago: build it anew, or PUT it to gems/<name>-<version>.gem", hdr.Name, metadataFile)
		}
		if err := checkEntry(hdr); err != nil {
			return nil, err
		}
		b, err := gzipped(tr, metadataFile, maxGemspecYAML)
		if err != nil {
			return nil, err
		}
		return parseGemspec(b)
	}()
	if src.err != nil {
		return nil, nil, src.err
	}
	return g, read.Bytes(), err
}

func sumOf(h hash.Hash) string { return hex.EncodeToString(h.Sum(nil)) }

// checkSums compares files with b, a gem's checksums.yaml.
func checkSums(b []byte, files map[string]sums) error {
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil || len(doc.Content) != 1 {
		return badGem("its %s is not YAML", checksumsFile)
	}
	r := &specReader{}
	for _, alg := range []string{"SHA256", "SHA512"} {
		m := r.field(doc.Content[0], alg)
		if m == nil || m.Kind != yaml.MappingNode {
			continue
		}
		for i := 0; i+1 < len(m.Content); i += 2 {
			file, want := m.Content[i].Value, strings.TrimSpace(r.str(m.Content[i+1], "checksum"))
			got, ok := files[file]
			have := got.sha256
			if alg == "SHA512" {
				have = got.sha512
			}
			if !ok || want != have {
				return badGem("its %.100q does not have the %s that its %s states", file, alg, checksumsFile)
			}
		}
	}
	return r.err
}

// readStoredGem reads the stored gem d.
func readStoredGem(ctx context.Context, blobs blob.Store, d blob.Digest) (*gemspec, error) {
	rc, _, err := blobs.Get(ctx, d)
	if err != nil {
		return nil, fmt.Errorf("rubygems: reading %s: %w", d, err)
	}
	defer rc.Close()
	g, err := readGem(rc)
	if err != nil && !errors.Is(err, errGem) {
		err = fmt.Errorf("rubygems: reading %s: %w", d, err)
	}
	return g, err
}

// unreadableLicence is what a gem is said to declare whose gemspec cannot
// be read: no licence anyone knows.
const unreadableLicence = "(the gem's gemspec cannot be read)"

// storedLicences returns the declared licences of the stored gem d. An
// error is the blob store's.
func storedLicences(ctx context.Context, blobs blob.Store, d blob.Digest) ([]string, error) {
	g, err := readStoredGem(ctx, blobs, d)
	switch {
	case errors.Is(err, errGem):
		return []string{unreadableLicence}, nil
	case err != nil:
		return nil, err
	}
	return g.Licences, nil
}

// sourceReader keeps the first error of r that is not io.EOF, to tell a
// blob store that fails from a gem that is broken.
type sourceReader struct {
	r   io.Reader
	err error
}

func (s *sourceReader) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) && s.err == nil {
		s.err = err
	}
	return n, err
}

func isLetter(r rune) bool { return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' }

// The platforms gem knows, in the order it tries them
// (Gem::Platform#initialize).
var platformForms = []struct {
	re          *regexp.Regexp
	os          string // "" for the first group
	withVersion bool
}{
	{regexp.MustCompile(`aix(\d+)?`), "aix", true},
	{regexp.MustCompile(`cygwin`), "cygwin", false},
	{regexp.MustCompile(`darwin(\d+)?`), "darwin", true},
	{regexp.MustCompile(`^macruby$`), "macruby", false},
	{regexp.MustCompile(`freebsd(\d+)?`), "freebsd", true},
	{regexp.MustCompile(`^java$|^jruby$`), "java", false},
	{regexp.MustCompile(`^java([\d.]*)`), "java", true},
	{regexp.MustCompile(`^dalvik(\d+)?$`), "dalvik", true},
	{regexp.MustCompile(`^dotnet$`), "dotnet", false},
	{regexp.MustCompile(`^dotnet([\d.]*)`), "dotnet", true},
	{regexp.MustCompile(`linux-?(\w+)?`), "linux", true},
	{regexp.MustCompile(`mingw32`), "mingw32", false},
	{regexp.MustCompile(`mingw-?(\w+)?`), "mingw", true},
	{regexp.MustCompile(`(mswin\d+)(?:_(\d+))?`), "", true},
	{regexp.MustCompile(`netbsdelf`), "netbsdelf", false},
	{regexp.MustCompile(`openbsd(\d+\.\d+)?`), "openbsd", true},
	{regexp.MustCompile(`solaris(\d+\.\d+)?`), "solaris", true},
	{regexp.MustCompile(`wasi`), "wasi", false},
}

var (
	i86             = regexp.MustCompile(`i\d86`)
	platformVersion = regexp.MustCompile(`^\d+(\.\d+)?$`)
	endsInNumber    = regexp.MustCompile(`\d+(\.\d+)?$`)
)

// splitPlatform splits p as gem does.
func splitPlatform(p string) (cpu, system, vers string) {
	parts := strings.Split(p, "-")
	if n := len(parts); n > 2 && !endsInNumber.MatchString(parts[n-1]) {
		parts = append(parts[:n-2:n-2], parts[n-2]+"-"+parts[n-1])
	}
	if cpu = parts[0]; i86.MatchString(cpu) {
		cpu = "x86"
	}
	if len(parts) == 3 && platformVersion.MatchString(parts[2]) {
		return cpu, parts[1], parts[2]
	}
	if len(parts) > 1 {
		system = parts[1]
	} else {
		cpu, system = "", parts[0]
	}
	for _, f := range platformForms {
		m := f.re.FindStringSubmatch(system)
		if m == nil {
			continue
		}
		if f.os == "" { // mswin
			if cpu == "" && strings.HasSuffix(m[1], "32") {
				cpu = "x86"
			}
			return cpu, m[1], m[2]
		}
		if f.withVersion {
			vers = m[1]
		}
		return cpu, f.os, vers
	}
	return cpu, "unknown", ""
}
