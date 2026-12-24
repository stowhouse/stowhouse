package rubygems

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"time"
)

// Ruby's Marshal format, version 4.8, as far as gem indexes use it
// (https://docs.ruby-lang.org/en/master/marshal_rdoc.html). Marshal.load
// of hostile data runs code in the program that calls it, which older
// versions of gem do, so what stowhouse passes on is read first: every
// value is of a class gem itself permits in a gemspec (Gem::SafeMarshal),
// and nothing is made of it here but a tree within bounds.

// errMarshal is wrapped by errors for data that is not a gemspec's.
var errMarshal = errors.New("not a marshalled gemspec")

const (
	maxMarshalValues = 200_000
	maxMarshalDepth  = 32
)

// marshalClasses are the classes a gemspec may have values of, which are
// those of Gem::SafeMarshal, by the kind of dump each has.
var marshalClasses = map[byte][]string{
	// An object with instance variables.
	'o': {"Gem::Dependency", "Gem::Platform", "Gem::Requirement", "Gem::Version", "Gem::Version::Requirement", "Gem::NameTuple", "YAML::Syck::DefaultKey", "YAML::PrivateType", "Psych::PrivateType"},
	// What marshal_dump returned.
	'U': {"Gem::Version", "Gem::Requirement", "Gem::Version::Requirement", "Date", "Rational"},
	// What _dump returned.
	'u': {"Time", "Gem::Version"},
}

// value is one value of a marshalled tree.
type value struct {
	// kind is the type byte of the format; a link is what it links to.
	kind byte
	// class is of an 'o', 'U' or 'u'.
	class string
	// str is a string, a symbol or what _dump returned.
	str string
	n   int
	// items are an array's elements, a hash's keys and values in turn, an
	// object's values, or what marshal_dump returned.
	items []*value
	// keys name the values of an object.
	keys []string
}

type marshalReader struct {
	b       []byte
	symbols []string
	objects []*value
	values  int
}

func badMarshal(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errMarshal, fmt.Sprintf(format, args...))
}

// readMarshal reads the one value b holds.
func readMarshal(b []byte) (*value, error) {
	r := &marshalReader{b: b}
	if len(b) < 2 || b[0] != 4 || b[1] > 8 {
		return nil, badMarshal("it has another format version than 4.8")
	}
	r.b = b[2:]
	v, err := r.read(0)
	if err == nil && len(r.b) > 0 {
		err = badMarshal("%d bytes follow it", len(r.b))
	}
	return v, err
}

func (r *marshalReader) byte() (byte, error) {
	if len(r.b) == 0 {
		return 0, badMarshal("it ends early")
	}
	c := r.b[0]
	r.b = r.b[1:]
	return c, nil
}

// fixnum reads an integer of the format's own encoding.
func (r *marshalReader) fixnum() (int, error) {
	c, err := r.byte()
	if err != nil {
		return 0, err
	}
	n := int(int8(c)) //nolint:gosec // The byte is signed.
	switch {
	case n == 0:
		return 0, nil
	case n > 4:
		return n - 5, nil
	case n < -4:
		return n + 5, nil
	}
	size := max(n, -n)
	if len(r.b) < size {
		return 0, badMarshal("it ends early")
	}
	var raw [8]byte
	if n < 0 {
		binary.LittleEndian.PutUint64(raw[:], ^uint64(0))
	}
	copy(raw[:], r.b[:size])
	r.b = r.b[size:]
	return int(int64(binary.LittleEndian.Uint64(raw[:]))), nil //nolint:gosec // At most 32 bits and a sign.
}

// length reads the number of something of which each takes a byte or more.
func (r *marshalReader) length() (int, error) {
	n, err := r.fixnum()
	if err == nil && (n < 0 || n > len(r.b)) {
		err = badMarshal("a length of %d, with %d bytes left", n, len(r.b))
	}
	return n, err
}

func (r *marshalReader) bytes() (string, error) {
	n, err := r.length()
	if err != nil {
		return "", err
	}
	s := string(r.b[:n])
	r.b = r.b[n:]
	return s, nil
}

// symbol reads a symbol of what is at depth. An encoding is a value of its
// own, which can hold symbols with encodings again: it counts as a level.
func (r *marshalReader) symbol(depth int) (string, error) {
	c, err := r.byte()
	if err != nil {
		return "", err
	}
	if c != 'I' {
		return r.symbolOf(c)
	}
	// As Ruby reads it, only a symbol spelled out has an encoding.
	if c, err = r.byte(); err != nil {
		return "", err
	}
	if c != ':' {
		return "", badMarshal("an encoding of a %q", c)
	}
	s, err := r.symbolOf(c)
	if err != nil {
		return "", err
	}
	_, _, err = r.ivars(depth + 1)
	return s, err
}

// symbolOf reads the rest of a symbol that starts with c.
func (r *marshalReader) symbolOf(c byte) (string, error) {
	switch c {
	case ':':
		s, err := r.bytes()
		if err == nil {
			r.symbols = append(r.symbols, s)
		}
		return s, err
	case ';':
		n, err := r.fixnum()
		if err == nil && (n < 0 || n >= len(r.symbols)) {
			err = badMarshal("symbol %d of %d", n, len(r.symbols))
		}
		if err != nil {
			return "", err
		}
		return r.symbols[n], nil
	}
	return "", badMarshal("%q where a symbol belongs", c)
}

func (r *marshalReader) ivars(depth int) (keys []string, values []*value, err error) {
	if depth > maxMarshalDepth {
		return nil, nil, badMarshal("it has more than %d levels", maxMarshalDepth)
	}
	n, err := r.length()
	if err != nil {
		return nil, nil, err
	}
	for range n {
		k, err := r.symbol(depth)
		if err != nil {
			return nil, nil, err
		}
		v, err := r.read(depth + 1)
		if err != nil {
			return nil, nil, err
		}
		keys, values = append(keys, k), append(values, v)
	}
	return keys, values, nil
}

func (r *marshalReader) read(depth int) (*value, error) {
	if r.values++; r.values > maxMarshalValues || depth > maxMarshalDepth {
		return nil, badMarshal("it has more than %d values or %d levels", maxMarshalValues, maxMarshalDepth)
	}
	c, err := r.byte()
	if err != nil {
		return nil, err
	}
	v := &value{kind: c}
	remember := func() { r.objects = append(r.objects, v) }
	switch c {
	case '0', 'T', 'F':
	case 'i':
		v.n, err = r.fixnum()
	case ':', ';':
		v.kind = ':'
		v.str, err = r.symbolOf(c)
	case '"', 'f':
		remember()
		v.str, err = r.bytes()
	case 'l':
		remember()
		if _, err = r.byte(); err != nil {
			break
		}
		var n int
		if n, err = r.length(); err == nil && 2*n > len(r.b) {
			err = badMarshal("it ends early")
		}
		if err == nil {
			r.b = r.b[2*n:]
		}
	case 'I':
		return r.withIvars(v, depth)
	case '@':
		n, err := r.fixnum()
		if err != nil {
			return nil, err
		}
		if n < 0 || n >= len(r.objects) {
			return nil, badMarshal("a link to object %d of %d", n, len(r.objects))
		}
		return r.objects[n], nil
	case '[', '{', '}':
		remember()
		err = r.collection(v, depth)
	case 'o', 'U', 'u':
		if err = r.object(v, depth, remember); c == 'u' {
			remember()
		}
	default:
		return nil, badMarshal("a value of type %q", c)
	}
	if err != nil {
		return nil, err
	}
	return v, nil
}

// withIvars reads a string, a symbol or what _dump returned that has
// instance variables, such as an encoding or a time zone.
func (r *marshalReader) withIvars(v *value, depth int) (*value, error) {
	c, err := r.byte()
	if err != nil {
		return nil, err
	}
	v.kind = c
	switch c {
	case ':':
		v.str, err = r.symbolOf(c)
	case '"':
		r.objects = append(r.objects, v)
		v.str, err = r.bytes()
	case 'u':
		err = r.object(v, depth, nil)
	default:
		return nil, badMarshal("instance variables on a %q", c)
	}
	if err != nil {
		return nil, err
	}
	if _, _, err := r.ivars(depth); err != nil {
		return nil, err
	}
	if c == 'u' {
		r.objects = append(r.objects, v)
	}
	return v, nil
}

// collection reads the elements of an array or a hash, '}' being one with
// a default value.
func (r *marshalReader) collection(v *value, depth int) error {
	n, err := r.length()
	if err != nil {
		return err
	}
	if v.kind != '[' {
		n *= 2
	}
	for range n {
		item, err := r.read(depth + 1)
		if err != nil {
			return err
		}
		v.items = append(v.items, item)
	}
	if v.kind == '}' {
		v.kind = '{'
		_, err = r.read(depth + 1)
	}
	return err
}

func (r *marshalReader) object(v *value, depth int, remember func()) error {
	var err error
	if v.class, err = r.symbol(depth); err != nil {
		return err
	}
	// A gemspec is the whole of a document, and holds no other.
	if root := v.kind == 'u' && v.class == "Gem::Specification" && depth == 0; !root && !slices.Contains(marshalClasses[v.kind], v.class) {
		return badMarshal("a value of class %.100q", v.class)
	}
	if v.kind == 'u' {
		// The caller remembers it: its place in the list of objects is
		// after those of its instance variables.
		v.str, err = r.bytes()
		return err
	}
	remember()
	if v.kind == 'o' {
		v.keys, v.items, err = r.ivars(depth)
		return err
	}
	item, err := r.read(depth + 1)
	v.items = []*value{item}
	return err
}

// marshalledGem is what a marshalled gemspec says it is of.
type marshalledGem struct {
	name, version string
	// platforms are what it calls its platform, "ruby" for none.
	platforms []string
}

// Places in the array a Gem::Specification is dumped as.
const (
	specName         = 2
	specVersion      = 3
	specOrigPlatform = 8
	specNewPlatform  = 16
	specFields       = 19
)

// readGemspec reads b, a marshalled Gem::Specification.
func readGemspec(b []byte) (marshalledGem, error) {
	var g marshalledGem
	root, err := readMarshal(b)
	if err != nil {
		return g, err
	}
	if root.kind != 'u' || root.class != "Gem::Specification" {
		return g, badMarshal("a %s%q", root.class, root.kind)
	}
	fields, err := readMarshal([]byte(root.str))
	if err != nil {
		return g, err
	}
	if fields.kind != '[' || len(fields.items) <= specOrigPlatform || len(fields.items) > specFields {
		return g, badMarshal("it does not have the fields of a gemspec")
	}
	at := func(i int) *value {
		if i < len(fields.items) {
			return fields.items[i]
		}
		return &value{kind: '0'}
	}
	if g.name = at(specName).str; at(specName).kind != '"' {
		return g, badMarshal("its name is not a string")
	}
	g.version = at(specVersion).versionString()
	for _, i := range []int{specOrigPlatform, specNewPlatform} {
		g.platforms = append(g.platforms, at(i).platformString())
	}
	return g, nil
}

// versionString is the string of a Gem::Version.
func (v *value) versionString() string {
	switch {
	case v.class != "Gem::Version":
	case v.kind == 'u':
		return v.str
	case v.kind == 'U' && v.items[0].kind == '[' && len(v.items[0].items) > 0:
		return v.items[0].items[0].str
	case v.kind == 'o':
		return v.member("@version").str
	}
	return ""
}

func (v *value) member(key string) *value {
	if i := slices.Index(v.keys, key); i >= 0 {
		return v.items[i]
	}
	return &value{kind: '0'}
}

// platformString is what Gem::Platform#to_s says of v, which is one, a
// string or nil.
func (v *value) platformString() string {
	s := v.str
	if v.kind == 'o' {
		for _, k := range []string{"@cpu", "@os", "@version"} {
			if part := v.member(k); part.str != "" {
				if s != "" {
					s += "-"
				}
				s += part.str
			}
		}
	}
	if s == "" {
		return AnyPlatform
	}
	return s
}

// marshalWriter writes values in the format. It links no two values that
// are the same.
type marshalWriter struct {
	b       []byte
	symbols map[string]int
}

func newMarshalWriter() *marshalWriter {
	return &marshalWriter{b: []byte{4, 8}, symbols: map[string]int{}}
}

func (w *marshalWriter) fixnum(n int) {
	switch {
	case n == 0:
		w.b = append(w.b, 0)
	case n > 0 && n < 123:
		w.b = append(w.b, byte(n+5))
	default: // Positive: nothing here counts below zero.
		var raw []byte
		for ; n > 0; n >>= 8 {
			raw = append(raw, byte(n)) //nolint:gosec // The lowest byte is meant.
		}
		w.b = append(append(w.b, byte(len(raw))), raw...) //nolint:gosec // At most eight.
	}
}

func (w *marshalWriter) symbol(s string) {
	if i, ok := w.symbols[s]; ok {
		w.b = append(w.b, ';')
		w.fixnum(i)
		return
	}
	w.symbols[s] = len(w.symbols)
	w.b = append(w.b, ':')
	w.raw(s)
}

func (w *marshalWriter) raw(s string) {
	w.fixnum(len(s))
	w.b = append(w.b, s...)
}

// string writes s as a UTF-8 string.
func (w *marshalWriter) string(s string) {
	w.b = append(w.b, 'I', '"')
	w.raw(s)
	w.fixnum(1)
	w.symbol("E")
	w.b = append(w.b, 'T')
}

func (w *marshalWriter) optional(s string) {
	if s == "" {
		w.b = append(w.b, '0')
		return
	}
	w.string(s)
}

func (w *marshalWriter) int(n int) {
	w.b = append(w.b, 'i')
	w.fixnum(n)
}

// link refers to the value with number n.
func (w *marshalWriter) link(n int) {
	w.b = append(w.b, '@')
	w.fixnum(n)
}

func (w *marshalWriter) array(n int) {
	w.b = append(w.b, '[')
	w.fixnum(n)
}

func (w *marshalWriter) strings(s []string) {
	w.array(len(s))
	for _, x := range s {
		w.string(x)
	}
}

func (w *marshalWriter) version(v string) {
	w.b = append(w.b, 'U')
	w.symbol("Gem::Version")
	w.array(1)
	w.string(v)
}

func (w *marshalWriter) requirement(r []constraint) {
	w.b = append(w.b, 'U')
	w.symbol("Gem::Requirement")
	w.array(1)
	w.array(len(r))
	for _, c := range r {
		w.array(2)
		w.string(c.Op)
		w.version(c.Version)
	}
}

// time writes t as Time#_dump does.
func (w *marshalWriter) time(t time.Time) {
	t = t.UTC()
	year := t.Year() - 1900
	p := uint32(1)<<31 | 1<<30 | uint32(year)<<14 | uint32(t.Month()-1)<<10 | uint32(t.Day())<<5 | uint32(t.Hour()) //nolint:gosec // Each has its own bits.
	s := uint32(t.Minute())<<26 | uint32(t.Second())<<20                                                            //nolint:gosec // As above.
	w.b = append(w.b, 'I', 'u')
	w.symbol("Time")
	w.raw(string(binary.LittleEndian.AppendUint32(binary.LittleEndian.AppendUint32(nil, p), s)))
	w.fixnum(1)
	w.symbol("zone")
	w.b = append(w.b, 'I', '"')
	w.raw("UTC")
	w.fixnum(1)
	w.symbol("E")
	w.b = append(w.b, 'F')
}

func (w *marshalWriter) dependency(d dependency) {
	w.b = append(w.b, 'o')
	w.symbol("Gem::Dependency")
	w.fixnum(5)
	w.symbol("@name")
	w.string(d.Name)
	w.symbol("@requirement")
	w.requirement(d.Requirement)
	w.symbol("@type")
	w.symbol(d.kind())
	w.symbol("@prerelease")
	w.b = append(w.b, 'F')
	w.symbol("@version_requirements")
	w.requirement(d.Requirement)
}

// platform writes the platform token p as gem keeps it: a string for
// "ruby", a Gem::Platform for others.
func (w *marshalWriter) platform(p string) {
	if p == AnyPlatform {
		w.string(p)
		return
	}
	cpu, system, vers := splitPlatform(p)
	w.b = append(w.b, 'o')
	w.symbol("Gem::Platform")
	w.fixnum(3)
	for _, m := range [][2]string{{"@cpu", cpu}, {"@os", system}, {"@version", vers}} {
		w.symbol(m[0])
		w.optional(m[1])
	}
}

// marshalGemspec returns what Marshal.dump returns for the gemspec g.
func marshalGemspec(g *gemspec) []byte {
	in := newMarshalWriter()
	in.array(specFields)
	in.string(g.RubygemsVersion)
	in.int(g.SpecificationVersion)
	in.string(g.Name)
	in.version(g.Version)
	in.time(g.date())
	in.string(g.Summary)
	in.requirement(g.RequiredRuby)
	in.requirement(g.RequiredRubygems)
	in.string(g.platform())
	in.array(len(g.Dependencies))
	for _, d := range g.Dependencies {
		in.dependency(d)
	}
	in.string("") // rubyforge_project
	if len(g.Email) == 1 {
		in.string(g.Email[0])
	} else {
		in.strings(g.Email)
	}
	in.strings(g.Authors)
	in.optional(g.Description)
	in.optional(g.Homepage)
	in.b = append(in.b, 'T') // has_rdoc
	in.platform(g.platform())
	in.strings(g.Licences)
	in.b = append(in.b, '{')
	in.fixnum(len(g.Metadata))
	for _, k := range sortedKeys(g.Metadata) {
		in.string(k)
		in.string(g.Metadata[k])
	}
	out := newMarshalWriter()
	out.b = append(out.b, 'u')
	out.symbol("Gem::Specification")
	out.raw(string(in.b))
	return out.b
}
