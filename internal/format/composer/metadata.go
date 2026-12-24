package composer

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/version"
)

// A package's metadata document is
//
//	{"packages": {"<name>": [{version}, ...]}, "minified": "composer/2.0"}
//
// Minified, each version has only the members that differ from those of the
// version before it, and "__unset" for one that it does not have.

const (
	minifiedForm = "composer/2.0"
	unset        = `"__unset"`

	// maxMetadataBytes bounds a metadata document. The largest on Packagist
	// are some 5 MiB.
	maxMetadataBytes = 64 << 20
	// maxVersions bounds the versions in a document, and maxMembers the
	// members of all of them together when it is expanded, since a small
	// document can stand for a large one.
	maxVersions = 50_000
	maxMembers  = 5_000_000
)

// errMalformed is wrapped by the errors of an upstream document that is not
// what the protocol says.
var errMalformed = errors.New("the upstream repository answered something this proxy cannot use")

func malformed(msg string, args ...any) error {
	return fmt.Errorf("%w: "+msg, append([]any{errMalformed}, args...)...)
}

// members are those of a JSON object, by name.
type members map[string]json.RawMessage

// str returns the string member k, "" for one that is no string.
func (m members) str(k string) string {
	var s string
	if raw := m[k]; len(raw) > 0 && raw[0] == '"' && json.Unmarshal(raw, &s) != nil {
		return ""
	}
	return s
}

func quoted(s string) json.RawMessage {
	b, _ := json.Marshal(s)
	return b
}

// document is a metadata document as this package reads one.
type document struct {
	Packages   map[string][]members `json:"packages"`
	Minified   string               `json:"minified"`
	Advisories json.RawMessage      `json:"security-advisories"`
}

// parseDocument reads the metadata of a package, and expands it.
func parseDocument(r io.Reader, name string) (versions []members, advisories json.RawMessage, err error) {
	b, err := io.ReadAll(io.LimitReader(r, maxMetadataBytes+1))
	if err != nil {
		return nil, nil, err
	}
	if len(b) > maxMetadataBytes {
		return nil, nil, malformed("the metadata of %s is larger than %d bytes", name, maxMetadataBytes)
	}
	var d document
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, nil, malformed("the metadata of %s: %w", name, err)
	}
	versions, ok := d.Packages[name]
	if !ok {
		// A repository may spell the name with capitals.
		for _, n := range slices.Sorted(maps.Keys(d.Packages)) {
			if strings.EqualFold(n, name) {
				versions, ok = d.Packages[n], true
				break
			}
		}
	}
	if !ok {
		return nil, nil, malformed("the metadata of %s is of another package", name)
	}
	if len(versions) > maxVersions {
		return nil, nil, malformed("%s has more than %d versions", name, maxVersions)
	}
	if d.Minified != "" && d.Minified != minifiedForm {
		return nil, nil, malformed("the metadata of %s is minified as %.40q", name, d.Minified)
	}
	if d.Minified != "" {
		if versions, err = expand(versions); err != nil {
			return nil, nil, malformed("the metadata of %s: %w", name, err)
		}
	}
	return versions, checkAdvisories(d.Advisories), nil
}

// expand undoes minify.
func expand(diffs []members) ([]members, error) {
	out := make([]members, len(diffs))
	total := 0
	var last members
	for i, d := range diffs {
		m := maps.Clone(last)
		if m == nil {
			m = members{}
		}
		for k, v := range d {
			if string(v) == unset {
				delete(m, k)
			} else {
				m[k] = v
			}
		}
		if total += len(m); total > maxMembers {
			return nil, fmt.Errorf("more than %d members", maxMembers)
		}
		out[i], last = m, m
	}
	return out, nil
}

// minify returns versions with only what each has other than the one before.
func minify(versions []members) []members {
	out := make([]members, len(versions))
	var last members
	for i, m := range versions {
		d := members{}
		for k, v := range m {
			if old, ok := last[k]; !ok || !bytes.Equal(old, v) {
				d[k] = v
			}
		}
		for k := range last {
			if _, ok := m[k]; !ok {
				d[k] = json.RawMessage(unset)
			}
		}
		out[i], last = d, m
	}
	return out
}

// encode writes the metadata of a package. warning is for Composer to
// print, unless it is "".
func encode(name string, diffs []members, advisories json.RawMessage, warning string) ([]byte, error) {
	if diffs == nil {
		diffs = []members{}
	}
	b, err := json.Marshal(struct {
		Packages   map[string][]members `json:"packages"`
		Minified   string               `json:"minified"`
		Advisories json.RawMessage      `json:"security-advisories,omitempty"`
		Warning    string               `json:"warning,omitempty"`
	}{map[string][]members{name: diffs}, minifiedForm, advisories, warning})
	return append(b, '\n'), err
}

// checkAdvisories returns raw, the advisories that come with a package's
// metadata, with only the members the protocol has, or nil when there are
// none.
func checkAdvisories(raw json.RawMessage) json.RawMessage {
	var list []struct {
		ID       string `json:"advisoryId"`
		Affected string `json:"affectedVersions"`
	}
	if len(raw) == 0 || json.Unmarshal(raw, &list) != nil || list == nil {
		return nil
	}
	b, err := json.Marshal(list)
	if err != nil {
		return nil
	}
	return b
}

// dist is where a version's archive is.
type dist struct {
	Type      string `json:"type"`
	URL       string `json:"url"`
	Reference string `json:"reference"`
	SHASum    string `json:"shasum"`
}

var (
	commitRule = regexp.MustCompile(`^[0-9a-f]{40,64}$`)
	sha1Rule   = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// id tells the archive from others of the version, now or later.
func (d dist) id() string {
	ref := d.Reference
	if !commitRule.MatchString(ref) {
		of := "reference " + ref
		switch {
		case ref != "":
		case d.SHASum != "":
			of = "sha1 " + d.SHASum
		default:
			of = "url " + d.URL
		}
		sum := sha256.Sum256([]byte(of))
		ref = "h" + hex.EncodeToString(sum[:20])
	}
	if d.SHASum != "" {
		ref += "-" + d.SHASum
	}
	return ref
}

// release is a version of a package that a proxy can serve.
type release struct {
	members members
	version string
	// dist is where the upstream has the zip; nil for a metapackage, which
	// has none.
	dist *dist
	id   string
	info policy.VersionInfo
}

func (rel *release) coords() coord.Coordinates { return rel.info.Coordinates }

// notServed are the members of a version that are not passed on. source is
// a git repository, which a client would take the package from past this
// server; transport-options would change how it fetches the zip, and
// notification-url where it reports the installation to.
var notServed = []string{"source", "transport-options", "notification-url", "installation-source"}

var errNoZip = errors.New("it has no zip, only a source repository or another kind of archive")

// readRelease reads m, a version of name, whose URLs are relative to
// origin. m is changed to what is served, except for its dist.
func readRelease(name string, m members, origin string) (*release, error) {
	if n := m.str("name"); n != "" && !strings.EqualFold(n, name) {
		return nil, fmt.Errorf("it is of %.200q", n)
	}
	rel := &release{members: m, version: m.str("version")}
	if !validVersion(rel.version) {
		return nil, fmt.Errorf("its version %.200q is not one", rel.version)
	}
	norm, err := version.NormalizeComposer(rel.version)
	if err != nil {
		return nil, err
	}
	// Composer decides by the normalized version, and policy by the other.
	if n := m.str("version_normalized"); n != "" && !sameNormalized(n, norm) {
		return nil, fmt.Errorf("its version is %.200q, and normalized %.200q", rel.version, n)
	}
	m["version_normalized"] = quoted(norm)
	m["name"] = quoted(name)
	for _, k := range notServed {
		delete(m, k)
	}
	vers := rel.version
	if raw := m["dist"]; len(raw) > 0 && string(raw) != "null" {
		d := &dist{}
		if err := json.Unmarshal(raw, d); err != nil || d.URL == "" || d.Type != "zip" {
			return nil, errNoZip
		}
		if strings.HasPrefix(d.URL, "/") {
			d.URL = origin + d.URL
		}
		if d.SHASum = strings.ToLower(d.SHASum); d.SHASum != "" && !sha1Rule.MatchString(d.SHASum) {
			return nil, fmt.Errorf("its shasum %.100q is no SHA-1", d.SHASum)
		}
		rel.dist, rel.id = d, d.id()
	} else if m.str("type") != "metapackage" {
		return nil, errNoZip
	}
	if version.ComposerBranch(vers) {
		// A metapackage's branch is known by what it requires.
		id := rel.id
		if id == "" {
			b, err := json.Marshal(m)
			if err != nil {
				return nil, err
			}
			sum := sha256.Sum256(b)
			id = "h" + hex.EncodeToString(sum[:20])
		}
		vers += "#" + referenceOf(id)
	}
	rel.info = policy.VersionInfo{Coordinates: coords(name, vers), Licences: licences(m["license"])}
	if err := rel.info.Coordinates.Validate(); err != nil {
		return nil, err
	}
	rel.info.Published, rel.info.CountFromFirstSeen = published(m)
	return rel, nil
}

// sameNormalized reports whether a repository's version_normalized got
// stands for want, which is ours. Older ones write the default branch as
// "9999999-dev".
func sameNormalized(got, want string) bool {
	if got == want {
		return true
	}
	return got == "9999999-dev" && strings.HasPrefix(want, "dev-")
}

// published returns the publish time of a version. "time" is when its commit
// was made, by the author's own clock. "published-time" is when the
// repository first saw it, which Packagist says and few others do. Without
// it the time this server first saw the version counts too.
func published(m members) (t time.Time, countFromFirstSeen bool) {
	t, _ = time.Parse(time.RFC3339, m.str("time"))
	seen, err := time.Parse(time.RFC3339, m.str("published-time"))
	if err != nil {
		return t, true
	}
	if seen.After(t) {
		t = seen
	}
	return t, false
}

// setDist points the version at the zip that base, a repository's URL, has
// of it.
func (rel *release) setDist(name, base string) {
	if rel.dist == nil {
		delete(rel.members, "dist")
		return
	}
	b, _ := json.Marshal(dist{Type: "zip", URL: base + "/" + escapePath(distPath(name, rel.version, rel.id)), Reference: rel.dist.Reference, SHASum: rel.dist.SHASum})
	rel.members["dist"] = b
}

// standIns are the members by which a package says that it is another one
// too: Composer then does not install that one.
var standIns = []string{"replace", "provide"}

// withoutStandIns removes from the provide and replace members of versions
// every name that not says it may not stand in for.
func withoutStandIns(versions []members, not func(name string) bool) {
	done := map[string]json.RawMessage{}
	for _, m := range versions {
		for _, k := range standIns {
			raw, ok := m[k]
			if !ok || string(raw) == unset {
				continue
			}
			out, ok := done[string(raw)]
			if !ok {
				out = removeNames(raw, not)
				done[string(raw)] = out
			}
			m[k] = out
		}
	}
}

func removeNames(raw json.RawMessage, not func(name string) bool) json.RawMessage {
	var links members
	if json.Unmarshal(raw, &links) != nil {
		// An empty PHP array, or nothing Composer reads.
		return json.RawMessage("[]")
	}
	n := len(links)
	maps.DeleteFunc(links, func(name string, _ json.RawMessage) bool { return not(strings.ToLower(name)) })
	if len(links) == n {
		return raw
	}
	b, err := json.Marshal(links)
	if err != nil {
		return json.RawMessage("[]")
	}
	return b
}

// standInNames are the names that versions stand in for.
func standInNames(versions []members) []string {
	names, done := map[string]bool{}, map[string]bool{}
	for _, m := range versions {
		for _, k := range standIns {
			raw := string(m[k])
			if raw == "" || done[raw] {
				continue
			}
			done[raw] = true
			var links members
			if json.Unmarshal(m[k], &links) != nil {
				continue
			}
			for n := range links {
				names[strings.ToLower(n)] = true
			}
		}
	}
	return slices.Sorted(maps.Keys(names))
}

// licences reads the license member as SPDX: a string, or a list of which
// the user may choose.
func licences(raw json.RawMessage) []string {
	var list []string
	if json.Unmarshal(raw, &list) != nil {
		var one string
		if json.Unmarshal(raw, &one) != nil {
			return nil
		}
		list = []string{one}
	}
	var out []string
	for _, l := range list {
		if l = strings.TrimSpace(l); l != "" {
			// Composer's documentation writes "(MIT or GPL-3.0-or-later)".
			out = append(out, spdxWords(l))
		}
	}
	if len(out) < 2 {
		return out
	}
	for i, l := range out {
		if strings.ContainsAny(l, " \t") {
			out[i] = "(" + l + ")"
		}
	}
	return []string{strings.Join(out, " OR ")}
}

// spdxWords writes the operators of an expression in capitals.
func spdxWords(l string) string {
	f := strings.Split(l, " ")
	for i, w := range f {
		switch up := strings.ToUpper(w); up {
		case "OR", "AND", "WITH":
			f[i] = up
		}
	}
	return strings.Join(f, " ")
}

// newest returns the highest version among vs, a release before anything
// else, or "" when there is none that has a place in the order.
func newest(vs []string) string {
	best := ""
	for _, v := range vs {
		if best == "" {
			if _, err := version.CompareComposer(v, v); err == nil {
				best = v
			}
			continue
		}
		c, err := version.CompareComposer(v, best)
		if err != nil {
			continue
		}
		if s, b := version.ComposerStable(v), version.ComposerStable(best); s && !b || s == b && c > 0 {
			best = v
		}
	}
	return best
}
