package meta

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"unicode"
	"unicode/utf8"
)

// Bounds on the properties of one version or file (ADR 0098). They travel
// in replication pages and are read with every listing of a package.
const (
	MaxProperties          = 32
	MaxPropertyKeyBytes    = 64
	MaxPropertyValueBytes  = 1024
	MaxPropertiesTotalSize = 8 << 10
	// MaxPropertyTerms is how many properties one asset search takes.
	MaxPropertyTerms = 5
)

// Properties describe a hosted version, or a hosted file of no version, in
// its publisher's own words (ADR 0098): a build number, a commit, a ticket.
// Nothing in stowhouse decides by them: whoever may publish a package may
// write them, so a rule that read them would be the publisher's to satisfy.
type Properties map[string]string

// CheckPropertyKey returns an error wrapping ErrInvalid unless key can name
// a property: 1 to MaxPropertyKeyBytes ASCII letters, digits, ".", "_" and
// "-", the first a letter or digit. There is no "=" in it, which parts key
// and value in a search.
func CheckPropertyKey(key string) error {
	if key == "" || len(key) > MaxPropertyKeyBytes {
		return invalid("property key %.80q must have 1 to %d characters", key, MaxPropertyKeyBytes)
	}
	for i := range len(key) {
		c := key[i]
		alnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if !alnum && (i == 0 || c != '.' && c != '_' && c != '-') {
			return invalid(`property key %q: use letters, digits, ".", "_" and "-", and begin with a letter or digit`, key)
		}
	}
	return nil
}

// CheckPropertyValue returns an error wrapping ErrInvalid unless v can be
// the value of key: at most MaxPropertyValueBytes of printable text. Line
// breaks, other control characters and the invisible ones that reorder text
// are refused, so a value looks the same in a terminal, a log and a page.
// The error does not repeat the value.
func CheckPropertyValue(key, v string) error {
	if len(v) > MaxPropertyValueBytes {
		return invalid("property %s: the value has %d bytes, and at most %d are taken", key, len(v), MaxPropertyValueBytes)
	}
	if !utf8.ValidString(v) {
		return invalid("property %s: the value is not valid UTF-8", key)
	}
	for _, r := range v {
		if !unicode.IsPrint(r) {
			return invalid("property %s: the value has the character %U; only printable text is taken", key, r)
		}
	}
	return nil
}

// Validate checks the bounds and every key and value, and returns an error
// wrapping ErrInvalid. Stores call it; callers need not.
func (p Properties) Validate() error {
	if len(p) > MaxProperties {
		return invalid("%d properties, and at most %d are taken", len(p), MaxProperties)
	}
	size := 0
	for _, k := range p.Keys() {
		if err := CheckPropertyKey(k); err != nil {
			return err
		}
		if err := CheckPropertyValue(k, p[k]); err != nil {
			return err
		}
		size += len(k) + len(p[k])
	}
	if size > MaxPropertiesTotalSize {
		return invalid("the properties have %d bytes together, and at most %d are taken", size, MaxPropertiesTotalSize)
	}
	return nil
}

// Keys returns the keys in byte order.
func (p Properties) Keys() []string { return slices.Sorted(maps.Keys(p)) }

// PropertyChange is a change of one version's or file's properties. What it
// does not name stays, so that two pipelines that each write their own keys
// do not undo each other.
type PropertyChange struct {
	// Set are the properties to write and Remove the keys to drop, where
	// they exist.
	Set    Properties
	Remove []string
	// Replace drops every property that is not in Set.
	Replace bool
}

// Apply returns what c makes of p and whether that differs from p, or an
// error wrapping ErrInvalid. p is not changed. Stores call it with the row
// locked.
func (c PropertyChange) Apply(p Properties) (Properties, bool, error) {
	next := Properties{}
	if !c.Replace {
		maps.Copy(next, p)
	}
	for _, k := range c.Remove {
		if err := CheckPropertyKey(k); err != nil {
			return nil, false, err
		}
		delete(next, k)
	}
	if err := c.Set.Validate(); err != nil {
		return nil, false, err
	}
	maps.Copy(next, c.Set)
	if err := next.Validate(); err != nil {
		// Not err's numbers: whoever writes may not be allowed to read what
		// is there.
		return nil, false, invalid("with the properties that are there already these are too many: at most %d, of %d bytes together, are taken",
			MaxProperties, MaxPropertiesTotalSize)
	}
	return next, !maps.Equal(p, next), nil
}

// PropertyResult is what ChangeHostedProperties did.
type PropertyResult struct {
	// Properties are the properties now, never nil, and Before those it
	// found.
	Properties, Before Properties
	// Changed is false when they were so already, and nothing was written.
	Changed bool
}

// HostedProperties stores the properties of hosted versions and files. They
// are read with their version or file (HostedVersion, HostedFile), deleted
// with it, and copied by a promotion. Publishing a version again (Redeploy)
// starts it with the publish's own, and so does replacing one of its files
// with other bytes: what was said of the old bytes is not said of the new. A
// publish of the same files that has none of its own (nil) leaves them.
type HostedProperties interface {
	// ChangeHostedProperties applies c to the version of package name, or
	// with version "" to the file of no version at the path name. A
	// missing one is an error wrapping ErrNotFound, a change over the
	// bounds one wrapping ErrInvalid.
	ChangeHostedProperties(ctx context.Context, repo, name, version string, c PropertyChange) (PropertyResult, error)
}

// propertiesToDB is p as a properties column stores it: NULL for none.
func propertiesToDB(p Properties) (any, error) {
	if len(p) == 0 {
		return nil, nil
	}
	return json.Marshal(p)
}

// propertiesFromDB reads a properties column.
func propertiesFromDB(b []byte) (Properties, error) {
	if len(b) == 0 {
		return nil, nil
	}
	var p Properties
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("meta: stored properties: %w", err)
	}
	return p, nil
}
