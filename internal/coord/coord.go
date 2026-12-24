// Package coord defines package coordinates: the ecosystem-neutral identity
// of one package, or one package version, that every stowhouse component
// downstream of a format handler works on.
//
// Format handlers map ecosystem-specific requests to Coordinates. The policy
// engine, cache, audit log and metrics only ever see Coordinates, which is
// what lets one policy rule apply to npm, PyPI, Go and Cargo alike.
package coord

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
)

// Coordinates identify one package in one ecosystem, optionally pinned to a
// version. The zero value is invalid.
//
// Invariants, enforced by Parse and Validate:
//   - Ecosystem is non-empty, starts with a lowercase letter and contains only
//     lowercase letters and digits.
//   - Name is non-empty, contains no whitespace or control characters, and
//     contains no '@' except possibly as its first character (an npm scope),
//     in which case at least one character follows it.
//   - Version, when set, is non-empty and contains no whitespace or control
//     characters.
//
// Values satisfying these invariants round-trip exactly through String and
// Parse.
type Coordinates struct {
	// Ecosystem names the package format, for example "npm", "pypi", "go",
	// "cargo" or "oci".
	Ecosystem string
	// Name is the ecosystem-native package name, for example "@types/node",
	// "requests" or "golang.org/x/net".
	Name string
	// Version is the ecosystem-native version string. Empty means the
	// Coordinates refer to the package as a whole.
	Version string
}

// ErrInvalid is wrapped by every error returned from Parse and Validate.
var ErrInvalid = errors.New("invalid coordinates")

// Parse parses the textual form "<ecosystem>:<name>[@<version>]".
//
// The ecosystem ends at the first ':'. The version, if present, starts after
// the last '@' that is not the first character of the name, so npm scoped
// names such as "npm:@types/node@22.0.0" parse as expected. Parse performs no
// normalisation: a string it accepts is already canonical.
func Parse(s string) (Coordinates, error) {
	eco, rest, ok := strings.Cut(s, ":")
	if !ok {
		return Coordinates{}, fmt.Errorf("%w: %q has no ':' separating the ecosystem", ErrInvalid, s)
	}
	c := Coordinates{Ecosystem: eco, Name: rest}
	if i := strings.LastIndexByte(rest, '@'); i > 0 {
		c.Name, c.Version = rest[:i], rest[i+1:]
		if c.Version == "" {
			return Coordinates{}, fmt.Errorf("%w: %q has an empty version after '@'", ErrInvalid, s)
		}
	}
	if err := c.Validate(); err != nil {
		return Coordinates{}, err
	}
	return c, nil
}

// String returns the canonical textual form accepted by Parse.
func (c Coordinates) String() string {
	if c.Version == "" {
		return c.Ecosystem + ":" + c.Name
	}
	return c.Ecosystem + ":" + c.Name + "@" + c.Version
}

// Validate reports whether c satisfies the invariants documented on
// Coordinates. Format handlers that build Coordinates directly rather than
// through Parse should call it before handing them downstream.
func (c Coordinates) Validate() error {
	if err := validateEcosystem(c.Ecosystem); err != nil {
		return err
	}
	if err := validateName(c.Name); err != nil {
		return err
	}
	if c.Version != "" && !isToken(c.Version) {
		return fmt.Errorf("%w: version %q contains whitespace or control characters", ErrInvalid, c.Version)
	}
	return nil
}

func validateEcosystem(eco string) error {
	if eco == "" {
		return fmt.Errorf("%w: empty ecosystem", ErrInvalid)
	}
	for i, r := range eco {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= '0' && r <= '9' && i > 0:
		default:
			return fmt.Errorf("%w: ecosystem %q must be lowercase letters and digits, starting with a letter", ErrInvalid, eco)
		}
	}
	return nil
}

func validateName(name string) error {
	if name == "" {
		return fmt.Errorf("%w: empty name", ErrInvalid)
	}
	if !isToken(name) {
		return fmt.Errorf("%w: name %q contains whitespace or control characters", ErrInvalid, name)
	}
	if strings.IndexByte(name[1:], '@') >= 0 {
		return fmt.Errorf("%w: name %q contains '@' after its first character", ErrInvalid, name)
	}
	if name == "@" {
		return fmt.Errorf("%w: name %q is a scope marker with no name", ErrInvalid, name)
	}
	return nil
}

// isToken reports whether s is non-empty and free of whitespace and control
// characters, including invalid UTF-8, which ranges over as U+FFFD but is
// rejected here so that a stored name is always valid UTF-8.
func isToken(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		if r == unicode.ReplacementChar {
			// Either a literal U+FFFD (3 bytes) or an invalid byte (1 byte).
			if !strings.HasPrefix(s[i:], "�") {
				return false
			}
		}
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return false
		}
	}
	return true
}
