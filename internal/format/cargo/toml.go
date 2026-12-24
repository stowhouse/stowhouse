package cargo

import (
	"fmt"
	"slices"

	"github.com/stowhouse/stowhouse/internal/toml"
)

// maxTOMLDepth bounds the nesting of a Cargo.toml manifestLicence reads,
// and errTOML is wrapped by its errors.
const maxTOMLDepth = toml.MaxDepth

var errTOML = toml.ErrSyntax

// manifestLicence returns the package.license string of a Cargo.toml, or
// "" when it has none. A "license" inside a multi-line string or another
// table is never mistaken for the key, and one given twice is an error, as
// in TOML.
func manifestLicence(doc string) (string, error) { return manifestString(doc, "license") }

// manifestString returns the string package.<key> of a Cargo.toml, or ""
// when it has none.
func manifestString(doc, key string) (string, error) {
	var val *string
	err := toml.Walk(doc, toml.Visitor{Key: func(path []string, v string, isString bool) error {
		if !slices.Equal(path, []string{"package", key}) {
			return nil
		}
		switch {
		case val != nil:
			return fmt.Errorf("package.%s given twice", key)
		case !isString:
			return fmt.Errorf("package.%s is not a string", key)
		}
		val = &v
		return nil
	}})
	if err != nil {
		return "", err
	}
	if val == nil {
		return "", nil
	}
	return *val, nil
}
