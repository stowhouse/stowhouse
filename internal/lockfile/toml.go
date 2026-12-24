package lockfile

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/stowhouse/stowhouse/internal/toml"
)

// tomlPackage is a [[package]] of uv.lock, poetry.lock or Cargo.lock: the
// strings directly in it by key, those of its source table by "source."
// and their key.
type tomlPackage map[string]string

// tomlPackages passes each [[package]] of b to add.
func tomlPackages(b []byte, add func(p tomlPackage) error) error {
	if !utf8.Valid(b) {
		return errors.New("not UTF-8")
	}
	var p tomlPackage
	n := 0
	flush := func() error {
		if p == nil {
			return nil
		}
		if p["name"] == "" {
			return errors.New("a package without a name")
		}
		if err := add(p); err != nil {
			return fmt.Errorf("package %q: %w", p["name"], err)
		}
		p = nil
		return nil
	}
	err := toml.Walk(string(b), toml.Visitor{
		Table: func(path []string, array bool) error {
			if len(path) != 1 || path[0] != "package" {
				return nil
			}
			if !array {
				return errors.New("package is not an array of tables")
			}
			n++
			if err := flush(); err != nil {
				return err
			}
			p = tomlPackage{}
			return nil
		},
		Key: func(path []string, v string, isString bool) error {
			if path[0] != "package" {
				return nil
			}
			if p == nil {
				return errors.New("package is not an array of tables")
			}
			if len(path) == 1 || len(path) > 3 || len(path) == 3 && path[1] != "source" {
				return nil
			}
			key := strings.Join(path[1:], ".")
			switch key {
			case "name", "version", "source":
				if !isString {
					return fmt.Errorf("%s is not a string", key)
				}
			default:
				if len(path) == 2 {
					return nil
				}
			}
			if _, twice := p[key]; twice {
				return fmt.Errorf("%s given twice", key)
			}
			p[key] = v
			return nil
		},
	})
	if err == nil {
		err = flush()
	}
	if err == nil && n == 0 && strings.TrimSpace(string(b)) == "" {
		return errors.New("the file is empty")
	}
	return err
}

// readUV reads uv.lock. A package's source is an inline table with one key
// that says its kind.
func readUV(b []byte, r *result) error {
	return tomlPackages(b, func(p tomlPackage) error {
		name := p["name"]
		if at, ok := p["source.registry"]; ok {
			if !strings.Contains(at, "://") {
				return r.skip(name, "from a local directory of packages")
			}
			return r.from(at, name, p["version"])
		}
		switch {
		case p["source.git"] != "":
			return r.skip(name, "from git")
		case p["source.url"] != "":
			return r.skip(name, "from a URL")
		case p["source.path"] != "", p["source.directory"] != "", p["source.editable"] != "", p["source.virtual"] != "":
			return r.skip(name, local)
		}
		return errors.New("a source of an unknown kind")
	})
}

// readPoetry reads poetry.lock. A package without a source is PyPI's.
func readPoetry(b []byte, r *result) error {
	return tomlPackages(b, func(p tomlPackage) error {
		name := p["name"]
		switch p["source.type"] {
		case "":
			return r.add(name, p["version"])
		case "legacy": // A repository with a simple index.
			if p["source.url"] == "" {
				return errors.New("a source without a url")
			}
			return r.from(p["source.url"], name, p["version"])
		case "git":
			return r.skip(name, "from git")
		case "url":
			return r.skip(name, "from a URL")
		case "file", "directory":
			return r.skip(name, local)
		}
		return errors.New("a source of an unknown type")
	})
}

// readCargo reads Cargo.lock. A package without a source is a member of
// the workspace or a path dependency. The source of one a source
// replacement serves is still crates.io's.
func readCargo(b []byte, r *result) error {
	return tomlPackages(b, func(p tomlPackage) error {
		name, source := p["name"], p["source"]
		if source == "" {
			return r.skip(name, local)
		}
		if source == "registry+https://github.com/rust-lang/crates.io-index" {
			return r.add(name, p["version"])
		}
		kind, at, ok := strings.Cut(source, "+")
		switch {
		case ok && kind == "git":
			return r.skip(name, "from git")
		case ok && (kind == "registry" || kind == "sparse"):
			return r.from(at, name, p["version"])
		}
		return errors.New("a source of an unknown kind")
	})
}
