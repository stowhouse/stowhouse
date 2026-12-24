package lockfile

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// object is a JSON object by its exact keys: encoding/json matches the
// fields of a struct whatever their case, which npm does not.
type object map[string]json.RawMessage

// str returns the string at key, "" when there is none.
func (o object) str(key string) (string, error) {
	raw, ok := o[key]
	if !ok {
		return "", nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", fmt.Errorf("%s is not a string", key)
	}
	return s, nil
}

func (o object) isTrue(key string) bool { return string(o[key]) == "true" }

// readNPM reads package-lock.json of lockfileVersion 2 or 3: its packages
// member, by where each package is installed.
func readNPM(b []byte, r *result) error {
	var top object
	if err := json.Unmarshal(b, &top); err != nil {
		return err
	}
	if v := string(top["lockfileVersion"]); v != "2" && v != "3" {
		return errors.New("lockfileVersion is not 2 or 3; npm 7 or later writes one with `npm install --package-lock-only`")
	}
	var packages map[string]object
	if err := json.Unmarshal(top["packages"], &packages); err != nil {
		return fmt.Errorf("packages: %w", err)
	}
	for _, at := range slices.Sorted(maps.Keys(packages)) {
		if at == "" {
			continue // The project.
		}
		if err := readNPMPackage(at, packages[at], r); err != nil {
			return fmt.Errorf("packages[%q]: %w", at, err)
		}
	}
	return nil
}

func readNPMPackage(at string, p object, r *result) error {
	const dir = "node_modules/"
	i := strings.LastIndex(at, dir)
	if i < 0 || p.isTrue("link") {
		return r.skip(at, local)
	}
	name, err := p.str("name") // Set where it is not the directory's: an alias.
	if err != nil {
		return err
	}
	if name == "" {
		name = at[i+len(dir):]
	}
	version, err := p.str("version")
	if err != nil {
		return err
	}
	resolved, err := p.str("resolved")
	switch {
	case err != nil:
		return err
	case p.isTrue("inBundle"):
		return r.skip(name, "bundled in the archive of another package")
	case resolved == "" && version == "":
		return r.skip(name, "without a version")
	}
	return r.fromNPM(resolved, name, version)
}

// maxYAMLBytes bounds a YAML lockfile, whose nodes take 150 times the
// memory of their text at worst.
const maxYAMLBytes = 8 << 20

// readPNPM reads pnpm-lock.yaml of lockfileVersion 6 or 9: the keys of its
// packages member and where each is from.
func readPNPM(b []byte, r *result) error {
	if len(b) > maxYAMLBytes {
		return fmt.Errorf("larger than %d MiB", maxYAMLBytes>>20)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return err
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 {
		return errors.New("not one YAML document")
	}
	top, err := mapping(doc.Content[0])
	if err != nil {
		return err
	}
	if v := scalar(top["lockfileVersion"]); v != "9.0" && v != "6.0" && v != "6.1" {
		return errors.New("lockfileVersion is not 6 or 9; pnpm 8 or later writes one with `pnpm install --lockfile-only`")
	}
	node := top["packages"]
	if node == nil {
		return nil // Nothing is installed.
	}
	packages, err := mapping(node)
	if err != nil {
		return fmt.Errorf("packages: %w", err)
	}
	for _, key := range slices.Sorted(maps.Keys(packages)) {
		if err := readPNPMPackage(key, packages[key], r); err != nil {
			return fmt.Errorf("packages[%q]: %w", key, err)
		}
	}
	return nil
}

func readPNPMPackage(key string, n *yaml.Node, r *result) error {
	p, err := mapping(n)
	if err != nil {
		return err
	}
	// "/@types/node@22.0.0(peer@1.0.0)" in version 6, without the slash in
	// 9, where the peers are elsewhere.
	id, _, _ := strings.Cut(strings.TrimPrefix(key, "/"), "(")
	name, version := id, ""
	if len(id) > 1 {
		if i := strings.Index(id[1:], "@"); i >= 0 {
			name, version = id[:i+1], id[i+2:]
		}
	}
	if p["resolution"] == nil {
		return errors.New("no resolution")
	}
	res, err := mapping(p["resolution"])
	if err != nil {
		return fmt.Errorf("resolution: %w", err)
	}
	switch {
	case res["type"] != nil && scalar(res["type"]) == "git" || res["repo"] != nil:
		return r.skip(name, "from git")
	case res["directory"] != nil || strings.HasPrefix(version, "file:"):
		return r.skip(name, local)
	case strings.Contains(version, ":") || version == "":
		return r.skip(name, "from a URL")
	}
	return r.fromNPM(scalar(res["tarball"]), name, version)
}

// mapping returns n's members. An alias is refused: it could make a small
// file a large one, and pnpm writes none.
func mapping(n *yaml.Node) (map[string]*yaml.Node, error) {
	if n.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("line %d: not a mapping", n.Line)
	}
	out := make(map[string]*yaml.Node, len(n.Content)/2)
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		if k.Kind != yaml.ScalarNode || v.Kind == yaml.AliasNode {
			return nil, fmt.Errorf("line %d: an alias or a key that is not a string", k.Line)
		}
		if out[k.Value] != nil {
			return nil, fmt.Errorf("line %d: key %q given twice", k.Line, k.Value)
		}
		out[k.Value] = v
	}
	return out, nil
}

// scalar returns n's text, "" when it is nil or no scalar.
func scalar(n *yaml.Node) string {
	if n == nil || n.Kind != yaml.ScalarNode {
		return ""
	}
	return n.Value
}
