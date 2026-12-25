package inspect

import (
	"encoding/json"
	"regexp"
	"sort"
	"strings"
)

// parsePythonMetadata reads the core metadata of an installed Python
// distribution (*.dist-info/METADATA, *.egg-info/PKG-INFO): the headers
// before the first empty line.
func parsePythonMetadata(data []byte) []Component {
	var name, version, expr, licence string
	done := false
	lines(data, func(l string) {
		if done || l == "" {
			done = true
			return
		}
		key, value, ok := strings.Cut(l, ":")
		if !ok || l[0] == ' ' || l[0] == '\t' {
			return
		}
		value = strings.TrimSpace(value)
		switch strings.ToLower(key) {
		case "name":
			name = value
		case "version":
			version = value
		case "license-expression":
			expr = value
		case "license":
			licence = value
		}
	})
	if !okField(name, version) {
		return nil
	}
	c := Component{Type: typePyPI, Name: name, Version: version, PURL: purl(typePyPI, pep503(name), version)}
	// License is free text, often the whole licence; a short single line
	// is taken for its name.
	switch {
	case okField(expr):
		c.Licences = []string{expr}
	case okField(licence) && len(licence) <= 64 && !strings.EqualFold(licence, "unknown"):
		c.Licences = []string{licence}
	}
	return []Component{c}
}

// licenceField is a "license" member of package.json or installed.json: a
// string, an object with a type, or a list of either.
type licenceField []string

func (l *licenceField) UnmarshalJSON(data []byte) error {
	var s string
	var o struct {
		Type string `json:"type"`
	}
	var list []json.RawMessage
	switch {
	case json.Unmarshal(data, &s) == nil:
		if okField(s) {
			*l = append(*l, s)
		}
	case json.Unmarshal(data, &o) == nil:
		if okField(o.Type) {
			*l = append(*l, o.Type)
		}
	case json.Unmarshal(data, &list) == nil:
		for _, e := range list[:min(len(list), 8)] {
			var inner licenceField
			if inner.UnmarshalJSON(e) == nil {
				*l = append(*l, inner...)
			}
		}
	}
	return nil
}

// text is a JSON string, or "" for a value of another type: a field that
// is not what it should be makes no package and no error.
type text string

func (t *text) UnmarshalJSON(data []byte) error {
	var s string
	if json.Unmarshal(data, &s) == nil {
		*t = text(s)
	}
	return nil
}

// parsePackageJSON reads the package.json of an installed npm package.
func parsePackageJSON(data []byte) []Component {
	var p struct {
		Name    text         `json:"name"`
		Version text         `json:"version"`
		License licenceField `json:"license"`
	}
	if json.Unmarshal(data, &p) != nil || !okField(string(p.Name), string(p.Version)) {
		return nil
	}
	name := string(p.Name)
	if strings.Count(name, "/") > 1 || strings.Contains(name, "/") != strings.HasPrefix(name, "@") {
		return nil
	}
	return []Component{{Type: typeNPM, Name: name, Version: string(p.Version), PURL: purl(typeNPM, name, string(p.Version)), Licences: p.License}}
}

// parseDepsJSON reads a .NET dependency file (*.deps.json): the libraries
// of type "package", keyed "<id>/<version>".
func parseDepsJSON(data []byte) []Component {
	var d struct {
		Libraries map[string]struct {
			Type text `json:"type"`
		} `json:"libraries"`
	}
	if json.Unmarshal(data, &d) != nil {
		return nil
	}
	var out []Component
	for key, lib := range d.Libraries {
		name, version, ok := strings.Cut(key, "/")
		if !ok || !strings.EqualFold(string(lib.Type), "package") || !okField(name, version) || strings.Contains(version, "/") {
			continue
		}
		out = append(out, Component{Type: typeNuGet, Name: name, Version: version, PURL: purl(typeNuGet, name, version)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PURL < out[j].PURL })
	return out
}

// parseComposerInstalled reads Composer's vendor/composer/installed.json:
// {"packages": [...]} since Composer 2, the list itself before.
func parseComposerInstalled(data []byte) []Component {
	type pkg struct {
		Name    text         `json:"name"`
		Version text         `json:"version"`
		License licenceField `json:"license"`
	}
	var v2 struct {
		Packages []pkg `json:"packages"`
	}
	var list []pkg
	if json.Unmarshal(data, &v2) == nil && v2.Packages != nil {
		list = v2.Packages
	} else if json.Unmarshal(data, &list) != nil {
		return nil
	}
	var out []Component
	for _, p := range list {
		name, version := string(p.Name), strings.TrimPrefix(string(p.Version), "v")
		if !okField(name, version) || strings.Count(name, "/") != 1 {
			continue
		}
		out = append(out, Component{Type: typeComposer, Name: name, Version: version, PURL: purl(typeComposer, strings.ToLower(name), version), Licences: p.License})
	}
	return out
}

// A gemspec as RubyGems writes it for an installed gem: Ruby source with
// the name and version as string literals.
var (
	gemName    = regexp.MustCompile(`(?m)^\s*\w+\.name\s*=\s*["']([^"'\\]+)["']`)
	gemVersion = regexp.MustCompile(`(?m)^\s*\w+\.version\s*=\s*(?:Gem::Version\.new\(\s*)?["']([^"'\\]+)["']`)
	gemLicence = regexp.MustCompile(`(?m)^\s*\w+\.licenses\s*=\s*\[\s*["']([^"'\\]+)["']`)
)

// parseGemspec reads an installed gem's specification
// (specifications/<name>-<version>.gemspec).
func parseGemspec(data []byte) []Component {
	if len(data) > 1<<20 {
		data = data[:1<<20]
	}
	n, v := gemName.FindSubmatch(data), gemVersion.FindSubmatch(data)
	if n == nil || v == nil || !okField(string(n[1]), string(v[1])) {
		return nil
	}
	c := Component{Type: typeGem, Name: string(n[1]), Version: string(v[1]), PURL: purl(typeGem, string(n[1]), string(v[1]))}
	if l := gemLicence.FindSubmatch(data); l != nil && okField(string(l[1])) {
		c.Licences = []string{string(l[1])}
	}
	return []Component{c}
}
