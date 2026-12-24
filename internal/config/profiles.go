package config

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// Profile is a named set of repositories, one for each format, normally the
// groups: what an agent sandbox or a CI runner is pointed at (ADR 0135).
// GET /api/v1/profiles/{name}/client-config answers the client configuration
// of all of them at once. It grants nothing and carries no rules: who may
// read a repository, and what policy it has, stay with the repository.
type Profile struct {
	// Name is in the syntax of a repository's name. Unique.
	Name string `yaml:"name"`
	// Repositories maps a format ("npm", "pypi", ...) to the repository
	// clients of that format use. One the file does not declare must be a
	// runtime repository; it need not exist yet.
	Repositories map[string]string `yaml:"repositories"`
}

// profileFormats are the formats a profile may have a repository of: all.
var profileFormats = append(slices.Clone(packageListFormats), FormatGeneric)

// Profile returns the profile called name.
func (c *Config) Profile(name string) (Profile, bool) {
	i := slices.IndexFunc(c.Profiles, func(p Profile) bool { return p.Name == name })
	if i < 0 {
		return Profile{}, false
	}
	return c.Profiles[i], true
}

// profiles validates profiles.
func (v *validator) profiles(c *Config) {
	seen := map[string]bool{}
	for i, p := range c.Profiles {
		path := fmt.Sprintf("profiles[%d]", i)
		if msg := checkName(p.Name); msg != "" {
			v.add(path+".name", "%s", msg)
		} else if seen[p.Name] {
			v.add(path+".name", "%q is listed twice", p.Name)
		}
		seen[p.Name] = true
		if len(p.Repositories) == 0 {
			v.add(path+".repositories", "required: the repository to use for each format, such as {npm: npm-all}")
		}
		for _, format := range slices.Sorted(maps.Keys(p.Repositories)) {
			name, at := p.Repositories[format], path+".repositories."+format
			if !slices.Contains(profileFormats, format) {
				v.add(at, "unknown format %q; there are %s", format, strings.Join(profileFormats, ", "))
				continue
			}
			if msg := checkName(name); msg != "" {
				v.add(at, "%s", msg)
				continue
			}
			j := slices.IndexFunc(c.Repositories, func(r Repository) bool { return r.Name == name })
			switch {
			case j >= 0 && c.Repositories[j].Format != format:
				v.add(at, "repository %q has format %s", name, c.Repositories[j].Format)
			case j < 0 && !c.RuntimeRepositories.Enabled:
				v.add(at, "no repository %q", name)
			}
		}
	}
}
