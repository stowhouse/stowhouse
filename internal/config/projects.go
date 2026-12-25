package config

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
)

// Projects configures projects (ADR 0156): sets of repositories with an
// administrator of their own. The projects themselves, their repositories
// and their members are made at runtime, through the admin API and the web
// UI; this block turns them on and says what a project's administrator may
// make.
type Projects struct {
	// Enabled lets projects be made and lets their memberships count.
	// Default false: nobody but an admin administers anything, as before,
	// and a membership stored earlier gives nothing. It needs
	// auth.repository_roles.enabled, whose bindings a membership is read
	// with.
	Enabled bool `yaml:"enabled"`
	// Repositories bounds the runtime repositories a project's
	// administrator may create and change. An admin is not bound by it.
	Repositories ProjectRepositories `yaml:"repositories,omitempty"`
}

// ProjectRepositories are the limits on the repositories a project's
// administrator creates and changes.
type ProjectRepositories struct {
	// Formats are the formats allowed. Empty: every format.
	Formats []string `yaml:"formats,omitempty"`
	// Types are the types allowed: TypeHosted, TypeGroup, TypeProxy.
	// Empty: TypeHosted and TypeGroup. TypeProxy needs Upstreams.
	Types []string `yaml:"types,omitempty"`
	// Upstreams are the upstream URLs a proxy of a project may have, each
	// compared with the repository's upstream.url exactly, but for a
	// trailing slash. A proxy fetches from the address its administrator
	// names and serves what it finds there, so an administrator of a
	// project chooses from this list and names nothing else.
	Upstreams []string `yaml:"upstreams,omitempty"`
	// RequiredPolicy are the names of rules of policy.rules that every
	// repository a project's administrator creates or changes lists
	// first, in this order. They may add rules after them.
	RequiredPolicy []string `yaml:"required_policy,omitempty"`
}

// AllowedTypes returns the repository types a project's administrator may
// use: Types, or TypeHosted and TypeGroup when it is empty.
func (p ProjectRepositories) AllowedTypes() []string {
	if len(p.Types) == 0 {
		return []string{TypeHosted, TypeGroup}
	}
	return p.Types
}

// AllowsFormat reports whether a project's administrator may use format.
func (p ProjectRepositories) AllowsFormat(format string) bool {
	return len(p.Formats) == 0 || slices.Contains(p.Formats, format)
}

// AllowsUpstream reports whether a proxy of a project may have the
// upstream URL u.
func (p ProjectRepositories) AllowsUpstream(u string) bool {
	u = strings.TrimSuffix(u, "/")
	return u != "" && slices.ContainsFunc(p.Upstreams, func(a string) bool { return strings.TrimSuffix(a, "/") == u })
}

// MaxProjectUpstreams bounds projects.repositories.upstreams.
const MaxProjectUpstreams = 100

func (v *validator) projects(c *Config) {
	p := &c.Projects
	if p.Enabled && !c.Auth.RepositoryRoles.Enabled {
		v.add("projects.enabled", "needs auth.repository_roles.enabled: a project's members get their rights as role bindings give them")
	}
	r := &p.Repositories
	for i, f := range r.Formats {
		at := fmt.Sprintf("projects.repositories.formats[%d]", i)
		switch {
		case !knownFormat(f):
			v.add(at, "unknown format %q", f)
		case slices.Contains(r.Formats[:i], f):
			v.add(at, "%q is listed twice", f)
		}
	}
	for i, t := range r.Types {
		at := fmt.Sprintf("projects.repositories.types[%d]", i)
		switch {
		case t != TypeHosted && t != TypeGroup && t != TypeProxy:
			v.add(at, "must be %s, %s or %s, got %q", TypeHosted, TypeGroup, TypeProxy, t)
		case slices.Contains(r.Types[:i], t):
			v.add(at, "%q is listed twice", t)
		}
	}
	if slices.Contains(r.Types, TypeProxy) && len(r.Upstreams) == 0 {
		v.add("projects.repositories.upstreams", "required when projects.repositories.types has %s: the upstream URLs a project's proxy may have", TypeProxy)
	}
	if len(r.Upstreams) > MaxProjectUpstreams {
		v.add("projects.repositories.upstreams", "has %d entries; at most %d are allowed", len(r.Upstreams), MaxProjectUpstreams)
	}
	for i, raw := range r.Upstreams {
		at := fmt.Sprintf("projects.repositories.upstreams[%d]", i)
		u, err := url.Parse(raw)
		switch {
		case err != nil || u.Host == "" || u.Scheme != "http" && u.Scheme != "https":
			v.add(at, "%q must be an absolute http or https URL", raw)
		case u.User != nil || u.RawQuery != "" || u.Fragment != "":
			v.add(at, "must have no user info, query or fragment")
		case slices.Contains(r.Upstreams[:i], raw):
			v.add(at, "%q is listed twice", raw)
		}
	}
	for i, name := range r.RequiredPolicy {
		at := fmt.Sprintf("projects.repositories.required_policy[%d]", i)
		switch _, ok := c.Rule(name); {
		case !ok:
			v.add(at, "%q is no rule of policy.rules", name)
		case slices.Contains(r.RequiredPolicy[:i], name):
			v.add(at, "%q is listed twice", name)
		}
	}
}

// knownFormat reports whether f is a repository format.
func knownFormat(f string) bool {
	switch f {
	case FormatNPM, FormatPyPI, FormatGo, FormatCargo, FormatApt, FormatRPM, FormatMaven, FormatGeneric, FormatOCI, FormatHelm, FormatNuGet,
		FormatConda, FormatRubyGems, FormatTerraform, FormatComposer, FormatConan, FormatAPK, FormatHuggingFace, FormatGitLFS:
		return true
	}
	return false
}
