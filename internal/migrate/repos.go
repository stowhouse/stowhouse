package migrate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/config"
)

// groupFormats are the formats stowhouse has groups of.
var groupFormats = map[string]bool{
	config.FormatNPM: true, config.FormatPyPI: true, config.FormatMaven: true, config.FormatApt: true,
	config.FormatRPM: true, config.FormatHelm: true, config.FormatConda: true, config.FormatOCI: true, config.FormatGeneric: true,
}

var targetTypes = map[string]string{kindHosted: config.TypeHosted, kindProxy: config.TypeProxy, kindGroup: config.TypeGroup}

// planner maps the definitions of a source.
type planner struct {
	o      *Options
	admin  *admin.Service
	format func(string) FormatMapping
	// existing are the target's repositories by name.
	existing map[string]admin.Repository
	// bySource are the reports so far by source name, and byTarget the
	// source repository that took each target name.
	bySource map[string]*RepoReport
	byTarget map[string]string
	// planned are the definitions that would be created, for groups to
	// name.
	planned []config.Repository
	sources map[string]SourceRepo
}

// planRepositories maps every selected repository: hosted and proxy
// repositories first, then groups, which name them. A group is reported in
// its place all the same.
func (p *planner) planRepositories(ctx context.Context, repos []SourceRepo) ([]*RepoReport, error) {
	p.bySource, p.byTarget, p.sources = map[string]*RepoReport{}, map[string]string{}, map[string]SourceRepo{}
	for _, r := range repos {
		p.sources[r.Name] = r
	}
	names := map[string]bool{}
	for _, n := range p.o.Repos {
		if _, ok := p.sources[n]; !ok {
			return nil, fmt.Errorf("migrate: the source has no repository %q, or the credentials may not see it", n)
		}
		names[n] = true
	}
	for n := range p.o.Map {
		if _, ok := p.sources[n]; !ok {
			return nil, fmt.Errorf("migrate: a mapping names repository %q, which the source has not, or the credentials may not see", n)
		}
	}
	for n := range p.o.UpstreamCredentials {
		if _, ok := p.sources[n]; !ok {
			return nil, fmt.Errorf("migrate: upstream credentials are given for repository %q, which the source has not, or the credentials may not see", n)
		}
	}
	var out []*RepoReport
	for _, r := range repos {
		if len(names) > 0 && !names[r.Name] {
			continue
		}
		rr := &RepoReport{Source: r, Notes: slices.Clone(r.Notes)}
		out = append(out, rr)
		p.bySource[r.Name] = rr
	}
	for _, groups := range []bool{false, true} {
		for _, rr := range out {
			if (rr.Source.Kind == kindGroup) != groups {
				continue
			}
			if err := p.plan(ctx, rr); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

func (rr *RepoReport) skip(format string, args ...any) {
	rr.Action, rr.Reason, rr.Definition = ActionSkip, fmt.Sprintf(format, args...), nil
}

func (rr *RepoReport) note(format string, args ...any) {
	rr.Notes = append(rr.Notes, fmt.Sprintf(format, args...))
}

func (p *planner) plan(ctx context.Context, rr *RepoReport) error {
	src := rr.Source
	m := p.format(src.Format)
	rr.Format, rr.Type = m.Format, targetTypes[src.Kind]
	switch {
	case m.Format == "":
		rr.skip("format %q: %s", src.Format, m.Reason)
		return nil
	case rr.Type == "":
		rr.skip("stowhouse has no counterpart of a %q repository", src.Kind)
		return nil
	case src.Kind == kindGroup && !groupFormats[m.Format]:
		rr.skip("stowhouse has no groups of %s repositories: clients name the members in order", m.Format)
		return nil
	}
	name, ok := p.o.Map[src.Name]
	if !ok {
		name = strings.ToLower(src.Name)
	}
	rr.Target = name
	if !validRepositoryName(name) {
		rr.skip("%q is not a repository name here (1 to 64 lowercase letters, digits, '.', '_' and '-', starting with a letter or digit): name one with a mapping", name)
		return nil
	}
	if other, taken := p.byTarget[name]; taken {
		rr.skip("%q is what repository %q is mapped to already: name another with a mapping", name, other)
		return nil
	}
	p.byTarget[name] = src.Name
	if cur, ok := p.existing[name]; ok {
		p.planExisting(rr, cur)
		return nil
	}
	return p.planNew(ctx, rr)
}

// planExisting decides whether the target's repository is the one to use.
// Its definition is never changed.
func (p *planner) planExisting(rr *RepoReport, cur admin.Repository) {
	c := cur.Config
	switch {
	case cur.Problem != "":
		rr.skip("the target's repository %q is not usable: %s", cur.Name, cur.Problem)
		return
	case c.Format != rr.Format || c.Type != rr.Type:
		rr.skip("the target has a repository %q that is %s %s, not %s %s: name another with a mapping", cur.Name, c.Format, c.Type, rr.Format, rr.Type)
		return
	case c.Replication != nil:
		rr.skip("the target's repository %q is a replica: only its source writes to it", cur.Name)
		return
	}
	rr.Action = ActionExists
	switch rr.Type {
	case config.TypeProxy:
		if !sameURL(c.Upstream.URL, rr.Source.RemoteURL) {
			rr.note("the target's repository has the upstream %s, the source's %s", c.Upstream.URL, displayURL(rr.Source.RemoteURL))
		}
	case config.TypeGroup:
		if want, missing := p.members(rr.Source); len(missing) == 0 && c.Group != nil && !slices.Equal(want, c.Group.Members) {
			rr.note("the target's group has the members %q, the source's maps to %q", c.Group.Members, want)
		}
	}
}

func (p *planner) planNew(ctx context.Context, rr *RepoReport) error {
	src := rr.Source
	spec := map[string]any{"name": rr.Target, "format": rr.Format, "type": rr.Type}
	fileOnly := ""
	switch rr.Type {
	case config.TypeHosted:
		if src.Deployment != "" {
			spec["hosted"] = map[string]any{"deployment": src.Deployment}
		}
		fileOnly = p.signing(rr, spec)
	case config.TypeProxy:
		if ok := p.proxy(rr, spec); !ok {
			return nil
		}
	case config.TypeGroup:
		if src.MembersUnknown {
			rr.skip("the source does not say which members it has: read it with an administrator's credentials")
			return nil
		}
		members, missing := p.members(src)
		if len(missing) > 0 {
			// Not without them: a name that only a missing hosted member
			// holds would be asked of the public registry behind a proxy
			// member (dependency confusion).
			rr.skip("it needs members that are not migrated: %s", strings.Join(missing, "; "))
			return nil
		}
		if len(members) == 0 {
			rr.skip("it has no members")
			return nil
		}
		group := map[string]any{"members": members}
		if w := p.bySource[src.Writable]; w != nil && src.Writable != "" && w.Type == config.TypeHosted && slices.Contains(members, w.Target) {
			group["writable_member"] = w.Target
		} else if src.Writable != "" {
			rr.note("publishes to it went to %q, which is not a hosted member here: the group is read only", src.Writable)
		}
		spec["group"] = group
		fileOnly = p.signing(rr, spec)
	}
	b, err := json.Marshal(spec)
	if err != nil {
		return err
	}
	def, err := config.ParseRepositoryJSON(b)
	if err != nil {
		rr.skip("its definition is not valid here: %s", oneLine(err))
		return nil
	}
	if fileOnly == "" && !p.admin.Enabled() {
		fileOnly = "runtime repositories are off (runtime_repositories.enabled)"
	}
	if fileOnly != "" {
		if err := p.checkFile(def); err != nil {
			rr.skip("its definition is not valid here: %s", oneLine(err))
			return nil
		}
		rr.Action, rr.Reason, rr.Definition = ActionFile, fileOnly, &def
		p.planned = append(p.planned, def)
		return nil
	}
	if rr.Type == config.TypeGroup {
		for _, m := range def.Group.Members {
			if p.onlyInFile(m) {
				rr.Action, rr.Reason, rr.Definition = ActionFile, fmt.Sprintf("its member %q has to be in the configuration file, where a group names only repositories of the file", m), &def
				return nil
			}
		}
	}
	eff, err := p.admin.Check(ctx, def, p.planned)
	if err != nil {
		if p.checkFile(def) != nil {
			rr.skip("its definition is refused: %s", oneLine(err))
			return nil //nolint:nilerr // Reported.
		}
		// The file may do what a runtime repository may not: name
		// credentials, or an upstream on a private address.
		rr.Action, rr.Reason, rr.Definition = ActionFile, "as a runtime repository it is refused: "+oneLine(err), &def
		p.planned = append(p.planned, def)
		return nil
	}
	rr.Action, rr.Definition = ActionCreate, &def
	if eff.Type != config.TypeGroup {
		p.planned = append(p.planned, eff)
	}
	return nil
}

// onlyInFile reports whether target is a repository this plan leaves to
// the configuration file, which is not there yet.
func (p *planner) onlyInFile(target string) bool {
	rr := p.bySource[p.byTarget[target]]
	return rr != nil && rr.Action == ActionFile
}

// checkFile validates def as a repository of the configuration file, beside
// the file's own and those planned before it.
func (p *planner) checkFile(def config.Repository) error {
	merged := *p.o.Config
	merged.Repositories = slices.Clone(p.o.Config.Repositories)
	for _, r := range append(slices.Clone(p.planned), def) {
		merged.Repositories = append(merged.Repositories, r.WithDefaults())
	}
	return merged.Validate()
}

// signing adds what an apt or rpm repository that generates its indexes
// needs, and returns why it can only be in the configuration file.
func (*planner) signing(rr *RepoReport, spec map[string]any) string {
	if rr.Format != config.FormatApt && rr.Format != config.FormatRPM {
		return ""
	}
	env := "STOWHOUSE_" + strings.ToUpper(strings.NewReplacer("-", "_", ".", "_").Replace(rr.Target)) + "_SIGNING_KEY"
	block := map[string]any{"signing_key_env": env}
	if rr.Format == config.FormatApt {
		dist := rr.Source.Distribution
		if dist == "" {
			dist = "stable"
			rr.note("the source does not state its distributions: the definition says %q, change it to what clients name", dist)
		}
		block["distributions"] = []string{dist}
	}
	spec[rr.Format] = block
	rr.note("its indexes are signed with the OpenPGP key in %s, which clients must trust instead of the source's: neither product returns its own", env)
	return "an " + rr.Format + " repository that signs its indexes names a key in the server's environment, which only the configuration file may; one created at runtime can name a key of the file's signing_keys in " + rr.Format + ".signing_key instead"
}

// proxy fills in a proxy's upstream. It reports false when it has decided
// to skip the repository.
func (p *planner) proxy(rr *RepoReport, spec map[string]any) bool {
	src := rr.Source
	switch rr.Format {
	case config.FormatApt:
		rr.skip("an apt proxy verifies its upstream's signatures: define it with apt.keys (or apt.keyring_files in the file) and apt.distributions%s, upstream %s",
			mention(src.Distribution), displayURL(src.RemoteURL))
		return false
	case config.FormatRPM:
		rr.skip("an rpm proxy verifies its upstream's repomd.xml: define it with rpm.keys, or rpm.verify_repomd false where the upstream signs none, upstream %s", displayURL(src.RemoteURL))
		return false
	}
	u, err := url.Parse(src.RemoteURL)
	if err != nil || u.Host == "" || u.Scheme != "http" && u.Scheme != "https" {
		rr.skip("the source states no usable upstream URL")
		return false
	}
	if u.User != nil {
		// Never repeated in a report or a definition.
		u.User = nil
		src.Authenticated = true
		rr.note("the upstream URL held credentials, which are left out")
	}
	u.RawQuery, u.Fragment = "", ""
	u.Path, u.RawPath = strings.TrimRight(u.Path, "/"), ""
	if rr.Format == config.FormatPyPI {
		// Both products take the index with or without simple/; an
		// upstream here is the root it is below.
		u.Path = strings.TrimSuffix(u.Path, "/simple")
	}
	up := map[string]any{"url": u.String()}
	cred, given := p.o.UpstreamCredentials[src.Name]
	switch {
	case given:
		up["credentials"] = map[string]any{"username_env": cred.UsernameEnv, "password_env": cred.PasswordEnv}
		if cred.TokenEnv != "" {
			up["credentials"] = map[string]any{"token_env": cred.TokenEnv}
		}
		if slices.Contains(config.DockerHubRegistryHosts, u.Hostname()) {
			up["token_realm_hosts"] = []string{"auth.docker.io"}
		}
	case src.Authenticated:
		who := ""
		if src.RemoteUser != "" {
			who = fmt.Sprintf(" as %q", src.RemoteUser)
		}
		rr.skip("it logs in at its upstream %s%s, with a secret the source does not return: name the variables that hold the username and password", displayURL(src.RemoteURL), who)
		return false
	}
	spec["upstream"] = up
	return true
}

func mention(dist string) string {
	if dist == "" {
		return ""
	}
	return fmt.Sprintf(" (%q in the source)", dist)
}

// members maps a group's members in order, a nested group replaced by its
// own members, each once. missing says what cannot be a member and why.
func (p *planner) members(src SourceRepo) (members, missing []string) {
	seen := map[string]bool{}
	var walk func(names []string)
	walk = func(names []string) {
		for _, n := range names {
			if seen[n] {
				continue
			}
			seen[n] = true
			if s, ok := p.sources[n]; ok && s.Kind == kindGroup {
				if s.MembersUnknown {
					missing = append(missing, fmt.Sprintf("%q (a group whose members are not known)", n))
				}
				walk(s.Members)
				continue
			}
			switch rr := p.bySource[n]; {
			case rr == nil:
				missing = append(missing, fmt.Sprintf("%q (not selected, or not visible)", n))
			case rr.Action == ActionSkip:
				missing = append(missing, fmt.Sprintf("%q (skipped)", n))
			default:
				members = append(members, rr.Target)
			}
		}
	}
	walk(src.Members)
	return members, missing
}

func validRepositoryName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && (i == 0 || c != '.' && c != '_' && c != '-') {
			return false
		}
	}
	return true
}

func sameURL(a, b string) bool {
	trim := func(s string) string { return strings.TrimSuffix(strings.TrimRight(s, "/"), "/simple") }
	return trim(a) == trim(b)
}

// displayURL is s for a report, quoted and without what could be a secret.
func displayURL(s string) string {
	u, err := url.Parse(s)
	if err != nil {
		return `"(not a URL)"`
	}
	u.User, u.RawQuery, u.Fragment = nil, "", ""
	return fmt.Sprintf("%q", u.String())
}

func oneLine(err error) string { return strings.Join(strings.Fields(err.Error()), " ") }

// Definitions returns the definitions of the report's repositories that are
// not in the target, as a repositories: list for the configuration file.
func (r *Report) Definitions() ([]byte, error) {
	var out []config.Repository
	for _, rr := range r.Repositories {
		if rr.Definition != nil && (rr.Action == ActionFile || rr.Action == ActionCreate) {
			out = append(out, *rr.Definition)
		}
	}
	return config.MarshalRepositoriesYAML(out)
}

// create stores the planned runtime repositories, groups last.
func (p *planner) create(ctx context.Context, repos []*RepoReport, actor string) error {
	for _, groups := range []bool{false, true} {
		for _, rr := range repos {
			if rr.Action != ActionCreate || (rr.Type == config.TypeGroup) != groups {
				continue
			}
			if _, err := p.admin.Create(ctx, actor, *rr.Definition); err != nil {
				if errors.Is(err, admin.ErrConflict) {
					return fmt.Errorf("migrate: repository %q was created by somebody else during the run: run again to use it: %w", rr.Target, err)
				}
				return fmt.Errorf("migrate: creating repository %q: %w", rr.Target, err)
			}
		}
	}
	return nil
}
