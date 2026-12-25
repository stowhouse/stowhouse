package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// DefaultConfigReplicationInterval is how often a target asks its source
// for its runtime configuration.
const DefaultConfigReplicationInterval = time.Minute

// What a replicated repository may do only when replication.config.allow
// names it (ADR 0125): each would otherwise let the source's admins widen
// access to, or weaken, this installation.
const (
	// AllowAnonymousRead is a repository that opens itself to reads
	// without credentials.
	AllowAnonymousRead = "anonymous_read"
	// AllowCredentials is a repository that names an upstream credential
	// of this installation: the source then chooses which of the hosts in
	// upstream_hosts it is sent to.
	AllowCredentials = "credentials"
	// AllowDryRun is a repository whose policy refuses nothing.
	AllowDryRun = "dry_run"
	// AllowSigningKeys is a repository that signs its indexes with a key of
	// this file's signing_keys: the source then chooses what the key signs.
	AllowSigningKeys = "signing_keys"
	// AllowUnverified is a repository that turns a check of what the
	// upstream sends off, or replaces what it is checked against.
	AllowUnverified = "unverified"
)

// configReplicationAllows are the values of replication.config.allow.
var configReplicationAllows = []string{AllowAnonymousRead, AllowCredentials, AllowDryRun, AllowSigningKeys, AllowUnverified}

// RuntimeReplication takes over the runtime repositories and rules of
// another installation (ADR 0125). Nothing is taken unless Rules or
// Repositories names it.
type RuntimeReplication struct {
	// SourceURL, TokenFile, TokenEnv and TrustedKeys are as Replication's.
	// The credential needs the replicate scope on every repository ("*").
	SourceURL   string   `yaml:"source_url"`
	TokenFile   string   `yaml:"token_file,omitempty"`
	TokenEnv    string   `yaml:"token_env,omitempty"`
	TrustedKeys []string `yaml:"trusted_keys,omitempty"`
	// Interval is how often the target asks. Positive. Default
	// DefaultConfigReplicationInterval.
	Interval Duration `yaml:"interval"`
	// Rules and Repositories are name patterns ("*", "npm-*") of the
	// runtime rules and repositories to take. Default none. At least one
	// of the two is needed.
	Rules        []string `yaml:"rules,omitempty"`
	Repositories []string `yaml:"repositories,omitempty"`
	// RequiredPolicy names rules of this file that are put before the
	// policy of every replicated proxy, so that the source cannot loosen
	// them. Required with Repositories, [] to rely on the source's policy
	// alone.
	RequiredPolicy []string `yaml:"required_policy"`
	// UpstreamHosts are the only hosts a replicated proxy may fetch from
	// or send credentials to: lowercase, with the port when it is not the
	// scheme's own. Default none, which refuses every proxy.
	UpstreamHosts []string `yaml:"upstream_hosts,omitempty"`
	// Allow lists what a replicated repository may do besides
	// (AllowAnonymousRead and so on). Default none.
	Allow []string `yaml:"allow,omitempty"`
}

// configReplicationFields has RuntimeReplication's fields without its
// UnmarshalYAML method.
type configReplicationFields RuntimeReplication

// UnmarshalYAML implements yaml.Unmarshaler, as Replication's.
func (r *RuntimeReplication) UnmarshalYAML(n *yaml.Node) error {
	if err := newFieldChecker().check(n, reflect.TypeFor[configReplicationFields]()); err != nil {
		return err
	}
	v := configReplicationFields{Interval: Duration(DefaultConfigReplicationInterval)}
	if err := n.Decode(&v); err != nil {
		return err
	}
	*r = RuntimeReplication(v)
	return nil
}

// FollowsRule reports whether the runtime rule name is taken from the
// source. A nil r follows nothing.
func (r *RuntimeReplication) FollowsRule(name string) bool {
	return r != nil && matchesAny(r.Rules, name)
}

// FollowsRepository is FollowsRule for a runtime repository.
func (r *RuntimeReplication) FollowsRepository(name string) bool {
	return r != nil && matchesAny(r.Repositories, name)
}

// Allows reports whether Allow lists what.
func (r *RuntimeReplication) Allows(what string) bool { return slices.Contains(r.Allow, what) }

// CheckRepository says what of repo, a proxy or group repository of the
// source with its defaults applied, UpstreamHosts and Allow do not let in:
// one *FieldError per setting, joined, or nil. Every field of Repository
// that can widen access or weaken a check needs a line here; the fields are
// listed in TestReplicatedRepositoryFields, which fails on a new one.
func (r *RuntimeReplication) CheckRepository(repo Repository) error {
	var errs []error
	add := func(path, format string, args ...any) {
		errs = append(errs, &FieldError{Path: path, Msg: fmt.Sprintf(format, args...)})
	}
	need := func(refused bool, what, path, why string) {
		if refused && !r.Allows(what) {
			add(path, "%s; replication.config.allow does not list %s", why, what)
		}
	}
	host := func(path, rawURL string) {
		u, err := url.Parse(rawURL)
		switch {
		case err != nil || u.Host == "":
			add(path, "names no host")
		case !slices.Contains(r.UpstreamHosts, upstreamHost(u)):
			add(path, "replication.config.upstream_hosts does not list %q", upstreamHost(u))
		}
		need(err == nil && u.Scheme != "https", AllowUnverified, path, "is not https")
	}
	need(repo.AnonymousRead != nil && *repo.AnonymousRead, AllowAnonymousRead, "anonymous_read", "opens the repository to reads without credentials")
	need(repo.DryRun != nil && *repo.DryRun, AllowDryRun, "dry_run", "makes the repository's policy refuse nothing")
	if s := repo.Apt; s != nil {
		need(s.signing().field() != "", AllowSigningKeys, "apt.signing_key", "signs with a key of this installation")
	}
	if s := repo.RPM; s != nil {
		need(s.signing().field() != "", AllowSigningKeys, "rpm.signing_key", "signs with a key of this installation")
	}
	if s := repo.APK; s != nil {
		need(s.signing().field() != "", AllowSigningKeys, "apk.signing_key", "signs with a key of this installation")
	}
	if s := repo.Hex; s != nil {
		need(s.signing().field() != "", AllowSigningKeys, "hex.signing_key", "signs with a key of this installation")
	}
	if repo.Type != TypeProxy {
		return errors.Join(errs...)
	}
	host("upstream.url", repo.Upstream.URL)
	for i, h := range repo.Upstream.ArtifactHosts {
		host(fmt.Sprintf("upstream.artifact_hosts[%d]", i), "https://"+h)
	}
	for i, h := range repo.Upstream.TokenRealmHosts {
		host(fmt.Sprintf("upstream.token_realm_hosts[%d]", i), "https://"+h)
	}
	need(repo.Upstream.Credentials != nil, AllowCredentials, "upstream.credentials", "names a credential of this installation")
	if g := repo.Go; g != nil {
		host("go.sumdb.url", g.SumDB.URL)
		need(g.SumDB.Name != DefaultGoSumDBName || g.SumDB.PublicKey != DefaultGoSumDBKey, AllowUnverified, "go.sumdb",
			"is not the public checksum database")
	}
	if s := repo.Apt; s != nil {
		need(!s.CheckValidUntil, AllowUnverified, "apt.check_valid_until", "accepts an expired index")
	}
	if s := repo.RPM; s != nil {
		need(!s.VerifyRepomd, AllowUnverified, "rpm.verify_repomd", "accepts an index nobody signed")
		need(s.AllowSHA1, AllowUnverified, "rpm.allow_sha1", "accepts SHA-1 checksums")
	}
	if s := repo.Maven; s != nil {
		need(!s.RequireChecksums, AllowUnverified, "maven.require_checksums", "accepts files without a checksum")
	}
	return errors.Join(errs...)
}

// ReplicatedPolicy returns the policy a replicated proxy gets here:
// replication.config.required_policy, then the source's own rules. A
// required rule that can judge nothing in a repository like repo (OSV has
// no data for its format, say) is left out; one that only lacks a feed this
// file does not enable stays, so that the repository is refused rather than
// served without it.
func (c *Config) ReplicatedPolicy(repo Repository) []string {
	all := *c
	all.OSV.Enabled, all.OSV.Vulnerabilities, all.Scan.Enabled = true, true, true
	all.OSV.Ecosystems = []string{OSVEcosystem(repo.Format)}
	all.ExploitFeeds.KEV.Enabled, all.ExploitFeeds.EPSS.Enabled = true, true
	out := []string{}
	for _, name := range c.Replication.Config.RequiredPolicy {
		one := repo
		one.Policy = []string{name}
		var v validator
		if v.repositoryPolicy(&all, "", &one); len(v.errs) == 0 {
			out = append(out, name)
		}
	}
	for _, name := range repo.Policy {
		if !slices.Contains(c.Replication.Config.RequiredPolicy, name) {
			out = append(out, name)
		}
	}
	return out
}

// upstreamHost is u's host in lower case, without the scheme's own port.
func upstreamHost(u *url.URL) string {
	host, port := strings.ToLower(u.Host), u.Port()
	if u.Scheme == "https" && port == "443" || u.Scheme == "http" && port == "80" {
		host = strings.TrimSuffix(host, ":"+port)
	}
	return host
}

func matchesAny(patterns []string, name string) bool {
	return slices.ContainsFunc(patterns, func(p string) bool { return MatchPathPattern(p, name) })
}

// configReplication validates replication.config.
func (v *validator) configReplication(c *Config) {
	r := c.Replication.Config
	if r == nil {
		return
	}
	const path = "replication.config"
	if !c.RuntimeRepositories.Enabled {
		v.add(path, "needs runtime_repositories.enabled: what it takes over is stored as runtime repositories and rules")
	}
	v.replicationConnection(path, r.SourceURL, r.TokenFile, r.TokenEnv, r.TrustedKeys)
	if r.Interval <= 0 {
		v.add(path+".interval", "must be positive")
	}
	if len(r.Rules)+len(r.Repositories) == 0 {
		v.add(path, "takes nothing: list name patterns in rules or repositories (\"*\" is every one)")
	}
	list := func(field string, values []string, check func(string) string) {
		seen := map[string]bool{}
		for i, s := range values {
			p := fmt.Sprintf("%s.%s[%d]", path, field, i)
			if msg := check(s); msg != "" {
				v.add(p, "%s", msg)
			} else if seen[s] {
				v.add(p, "%q is listed twice", s)
			}
			seen[s] = true
		}
	}
	list("rules", r.Rules, checkPathPattern)
	list("repositories", r.Repositories, checkPathPattern)
	list("upstream_hosts", r.UpstreamHosts, checkUpstreamHost)
	list("allow", r.Allow, func(s string) string {
		if !slices.Contains(configReplicationAllows, s) {
			return fmt.Sprintf("must be %s, got %q", orList(configReplicationAllows), s)
		}
		return ""
	})
	list("required_policy", r.RequiredPolicy, func(s string) string {
		if _, ok := c.Rule(s); !ok {
			return fmt.Sprintf("no rule named %q in policy.rules", s)
		}
		return ""
	})
	if len(r.Repositories) > 0 && r.RequiredPolicy == nil {
		v.add(path+".required_policy", "required with repositories: the rules of this file every replicated proxy applies whatever its source says, or [] to rely on the source's policy alone")
	}
}

// checkUpstreamHost returns "" if s is a host as upstreamHost writes it.
func checkUpstreamHost(s string) string {
	const want = "%q must be a lowercase host, with its port when it is not the scheme's own (no scheme, path or pattern)"
	u, err := url.Parse("https://" + s)
	if err != nil || s == "" || u.Host != s || strings.ToLower(s) != s || !isToken(s) || strings.ContainsAny(s, "*,") {
		return fmt.Sprintf(want, s)
	}
	if strings.HasSuffix(s, ":") {
		return fmt.Sprintf(want, s)
	}
	if h, port, err := net.SplitHostPort(s); err == nil && (h == "" || port == "443" || port == "80") {
		return fmt.Sprintf("%q: leave the ports 443 (https) and 80 (http) out", s)
	}
	return ""
}
