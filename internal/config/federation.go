package config

import (
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

// Workload identity federation (ADR 0023): a CI job or a pod presents the
// OIDC token its platform issued it, and a FederationRule whose issuer,
// audience and claims it matches grants it repositories, scopes and paths,
// as a token would.

// GitHubActionsIssuer is the issuer of GitHub Actions ID tokens. A rule
// for it (or for a GitHub Enterprise Cloud issuer under it) must pin the
// repository owner, see FederationRule.Claims.
const GitHubActionsIssuer = "https://token.actions.githubusercontent.com"

// Bounds of a federation rule.
const (
	// DefaultMaxTokenLifetime is the max_token_lifetime default.
	DefaultMaxTokenLifetime = time.Hour
	// MaxMaxTokenLifetime bounds max_token_lifetime: a token valid for
	// longer than a day is not a workload token.
	MaxMaxTokenLifetime = 24 * time.Hour
	// MaxClaimPatternLen bounds one claim pattern.
	MaxClaimPatternLen = 256
	// MaxClaimValueLen bounds a claim value MatchClaimPattern considers;
	// a longer value matches nothing.
	MaxClaimValueLen = 1024
	// maxClaimNameLen bounds a claim name.
	maxClaimNameLen = 128
	// maxAudienceLen bounds an audience.
	maxAudienceLen = 256
)

// FederationRule trusts the tokens one issuer signs for one audience whose
// claims match Claims, and grants them Repositories, Scopes and Paths with
// the meaning they have on a Token. The principal of a request it admits
// is "oidc:<name>:<sub>". Rules are tried in order and the first whose
// audience, lifetime cap and claims a token meets decides.
type FederationRule struct {
	// Name identifies the rule in the principal, logs and metrics. Same
	// syntax as Repository.Name; unique among the rules.
	Name string `yaml:"name"`
	// Issuer must equal the token's iss exactly. https, except http for a
	// loopback host (tests). Unless JWKSURL or JWKSFile is set, the keys
	// are found through <issuer>/.well-known/openid-configuration.
	Issuer string `yaml:"issuer"`
	// Audience must be one of the token's aud values. Required, and it
	// should be unique to this stowhouse (the workflow or the projected
	// volume asks for it); the issuer URL itself, a Kubernetes API server
	// audience and GitHub's default audience are refused, since tokens
	// meant for other parties carry them.
	Audience string `yaml:"audience"`
	// JWKSURL, when set, is where the issuer's JSON Web Key Set is read,
	// skipping discovery: for a Kubernetes API server whose discovery
	// document names an address stowhouse cannot reach. https, except http
	// for a loopback host.
	JWKSURL string `yaml:"jwks_url,omitempty"`
	// JWKSFile, when set, is the absolute path of a file holding the key
	// set, for an issuer stowhouse cannot reach at all (`kubectl get
	// --raw /openid/v1/jwks`). It is read at startup (a missing or invalid
	// file fails startup) and again when a token names a key it lacks, at
	// most once a minute. Not with JWKSURL.
	JWKSFile string `yaml:"jwks_file,omitempty"`
	// CAFile, when set, is the absolute path of a PEM bundle that is the
	// only set of roots trusted for the issuer's TLS certificate (the
	// in-cluster API server's ca.crt). Not with JWKSFile.
	CAFile string `yaml:"ca_file,omitempty"`
	// BearerTokenFile, when set, is the absolute path of a token sent as
	// "Authorization: Bearer" when reading JWKSURL, re-read every time
	// (the kubelet rotates a projected token): the in-cluster API server
	// only serves its keys to authenticated callers. Needs JWKSURL, so the
	// token only goes to a URL the operator named, and an https one.
	BearerTokenFile string `yaml:"bearer_token_file,omitempty"`
	// MaxTokenLifetime refuses a token whose exp - iat is longer. Positive
	// and at most MaxMaxTokenLifetime. Default (omitted or 0) 1h.
	MaxTokenLifetime Duration `yaml:"max_token_lifetime"`
	// Claims maps a claim name to the patterns its value must match (one
	// of them): every listed claim must be present in the token as a JSON
	// string matching one of its patterns (see MatchClaimPattern). At least
	// one claim, and one pattern that is not only wildcards. The
	// registered claims iss, aud, exp, nbf and iat are checked by their own
	// fields and may not be listed. For a GitHub Actions issuer, one of
	// repository_owner, repository_owner_id or repository_id must be
	// matched without wildcards, or repository or sub with every pattern
	// literal up to its first '/', so that no other GitHub account can
	// mint a token the rule admits.
	Claims map[string]ClaimPatterns `yaml:"claims"`
	// Repositories, Scopes and Paths are what an admitted token may do,
	// validated as a Token's are. Scopes default to [read].
	Repositories []string `yaml:"repositories"`
	Scopes       []string `yaml:"scopes"`
	Paths        []string `yaml:"paths,omitempty"`
	// AllowedCIDRs limits where an admitted token, and one exchanged for
	// it, is accepted from, as Token.AllowedCIDRs does.
	AllowedCIDRs []string `yaml:"allowed_cidrs,omitempty"`
}

// ClaimPatterns are the patterns one claim may match. In the file it is
// one pattern or a list of them.
type ClaimPatterns []string

// UnmarshalYAML implements yaml.Unmarshaler: a scalar or a sequence of
// scalars.
func (c *ClaimPatterns) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.ScalarNode:
		*c = ClaimPatterns{n.Value}
		return nil
	case yaml.SequenceNode:
		var s []string
		if err := n.Decode(&s); err != nil {
			return err
		}
		*c = s
		return nil
	}
	return fmt.Errorf("line %d: claim patterns must be a string or a list of strings", n.Line)
}

// MarshalYAML implements yaml.Marshaler: one pattern as a scalar.
func (c ClaimPatterns) MarshalYAML() (any, error) {
	if len(c) == 1 {
		return c[0], nil
	}
	return []string(c), nil
}

// IsGitHubActionsIssuer reports whether issuer is GitHub Actions'
// (GitHubActionsIssuer, or an enterprise issuer under it).
func IsGitHubActionsIssuer(issuer string) bool {
	return issuer == GitHubActionsIssuer || strings.HasPrefix(issuer, GitHubActionsIssuer+"/")
}

// defaultFederation fills the defaults of the federation rules.
func defaultFederation(rules []FederationRule) {
	for i := range rules {
		if rules[i].MaxTokenLifetime == 0 {
			rules[i].MaxTokenLifetime = Duration(DefaultMaxTokenLifetime)
		}
		if rules[i].Scopes == nil {
			rules[i].Scopes = []string{ScopeRead}
		}
	}
}

// registeredClaims are checked by a rule's own fields, not Claims.
var registeredClaims = []string{"iss", "aud", "exp", "nbf", "iat"}

// federation validates auth.federation.
func (v *validator) federation(c *Config) {
	rules := c.Auth.Federation
	names := make(map[string]int, len(rules))
	byIssuer := make(map[string]int, len(rules))
	for i := range rules {
		r := &rules[i]
		p := fmt.Sprintf("auth.federation[%d]", i)
		if msg := checkName(r.Name); msg != "" {
			v.add(p+".name", "%s", msg)
		} else if j, dup := names[r.Name]; dup {
			v.add(p+".name", "%q is already used by auth.federation[%d]", r.Name, j)
		} else {
			names[r.Name] = i
		}
		v.federationKeys(p, r)
		if j, ok := byIssuer[r.Issuer]; ok {
			o := &rules[j]
			if o.JWKSURL != r.JWKSURL || o.JWKSFile != r.JWKSFile || o.CAFile != r.CAFile || o.BearerTokenFile != r.BearerTokenFile {
				v.add(p, "rules for issuer %q must name the same jwks_url, jwks_file, ca_file and bearer_token_file as auth.federation[%d]", r.Issuer, j)
			}
		} else {
			byIssuer[r.Issuer] = i
		}
		switch a := r.Audience; {
		case a == "":
			v.add(p+".audience", "required: an audience unique to this stowhouse, such as its base URL or \"stowhouse\"")
		case len(a) > maxAudienceLen || !isToken(a):
			v.add(p+".audience", "%q must be 1 to %d characters with no whitespace or control characters", a, maxAudienceLen)
		case a == r.Issuer || strings.TrimSuffix(a, "/") == strings.TrimSuffix(r.Issuer, "/") ||
			strings.HasPrefix(a, "https://kubernetes.default.svc") || strings.HasPrefix(a, "https://github.com/"):
			v.add(p+".audience", "%q is an audience tokens for other parties carry; ask the issuer for one unique to stowhouse", a)
		}
		switch d := r.MaxTokenLifetime.Std(); {
		case d <= 0:
			v.add(p+".max_token_lifetime", "must be positive")
		case d > MaxMaxTokenLifetime:
			v.add(p+".max_token_lifetime", "must be at most %s", MaxMaxTokenLifetime)
		}
		v.claims(p+".claims", r)
		v.grants(p, Token{Repositories: r.Repositories, Scopes: r.Scopes, Paths: r.Paths, AllowedCIDRs: r.AllowedCIDRs}, c)
		if j := slices.Index(r.Scopes, ScopeSCIM); j >= 0 {
			v.add(fmt.Sprintf("%s.scopes[%d]", p, j), "%q is for a token a scim.clients entry names, not for a workload", ScopeSCIM)
		}
	}
}

// federationKeys validates where rule r's keys come from.
func (v *validator) federationKeys(p string, r *FederationRule) {
	switch {
	case r.Issuer == "":
		v.add(p+".issuer", "required")
	case checkURL(r.Issuer, true) != "":
		v.add(p+".issuer", "%s", checkURL(r.Issuer, true))
	case !httpsOrLoopback(r.Issuer):
		v.add(p+".issuer", "%q must be https (http only for a loopback host)", r.Issuer)
	}
	if r.JWKSURL != "" {
		switch {
		case checkURL(r.JWKSURL, true) != "":
			v.add(p+".jwks_url", "%s", checkURL(r.JWKSURL, true))
		case !httpsOrLoopback(r.JWKSURL):
			v.add(p+".jwks_url", "%q must be https (http only for a loopback host)", r.JWKSURL)
		case r.JWKSFile != "":
			v.add(p+".jwks_url", "jwks_url and jwks_file are exclusive")
		}
	}
	for _, f := range []struct{ field, path string }{
		{"jwks_file", r.JWKSFile}, {"ca_file", r.CAFile}, {"bearer_token_file", r.BearerTokenFile},
	} {
		if f.path != "" && !filepath.IsAbs(f.path) {
			v.add(p+"."+f.field, "%q must be an absolute path", f.path)
		}
	}
	if r.CAFile != "" && r.JWKSFile != "" {
		v.add(p+".ca_file", "is not used with jwks_file, which is read from disk")
	}
	if r.BearerTokenFile != "" && r.JWKSURL == "" {
		v.add(p+".bearer_token_file", "needs jwks_url, so the token is only sent to a URL named here")
	}
}

// claims validates rule r's claim matchers at path.
func (v *validator) claims(path string, r *FederationRule) {
	if len(r.Claims) == 0 {
		v.add(path, "at least one claim must be matched (such as repository, or sub); without one, every token the issuer signs for the audience would be admitted")
		return
	}
	literal := false
	for _, name := range slices.Sorted(maps.Keys(r.Claims)) {
		cp := path + "." + name
		switch {
		case len(name) > maxClaimNameLen || !isToken(name):
			v.add(cp, "claim name must be 1 to %d characters with no whitespace or control characters", maxClaimNameLen)
			continue
		case slices.Contains(registeredClaims, name):
			v.add(cp, "%s is checked by the rule's own fields; it cannot be matched here", name)
			continue
		}
		pats := r.Claims[name]
		if len(pats) == 0 {
			v.add(cp, "must list at least one pattern")
		}
		for j, pat := range pats {
			pp := fmt.Sprintf("%s[%d]", cp, j)
			if msg := checkClaimPattern(pat); msg != "" {
				v.add(pp, "%s", msg)
			} else if slices.Index(pats, pat) < j {
				v.add(pp, "%q is listed twice", pat)
			}
			if strings.Trim(pat, "*") != "" {
				literal = true
			}
		}
	}
	if !literal {
		v.add(path, "at least one pattern must be more than wildcards")
	}
	if IsGitHubActionsIssuer(r.Issuer) && !pinsGitHubOwner(r.Claims) {
		v.add(path, "a GitHub Actions rule must pin the repository owner: match repository_owner, repository_owner_id "+
			"or repository_id without wildcards, or repository or sub with each pattern literal up to its first '/' "+
			"(such as \"acme/*\" or \"repo:acme/app:**\"); any GitHub account can mint a token for any audience")
	}
}

// pinsGitHubOwner reports whether claims admit tokens of one GitHub
// account only (see FederationRule.Claims).
func pinsGitHubOwner(claims map[string]ClaimPatterns) bool {
	every := func(name string, ok func(string) bool) bool {
		pats := claims[name]
		return len(pats) > 0 && !slices.ContainsFunc(pats, func(p string) bool { return !ok(p) })
	}
	noWildcard := func(p string) bool { return !strings.Contains(p, "*") }
	ownerLiteral := func(p string) bool {
		lit, _, _ := strings.Cut(p, "*")
		return strings.Contains(lit, "/") && !strings.HasPrefix(lit, "/") && !strings.HasPrefix(lit, "repo:/")
	}
	return every("repository_owner", noWildcard) || every("repository_owner_id", noWildcard) ||
		every("repository_id", noWildcard) || every("repository", ownerLiteral) || every("sub", ownerLiteral)
}

// checkClaimPattern returns "" if p is a valid claim pattern, and a
// message saying what is wrong otherwise: 1 to MaxClaimPatternLen bytes
// of valid UTF-8 with no whitespace or control characters, with no run of
// more than two '*'.
func checkClaimPattern(p string) string {
	switch {
	case len(p) > MaxClaimPatternLen:
		return fmt.Sprintf("pattern is longer than %d bytes", MaxClaimPatternLen)
	case !isToken(p):
		return fmt.Sprintf("%q must be non-empty with no whitespace or control characters", p)
	case strings.Contains(p, "***"):
		return fmt.Sprintf("%q: use '*' (within a '/' segment) or '**' (across '/'), not three or more", p)
	}
	return ""
}

// MatchClaimPattern reports whether a claim value matches pattern, a valid
// claim pattern. The whole value must match, byte for byte and case
// sensitively: there is no substring, prefix or case-folded match. In the
// pattern "**" matches any run of bytes and '*' any run without '/'; every
// other byte matches itself ('?', '[' and '\' have no meaning). So
// "acme/*" matches the repository "acme/app" but not "acme/app/x" or
// "acme-evil/app", and "refs/tags/v*" matches "refs/tags/v1.2.0" but not
// "refs/tags/v1/x". A value longer than MaxClaimValueLen, or holding a
// control character or invalid UTF-8, matches nothing; so does any value
// for an invalid pattern.
func MatchClaimPattern(pattern, value string) bool {
	if checkClaimPattern(pattern) != "" || len(value) > MaxClaimValueLen || !isClaimValue(value) {
		return false
	}
	// ok[j] reports whether pattern[i:] matches value[j:], computed for i
	// from len(pattern) down to 0: O(len(pattern)*len(value)), with no
	// backtracking however many wildcards the pattern has.
	n := len(value)
	ok := make([]bool, n+1)
	next := make([]bool, n+1)
	ok[n] = true
	for i := len(pattern) - 1; i >= 0; i-- {
		switch {
		case pattern[i] == '*' && i > 0 && pattern[i-1] == '*':
			// "**": none, or value[j] then more.
			next[n] = ok[n]
			for j := n - 1; j >= 0; j-- {
				next[j] = ok[j] || next[j+1]
			}
			i--
		case pattern[i] == '*':
			next[n] = ok[n]
			for j := n - 1; j >= 0; j-- {
				next[j] = ok[j] || value[j] != '/' && next[j+1]
			}
		default:
			next[n] = false
			for j := range n {
				next[j] = value[j] == pattern[i] && ok[j+1]
			}
		}
		ok, next = next, ok
	}
	return ok[0]
}

// isClaimValue reports whether s is valid UTF-8 with no control
// characters.
func isClaimValue(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsFunc(s, unicode.IsControl)
}
