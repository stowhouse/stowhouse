package config

import (
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
	"time"
)

// OCIRegistry holds what the oci repositories share as one registry under
// /v2/ (ADR 0144): how clients are asked for credentials, and the
// hostnames that name a repository by themselves. A repository's own
// settings are in its oci block (OCIRepository).
type OCIRegistry struct {
	// TokenAuth configures the registry token flow docker, containerd and
	// the other clients call "Bearer" authentication. Off unless its
	// KeyFile is set.
	TokenAuth OCITokenAuth `yaml:"token_auth,omitempty"`
	// Hosts maps hostnames to oci repositories, so that an image is
	// addressed as <host>/<image> rather than <host>/<repository>/<image>.
	// Default none.
	Hosts []OCIHost `yaml:"hosts,omitempty"`
}

// Values of OCITokenAuth.Challenge.
const (
	// OCIChallengeBasic asks for Basic credentials, as stowhouse did before
	// the token flow existed.
	OCIChallengeBasic = "basic"
	// OCIChallengeBearer names the token endpoint only.
	OCIChallengeBearer = "bearer"
	// OCIChallengeBoth sends the Bearer challenge and then the Basic one.
	OCIChallengeBoth = "both"
)

// Bounds and default of OCITokenAuth.TokenLifetime.
const (
	MinOCITokenLifetime     = time.Minute
	MaxOCITokenLifetime     = time.Hour
	DefaultOCITokenLifetime = 5 * time.Minute
)

// OCITokenAuth configures the registry token flow (ADR 0144): GET
// /v2/token trades the credentials a client holds (or none) for a token
// that works for a few minutes on the images and actions the client asked
// for, as far as those credentials allow them, and a request under /v2/
// is then authorized by that token.
type OCITokenAuth struct {
	// KeyFile, when set, turns the token endpoint on and makes /v2/ accept
	// the tokens it issues. It is the absolute path of a file holding the
	// secret they are signed with (HMAC-SHA256), as
	// TokenExchange.KeyFile: at least MinExchangeKeyLength bytes, the same
	// for every replica, read at startup. Use another key than
	// TokenExchange's and DownloadLinks'.
	KeyFile string `yaml:"key_file,omitempty"`
	// PreviousKeyFile, when set, is a second key whose tokens are accepted
	// but with which none is signed: the key that KeyFile replaced, or the
	// one that will replace it, so that the key changes without a replica
	// refusing another's tokens during the rollout. Needs KeyFile.
	PreviousKeyFile string `yaml:"previous_key_file,omitempty"`
	// TokenLifetime is how long a token works, unless the credential it
	// was issued for ends sooner: MinOCITokenLifetime to
	// MaxOCITokenLifetime. Default 5m.
	TokenLifetime Duration `yaml:"token_lifetime,omitempty"`
	// Challenge is what a request without (enough) credentials is
	// answered with: "basic" (the default), "bearer" or "both". Anything
	// but "basic" needs KeyFile. With "basic" and a KeyFile the endpoint
	// works for clients configured to use it, and nothing else changes.
	Challenge string `yaml:"challenge,omitempty"`
	// Service is the service name in the challenge. Default: the host the
	// client used.
	Service string `yaml:"service,omitempty"`
}

// Enabled reports whether the token flow is on.
func (t OCITokenAuth) Enabled() bool { return t.KeyFile != "" }

// Bearer reports whether challenges name the token endpoint, and Basic
// whether they ask for Basic credentials.
func (t OCITokenAuth) Bearer() bool {
	return t.Challenge == OCIChallengeBearer || t.Challenge == OCIChallengeBoth
}

// Basic reports whether challenges ask for Basic credentials.
func (t OCITokenAuth) Basic() bool { return t.Challenge != OCIChallengeBearer }

// MaxOCIHosts is the most entries of OCIRegistry.Hosts.
const MaxOCIHosts = 256

// OCIHost maps one hostname, or every direct subdomain of one, to an oci
// repository. Requests under /v2/ that arrive for the host are served as
// that repository's, with the whole path as the image name; every other
// path of the host is served as usual.
type OCIHost struct {
	// Host is a hostname without a port, in lowercase
	// ("images.example.com"), or "*." and a domain
	// ("*.registry.example.com"): then the first label of the request's
	// host names the repository, and Repository is not set. At most one
	// entry may be a wildcard. A hostname that is listed itself wins over
	// the wildcard.
	Host string `yaml:"host"`
	// Repository is the oci repository an exact Host serves. It may be a
	// runtime repository that does not exist yet: until one of that name
	// and format is served the host answers 404.
	Repository string `yaml:"repository,omitempty"`
}

// Wildcard reports whether h maps every direct subdomain of a domain.
func (h OCIHost) Wildcard() bool { return strings.HasPrefix(h.Host, "*.") }

// OCIHostRepository returns the repository that requests under /v2/ for
// host (a hostname as OCIHostName returns it) address, and false when the
// host is not mapped: then the first path segment names the repository.
func (c *Config) OCIHostRepository(host string) (string, bool) {
	wild := ""
	for _, h := range c.OCI.Hosts {
		if h.Wildcard() {
			label, ok := strings.CutSuffix(host, h.Host[1:])
			if ok && label != "" && !strings.Contains(label, ".") {
				wild = label
			}
			continue
		}
		if h.Host == host {
			return h.Repository, true
		}
	}
	return wild, wild != ""
}

// OCIRepositoryHost returns a hostname that is mapped to oci repository
// repo, for client set-up instructions, or "" when none is: the first exact
// entry, or else the wildcard's with repo as its label when repo can be
// one.
func (c *Config) OCIRepositoryHost(repo string) string {
	wild := ""
	for _, h := range c.OCI.Hosts {
		switch {
		case h.Wildcard():
			if validHostLabel(repo) {
				wild = repo + h.Host[1:]
			}
		case h.Repository == repo:
			return h.Host
		}
	}
	// Unless the name is listed itself, for another repository.
	if r, ok := c.OCIHostRepository(wild); !ok || r != repo {
		return ""
	}
	return wild
}

// OCIHostName returns hostport, a request's Host, as OCIHost.Host spells a
// hostname: without the port, in lowercase, without a trailing dot.
func OCIHostName(hostport string) string {
	host := hostport
	if i := strings.LastIndexByte(host, ':'); i >= 0 && !strings.HasSuffix(host, "]") {
		host = host[:i]
	}
	return strings.TrimSuffix(strings.ToLower(host), ".")
}

// validHostLabel reports whether s is one DNS label: letters, digits and
// inner hyphens, at most 63 bytes.
func validHostLabel(s string) bool {
	if s == "" || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// validHostname reports whether s is a lowercase hostname of at least two
// labels and at most 253 bytes.
func validHostname(s string) bool {
	labels := strings.Split(s, ".")
	if len(s) > 253 || len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if !validHostLabel(l) {
			return false
		}
	}
	return true
}

// ociRegistry validates the oci block.
func (v *validator) ociRegistry(c *Config) {
	t := &c.OCI.TokenAuth
	for _, f := range []struct{ key, path string }{{"key_file", t.KeyFile}, {"previous_key_file", t.PreviousKeyFile}} {
		if f.path != "" && !filepath.IsAbs(f.path) {
			v.add("oci.token_auth."+f.key, "%q must be an absolute path", f.path)
		}
	}
	if t.PreviousKeyFile != "" && t.KeyFile == "" {
		v.add("oci.token_auth.previous_key_file", "needs oci.token_auth.key_file")
	}
	if d := t.TokenLifetime.Std(); d < MinOCITokenLifetime || d > MaxOCITokenLifetime {
		v.add("oci.token_auth.token_lifetime", "must be between %s and %s", MinOCITokenLifetime, MaxOCITokenLifetime)
	}
	switch t.Challenge {
	case OCIChallengeBasic:
	case OCIChallengeBearer, OCIChallengeBoth:
		if t.KeyFile == "" {
			v.add("oci.token_auth.challenge", "%q needs oci.token_auth.key_file: without a key no token can be issued", t.Challenge)
		}
	default:
		v.add("oci.token_auth.challenge", "%q must be %s, %s or %s", t.Challenge, OCIChallengeBasic, OCIChallengeBearer, OCIChallengeBoth)
	}
	if s := t.Service; len(s) > 255 || strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r > '~' || r == '"' || r == '\\' || r == ',' }) {
		v.add("oci.token_auth.service", "%q must be at most 255 printable ASCII characters without spaces, commas, quotes or backslashes", s)
	}

	if len(c.OCI.Hosts) > MaxOCIHosts {
		v.add("oci.hosts", "has %d entries, more than %d", len(c.OCI.Hosts), MaxOCIHosts)
	}
	base := ""
	if u, err := url.Parse(c.Server.BaseURL); err == nil {
		base = OCIHostName(u.Host)
	}
	seen, wildcard := map[string]bool{}, false
	for i, h := range c.OCI.Hosts {
		path := fmt.Sprintf("oci.hosts[%d]", i)
		name := strings.TrimPrefix(h.Host, "*.")
		switch {
		case h.Host == "":
			v.add(path+".host", "required")
			continue
		case !validHostname(name):
			v.add(path+".host", "%q must be a lowercase hostname without a port (\"images.example.com\"), or \"*.\" and one (\"*.registry.example.com\")", h.Host)
			continue
		case seen[h.Host]:
			v.add(path+".host", "%q is listed twice", h.Host)
		case h.Host == base:
			v.add(path+".host", "%q is the host of server.base_url, where a repository is named by the first path segment", h.Host)
		}
		seen[h.Host] = true
		if h.Wildcard() {
			if wildcard {
				v.add(path+".host", "%q is a second wildcard entry: only one is allowed", h.Host)
			}
			wildcard = true
			if h.Repository != "" {
				v.add(path+".repository", "not with a wildcard host: the first label of the hostname names the repository")
			}
			if base != "" && strings.HasSuffix(base, h.Host[1:]) && !strings.Contains(strings.TrimSuffix(base, h.Host[1:]), ".") {
				v.add(path+".host", "%q covers the host of server.base_url, where a repository is named by the first path segment", h.Host)
			}
			continue
		}
		if msg := checkName(h.Repository); msg != "" {
			v.add(path+".repository", "%s", msg)
			continue
		}
		for j := range c.Repositories {
			if r := &c.Repositories[j]; r.Name == h.Repository && r.Format != FormatOCI {
				v.add(path+".repository", "%q has format %s, not %s", r.Name, r.Format, FormatOCI)
			}
		}
	}
}
