package config

import (
	"fmt"
	"net/url"
	"path/filepath"
	"reflect"
	"strconv"
	"time"

	"go.yaml.in/yaml/v3"
)

// Bounds of the audit log's retention and forwarding (ADR 0077).
const (
	// MinAuditRetention is the shortest audit.retention: the vulnerability
	// summary counts the refused promotions of the last 30 days (ADR 0055).
	MinAuditRetention = 30 * 24 * time.Hour
	// MaxAuditSinks bounds audit.forward.
	MaxAuditSinks = 10

	defaultAuditSinkTimeout = 10 * time.Second
	minAuditSinkTimeout     = time.Second
	maxAuditSinkTimeout     = time.Minute
)

// The schemes of an audit sink's URL.
const (
	AuditSinkHTTPS     = "https"
	AuditSinkHTTP      = "http"
	AuditSinkSyslogTLS = "syslog+tls"
	AuditSinkSyslogTCP = "syslog+tcp"
)

// AuditSink is one receiver of the audit log's rows (ADR 0077). It is read
// from the file only: it sends data to a host of its author's choice and
// may name a server secret.
type AuditSink struct {
	// Name identifies the sink in metrics, logs and its stored position; a
	// repository name's syntax, unique. A renamed sink is a new one.
	// Required.
	Name string `yaml:"name"`
	// URL says where and how: https://host/path takes POSTs of JSON lines,
	// syslog+tls://host:port RFC 5424 messages over TLS (default port
	// 6514). http and syslog+tcp (default port 601) send in the clear and
	// need AllowPrivateAddresses. An http path and query may hold a token,
	// so they are never shown. Required.
	URL string `yaml:"url"`
	// AuthorizationEnv names the environment variable holding the whole
	// value of the Authorization header, such as "Bearer ..."; https only.
	// Optional.
	AuthorizationEnv string `yaml:"authorization_env,omitempty"`
	// CAFile is a PEM file with the certificate authorities the receiver is
	// verified against, instead of the system's; https and syslog+tls only.
	// Read at startup. Optional.
	CAFile string `yaml:"ca_file,omitempty"`
	// AllowPrivateAddresses lets the sink connect to loopback, private and
	// link-local addresses, and use http and syslog+tcp. Default false.
	AllowPrivateAddresses bool `yaml:"allow_private_addresses,omitempty"`
	// Timeout bounds one attempt to send a batch; 1s to 1m. Default 10s.
	Timeout Duration `yaml:"timeout"`
}

// auditSinkFields has AuditSink's fields without its UnmarshalYAML method.
type auditSinkFields AuditSink

// UnmarshalYAML implements yaml.Unmarshaler, filling the defaults before
// decoding so an explicit zero is refused by Validate.
func (s *AuditSink) UnmarshalYAML(n *yaml.Node) error {
	if err := newFieldChecker().check(n, reflect.TypeFor[auditSinkFields]()); err != nil {
		return err
	}
	v := auditSinkFields{Timeout: Duration(defaultAuditSinkTimeout)}
	if err := n.Decode(&v); err != nil {
		return err
	}
	*s = AuditSink(v)
	return nil
}

func (v *validator) audit(a *Audit) {
	switch {
	case a.Output == AuditStderr, a.Output == AuditStdout:
	case a.Output == "":
		v.add("audit.output", "required; %s, %s or an absolute file path", AuditStderr, AuditStdout)
	case !filepath.IsAbs(a.Output):
		v.add("audit.output", "%q must be %s, %s or an absolute file path", a.Output, AuditStderr, AuditStdout)
	}
	if d := a.Retention.Std(); d != 0 && d < MinAuditRetention {
		v.add("audit.retention", "must be at least %s, or 0 to keep every row, got %s", MinAuditRetention, a.Retention)
	}
	if len(a.Forward) > MaxAuditSinks {
		v.add("audit.forward", "lists %d sinks, at most %d", len(a.Forward), MaxAuditSinks)
	}
	v.auditChain(&a.Chain)
	seen := map[string]bool{}
	for i := range a.Forward {
		s := &a.Forward[i]
		path := fmt.Sprintf("audit.forward[%d]", i)
		if msg := checkName(s.Name); msg != "" {
			v.add(path+".name", "%s", msg)
		} else if seen[s.Name] {
			v.add(path+".name", "%q is used twice", s.Name)
		}
		seen[s.Name] = true
		v.auditSink(path, s)
	}
}

func (v *validator) auditSink(path string, s *AuditSink) {
	scheme, msg := checkAuditSinkURL(s.URL, s.AllowPrivateAddresses)
	if msg != "" {
		v.add(path+".url", "%s", msg)
	}
	if s.AuthorizationEnv != "" {
		switch {
		case !isEnvName(s.AuthorizationEnv):
			v.add(path+".authorization_env", "%q is not an environment variable name", s.AuthorizationEnv)
		case msg == "" && scheme != AuditSinkHTTPS:
			v.add(path+".authorization_env", "only an https sink sends it, not %s", scheme)
		}
	}
	if s.CAFile != "" {
		switch {
		case !filepath.IsAbs(s.CAFile) || !isToken(s.CAFile):
			v.add(path+".ca_file", "%q must be an absolute path with no whitespace or control characters", s.CAFile)
		case msg == "" && scheme != AuditSinkHTTPS && scheme != AuditSinkSyslogTLS:
			v.add(path+".ca_file", "only for https and syslog+tls, not %s", scheme)
		}
	}
	if d := s.Timeout.Std(); d < minAuditSinkTimeout || d > maxAuditSinkTimeout {
		v.add(path+".timeout", "must be from %s to %s, got %s", minAuditSinkTimeout, maxAuditSinkTimeout, s.Timeout)
	}
}

// checkAuditSinkURL returns the URL's scheme, or what is wrong with it. The
// messages do not repeat the URL, which may hold a token.
func checkAuditSinkURL(s string, private bool) (scheme, msg string) {
	if s == "" {
		return "", "required"
	}
	u, err := url.Parse(s)
	if err != nil || !isToken(s) {
		return "", "is not a valid URL"
	}
	syslog := u.Scheme == AuditSinkSyslogTLS || u.Scheme == AuditSinkSyslogTCP
	switch {
	case !syslog && u.Scheme != AuditSinkHTTPS && u.Scheme != AuditSinkHTTP:
		return "", "must be an https or syslog+tls URL"
	case u.Hostname() == "" || u.Opaque != "":
		return "", "has no host"
	case u.User != nil:
		return "", "must not contain user info; use authorization_env"
	case u.Fragment != "":
		return "", "must not contain a fragment"
	case syslog && (u.Path != "" || u.RawQuery != "" || u.ForceQuery):
		return "", "must be only syslog+tls://host:port, with no path or query"
	case (u.Scheme == AuditSinkHTTP || u.Scheme == AuditSinkSyslogTCP) && !private:
		return "", "must be https or syslog+tls (http and syslog+tcp only with allow_private_addresses, for a receiver on your own network)"
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.ParseUint(p, 10, 16); err != nil || n == 0 {
			return "", "has a port that is not from 1 to 65535"
		}
	}
	return u.Scheme, ""
}

// Bounds of audit.chain.checkpoint_interval.
const (
	MinAuditCheckpointInterval     = time.Minute
	MaxAuditCheckpointInterval     = 24 * time.Hour
	defaultAuditCheckpointInterval = 10 * time.Minute
)

func (v *validator) auditChain(c *AuditChain) {
	const path = "audit.chain"
	if c.Enabled && len(c.SigningKeyEnvs) == 0 {
		v.add(path+".signing_key_envs", "required while the chain is enabled: a checkpoint nobody signed proves nothing")
	}
	v.signingKeyEnvs(path+".signing_key_envs", c.SigningKeyEnvs)
	if len(c.TrustedKeys) > MaxReplicationKeys {
		v.add(path+".trusted_keys", "lists %d keys, at most %d", len(c.TrustedKeys), MaxReplicationKeys)
	}
	seen := map[string]bool{}
	for i, f := range c.TrustedKeys {
		switch p := fmt.Sprintf("%s.trusted_keys[%d]", path, i); {
		case !filepath.IsAbs(f) || !isToken(f):
			v.add(p, "%q must be an absolute path with no whitespace or control characters", f)
		case seen[f]:
			v.add(p, "%q is listed twice", f)
		}
		seen[f] = true
	}
	if d := c.CheckpointInterval.Std(); d < MinAuditCheckpointInterval || d > MaxAuditCheckpointInterval {
		v.add(path+".checkpoint_interval", "must be from %s to %s, got %s", MinAuditCheckpointInterval, MaxAuditCheckpointInterval, c.CheckpointInterval)
	}
}
