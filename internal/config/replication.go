package config

import (
	"fmt"
	"reflect"
	"time"

	"go.yaml.in/yaml/v3"
)

// Replication defaults and bounds (ADR 0045).
const (
	// DefaultReplicationInterval is how often a target asks its source
	// for changes when its last page was not full.
	DefaultReplicationInterval = 30 * time.Second
	// DefaultReplicationPageSize is the number of changes a target asks
	// for at once.
	DefaultReplicationPageSize = 500
	// MaxReplicationPageSize bounds page_size, as the source bounds what
	// it answers.
	MaxReplicationPageSize = 5000
	// MaxReplicationKeys bounds the keys a source signs its feed with
	// and the keys a target trusts (ADR 0058): enough for a rotation,
	// and a signature header that stays small.
	MaxReplicationKeys = 8
)

// Replication makes a hosted repository a read-only mirror of a hosted
// repository of the same format in another installation (ADR 0045): it
// pulls the source's change feed and the blobs it references.
type Replication struct {
	// SourceURL is the source installation's base URL: http or https, no
	// user info, query or fragment. Required.
	SourceURL string `yaml:"source_url"`
	// SourceRepo is the repository's name on the source. Default: the
	// repository's own name.
	SourceRepo string `yaml:"source_repo,omitempty"`
	// TokenFile is a file holding the bearer credential sent to the
	// source, re-read on every request: a workload identity JWT (ADR
	// 0023), such as a projected service account token.
	TokenFile string `yaml:"token_file,omitempty"`
	// TokenEnv names an environment variable holding a source token.
	// At most one of TokenFile and TokenEnv; neither sends no
	// credentials.
	TokenEnv string `yaml:"token_env,omitempty"`
	// Interval is how often the target asks for changes. Positive.
	// Default DefaultReplicationInterval.
	Interval Duration `yaml:"interval"`
	// PageSize is how many changes one request asks for, 1 to
	// MaxReplicationPageSize. Default DefaultReplicationPageSize.
	PageSize int `yaml:"page_size"`
	// SkipPublishPolicy applies replicated records without judging them
	// by the repository's promote- and publish-stage rules: the admin
	// switch import's --skip-publish-policy is (ADR 0039 section 5).
	// Reads are judged either way.
	SkipPublishPolicy bool `yaml:"skip_publish_policy,omitempty"`
	// TrustedKeys are files, each holding one PKIX PEM Ed25519 public
	// key (as import's --trusted-key), read when the server starts.
	// With any, the target sends a nonce with each feed request and
	// applies a page only when one of the keys signed it for that
	// request (ADR 0058): for a feed relayed through a party the target
	// does not trust. Empty, the default, checks no signature. At most
	// MaxReplicationKeys.
	TrustedKeys []string `yaml:"trusted_keys,omitempty"`

	// ReportAccess sends the last download time of each version, file
	// and manifest this target's clients fetched back to the source, so
	// the source's unused_for retention rules count them (ADR 0045
	// section 5). It needs access tracking on this installation
	// (access.enabled) and a source that sets replication.accept_access.
	// Off by default: nothing is sent.
	ReportAccess bool `yaml:"report_access,omitempty"`
}

// DefaultReplication returns the replication block a partial
// replication: block starts from.
func DefaultReplication() Replication {
	return Replication{Interval: Duration(DefaultReplicationInterval), PageSize: DefaultReplicationPageSize}
}

// replicationFields has Replication's fields without its UnmarshalYAML
// method.
type replicationFields Replication

// UnmarshalYAML implements yaml.Unmarshaler, filling the defaults before
// decoding so an explicit zero is refused by Validate.
func (r *Replication) UnmarshalYAML(n *yaml.Node) error {
	if err := newFieldChecker().check(n, reflect.TypeFor[replicationFields]()); err != nil {
		return err
	}
	v := replicationFields(DefaultReplication())
	if err := n.Decode(&v); err != nil {
		return err
	}
	*r = Replication(v)
	return nil
}

// Source returns the repository name to ask the source for: SourceRepo,
// or repo when it is empty.
func (r Replication) Source(repo string) string {
	if r.SourceRepo != "" {
		return r.SourceRepo
	}
	return repo
}

// runtimeReplicationMsg is the error for replication on a runtime
// repository.
const runtimeReplicationMsg = "only repositories in the configuration file may replicate: " +
	"a runtime repository could otherwise send any of the server's environment variables or files to a host its admin chose"

// replicationConnection validates how a target at path reaches its source
// and what it checks of the answers.
func (v *validator) replicationConnection(path, sourceURL, tokenFile, tokenEnv string, trustedKeys []string) {
	if msg := checkURL(sourceURL, true); msg != "" {
		v.add(path+".source_url", "%s", msg)
	} else if (tokenFile != "" || tokenEnv != "") && !httpsOrLoopback(sourceURL) {
		v.add(path+".source_url", "%q must be https to send the replication token (http only for a loopback host)", sourceURL)
	}
	switch {
	case tokenFile != "" && tokenEnv != "":
		v.add(path, "set at most one of token_file and token_env")
	case tokenEnv != "" && !isEnvName(tokenEnv):
		v.add(path+".token_env", "%q is not an environment variable name", tokenEnv)
	case tokenFile != "" && !isToken(tokenFile):
		v.add(path+".token_file", "%q must be a path with no whitespace or control characters", tokenFile)
	}
	if len(trustedKeys) > MaxReplicationKeys {
		v.add(path+".trusted_keys", "lists %d keys, at most %d", len(trustedKeys), MaxReplicationKeys)
	}
	seen := map[string]bool{}
	for i, f := range trustedKeys {
		switch p := fmt.Sprintf("%s.trusted_keys[%d]", path, i); {
		case !isToken(f):
			v.add(p, "%q must be a path with no whitespace or control characters", f)
		case seen[f]:
			v.add(p, "%q is listed twice", f)
		}
		seen[f] = true
	}
}

// replication validates r.Replication at path; r is a repository whose
// type has been checked.
func (v *validator) replication(path string, r *Repository) {
	rp := r.Replication
	if rp == nil {
		return
	}
	path += ".replication"
	if r.Type != TypeHosted {
		v.add(path, "set only when type is %s: a repository replicates hosted content", TypeHosted)
		return
	}
	v.replicationConnection(path, rp.SourceURL, rp.TokenFile, rp.TokenEnv, rp.TrustedKeys)
	if rp.SourceRepo != "" {
		if msg := checkName(rp.SourceRepo); msg != "" {
			v.add(path+".source_repo", "%s", msg)
		}
	}
	if rp.Interval <= 0 {
		v.add(path+".interval", "must be positive")
	}
	if rp.PageSize < 1 || rp.PageSize > MaxReplicationPageSize {
		v.add(path+".page_size", "must be 1 to %d, got %d", MaxReplicationPageSize, rp.PageSize)
	}
	if r.Hosted != nil && r.Hosted.Deployment != DeployReadOnly {
		v.add(path, "a replicated repository is read-only for clients: hosted.deployment must be %s (the default with replication), got %q",
			DeployReadOnly, r.Hosted.Deployment)
	}
	if rp.ReportAccess && !v.accessEnabled {
		v.add(path+".report_access", "needs access tracking: set access.enabled, or there are no downloads to report")
	}
	if r.Retention != nil {
		v.add(path, "a replicated repository runs no retention of its own: the source's retention reaches it as deletes (ADR 0045); remove retention")
	}
}

// MinTombstoneRetention is the shortest tombstone_retention: a target
// that misses its source for less than a day should not need a re-seed.
const MinTombstoneRetention = 24 * time.Hour

// replicationSource validates the top-level replication block.
func (v *validator) replicationSource(rs ReplicationSource) {
	switch {
	case !rs.AcceptAccess:
	case !rs.Source:
		v.add("replication.accept_access", "needs replication.source: only a replication source has targets to hear from")
	case !v.accessEnabled:
		v.add("replication.accept_access", "needs access tracking: set access.enabled, or reported downloads have nowhere to go")
	}
	if rs.ServeConfig && !rs.Source {
		v.add("replication.serve_config", "needs replication.source: only a replication source has targets to serve")
	}
	const path = "replication.tombstone_retention"
	switch d := rs.TombstoneRetention.Std(); {
	case d == 0:
	case d < MinTombstoneRetention:
		v.add(path, "must be at least %s (or 0 to keep tombstones forever), got %s", Duration(MinTombstoneRetention), rs.TombstoneRetention)
	case !rs.Source:
		v.add(path, "needs replication.source: only a replication source has a change feed to prune")
	}
	const keys = "replication.signing_key_envs"
	if len(rs.SigningKeyEnvs) > 0 && !rs.Source {
		v.add(keys, "needs replication.source: only a replication source has a change feed to sign")
	}
	v.signingKeyEnvs(keys, rs.SigningKeyEnvs)
}

// signingKeyEnvs validates the names of the variables with the Ed25519 keys of
// one signer, at path.
func (v *validator) signingKeyEnvs(path string, names []string) {
	if len(names) > MaxReplicationKeys {
		v.add(path, "lists %d variables, at most %d", len(names), MaxReplicationKeys)
	}
	seen := map[string]bool{}
	for i, name := range names {
		switch p := fmt.Sprintf("%s[%d]", path, i); {
		case !isEnvName(name):
			v.add(p, "%q is not an environment variable name", name)
		case seen[name]:
			v.add(p, "%q is listed twice", name)
		}
		seen[name] = true
	}
}

// ReplicationSource is the top-level replication block.
type ReplicationSource struct {
	// Source makes this installation a replication source: it serves the
	// change feed and blob endpoints to replicate credentials, and the
	// first feed request turns the feed's triggers on and backfills it.
	// Off by default: the endpoints answer 404 and nothing is recorded.
	Source bool `yaml:"source"`
	// TombstoneRetention is how long the change feed keeps the change
	// of a deleted key (a tombstone) before the source prunes it. A
	// target that stays offline longer must be re-seeded: the feed
	// answers its cursor with the code reseed_required. Zero, the
	// default, keeps tombstones forever. It needs source: true, and is
	// at least MinTombstoneRetention.
	TombstoneRetention Duration `yaml:"tombstone_retention"`
	// SigningKeyEnvs names environment variables, each holding a PKCS#8
	// PEM Ed25519 private key (as export's --signing-key-env). With any,
	// the source signs every feed page with every key (ADR 0058), so a
	// target can pull through a party it does not trust; several keys
	// are for rotation. It needs source: true. At most
	// MaxReplicationKeys.
	SigningKeyEnvs []string `yaml:"signing_key_envs"`

	// AcceptAccess makes a source record the downloads its targets
	// report (repositories[].replication.report_access): a credential
	// with the replicate scope on a repository may then move the last
	// access time of what that repository holds forward, which keeps it
	// from unused_for retention. Off by default: the endpoint answers
	// 404 and replicate stays a scope that reads only. It needs
	// source: true and access.enabled.
	AcceptAccess bool `yaml:"accept_access"`

	// ServeConfig makes a source serve its runtime repositories and rules
	// to targets that take over its configuration (ADR 0125), for
	// credentials with the replicate scope on every repository. Off by
	// default: the endpoint answers 404. It needs source: true.
	ServeConfig bool `yaml:"serve_config"`

	// Config, when set, makes this installation take over the runtime
	// repositories and rules of a source that serves them. It is separate
	// from Source: an installation may be either, or both. Nil, the
	// default, takes nothing.
	Config *RuntimeReplication `yaml:"config,omitempty"`
}
