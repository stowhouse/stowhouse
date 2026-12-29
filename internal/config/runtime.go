package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Runtime repositories (ADR 0014) are config.Repository values that admins
// create through the API and that live in the metadata store rather than
// in the file. They use the file's schema and the file's validation: this
// file holds the merge that validates one against the file configuration,
// and the JSON and YAML encodings that keep them exportable to the file.

// Clone returns a deep copy of r, so that applying defaults to the copy
// never writes through a shared slice or pointer.
func (r Repository) Clone() Repository {
	r.Policy = slices.Clone(r.Policy)
	r.Upstream.ArtifactHosts = slices.Clone(r.Upstream.ArtifactHosts)
	r.Upstream.Include = slices.Clone(r.Upstream.Include)
	r.Upstream.Exclude = slices.Clone(r.Upstream.Exclude)
	r.Upstream.TokenRealmHosts = slices.Clone(r.Upstream.TokenRealmHosts)
	r.Upstream.Credentials = r.Upstream.Credentials.clone()
	if r.Go != nil {
		g := *r.Go
		g.PrivatePatterns = slices.Clone(g.PrivatePatterns)
		r.Go = &g
	}
	if r.Apt != nil {
		r.Apt = r.Apt.clone()
	}
	if r.RPM != nil {
		r.RPM = r.RPM.clone()
	}
	if r.APK != nil {
		r.APK = r.APK.clone()
	}
	if r.Hex != nil {
		r.Hex = r.Hex.clone()
	}
	if r.Maven != nil {
		m := *r.Maven
		r.Maven = &m
	}
	if r.Terraform != nil {
		t := *r.Terraform
		r.Terraform = &t
	}
	if r.PyPI != nil {
		p := *r.PyPI
		r.PyPI = &p
	}
	r.Generic = r.Generic.clone()
	r.HuggingFace = r.HuggingFace.clone()
	if r.DryRun != nil {
		d := *r.DryRun
		r.DryRun = &d
	}
	if r.AnonymousRead != nil {
		a := *r.AnonymousRead
		r.AnonymousRead = &a
	}
	if r.Hosted != nil {
		h := *r.Hosted
		r.Hosted = &h
	}
	if r.OCI != nil {
		o := *r.OCI
		o.ImmutableTags = slices.Clone(o.ImmutableTags)
		r.OCI = &o
	}
	r.Retention = r.Retention.clone()
	if r.Replication != nil {
		rp := *r.Replication
		rp.TrustedKeys = slices.Clone(rp.TrustedKeys)
		r.Replication = &rp
	}
	if r.Quota != nil {
		q := *r.Quota
		q.Namespaces = maps.Clone(q.Namespaces)
		r.Quota = &q
	}
	if r.Cache != nil {
		c := *r.Cache
		r.Cache = &c
	}
	if r.Trash != nil {
		t := *r.Trash
		if t.Enabled != nil {
			on := *t.Enabled
			t.Enabled = &on
		}
		r.Trash = &t
	}
	if r.Group != nil {
		g := *r.Group
		g.Members = slices.Clone(g.Members)
		g.Exclusive = slices.Clone(g.Exclusive)
		r.Group = &g
	}
	return r
}

// WithDefaults returns a copy of r with the defaults Parse and
// MergeRuntimeRepository fill in (a go, cargo or maven proxy's upstream
// URL, for one), without validating it: what r would be once stored.
func (r Repository) WithDefaults() Repository {
	r = r.Clone()
	applyRepositoryDefaults(&r)
	return r
}

// WithRuntimeRepositories returns a copy of c whose runtime groups (those
// MergeRuntimeRepository validates) may name repos as members, besides the
// file's repositories. repos are the runtime repositories that validated,
// with their defaults applied. A group among them is no valid member
// (groups do not nest), so a caller validates every other runtime
// repository first, then the groups against the result. c is not modified
// and shares everything else with the copy, which must be treated as
// read-only too.
func (c *Config) WithRuntimeRepositories(repos []Repository) *Config {
	eff := *c
	eff.runtimeRepos = slices.Clip(repos)
	return &eff
}

// memberRepository returns the repository a group's member names: one in
// the file (or the runtime repository being merged, which is appended to
// it), else a runtime repository from WithRuntimeRepositories.
func (c *Config) memberRepository(name string) (Repository, bool) {
	if r, ok := c.Repository(name); ok {
		return r, true
	}
	for _, r := range c.runtimeRepos {
		if r.Name == name {
			return r, true
		}
	}
	return Repository{}, false
}

// MergeRuntimeRepository validates r as a runtime repository of c: it fills
// r's defaults as Parse does for a repository in the file, then validates c
// with r appended to its repositories, with the same code that validates
// the file, so a runtime repository can name only rules c declares, needs
// OSV ecosystems c syncs, and so on. It returns r with defaults applied
// (its effective configuration), with every list non-nil. r may not take
// the name of a repository in c.
//
// The error joins one *FieldError per problem (each wrapping ErrInvalid),
// with paths relative to the repository ("upstream.url", "policy[0]").
// c must have passed Validate and is not modified.
func (c *Config) MergeRuntimeRepository(r Repository) (Repository, error) {
	r = r.Clone()
	applyRepositoryDefaults(&r)
	// Lists are made non-nil after the defaults, which tell nil (omitted)
	// from empty: the effective repository then encodes, decodes and
	// merges back to exactly itself.
	if r.Policy == nil {
		r.Policy = []string{}
	}
	if r.Upstream.ArtifactHosts == nil && r.Type != TypeHosted && r.Type != TypeGroup {
		// Only a proxy has an upstream: a hosted or group repository's
		// stays zero, which encodes as no upstream block at all.
		r.Upstream.ArtifactHosts = []string{}
	}
	// Omitted when empty (omitempty), so nil: they decode back the same.
	if len(r.Upstream.Include) == 0 {
		r.Upstream.Include = nil
	}
	if len(r.Upstream.Exclude) == 0 {
		r.Upstream.Exclude = nil
	}
	if g := r.Generic; g != nil {
		if len(g.Immutable) == 0 {
			g.Immutable = nil
		}
		if len(g.Checksums) == 0 {
			g.Checksums = nil
		}
	}
	if h := r.HuggingFace; h != nil && len(h.RefuseFiles) == 0 {
		h.RefuseFiles = nil
	}
	if r.Apt != nil && len(r.Apt.SigningKeyEnvs) == 0 {
		r.Apt.SigningKeyEnvs = nil
	}
	if r.RPM != nil && len(r.RPM.SigningKeyEnvs) == 0 {
		r.RPM.SigningKeyEnvs = nil
	}
	if r.APK != nil && len(r.APK.SigningKeyEnvs) == 0 {
		r.APK.SigningKeyEnvs = nil
	}
	if r.Group != nil && r.Group.Members == nil {
		r.Group.Members = []string{}
	}
	if r.Group != nil && len(r.Group.Exclusive) == 0 {
		// Omitted when empty (omitempty), so nil: it decodes back the same.
		r.Group.Exclusive = nil
	}
	if r.Go != nil && r.Go.PrivatePatterns == nil {
		r.Go.PrivatePatterns = []string{}
	}
	if _, ok := c.Repository(r.Name); ok {
		return r, &FieldError{Path: "name", Msg: fmt.Sprintf("%q is a repository in the configuration file; choose another name", r.Name)}
	}
	if err := c.runtimeCredentials(r.Upstream.Credentials); err != nil {
		return r, err
	}
	if err := runtimeNetwork(&r.Upstream); err != nil {
		return r, err
	}
	if r.Replication != nil {
		return r, &FieldError{Path: "replication", Msg: runtimeReplicationMsg}
	}
	if r.Apt != nil && len(r.Apt.KeyringFiles) > 0 {
		return r, &FieldError{Path: "apt.keyring_files", Msg: runtimeAptKeyringMsg}
	}
	if r.Apt != nil {
		if err := runtimeSigning(FormatApt, r.Apt.signing()); err != nil {
			return r, err
		}
	}
	if r.RPM != nil && len(r.RPM.KeyringFiles) > 0 {
		return r, &FieldError{Path: "rpm.keyring_files", Msg: runtimeRPMKeyringMsg}
	}
	if r.RPM != nil {
		if err := runtimeSigning(FormatRPM, r.RPM.signing()); err != nil {
			return r, err
		}
	}
	if r.APK != nil && len(r.APK.KeyFiles) > 0 {
		return r, &FieldError{Path: "apk.key_files", Msg: runtimeAPKKeyMsg}
	}
	if r.APK != nil {
		if err := runtimeSigning(FormatAPK, r.APK.signing()); err != nil {
			return r, err
		}
	}
	if r.Hex != nil && len(r.Hex.KeyFiles) > 0 {
		return r, &FieldError{Path: "hex.key_files", Msg: runtimeHexKeyMsg}
	}
	if r.Hex != nil {
		if err := runtimeSigning(FormatHex, r.Hex.signing()); err != nil {
			return r, err
		}
	}
	if r.Terraform != nil && r.Terraform.SigningKeyEnv != "" {
		return r, &FieldError{Path: "terraform.signing_key_env", Msg: runtimeTerraformSigningMsg}
	}
	merged := *c
	merged.Repositories = append(slices.Clip(c.Repositories), r)
	err := merged.Validate()
	if err == nil {
		return r, nil
	}
	prefix := fmt.Sprintf("repositories[%d]", len(c.Repositories))
	var errs []error
	for _, e := range unjoin(err) {
		var fe *FieldError
		if errors.As(e, &fe) && (fe.Path == prefix || strings.HasPrefix(fe.Path, prefix+".")) {
			e = &FieldError{Path: strings.TrimPrefix(strings.TrimPrefix(fe.Path, prefix), "."), Msg: fe.Msg}
		}
		errs = append(errs, e)
	}
	return r, errors.Join(errs...)
}

// unjoin returns the errors an errors.Join joined, or err alone.
func unjoin(err error) []error {
	if j, ok := err.(interface{ Unwrap() []error }); ok { //nolint:errorlint // Splitting a join, not matching an error.
		return j.Unwrap()
	}
	return []error{err}
}

// repositoryNode encodes r as a YAML mapping with the file's field names,
// leaving out fields that are null (nil pointers), which decode back to
// the same nil. Empty lists are kept: artifact_hosts: [] differs from an
// omitted artifact_hosts.
func repositoryNode(r Repository) (*yaml.Node, error) {
	var n yaml.Node
	if err := n.Encode(r); err != nil {
		return nil, fmt.Errorf("config: encode repository %q: %w", r.Name, err)
	}
	pruneNulls(&n)
	return &n, nil
}

func pruneNulls(n *yaml.Node) {
	switch n.Kind {
	case yaml.MappingNode:
		kept := n.Content[:0]
		for i := 0; i+1 < len(n.Content); i += 2 {
			if v := n.Content[i+1]; v.Kind == yaml.ScalarNode && v.Tag == "!!null" {
				continue
			}
			pruneNulls(n.Content[i+1])
			kept = append(kept, n.Content[i], n.Content[i+1])
		}
		n.Content = kept
	case yaml.SequenceNode, yaml.DocumentNode:
		for _, c := range n.Content {
			pruneNulls(c)
		}
	}
}

// MarshalRepositoryJSON encodes r as a JSON object with the same field
// names and value syntax as the YAML file (durations as strings such as
// "5m0s"), the form runtime repositories are stored and served in.
// ParseRepositoryJSON reverses it.
func MarshalRepositoryJSON(r Repository) ([]byte, error) {
	n, err := repositoryNode(r)
	if err != nil {
		return nil, err
	}
	var v any
	if err := n.Decode(&v); err != nil {
		return nil, fmt.Errorf("config: encode repository %q: %w", r.Name, err)
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("config: encode repository %q: %w", r.Name, err)
	}
	return b, nil
}

// ParseRepositoryJSON decodes one repository from a JSON object with the
// file's field names, as strictly as Parse decodes the file: unknown fields,
// duplicate keys and values of the wrong type are errors. JSON is decoded
// with the YAML decoder (JSON is YAML's flow syntax), so durations, the
// upstream block's defaults and every other rule are exactly the file's.
// The result has not been validated; see MergeRuntimeRepository. An error
// wraps ErrInvalid.
func ParseRepositoryJSON(b []byte) (Repository, error) {
	if !json.Valid(b) || !bytes.HasPrefix(bytes.TrimLeft(b, " \t\r\n"), []byte("{")) {
		return Repository{}, fmt.Errorf("%w: repository is not a JSON object", ErrInvalid)
	}
	var r Repository
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&r); err != nil {
		return Repository{}, fmt.Errorf("%w: repository: %w", ErrInvalid, err)
	}
	return r, nil
}

// MarshalRepositoriesYAML encodes rs as a YAML document holding one
// repositories: list, which can be pasted into a configuration file.
func MarshalRepositoriesYAML(rs []Repository) ([]byte, error) {
	seq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	for _, r := range rs {
		n, err := repositoryNode(r)
		if err != nil {
			return nil, err
		}
		seq.Content = append(seq.Content, n)
	}
	doc := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: []*yaml.Node{
		{Kind: yaml.ScalarNode, Tag: "!!str", Value: "repositories"}, seq,
	}}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return nil, fmt.Errorf("config: encode repositories: %w", err)
	}
	if err := enc.Close(); err != nil {
		return nil, fmt.Errorf("config: encode repositories: %w", err)
	}
	return buf.Bytes(), nil
}

// ValidateRuntimeToken validates t, a token created at runtime (a robot
// token), with the code that validates auth.tokens: its name, digest,
// repositories, scopes and paths. Its name may not be that of a token in
// c.Auth.Tokens (tokens file names are the caller's to check). The error
// joins one *FieldError per problem, with paths relative to the token
// ("scopes[0]", "paths[1]"). Scopes must be set: the default [read] is
// the file's, not applied here.
func (c *Config) ValidateRuntimeToken(t Token) error {
	v := &validator{}
	v.tokens("token", []Token{t}, c)
	for _, ft := range c.Auth.Tokens {
		if ft.Name == t.Name {
			v.add("token[0].name", "%q is a token in the configuration file; choose another name", t.Name)
		}
	}
	errs := make([]error, 0, len(v.errs))
	for _, e := range v.errs {
		if fe, ok := errors.AsType[*FieldError](e); ok {
			e = &FieldError{Path: strings.TrimPrefix(strings.TrimPrefix(fe.Path, "token[0]"), "."), Msg: fe.Msg}
		}
		errs = append(errs, e)
	}
	return errors.Join(errs...)
}
