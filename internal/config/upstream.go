package config

import (
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// DefaultUpstream returns the upstream block an omitted or partial
// upstream: block starts from: every duration, the breaker and nothing
// else set. Code that builds a Repository for MergeRuntimeRepository (a
// form in the web UI) starts from it, as the YAML and JSON decoders do.
func DefaultUpstream() Upstream { return defaultUpstream() }

func defaultUpstream() Upstream {
	return Upstream{
		Timeout:     Duration(defaultUpstreamTimeout),
		MetadataTTL: Duration(defaultMetadataTTL),
		MaxStale:    Duration(defaultMaxStale),
		NegativeTTL: Duration(defaultNegativeTTL),
		Breaker: Breaker{
			FailureThreshold: defaultFailureThreshold,
			OpenFor:          Duration(defaultBreakerOpenFor),
		},
	}
}

// upstreamFields has Upstream's fields without its UnmarshalYAML method, so
// decoding into it does not recurse.
type upstreamFields Upstream

// UnmarshalYAML implements yaml.Unmarshaler. Upstream is the one block inside
// a list element whose zero values are meaningful ("max_stale: 0"), so its
// defaults are filled in before decoding rather than afterwards, keeping an
// explicit zero distinct from an omitted field.
//
// A custom unmarshaler is decoded by yaml.Node.Decode, which does not inherit
// the outer decoder's KnownFields setting, so unknown fields are checked here.
func (u *Upstream) UnmarshalYAML(n *yaml.Node) error {
	if err := newFieldChecker().check(n, reflect.TypeFor[upstreamFields]()); err != nil {
		return err
	}
	v := upstreamFields(defaultUpstream())
	if err := n.Decode(&v); err != nil {
		return err
	}
	*u = Upstream(v)
	return nil
}

var unmarshalerType = reflect.TypeFor[yaml.Unmarshaler]()

// fieldChecker reports the first mapping key that has no corresponding
// yaml-tagged field in the struct type it is decoded into, recursing into
// nested structs, pointers to structs, slices of structs, aliases and merge
// keys. Types that implement yaml.Unmarshaler check themselves and are
// skipped. Each (node, type) pair is visited once, so aliases cannot make the
// walk exponential.
type fieldChecker struct {
	seen map[fieldCheck]bool
}

type fieldCheck struct {
	n *yaml.Node
	t reflect.Type
}

func newFieldChecker() *fieldChecker {
	return &fieldChecker{seen: make(map[fieldCheck]bool)}
}

func (c *fieldChecker) check(n *yaml.Node, t reflect.Type) error {
	for n.Kind == yaml.AliasNode && n.Alias != nil {
		n = n.Alias
	}
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if reflect.PointerTo(t).Implements(unmarshalerType) {
		return nil
	}
	k := fieldCheck{n, t}
	if c.seen[k] {
		return nil
	}
	c.seen[k] = true

	switch {
	case t.Kind() == reflect.Struct && n.Kind == yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			key, val := n.Content[i], n.Content[i+1]
			if key.Kind == yaml.ScalarNode && key.Value == "<<" && key.Tag != "!!str" {
				// A merge key: its value is one mapping, or a sequence of
				// mappings, merged into this struct.
				if err := c.checkEach(val, t); err != nil {
					return err
				}
				continue
			}
			f, ok := fieldByTag(t, key.Value)
			if !ok {
				return fmt.Errorf("line %d: field %s not found in type config.%s", key.Line, key.Value, strings.TrimSuffix(t.Name(), "Fields"))
			}
			if err := c.check(val, f.Type); err != nil {
				return err
			}
		}
	case t.Kind() == reflect.Slice && n.Kind == yaml.SequenceNode:
		if err := c.checkEach(n, t.Elem()); err != nil {
			return err
		}
	}
	return nil
}

// checkEach checks every element of a sequence node, or n itself when it is
// not a sequence, against t.
func (c *fieldChecker) checkEach(n *yaml.Node, t reflect.Type) error {
	for n.Kind == yaml.AliasNode && n.Alias != nil {
		n = n.Alias
	}
	if n.Kind != yaml.SequenceNode {
		return c.check(n, t)
	}
	for _, e := range n.Content {
		if err := c.check(e, t); err != nil {
			return err
		}
	}
	return nil
}

func fieldByTag(t reflect.Type, name string) (reflect.StructField, bool) {
	for i := range t.NumField() {
		f := t.Field(i)
		tag, _, _ := strings.Cut(f.Tag.Get("yaml"), ",")
		if tag == name && tag != "" && tag != "-" {
			return f, true
		}
	}
	return reflect.StructField{}, false
}

// UpstreamCredentials authenticate a proxy repository to its upstream (ADR
// 0022). Like every secret in the configuration, the credentials are never
// in the file: each field names what holds one. Either UsernameEnv and
// PasswordEnv are set (HTTP Basic, and the credentials a bearer token is
// fetched with), or TokenEnv alone (a static bearer token, such as an npm
// _authToken), or one of the cloud blocks alone (ADR 0079), or Name alone (an
// entry of upstream_credentials.dir, ADR 0088).
type UpstreamCredentials struct {
	// UsernameEnv and PasswordEnv name the variables holding the username
	// and password (or a personal access token used as the password).
	UsernameEnv string `yaml:"username_env,omitempty"`
	PasswordEnv string `yaml:"password_env,omitempty"`
	// TokenEnv names the variable holding a bearer token sent as is.
	TokenEnv string `yaml:"token_env,omitempty"`
	// Name names a credential in the directory upstream_credentials.dir.
	// Its file says what kind it is and which hosts it may be sent to, and
	// is re-read while the server runs.
	Name string `yaml:"name,omitempty"`
	// AWSECR, GoogleArtifactRegistry and AzureACR authenticate an oci
	// repository to its cloud registry with the identity the server runs
	// with.
	AWSECR                 *AWSECRCredentials                 `yaml:"aws_ecr,omitempty"`
	GoogleArtifactRegistry *GoogleArtifactRegistryCredentials `yaml:"google_artifact_registry,omitempty"`
	AzureACR               *AzureACRCredentials               `yaml:"azure_acr,omitempty"`
}

// CredentialName is the name of the credential in upstream_credentials.dir
// that u uses, or "".
func (u Upstream) CredentialName() string {
	if u.Credentials == nil {
		return ""
	}
	return u.Credentials.Name
}

// IsCredentialName reports whether s can name a credential in
// upstream_credentials.dir: the syntax of a repository name, so it holds no
// path separator and does not start with a dot.
func IsCredentialName(s string) bool { return checkName(s) == "" }

// runtimeCredentialsMsg is the error for credentials on a runtime
// repository when the file allows runtime repositories no variable.
const runtimeCredentialsMsg = "only repositories in the configuration file may authenticate to their upstream, " +
	"unless they name a credential in upstream_credentials.dir (credentials.name) or " +
	"the file lists the environment variables runtime repositories may use in runtime_repositories.credential_env: " +
	"a runtime repository could otherwise send any of the server's environment variables to a host its admin chose"

// runtimeCredentials checks the credentials block cr of a runtime
// repository against runtime_repositories.credential_env (ADR 0022): every
// variable it names must be listed there. It reads no variable, and its
// errors are the same whether or not a refused variable is set, so a
// refusal tells an admin nothing about the server's environment. A
// credential of upstream_credentials.dir needs no list: its own file says
// where it may go (ADR 0088). The block's shape is validated afterwards,
// like a file repository's.
func (c *Config) runtimeCredentials(cr *UpstreamCredentials) error {
	if cr == nil {
		return nil
	}
	if cr.Cloud() {
		return &FieldError{Path: "upstream.credentials", Msg: runtimeCloudMsg}
	}
	if *cr == (UpstreamCredentials{Name: cr.Name}) && cr.Name != "" {
		return nil
	}
	if len(c.RuntimeRepositories.CredentialEnv) == 0 {
		return &FieldError{Path: "upstream.credentials", Msg: runtimeCredentialsMsg}
	}
	var errs []error
	for _, f := range []struct{ field, name string }{
		{"username_env", cr.UsernameEnv}, {"password_env", cr.PasswordEnv}, {"token_env", cr.TokenEnv},
	} {
		if f.name != "" && !c.RuntimeRepositories.AllowsCredentialEnv(f.name) {
			errs = append(errs, &FieldError{Path: "upstream.credentials." + f.field,
				Msg: fmt.Sprintf("%q is not in runtime_repositories.credential_env, the environment variables the configuration file lets runtime repositories use", f.name)})
		}
	}
	return errors.Join(errs...)
}

// runtimeNetworkMsg is the error for a network setting on a runtime
// repository.
const runtimeNetworkMsg = "only repositories in the configuration file may set it: it names a file, a proxy or a secret of the server, " +
	"which is the operator's to choose; a runtime repository uses the server's own proxy and trusted roots (HTTPS_PROXY, NO_PROXY, SSL_CERT_FILE)"

// runtimeNetwork refuses the settings of a runtime repository's upstream
// that say how the server reaches it (ADR 0076). Offline is not one of
// them. It looks at no file and no variable.
func runtimeNetwork(u *Upstream) error {
	var errs []error
	for _, f := range []struct{ field, val string }{
		{"proxy_url", u.ProxyURL}, {"proxy_username_env", u.ProxyUsernameEnv}, {"proxy_password_env", u.ProxyPasswordEnv},
		{"ca_file", u.CAFile}, {"client_cert_file", u.ClientCertFile}, {"client_key_file", u.ClientKeyFile},
	} {
		if f.val != "" {
			errs = append(errs, &FieldError{Path: "upstream." + f.field, Msg: runtimeNetworkMsg})
		}
	}
	if u.ForwardTraceparent {
		errs = append(errs, &FieldError{Path: "upstream.forward_traceparent",
			Msg: "only repositories in the configuration file may set it: it tells another party an internal identifier, which is the operator's decision"})
	}
	return errors.Join(errs...)
}

// upstreamNetwork validates how u's upstream is reached; path is the
// upstream block's path. The files are read, and the variables looked up,
// when the repository is built (upstream.CheckNetworkFiles).
func (v *validator) upstreamNetwork(path string, u *Upstream) {
	if u.ProxyURL != "" {
		if msg := checkProxyURL(u.ProxyURL); msg != "" {
			v.add(path+".proxy_url", "%s", msg)
		}
	}
	if u.ProxyUsernameEnv != "" || u.ProxyPasswordEnv != "" {
		v.envPair(path, "proxy_username_env", u.ProxyUsernameEnv, "proxy_password_env")
		v.envPair(path, "proxy_password_env", u.ProxyPasswordEnv, "proxy_username_env")
		if u.ProxyUsernameEnv == u.ProxyPasswordEnv {
			v.add(path+".proxy_password_env", "%q is also proxy_username_env; the username and password need their own variables", u.ProxyPasswordEnv)
		}
		if u.ProxyURL == "" {
			v.add(path+".proxy_url", "required with proxy_username_env and proxy_password_env")
		}
	}
	for _, f := range []struct{ field, val string }{
		{"ca_file", u.CAFile}, {"client_cert_file", u.ClientCertFile}, {"client_key_file", u.ClientKeyFile},
	} {
		if f.val != "" && !filepath.IsAbs(f.val) {
			v.add(path+"."+f.field, "%q must be an absolute path", f.val)
		}
	}
	switch {
	case u.ClientCertFile == "" && u.ClientKeyFile == "":
		return
	case u.ClientCertFile == "":
		v.add(path+".client_cert_file", "required with client_key_file")
	case u.ClientKeyFile == "":
		v.add(path+".client_key_file", "required with client_cert_file")
	}
	if checkURL(u.URL, true) == "" && !strings.HasPrefix(strings.ToLower(u.URL), "https:") {
		v.add(path+".client_cert_file", "a client certificate is presented only over https: url %q must be https", u.URL)
	}
}

// checkProxyURL returns why s is not a usable proxy_url, or "". It never
// repeats s when s may hold a password.
func checkProxyURL(s string) string {
	u, err := url.Parse(s)
	switch {
	case strings.Contains(s, "@"):
		// Before anything that would repeat s: "user:secret@host" without
		// a scheme parses as a URL without user info.
		return "must not contain user info; name the variables that hold it in proxy_username_env and proxy_password_env"
	case err != nil:
		return "is not a valid URL"
	case u.Host != "" && u.Hostname() == "":
		return fmt.Sprintf("%q has no host", s)
	}
	return checkURL(s, false)
}

// upstreamAuth validates u.TokenRealmHosts and u.Credentials; path is the
// upstream block's path.
func (v *validator) upstreamAuth(path, format string, u *Upstream) {
	for i, h := range u.TokenRealmHosts {
		p := fmt.Sprintf("%s.token_realm_hosts[%d]", path, i)
		switch {
		case !IsHostname(h):
			v.add(p, "%q must be a bare lowercase hostname such as auth.docker.io (no scheme, port or path; tokens are fetched from it over https)", h)
		case slices.Index(u.TokenRealmHosts, h) < i:
			v.add(p, "%q is listed twice", h)
		}
	}
	c := u.Credentials
	if c == nil {
		return
	}
	p := path + ".credentials"
	if c.Cloud() {
		v.cloudCredentials(p, format, u, c)
		return
	}
	basic := c.UsernameEnv != "" || c.PasswordEnv != ""
	switch {
	case c.Name != "" && (basic || c.TokenEnv != ""):
		v.add(p, "set either name, or environment variables (username_env and password_env, or token_env), not both")
	case c.Name != "" && !IsCredentialName(c.Name):
		v.add(p+".name", "%s", checkName(c.Name))
	case c.Name != "" && !v.credentialsDir:
		v.add(p+".name", "needs upstream_credentials.dir, the directory of credentials, in the configuration file")
	case c.Name != "":
	case basic && c.TokenEnv != "":
		v.add(p, "set either username_env and password_env, or token_env, not both")
	case basic:
		v.envPair(p, "username_env", c.UsernameEnv, "password_env")
		v.envPair(p, "password_env", c.PasswordEnv, "username_env")
		if c.UsernameEnv == c.PasswordEnv {
			v.add(p+".password_env", "%q is also username_env; the username and password need their own variables", c.PasswordEnv)
		}
	case c.TokenEnv == "":
		v.add(p, "set username_env and password_env, or token_env, or name; omit credentials for anonymous access")
	case !isEnvName(c.TokenEnv):
		v.add(p+".token_env", "%q is not an environment variable name", c.TokenEnv)
	}
	if checkURL(u.URL, true) == "" && !httpsOrLoopback(u.URL) {
		v.add(p, "credentials are sent only over https: url %q must be https (http only for a loopback host)", u.URL)
	}
}

// upstreamCredentials validates the directory of upstream credentials.
func (v *validator) upstreamCredentials(d *CredentialsDir) {
	if d.Dir != "" && (!filepath.IsAbs(d.Dir) || filepath.Clean(d.Dir) == string(filepath.Separator)) {
		v.add("upstream_credentials.dir", "%q must be the absolute path of a directory of its own", d.Dir)
	}
	if d.CheckInterval <= 0 {
		v.add("upstream_credentials.check_interval", "must be positive")
	}
}

// envPair validates field name of credentials block p, which is required
// together with other.
func (v *validator) envPair(p, name, val, other string) {
	switch {
	case val == "":
		v.add(p+"."+name, "required with %s", other)
	case !isEnvName(val):
		v.add(p+"."+name, "%q is not an environment variable name", val)
	}
}
