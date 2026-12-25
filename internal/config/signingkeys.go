package config

import (
	"cmp"
	"fmt"
	"net/mail"
	"net/netip"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// MaxSigningKeys bounds the keys an apt, rpm or apk repository signs with at
// once: the one in use and the one that replaces it (ADR 0111).
const MaxSigningKeys = 2

// SigningKey is a named signing key of signing_keys (ADR 0111): the
// operator says which environment variables hold it and which repositories
// may sign with it, and a repository, also one created at runtime, names it
// in apt.signing_key, rpm.signing_key or apk.signing_key.
type SigningKey struct {
	// Name is what repositories refer to it by, in the syntax of a
	// repository's name. Unique.
	Name string `yaml:"name"`
	// KeyEnvs are the environment variables holding the armored,
	// passphrase-less OpenPGP secret keys, as apt.signing_key_envs, or RSA
	// private keys in PEM for apk repositories, as apk.signing_key_envs: one,
	// or two while the second replaces the first.
	KeyEnvs []string `yaml:"key_envs"`
	// Vault names, instead of KeyEnvs, a key of a HashiCorp Vault Transit
	// mount that signs in its place (ADR 0155): the private key never
	// reaches stowhouse.
	Vault *VaultKey `yaml:"vault,omitempty"`
	// Repositories are the names of the repositories that may use it, or
	// "*" alone for every one. Required, so that leaving it out does not
	// lend the key to whoever may create repositories.
	Repositories []string `yaml:"repositories"`
}

// Bounds of VaultKey.Timeout, and its default.
const (
	MinVaultTimeout     = time.Second
	MaxVaultTimeout     = 2 * time.Minute
	DefaultVaultTimeout = 10 * time.Second
	// DefaultVaultMount is the Transit engine's usual mount path.
	DefaultVaultMount = "transit"
)

// VaultKey is a signing key held by the Transit secrets engine of a
// HashiCorp Vault (ADR 0155). stowhouse asks Vault for each signature
// over HTTPS and reads the public key once, at start.
type VaultKey struct {
	// Address is Vault's URL, such as https://vault.example.com:8200.
	// https, or http to a loopback address only: the token is a header.
	Address string `yaml:"address"`
	// Namespace is the Vault Enterprise namespace. Default none.
	Namespace string `yaml:"namespace,omitempty"`
	// Mount is the Transit engine's mount path. Default "transit".
	Mount string `yaml:"mount,omitempty"`
	// Key is the Transit key's name.
	Key string `yaml:"key"`
	// Versions are the versions of Key to sign with: one, or two while the
	// second replaces the first, as KeyEnvs lists two keys. A version is
	// always named, never "the latest": a rotation in Vault changes
	// nothing until the version is listed here.
	Versions []int `yaml:"versions"`
	// TokenEnv names the environment variable holding the Vault token;
	// TokenFile is instead the absolute path of a file holding it, read
	// again for every request, as Vault Agent writes one. Exactly one.
	TokenEnv  string `yaml:"token_env,omitempty"`
	TokenFile string `yaml:"token_file,omitempty"`
	// CAFile is the absolute path of the PEM certificates Vault's own is
	// verified against. Default: the system's.
	CAFile string `yaml:"ca_file,omitempty"`
	// Timeout bounds one request. Default DefaultVaultTimeout.
	Timeout Duration `yaml:"timeout,omitempty"`
	// OpenPGP makes the key an OpenPGP key, for apt and rpm repositories:
	// the Transit key must be an RSA key. Without it the key signs apk
	// indexes, as an RSA key in PEM does.
	OpenPGP *VaultOpenPGP `yaml:"openpgp,omitempty"`
}

// VaultOpenPGP is what an OpenPGP key states beside its public key. Both
// are part of what clients install: changing either makes another key.
type VaultOpenPGP struct {
	// UserID is the key's user ID, "Name <address>".
	UserID string `yaml:"user_id"`
	// Created is the key's creation time (RFC 3339), which is part of its
	// fingerprint. Choose it once.
	Created string `yaml:"created"`
}

// CreatedTime returns Created; zero for a value that did not pass Validate.
func (o VaultOpenPGP) CreatedTime() time.Time {
	t, err := time.Parse(time.RFC3339, o.Created)
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}

// MountPath returns Mount, or the default.
func (k VaultKey) MountPath() string { return cmp.Or(strings.Trim(k.Mount, "/"), DefaultVaultMount) }

// RequestTimeout returns Timeout, or the default.
func (k VaultKey) RequestTimeout() time.Duration {
	return cmp.Or(k.Timeout.Std(), DefaultVaultTimeout)
}

// loopbackHost reports whether host is a loopback address or "localhost".
func loopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

// vaultKey validates signing_keys[].vault at path.
func (v *validator) vaultKey(path string, k *VaultKey) {
	u, err := url.Parse(k.Address)
	switch {
	case k.Address == "":
		v.add(path+".address", "required: Vault's URL, such as https://vault.example.com:8200")
	case err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Trim(u.Path, "/") != "":
		v.add(path+".address", "must be a URL of a scheme, a host and an optional port, without credentials, path or query")
	case u.Scheme != "https" && (u.Scheme != "http" || !loopbackHost(u.Hostname())):
		v.add(path+".address", "must be https (http only to a loopback address): the token is sent in a header")
	}
	if k.Namespace != "" && !isToken(k.Namespace) {
		v.add(path+".namespace", "%q has whitespace or control characters", k.Namespace)
	}
	if m := strings.Trim(k.Mount, "/"); k.Mount != "" && (m == "" || !isToken(m) || strings.ContainsAny(m, "?#%") || strings.Contains(m, "..")) {
		v.add(path+".mount", "%q is not a mount path", k.Mount)
	}
	if k.Key == "" || !isToken(k.Key) || strings.ContainsAny(k.Key, "/?#%") {
		v.add(path+".key", "required: the name of the Transit key, without \"/\"")
	}
	switch {
	case len(k.Versions) == 0:
		v.add(path+".versions", "required: the version of the key to sign with, such as [1], or two while the second replaces the first")
	case len(k.Versions) > MaxSigningKeys:
		v.add(path+".versions", "lists %d versions, at most %d: the one clients have, then the one that replaces it", len(k.Versions), MaxSigningKeys)
	}
	for i, n := range k.Versions {
		switch {
		case n < 1:
			v.add(fmt.Sprintf("%s.versions[%d]", path, i), "must be 1 or more, got %d", n)
		case slices.Index(k.Versions, n) < i:
			v.add(fmt.Sprintf("%s.versions[%d]", path, i), "%d is listed twice", n)
		}
	}
	switch {
	case (k.TokenEnv == "") == (k.TokenFile == ""):
		v.add(path+".token_env", "set one of token_env and token_file: where the Vault token is read from")
	case k.TokenEnv != "" && !isEnvName(k.TokenEnv):
		v.add(path+".token_env", "%q is not an environment variable name", k.TokenEnv)
	case k.TokenFile != "" && (!filepath.IsAbs(k.TokenFile) || !isToken(k.TokenFile)):
		v.add(path+".token_file", "%q must be an absolute path with no whitespace or control characters", k.TokenFile)
	}
	if k.CAFile != "" && (!filepath.IsAbs(k.CAFile) || !isToken(k.CAFile)) {
		v.add(path+".ca_file", "%q must be an absolute path with no whitespace or control characters", k.CAFile)
	}
	if d := k.Timeout.Std(); d != 0 && (d < MinVaultTimeout || d > MaxVaultTimeout) {
		v.add(path+".timeout", "must be from %s to %s, got %s", MinVaultTimeout, MaxVaultTimeout, k.Timeout)
	}
	if o := k.OpenPGP; o != nil {
		if a, err := mail.ParseAddress(o.UserID); err != nil || a.Name == "" || strings.ContainsAny(o.UserID, "\r\n") {
			v.add(path+".openpgp.user_id", "required, of the form \"Name <address>\"")
		}
		t, err := time.Parse(time.RFC3339, o.Created)
		switch {
		case err != nil:
			v.add(path+".openpgp.created", "required: the key's creation time as RFC 3339, such as 2026-01-01T00:00:00Z; it is part of the key's fingerprint, so choose it once")
		case t.Unix() <= 0 || t.Unix() > 1<<32-1:
			v.add(path+".openpgp.created", "%s is not a time an OpenPGP key can state", o.Created)
		}
	}
}

// Allows reports whether the repository named repo may sign with k.
func (k SigningKey) Allows(repo string) bool {
	return slices.Contains(k.Repositories, WildcardRepositories) || slices.Contains(k.Repositories, repo)
}

// SigningKeys is the signing_keys list.
type SigningKeys []SigningKey

// Get returns the key called name.
func (ks SigningKeys) Get(name string) (SigningKey, bool) {
	i := slices.IndexFunc(ks, func(k SigningKey) bool { return k.Name == name })
	if i < 0 {
		return SigningKey{}, false
	}
	return ks[i], true
}

// signingRef is how an apt, rpm or apk block says what it signs with.
type signingRef struct {
	env  string
	envs []string
	name string
}

func (a AptSettings) signing() signingRef {
	return signingRef{a.SigningKeyEnv, a.SigningKeyEnvs, a.SigningKey}
}

func (s RPMSettings) signing() signingRef {
	return signingRef{s.SigningKeyEnv, s.SigningKeyEnvs, s.SigningKey}
}

func (s APKSettings) signing() signingRef {
	return signingRef{s.SigningKeyEnv, s.SigningKeyEnvs, s.SigningKey}
}

// field is the setting that is set, or "".
func (s signingRef) field() string {
	switch {
	case s.env != "":
		return "signing_key_env"
	case len(s.envs) > 0:
		return "signing_key_envs"
	case s.name != "":
		return "signing_key"
	}
	return ""
}

// signingOf returns what r, an apt, rpm or apk repository, signs with; zero for
// any other.
func signingOf(r Repository) signingRef {
	switch {
	case r.Format == FormatApt && r.Apt != nil:
		return r.Apt.signing()
	case r.Format == FormatRPM && r.RPM != nil:
		return r.RPM.signing()
	case r.Format == FormatAPK && r.APK != nil:
		return r.APK.signing()
	case r.Format == FormatHex && r.Hex != nil:
		return r.Hex.signing()
	}
	return signingRef{}
}

// SigningKeyName returns the key of signing_keys that r, an apt, rpm or
// apk repository, names, or "".
func (r Repository) SigningKeyName() string { return signingOf(r).name }

// SigningKeyField is the path, in the repository, of the setting that says
// what r, an apt, rpm or apk repository, signs with.
func (r Repository) SigningKeyField() string { return r.Format + "." + signingOf(r).field() }

// EnvsFor returns the environment variables that hold the keys r, an apt,
// rpm or apk repository, signs with, the key in use first. None when it signs with
// nothing, or names a key that is not in ks or not for it (which validation
// refuses).
func (ks SigningKeys) EnvsFor(r Repository) []string {
	s := signingOf(r)
	switch {
	case s.env != "":
		return []string{s.env}
	case len(s.envs) > 0:
		return slices.Clone(s.envs)
	}
	if k, ok := ks.Get(s.name); ok && k.Allows(r.Name) {
		return slices.Clone(k.KeyEnvs)
	}
	return nil
}

// VaultFor returns the key of ks that r, an apt, rpm or apk repository,
// names and may use, when Vault holds it.
func (ks SigningKeys) VaultFor(r Repository) (SigningKey, bool) {
	k, ok := ks.Get(signingOf(r).name)
	if !ok || k.Vault == nil || !k.Allows(r.Name) {
		return SigningKey{}, false
	}
	return k, true
}

// signingKeys validates signing_keys.
func (v *validator) signingKeys(c *Config) {
	seen := map[string]bool{}
	for i, k := range c.SigningKeys {
		p := fmt.Sprintf("signing_keys[%d]", i)
		if msg := checkName(k.Name); msg != "" {
			v.add(p+".name", "%s", msg)
		} else if seen[k.Name] {
			v.add(p+".name", "%q is listed twice", k.Name)
		}
		seen[k.Name] = true
		switch {
		case k.Vault != nil && len(k.KeyEnvs) > 0:
			v.add(p+".vault", "set one of key_envs (keys in environment variables) and vault (a key that stays in Vault)")
		case k.Vault != nil:
			v.vaultKey(p+".vault", k.Vault)
		case len(k.KeyEnvs) == 0:
			v.add(p+".key_envs", "required (or vault): the environment variable holding the armored OpenPGP secret key (for apk repositories an RSA private key in PEM), or two while the second replaces the first")
		}
		v.keyEnvs(p+".key_envs", k.KeyEnvs)
		switch {
		case len(k.Repositories) == 0:
			v.add(p+".repositories", "required: the names of the repositories that may sign with the key, or [\"*\"] for all")
		case slices.Contains(k.Repositories, WildcardRepositories) && len(k.Repositories) > 1:
			v.add(p+".repositories", "\"*\" allows every repository and must be the only entry")
		}
		for j, r := range k.Repositories {
			// The repository need not exist: it may be one still to be
			// created at runtime.
			rp := fmt.Sprintf("%s.repositories[%d]", p, j)
			if msg := checkName(r); r != WildcardRepositories && msg != "" {
				v.add(rp, "%s", msg)
			} else if slices.Index(k.Repositories, r) < j {
				v.add(rp, "%q is listed twice", r)
			}
		}
	}
}

// keyEnvs validates a list of environment variables holding signing keys at
// path. That two of them do not hold the same key is checked where they are
// read.
func (v *validator) keyEnvs(path string, names []string) {
	if len(names) > MaxSigningKeys {
		v.add(path, "lists %d variables, at most %d: the key clients have, then the one that replaces it", len(names), MaxSigningKeys)
	}
	for i, name := range names {
		p := fmt.Sprintf("%s[%d]", path, i)
		switch {
		case !isEnvName(name):
			v.add(p, "%q is not an environment variable name", name)
		case slices.Index(names, name) < i:
			v.add(p, "%q is listed twice", name)
		}
	}
}

// The kinds of signing key, as messages name them.
const (
	openPGPKey = "armored OpenPGP secret key"
	rsaKey     = "RSA private key in PEM, without a passphrase,"
)

// signing validates what an apt, rpm or apk block at path, of the
// repository repo, signs its indexes with. kind is the kind of key and signs
// says what for, in the message about a missing one.
func (v *validator) signing(path, repo string, s signingRef, kind, signs string) {
	set := 0
	for _, on := range []bool{s.env != "", len(s.envs) > 0, s.name != ""} {
		if on {
			set++
		}
	}
	switch {
	case set == 0:
		v.add(path+".signing_key_env", "required (or signing_key_envs, or signing_key to name one of signing_keys): the environment variable holding the %s the %s with", kind, signs)
		return
	case set > 1:
		v.add(path+"."+s.field(), "set one of signing_key_env (one key), signing_key_envs (two, while one replaces the other) and signing_key (a key of signing_keys)")
		return
	}
	switch s.field() {
	case "signing_key_env":
		if !isEnvName(s.env) {
			v.add(path+".signing_key_env", "%q is not an environment variable name", s.env)
		}
	case "signing_key_envs":
		v.keyEnvs(path+".signing_key_envs", s.envs)
	default:
		switch k, ok := v.signingKeyList.Get(s.name); {
		case !ok:
			v.add(path+".signing_key", "signing_keys has no key named %q", s.name)
		case !k.Allows(repo):
			v.add(path+".signing_key", "key %q is not for repository %q: its entry of signing_keys lists the repositories that may use it", s.name, repo)
		}
	}
}

// runtimeSigningMsg refuses signing_key_env and signing_key_envs in a
// runtime repository, which may not name the server's environment
// variables.
const runtimeSigningMsg = "a runtime repository cannot name the server's environment variables; name a key of the configuration file's signing_keys in %s.signing_key"

// runtimeSigning refuses what only a repository of the file may sign with.
func runtimeSigning(format string, s signingRef) error {
	if s.env == "" && len(s.envs) == 0 {
		return nil
	}
	return &FieldError{Path: format + "." + s.field(), Msg: fmt.Sprintf(runtimeSigningMsg, format)}
}
