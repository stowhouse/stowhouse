package config

import (
	"fmt"
	"path/filepath"
	"reflect"
	"slices"

	"go.yaml.in/yaml/v3"

	"github.com/stowhouse/stowhouse/internal/apksign"
)

// FormatHex is the format of Hex package repositories, for mix and rebar3
// (ADR 0152).
const FormatHex = "hex"

// RuleHexIntegrity names the built-in check that refuses a registry
// resource whose signature none of the configured keys made, and a tarball
// that does not have the checksums the registry states.
const RuleHexIntegrity = "hex:integrity"

// DefaultHexURL is the repository of hex.pm.
const DefaultHexURL = "https://repo.hex.pm"

// HexPMPublicKey is the RSA public key hex.pm signs the "signature" field
// of its registry resources with, as hex_core shipped it up to 0.10 and
// https://hex.pm/docs/public_keys lists it. A proxy of DefaultHexURL
// verifies with it unless hex.keys or hex.key_files name others.
const HexPMPublicKey = `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEApqREcFDt5vV21JVe2QNB
Edvzk6w36aNFhVGWN5toNJRjRJ6m4hIuG4KaXtDWVLjnvct6MYMfqhC79HAGwyF+
IqR6Q6a5bbFSsImgBJwz1oadoVKD6ZNetAuCIK84cjMrEFRkELtEIPNHblCzUkkM
3rS9+DPlnfG8hBvGi6tvQIuZmXGCxF/73hU0/MyGhbmEjIKRtG6b0sJYKelRLTPW
XgK7s5pESgiwf2YC/2MGDXjAJfpfCd0RpLdvd4eRiXtVlE9qO9bND94E7PgQ/xqZ
J1i2xWFndWa6nfFnRxZmCStCOZWYYPlaxr+FZceFbpMwzTNs4g3d4tLNUcbKAIH4
0wIDAQAB
-----END PUBLIC KEY-----
`

// HexSettings is the hex block of a hex repository.
type HexSettings struct {
	// KeyFiles are PEM files of the RSA public keys the upstream's registry
	// resources must be signed by (their "signature" field). Absolute
	// paths, read when the repository is built; not allowed in a runtime
	// repository. Proxy only.
	KeyFiles []string `yaml:"key_files"`
	// Keys are such keys inline, merged with KeyFiles. A proxy of an
	// upstream other than DefaultHexURL needs at least one of either: a
	// resource that none of them signed is refused, and there is no way to
	// accept an unsigned one. A proxy of DefaultHexURL verifies with
	// HexPMPublicKey when neither is set. Proxy only.
	Keys []string `yaml:"keys"`
	// SigningKeyEnv names the environment variable holding the RSA private
	// key, in PEM and without a passphrase, that the repository signs its
	// registry resources with: a proxy too, since what it serves is not
	// what the upstream signed. Required, unless SigningKey is set.
	SigningKeyEnv string `yaml:"signing_key_env"`
	// SigningKey names, instead, a key of the configuration's
	// signing_keys: the only one of the two a runtime repository may set.
	// Its first variable holds the key; a hex client has one public key
	// for a repository, so there is no second signature while keys change.
	SigningKey string `yaml:"signing_key,omitempty"`
}

func (s HexSettings) signing() signingRef {
	return signingRef{env: s.SigningKeyEnv, name: s.SigningKey}
}

// hexFields has HexSettings' fields without its UnmarshalYAML method.
type hexFields HexSettings

// UnmarshalYAML implements yaml.Unmarshaler, refusing unknown fields.
func (s *HexSettings) UnmarshalYAML(n *yaml.Node) error {
	if err := newFieldChecker().check(n, reflect.TypeFor[hexFields]()); err != nil {
		return err
	}
	var v hexFields
	if err := n.Decode(&v); err != nil {
		return err
	}
	*s = HexSettings(v)
	return nil
}

// clone returns a deep copy of s.
func (s HexSettings) clone() *HexSettings {
	s.KeyFiles = slices.Clone(s.KeyFiles)
	s.Keys = slices.Clone(s.Keys)
	return &s
}

// runtimeHexKeyMsg refuses key_files in a runtime repository.
const runtimeHexKeyMsg = "a runtime repository cannot read files on the server; put the PEM public keys in hex.keys"

// hexRepository validates the format-specific constraints of r, a hex
// repository at path.
func (v *validator) hexRepository(path string, r *Repository) {
	s := r.Hex
	if s == nil {
		s = &HexSettings{}
	}
	p := path + ".hex"
	const signs = "a hex repository signs every registry resource it serves, which clients verify with its public key (GET <repository>/public_key)"
	switch ref := s.signing(); {
	case ref.env == "" && ref.name == "":
		v.add(p+".signing_key_env", "required (or signing_key to name one of signing_keys): the environment variable holding the %s that %s", rsaKey, signs)
	case ref.env != "" && ref.name != "":
		v.add(p+".signing_key", "set one of signing_key_env and signing_key (a key of signing_keys)")
	case ref.env != "" && !isEnvName(ref.env):
		v.add(p+".signing_key_env", "%q is not an environment variable name", ref.env)
	case ref.name != "":
		switch k, ok := v.signingKeyList.Get(ref.name); {
		case !ok:
			v.add(p+".signing_key", "signing_keys has no key named %q", ref.name)
		case !k.Allows(r.Name):
			v.add(p+".signing_key", "key %q is not for repository %q: its entry of signing_keys lists the repositories that may use it", ref.name, r.Name)
		}
	}
	hasKeys := len(s.KeyFiles) > 0 || len(s.Keys) > 0
	if r.Type != TypeProxy {
		if hasKeys {
			v.add(p, "key_files and keys verify a proxy's upstream; a %s repository has none", r.Type)
		}
		return
	}
	if !hasKeys && r.Upstream.URL != "" && r.Upstream.URL != DefaultHexURL {
		v.add(p, "key_files or keys is required: the RSA public keys the upstream signs its registry with (GET <upstream>/public_key, compared with a copy from another channel); only %s has a built-in key", DefaultHexURL)
	}
	for i, f := range s.KeyFiles {
		fp := fmt.Sprintf("%s.key_files[%d]", p, i)
		switch {
		case !filepath.IsAbs(f):
			v.add(fp, "%q must be an absolute path", f)
		case slices.Index(s.KeyFiles, f) < i:
			v.add(fp, "%q is listed twice", f)
		}
	}
	rings := make([]*apksign.Keyring, 0, len(s.Keys))
	for i, k := range s.Keys {
		ring, err := apksign.ParsePublicKeys([]byte(k))
		if err != nil {
			v.add(fmt.Sprintf("%s.keys[%d]", p, i), "%v", err)
			continue
		}
		rings = append(rings, ring)
	}
	if _, err := apksign.Merge(rings...); err != nil {
		v.add(p+".keys", "%v", err)
	}
}
