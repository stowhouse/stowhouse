package config

import (
	"fmt"
	"path/filepath"
	"reflect"
	"slices"

	"go.yaml.in/yaml/v3"

	"github.com/stowhouse/stowhouse/internal/apksign"
)

// FormatAPK is Alpine's apk v2 package repositories: an APKINDEX.tar.gz for
// each architecture and .apk packages (ADR 0118).
const FormatAPK = "apk"

// RuleAPKChecksum is the built-in rule name of an .apk refused because it is
// not the package its verified index lists. Its ':' keeps it from being a
// configured rule's name.
const RuleAPKChecksum = "apk:checksum"

// RuleAPKProvides is the built-in rule name of an .apk refused because it
// says it provides a package whose name a dependency-confusion rule refuses.
const RuleAPKProvides = "apk:provides"

// APKSettings configures an apk repository (ADR 0118).
type APKSettings struct {
	// KeyFiles are PEM files of the RSA public keys the upstream's indexes
	// must be signed by, as Alpine's /etc/apk/keys/*.rsa.pub. Absolute
	// paths, read when the repository is built; not allowed in a runtime
	// repository. Proxy only.
	KeyFiles []string `yaml:"key_files"`
	// Keys are such keys inline, merged with KeyFiles. A proxy needs at
	// least one of either: an index that none of them signed is refused, and
	// there is no way to accept an unsigned one. Proxy only.
	Keys []string `yaml:"keys"`
	// FilterIndex serves an index with the packages policy refuses left
	// out, signed with the repository's own key, since the upstream's
	// signature no longer covers it. Default true. false passes the
	// upstream's index and signature through byte for byte, with no signing
	// key to set, and refused packages fail with a 403 at download. A group
	// always filters. Ignored but for a proxy.
	FilterIndex bool `yaml:"filter_index"`
	// SigningKeyEnv names the environment variable holding the RSA private
	// key, in PEM and without a passphrase, that the repository signs its
	// indexes with. Required, unless SigningKeyEnvs or SigningKey is set, but
	// for a proxy whose FilterIndex is false.
	SigningKeyEnv string `yaml:"signing_key_env"`
	// SigningKeyEnvs names, instead of SigningKeyEnv, two such variables
	// while one key replaces another (ADR 0111): an index has a signature by
	// each, and a client uses the one whose key it has. At most
	// MaxSigningKeys.
	SigningKeyEnvs []string `yaml:"signing_key_envs,omitempty"`
	// SigningKey names, instead of either, a key of the configuration's
	// signing_keys: the only one of the three a runtime repository may set.
	SigningKey string `yaml:"signing_key,omitempty"`
}

// DefaultAPK returns the apk block an omitted or partial apk: block starts
// from.
func DefaultAPK() APKSettings { return APKSettings{FilterIndex: true} }

// apkFields has APKSettings' fields without its UnmarshalYAML method.
type apkFields APKSettings

// UnmarshalYAML implements yaml.Unmarshaler: defaults are filled before
// decoding, so an omitted filter_index stays true.
func (s *APKSettings) UnmarshalYAML(n *yaml.Node) error {
	if err := newFieldChecker().check(n, reflect.TypeFor[apkFields]()); err != nil {
		return err
	}
	v := apkFields(DefaultAPK())
	if err := n.Decode(&v); err != nil {
		return err
	}
	*s = APKSettings(v)
	return nil
}

// clone returns a deep copy of s.
func (s APKSettings) clone() *APKSettings {
	s.KeyFiles = slices.Clone(s.KeyFiles)
	s.Keys = slices.Clone(s.Keys)
	s.SigningKeyEnvs = slices.Clone(s.SigningKeyEnvs)
	return &s
}

// runtimeAPKKeyMsg refuses key_files in a runtime repository.
const runtimeAPKKeyMsg = "a runtime repository cannot read files on the server; put the PEM public keys in apk.keys"

// apkRepository validates the format-specific constraints of r, an apk
// repository at path.
func (v *validator) apkRepository(path string, r *Repository) {
	s := r.APK
	if s == nil {
		d := DefaultAPK()
		s = &d
	}
	p := path + ".apk"
	hasKeys := len(s.KeyFiles) > 0 || len(s.Keys) > 0
	if r.Type == TypeHosted || r.Type == TypeGroup {
		if hasKeys {
			v.add(p, "key_files and keys verify a proxy's upstream; a %s repository signs its indexes with signing_key_env", r.Type)
			return
		}
		v.signing(p, r.Name, s.signing(), rsaKey, r.Type+" repository signs its indexes")
		return
	}
	if !hasKeys {
		v.add(p, "key_files or keys is required: the RSA public keys the upstream's APKINDEX.tar.gz must be signed by, as in /etc/apk/keys of an Alpine image")
	}
	switch f := s.signing().field(); {
	case s.FilterIndex && f == "":
		v.add(p+".signing_key_env", "required (or signing_key_envs, or signing_key to name one of signing_keys): "+
			"an index with refused packages left out no longer has the upstream's signature, so the proxy signs it with this %s; "+
			"filter_index: false passes the upstream's own index through instead", rsaKey)
	case s.FilterIndex:
		v.signing(p, r.Name, s.signing(), rsaKey, "proxy signs the indexes it filters")
	case f != "":
		v.add(p+"."+f, "set only when filter_index is true: the upstream's own signature is passed through")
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
