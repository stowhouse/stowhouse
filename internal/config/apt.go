package config

import (
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/stowhouse/stowhouse/internal/pgp"
)

// FormatApt is the apt (Debian package) format: a proxy of a Debian-style
// archive (dists/ and pool/), its signed indexes verified against a
// configured keyring (ADR 0037), or a hosted archive whose indexes
// stowhouse generates and signs with a key of its own (ADR 0048).
const FormatApt = "apt"

// DefaultAptComponent is the apt.component default of a hosted apt
// repository.
const DefaultAptComponent = "main"

// RuleAptChecksum is the built-in rule name of a .deb (or index file)
// refused because its SHA-256 is not the one its signature-verified index
// records.
const RuleAptChecksum = "apt-checksum"

// DefaultAptArchitectures is the apt.architectures default.
var DefaultAptArchitectures = []string{"amd64"}

// AptSettings configures an apt repository (ADR 0037).
type AptSettings struct {
	// KeyringFiles are keyring files (binary .gpg or armored .asc, such as
	// /usr/share/keyrings/debian-archive-keyring.gpg) holding the keys
	// the archive's InRelease or Release.gpg must be signed by. Absolute
	// paths, read when the repository is built. Not allowed in a runtime
	// repository, which cannot name files on the server; use Keys there.
	KeyringFiles []string `yaml:"keyring_files"`
	// Keys are ASCII-armored public key blocks, inline. KeyringFiles and
	// Keys are merged; together they must hold at least one key.
	Keys []string `yaml:"keys"`
	// Distributions are the dists/ the repository serves, for example
	// [bookworm, bookworm-updates]: their indexes are served once their
	// signature verifies, and a .deb is served only when one of their
	// Packages indexes lists it. At least one; anything else under dists/
	// is 404.
	Distributions []string `yaml:"distributions"`
	// Flat are the directories of a flat repository (no dists/ and no
	// pool/): each holds its own InRelease or Release and Release.gpg,
	// and the Packages (and Sources) files that Release lists beside it.
	// A directory is a path relative to upstream.url, or "." for the URL
	// itself; apt names it with a trailing slash in sources.list
	// ("deb <url> ./"). Packages are looked up by their Filename, which
	// is relative to upstream.url. Proxy only, and instead of
	// Distributions: a repository is one layout or the other.
	Flat []string `yaml:"flat"`
	// Architectures are the binary-<arch> Packages indexes searched for an
	// architecture-independent (_all) .deb besides binary-all, for an
	// archive that lists those packages in every architecture's index.
	// Default DefaultAptArchitectures.
	Architectures []string `yaml:"architectures"`
	// CheckValidUntil refuses a Release whose Valid-Until has passed, as
	// apt does, so a stale or replayed index is never served. Default
	// true; false only for an archive frozen in time (snapshot.debian.org).
	CheckValidUntil bool `yaml:"check_valid_until"`
	// Component is the one component of a hosted repository's
	// distributions, DefaultAptComponent when it and Components are empty.
	// Hosted only.
	Component string `yaml:"component"`
	// Components are the components every distribution of a hosted
	// repository has, when it has several (ADR 0054); set it or
	// Component, not both. Hosted only.
	Components []string `yaml:"components"`
	// SigningKeyEnv names the environment variable holding the armored,
	// passphrase-less OpenPGP secret key a hosted repository signs its
	// InRelease and Release.gpg with. The key is never in the
	// configuration itself. Hosted and group only, and required there
	// unless SigningKeyEnvs or SigningKey is set.
	SigningKeyEnv string `yaml:"signing_key_env"`
	// SigningKeyEnvs names, instead of SigningKeyEnv, two such variables
	// while one key replaces another (ADR 0111): the indexes carry a
	// signature by each, and archive-key.asc has both public keys. The key
	// every client already has comes first, the one that replaces it
	// second. At most MaxSigningKeys.
	SigningKeyEnvs []string `yaml:"signing_key_envs,omitempty"`
	// SigningKey names, instead of either, a key of the configuration's
	// signing_keys: the only one of the three a runtime repository may set.
	SigningKey string `yaml:"signing_key,omitempty"`
	// Contents makes a hosted repository generate a Contents-<arch> index
	// per distribution (ADR 0060), which lists the files of every package
	// and so reads every package's data archive once. Off by default.
	// Hosted only.
	Contents bool `yaml:"contents"`
	// ValidUntil, when positive, makes a hosted repository's Release carry
	// a Valid-Until that long after it was last signed, and re-sign it
	// before half of that has passed (ADR 0060). Zero (the default) writes
	// none. Between MinAptValidUntil and MaxAptValidUntil. Hosted only.
	ValidUntil Duration `yaml:"valid_until"`
}

// Bounds of apt.valid_until: under the shortest a healthy replica's
// re-signing at half the validity is no safer than one an hour late, and
// over the longest a client would accept a stale Release for longer than
// any security benefit.
const (
	MinAptValidUntil = time.Hour
	MaxAptValidUntil = 366 * 24 * time.Hour
)

// DefaultApt returns the apt block an omitted or partial apt: block starts
// from.
func DefaultApt() AptSettings {
	return AptSettings{Architectures: slices.Clone(DefaultAptArchitectures), CheckValidUntil: true}
}

// aptFields has AptSettings' fields without its UnmarshalYAML method.
type aptFields AptSettings

// UnmarshalYAML implements yaml.Unmarshaler: defaults are filled before
// decoding, so an omitted check_valid_until stays true.
func (a *AptSettings) UnmarshalYAML(n *yaml.Node) error {
	if err := newFieldChecker().check(n, reflect.TypeFor[aptFields]()); err != nil {
		return err
	}
	v := aptFields(DefaultApt())
	if err := n.Decode(&v); err != nil {
		return err
	}
	*a = AptSettings(v)
	return nil
}

// clone returns a deep copy of a.
func (a AptSettings) clone() *AptSettings {
	a.KeyringFiles = slices.Clone(a.KeyringFiles)
	a.Keys = slices.Clone(a.Keys)
	a.Distributions = slices.Clone(a.Distributions)
	a.Flat = slices.Clone(a.Flat)
	a.Architectures = slices.Clone(a.Architectures)
	a.Components = slices.Clone(a.Components)
	a.SigningKeyEnvs = slices.Clone(a.SigningKeyEnvs)
	return &a
}

// HostedComponents returns the components of a hosted repository's
// distributions: Components, or the one Component, or DefaultAptComponent.
func (a AptSettings) HostedComponents() []string {
	switch {
	case len(a.Components) > 0:
		return slices.Clone(a.Components)
	case a.Component != "":
		return []string{a.Component}
	}
	return []string{DefaultAptComponent}
}

// runtimeAptKeyringMsg refuses keyring_files in a runtime repository.
const runtimeAptKeyringMsg = "a runtime repository cannot read files on the server; put the armored public keys in apt.keys"

// aptRepository validates the format-specific constraints of r, an apt
// repository at path: a proxy or hosted repository (not a group), with an
// apt block (filled with its defaults when omitted, so a missing one is a
// missing keyring and distribution list, or a missing signing key).
func (v *validator) aptRepository(path string, r *Repository) {
	a := r.Apt
	if a == nil {
		a = &AptSettings{}
	}
	if r.Type == TypeGroup {
		v.aptGroup(path+".apt", r.Name, a)
		return
	}
	if r.Type == TypeHosted {
		v.aptHosted(path+".apt", r.Name, a)
		return
	}
	switch {
	case a.signing().field() != "":
		v.add(path+".apt."+a.signing().field(), "set only when type is %s: a proxy passes the archive's own signatures through", TypeHosted)
	case a.Component != "":
		v.add(path+".apt.component", "set only when type is %s", TypeHosted)
	case len(a.Components) > 0:
		v.add(path+".apt.components", "set only when type is %s: a proxy serves the components its upstream has", TypeHosted)
	case a.Contents:
		v.add(path+".apt.contents", "set only when type is %s: a proxy passes the archive's own indexes through", TypeHosted)
	case a.ValidUntil != 0:
		v.add(path+".apt.valid_until", "set only when type is %s: a proxy passes the archive's own Release through", TypeHosted)
	}
	v.aptSettings(path+".apt", a)
}

// aptGroup validates a group repository's apt block at path (ADR 0059):
// the distributions the group serves and the environment variable of the
// key it signs its merged indexes with. Everything else of a proxy's or a
// hosted repository's block is refused, so that a setting that would
// change nothing is not mistaken for one that does.
func (v *validator) aptGroup(path, repo string, a *AptSettings) {
	switch {
	case len(a.KeyringFiles) > 0 || len(a.Keys) > 0:
		v.add(path, "keyring_files and keys verify a proxy's upstream; a group signs the indexes it merges with signing_key_env")
	case len(a.Flat) > 0:
		v.add(path+".flat", "set only when type is %s: a group serves dists/ and pool/", TypeProxy)
	case a.Component != "" || len(a.Components) > 0:
		v.add(path+".component", "set only when type is %s: a group serves the components of its members", TypeHosted)
	}
	v.signing(path, repo, a.signing(), openPGPKey, "group signs its merged releases")
	if len(a.Distributions) == 0 {
		v.add(path+".distributions", "a group serves at least one distribution, for example [bookworm]")
	}
	for i, d := range a.Distributions {
		p := fmt.Sprintf("%s.distributions[%d]", path, i)
		switch {
		case !ValidAptSegment(d):
			v.add(p, "%q must be one segment of letters, digits and '.', '_', '-', '+', '~', not starting with '.'", d)
		case slices.Index(a.Distributions, d) < i:
			v.add(p, "%q is listed twice", d)
		}
	}
}

// aptHosted validates a hosted repository's apt block at path: its
// distributions, each one segment, their components, the architectures it
// indexes and the environment variable of its signing key. The key itself is read
// when the repository is built: validation does not read the environment.
func (v *validator) aptHosted(path, repo string, a *AptSettings) {
	if len(a.KeyringFiles) > 0 || len(a.Keys) > 0 {
		v.add(path, "keyring_files and keys verify a proxy's upstream; a hosted repository signs with signing_key_env")
	}
	if len(a.Flat) > 0 {
		v.add(path+".flat", "set only when type is %s: a hosted repository has dists/ and pool/", TypeProxy)
	}
	v.signing(path, repo, a.signing(), openPGPKey, "repository signs its releases")
	const segment = "%q must be one segment of letters, digits and '.', '_', '-', '+', '~', not starting with '.'"
	if len(a.Distributions) == 0 {
		v.add(path+".distributions", "a hosted repository serves at least one distribution, for example [stable]")
	}
	for i, d := range a.Distributions {
		p := fmt.Sprintf("%s.distributions[%d]", path, i)
		switch {
		case !ValidAptSegment(d):
			v.add(p, segment, d)
		case slices.Index(a.Distributions, d) < i:
			v.add(p, "%q is listed twice", d)
		}
	}
	if a.Component != "" && len(a.Components) > 0 {
		v.add(path+".components", "set component (one) or components (several), not both")
	}
	if a.Component != "" && !ValidAptSegment(a.Component) {
		v.add(path+".component", segment, a.Component)
	}
	for i, c := range a.Components {
		p := fmt.Sprintf("%s.components[%d]", path, i)
		switch {
		case !ValidAptSegment(c):
			v.add(p, segment, c)
		case slices.Index(a.Components, c) < i:
			v.add(p, "%q is listed twice", c)
		}
	}
	if len(a.Architectures) == 0 {
		v.add(path+".architectures", "at least one architecture is required, for example amd64")
	}
	v.aptArchitectures(path, a.Architectures)
	if d := a.ValidUntil.Std(); d != 0 && (d < MinAptValidUntil || d > MaxAptValidUntil) {
		v.add(path+".valid_until", "%s is outside %s to %s (0 or omitted writes no Valid-Until)", a.ValidUntil, Duration(MinAptValidUntil), Duration(MaxAptValidUntil))
	}
}

// aptSettings validates an apt block at path.
func (v *validator) aptSettings(path string, a *AptSettings) {
	if len(a.KeyringFiles) == 0 && len(a.Keys) == 0 {
		v.add(path, "keyring_files or keys is required: the keys the archive's Release must be signed by")
	}
	for i, f := range a.KeyringFiles {
		p := fmt.Sprintf("%s.keyring_files[%d]", path, i)
		switch {
		case !filepath.IsAbs(f):
			v.add(p, "%q must be an absolute path", f)
		case slices.Index(a.KeyringFiles, f) < i:
			v.add(p, "%q is listed twice", f)
		}
	}
	inline := make([]*pgp.Keyring, 0, len(a.Keys))
	for i, k := range a.Keys {
		kr, err := pgp.ParseKeyring([]byte(k))
		if err != nil {
			v.add(fmt.Sprintf("%s.keys[%d]", path, i), "not an armored OpenPGP public key: %v", err)
			continue
		}
		inline = append(inline, kr)
	}
	// Keyring files are read, and checked the same way, when the
	// repository is built: validation does not read files.
	if len(inline) == len(a.Keys) && len(a.Keys) > 0 && len(a.KeyringFiles) == 0 {
		if err := pgp.Merge(inline...).CheckUsable(time.Now()); err != nil {
			v.add(path+".keys", "%v", err)
		}
	}
	switch {
	case len(a.Distributions) > 0 && len(a.Flat) > 0:
		v.add(path+".flat", "a repository serves distributions (dists/ and pool/) or flat directories, not both; configure two repositories")
	case len(a.Distributions) == 0 && len(a.Flat) == 0:
		v.add(path+".distributions", "at least one distribution is required, for example bookworm (or apt.flat for a flat repository)")
	}
	for i, d := range a.Flat {
		p := fmt.Sprintf("%s.flat[%d]", path, i)
		switch {
		case !ValidAptFlatDirectory(d):
			v.add(p, "%q must be \".\" (the upstream URL itself) or one or more '/'-separated segments of letters, digits and '.', '_', '-', '+', '~', not starting with '.'", d)
		case slices.Index(a.Flat, d) < i:
			v.add(p, "%q is listed twice", d)
		}
	}
	for i, d := range a.Distributions {
		p := fmt.Sprintf("%s.distributions[%d]", path, i)
		switch {
		case !ValidAptDistribution(d):
			v.add(p, "%q must be one or more '/'-separated segments of letters, digits and '.', '_', '-', '+', '~', not starting with '.'", d)
		case slices.Index(a.Distributions, d) < i:
			v.add(p, "%q is listed twice", d)
		}
	}
	v.aptArchitectures(path, a.Architectures)
}

// aptArchitectures validates an apt block's architectures at path.
func (v *validator) aptArchitectures(path string, archs []string) {
	for i, arch := range archs {
		p := fmt.Sprintf("%s.architectures[%d]", path, i)
		switch {
		case !ValidAptArchitecture(arch):
			v.add(p, "%q must be a Debian architecture name such as amd64 (lowercase letters, digits and '-')", arch)
		case arch == "all":
			v.add(p, "architecture-independent (all) packages are always included; list only real architectures")
		case slices.Index(archs, arch) < i:
			v.add(p, "%q is listed twice", arch)
		}
	}
}

// ValidAptDistribution reports whether d is a usable distribution path
// below dists/: '/'-separated segments of letters, digits and "._-+~",
// none empty or starting with '.'.
func ValidAptDistribution(d string) bool {
	if d == "" || len(d) > 255 {
		return false
	}
	for seg := range strings.SplitSeq(d, "/") {
		if !ValidAptSegment(seg) {
			return false
		}
	}
	return true
}

// AptFlatRoot is the apt.flat directory that is the upstream URL itself.
const AptFlatRoot = "."

// ValidAptFlatDirectory reports whether d is a usable apt.flat directory:
// AptFlatRoot, or a relative path as ValidAptDistribution allows.
func ValidAptFlatDirectory(d string) bool {
	return d == AptFlatRoot || ValidAptDistribution(d)
}

// ValidAptSegment reports whether s is one safe path segment of an apt
// archive: letters, digits and "._-+~", not empty and not starting with
// '.' (so neither "." nor "..").
func ValidAptSegment(s string) bool {
	if s == "" || s[0] == '.' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.', c == '_', c == '-', c == '+', c == '~':
		default:
			return false
		}
	}
	return true
}

// ValidAptArchitecture reports whether s is a Debian architecture name:
// lowercase letters, digits and '-'.
func ValidAptArchitecture(s string) bool {
	if s == "" || len(s) > 64 {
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
