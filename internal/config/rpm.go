package config

import (
	"fmt"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/stowhouse/stowhouse/internal/pgp"
)

// FormatRPM is the rpm format: a proxy of one rpm (yum/dnf) repository,
// the directory holding repodata/repomd.xml (ADR 0047), or a hosted one
// whose metadata stowhouse generates and signs (ADR 0050).
const FormatRPM = "rpm"

// RuleRPMChecksum is the built-in rule name of an .rpm refused because its
// SHA-256 is not the one its verified primary metadata records.
const RuleRPMChecksum = "rpm-checksum"

// RPMSettings configures an rpm repository (ADR 0047).
type RPMSettings struct {
	// KeyringFiles are keyring files (binary or armored, such as
	// /etc/pki/rpm-gpg/RPM-GPG-KEY-fedora-40-primary) holding the keys
	// repodata/repomd.xml.asc must be signed by. Absolute paths, read when
	// the repository is built; not allowed in a runtime repository.
	KeyringFiles []string `yaml:"keyring_files"`
	// Keys are ASCII-armored public key blocks, inline, merged with
	// KeyringFiles. Together they must hold at least one key unless
	// VerifyRepomd is false; a repomd.xml without a valid signature by one
	// of them is refused.
	Keys []string `yaml:"keys"`
	// VerifyRepomd requires repomd.xml.asc to verify against the keys.
	// Default true. false is the explicit opt-out for a repository that
	// publishes no repomd.xml.asc (Fedora's and RHEL's do not): repomd.xml
	// is then trusted as the upstream connection delivers it, so the
	// upstream must be https, and no keys may be configured.
	VerifyRepomd bool `yaml:"verify_repomd"`
	// FilterMetadata serves a primary metadata file with the versions
	// policy refuses left out, and a repomd.xml rewritten to list it (and
	// without the sqlite and zchunk variants, which would still list
	// them). The rewritten repomd.xml carries no signature, so clients
	// must not set repo_gpgcheck (dnf's default is off; package
	// signatures, gpgcheck, are unaffected). Default true; false passes
	// repomd.xml and repomd.xml.asc through byte for byte, and refused
	// versions fail with a 403 at download.
	FilterMetadata bool `yaml:"filter_metadata"`
	// Paths lists the rpm repositories below upstream.url this stowhouse
	// repository proxies, each the directory holding a repodata/, relative
	// and without a leading or trailing slash
	// ("9/BaseOS/x86_64/os"). A path may use dnf's $releasever and
	// $basearch, each standing for one run of letters, digits and (for
	// $releasever) dots or (for $basearch) underscores inside a segment,
	// so a client's baseurl keeps its variables
	// ("$releasever/BaseOS/$basearch/os"). Empty (the default) proxies the
	// one repository at upstream.url itself; with paths, only requests
	// below one of them are served. Proxy only.
	Paths []string `yaml:"paths"`
	// AllowSHA1 serves metadata files, packages and delta rpms a
	// repository lists with a SHA-1 checksum only (EL5-era repositories),
	// verified against that SHA-1. Default false: such entries are not
	// served. SHA-1 no longer resists collisions, so it does not protect
	// against a publisher (or anyone who chooses part of a published
	// file) preparing two files with one checksum; it still detects a file
	// changed after publication. Proxy only.
	AllowSHA1 bool `yaml:"allow_sha1"`
	// SigningKeyEnv names the environment variable holding the armored,
	// passphrase-less OpenPGP secret key a hosted repository signs its
	// repodata/repomd.xml with (repomd.xml.asc), so the key never sits in
	// the configuration itself. Hosted and group only, and required there
	// unless SigningKeyEnvs or SigningKey is set; the other fields are a proxy's and are ignored on a hosted repository.
	SigningKeyEnv string `yaml:"signing_key_env"`
	// SigningKeyEnvs names, instead of SigningKeyEnv, two such variables
	// while one key replaces another (ADR 0111): repomd.xml.asc carries a
	// signature by each, and repomd.xml.key has both public keys. The key
	// every client already has comes first, the one that replaces it
	// second. At most MaxSigningKeys.
	SigningKeyEnvs []string `yaml:"signing_key_envs,omitempty"`
	// SigningKey names, instead of either, a key of the configuration's
	// signing_keys: the only one of the three a runtime repository may set.
	SigningKey string `yaml:"signing_key,omitempty"`
}

// DefaultRPM returns the rpm block an omitted or partial rpm: block starts
// from.
func DefaultRPM() RPMSettings { return RPMSettings{FilterMetadata: true, VerifyRepomd: true} }

// rpmFields has RPMSettings' fields without its UnmarshalYAML method.
type rpmFields RPMSettings

// UnmarshalYAML implements yaml.Unmarshaler: defaults are filled before
// decoding, so an omitted filter_metadata stays true.
func (s *RPMSettings) UnmarshalYAML(n *yaml.Node) error {
	if err := newFieldChecker().check(n, reflect.TypeFor[rpmFields]()); err != nil {
		return err
	}
	v := rpmFields(DefaultRPM())
	if err := n.Decode(&v); err != nil {
		return err
	}
	*s = RPMSettings(v)
	return nil
}

// clone returns a deep copy of s.
func (s RPMSettings) clone() *RPMSettings {
	s.KeyringFiles = slices.Clone(s.KeyringFiles)
	s.Keys = slices.Clone(s.Keys)
	s.Paths = slices.Clone(s.Paths)
	s.SigningKeyEnvs = slices.Clone(s.SigningKeyEnvs)
	return &s
}

// runtimeRPMKeyringMsg refuses keyring_files in a runtime repository.
const runtimeRPMKeyringMsg = "a runtime repository cannot read files on the server; put the armored public keys in rpm.keys"

// rpmRepository validates the format-specific constraints of r, an rpm
// repository at path: a proxy or hosted repository (not a group).
func (v *validator) rpmRepository(path string, r *Repository) {
	s := r.RPM
	if s == nil {
		d := DefaultRPM()
		s = &d
	}
	p := path + ".rpm"
	if r.Type == TypeGroup {
		// A group signs the repomd.xml it merges (ADR 0059); the other
		// fields are a proxy's.
		switch {
		case len(s.KeyringFiles) > 0 || len(s.Keys) > 0:
			v.add(p, "keyring_files and keys verify a proxy's upstream; a group signs the repomd.xml it merges with signing_key_env")
		case len(s.Paths) > 0:
			v.add(p+".paths", "set only when type is %s: a group serves the rpm repositories of its members", TypeProxy)
		case s.AllowSHA1:
			v.add(p+".allow_sha1", "set only when type is %s", TypeProxy)
		default:
			v.signing(p, r.Name, s.signing(), openPGPKey, "group signs repomd.xml")
		}
		return
	}
	if r.Type == TypeHosted {
		switch {
		case len(s.KeyringFiles) > 0 || len(s.Keys) > 0:
			v.add(p, "keyring_files and keys verify a proxy's upstream; a hosted repository signs with signing_key_env")
		case len(s.Paths) > 0:
			v.add(p+".paths", "set only when type is %s: a hosted repository is one rpm repository", TypeProxy)
		case s.AllowSHA1:
			v.add(p+".allow_sha1", "set only when type is %s: a hosted repository lists SHA-256 checksums", TypeProxy)
		default:
			v.signing(p, r.Name, s.signing(), openPGPKey, "repository signs repomd.xml")
		}
		return
	}
	if f := s.signing().field(); f != "" {
		v.add(p+"."+f, "set only when type is %s: a proxy serves the upstream's own signature", TypeHosted)
	}
	hasKeys := len(s.KeyringFiles) > 0 || len(s.Keys) > 0
	switch {
	case s.VerifyRepomd && !hasKeys:
		v.add(p, "keyring_files or keys is required: the keys repodata/repomd.xml.asc must be signed by; "+
			"for a repository that signs no repomd.xml, set verify_repomd: false explicitly")
	case !s.VerifyRepomd && hasKeys:
		v.add(p+".verify_repomd", "false ignores keyring_files and keys; remove them or verify")
	case !s.VerifyRepomd && !strings.HasPrefix(strings.ToLower(r.Upstream.URL), "https://"):
		v.add(path+".upstream.url", "must be https when rpm.verify_repomd is false: the connection is repomd.xml's only protection")
	}
	if r.RPM == nil {
		return
	}
	v.rpmPaths(p+".paths", r.RPM.Paths)
	for i, f := range r.RPM.KeyringFiles {
		fp := fmt.Sprintf("%s.keyring_files[%d]", p, i)
		switch {
		case !filepath.IsAbs(f):
			v.add(fp, "%q must be an absolute path", f)
		case slices.Index(r.RPM.KeyringFiles, f) < i:
			v.add(fp, "%q is listed twice", f)
		}
	}
	inline := make([]*pgp.Keyring, 0, len(r.RPM.Keys))
	for i, k := range r.RPM.Keys {
		kr, err := pgp.ParseKeyring([]byte(k))
		if err != nil {
			v.add(fmt.Sprintf("%s.keys[%d]", p, i), "not an armored OpenPGP public key: %v", err)
			continue
		}
		inline = append(inline, kr)
	}
	if len(inline) == len(r.RPM.Keys) && len(r.RPM.Keys) > 0 && len(r.RPM.KeyringFiles) == 0 {
		if err := pgp.Merge(inline...).CheckUsable(time.Now()); err != nil {
			v.add(p+".keys", "%v", err)
		}
	}
}

// MaxRPMPaths bounds rpm.paths.
const MaxRPMPaths = 64

// rpmPaths validates rpm.paths at path.
func (v *validator) rpmPaths(path string, paths []string) {
	if len(paths) > MaxRPMPaths {
		v.add(path, "has %d entries; at most %d are allowed", len(paths), MaxRPMPaths)
		return
	}
	for i, s := range paths {
		fp := fmt.Sprintf("%s[%d]", path, i)
		switch _, err := ParseRPMPath(s); {
		case err != nil:
			v.add(fp, "%v", err)
		case slices.Index(paths, s) < i:
			v.add(fp, "%q is listed twice", s)
		}
	}
}

// The variables an rpm.paths entry may use, as dnf spells them in a
// baseurl, and what each stands for in a request path.
const (
	rpmVarReleasever = "$releasever"
	rpmVarBasearch   = "$basearch"
	// A release: "9", "9.4", "40", "rawhide".
	rpmReleaseverPattern = `[A-Za-z0-9][A-Za-z0-9.]{0,15}`
	// An architecture: "x86_64", "aarch64", "ppc64le", "s390x".
	rpmBasearchPattern = `[A-Za-z0-9][A-Za-z0-9_]{0,15}`
)

// maxRPMPathBytes bounds one rpm.paths entry.
const maxRPMPathBytes = 256

// RPMPath is a parsed rpm.paths entry: the path, below upstream.url, of
// one rpm repository (the directory holding repodata/), whose segments
// may hold dnf's $releasever and $basearch.
type RPMPath struct {
	segs []*regexp.Regexp // nil for a literal segment
	lits []string
}

// ParseRPMPath parses one rpm.paths entry. Its segments are of letters,
// digits and "._-+~^" (the characters the rpm handler serves), none
// starting with a dot or named repodata, and may hold $releasever and
// $basearch.
func ParseRPMPath(s string) (RPMPath, error) {
	var p RPMPath
	if s == "" || len(s) > maxRPMPathBytes {
		return p, fmt.Errorf("%q must be a relative path of 1 to %d bytes", s, maxRPMPathBytes)
	}
	for seg := range strings.SplitSeq(s, "/") {
		lit := strings.NewReplacer(rpmVarReleasever, "", rpmVarBasearch, "").Replace(seg)
		switch {
		case seg == "":
			return p, fmt.Errorf("%q must be relative, without a leading, trailing or doubled slash", s)
		case seg[0] == '.' || seg == "repodata":
			return p, fmt.Errorf("%q: segment %q may not start with a dot or be repodata: a path names the directory holding repodata/", s, seg)
		case strings.Trim(lit, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-+~^") != "":
			return p, fmt.Errorf("%q: segment %q may hold only letters, digits, \"._-+~^\", %s and %s", s, seg, rpmVarReleasever, rpmVarBasearch)
		}
		if lit == seg {
			p.segs, p.lits = append(p.segs, nil), append(p.lits, seg)
			continue
		}
		expr := regexp.QuoteMeta(seg)
		expr = strings.ReplaceAll(expr, regexp.QuoteMeta(rpmVarReleasever), rpmReleaseverPattern)
		expr = strings.ReplaceAll(expr, regexp.QuoteMeta(rpmVarBasearch), rpmBasearchPattern)
		re, err := regexp.Compile("^(?:" + expr + ")$")
		if err != nil {
			return p, fmt.Errorf("%q: segment %q: %w", s, seg, err)
		}
		p.segs, p.lits = append(p.segs, re), append(p.lits, "")
	}
	return p, nil
}

// RPMPathHasVariable reports whether the rpm.paths entry s uses
// $releasever or $basearch, and so stands for any number of repositories.
func RPMPathHasVariable(s string) bool {
	return strings.Contains(s, rpmVarReleasever) || strings.Contains(s, rpmVarBasearch)
}

// Len is the number of segments of the path.
func (p RPMPath) Len() int { return len(p.segs) }

// Match reports whether the first Len of segs, a request path's
// segments, are this path. A variable never stands for "repodata" or a
// segment starting with a dot.
func (p RPMPath) Match(segs []string) bool {
	if len(segs) < len(p.segs) {
		return false
	}
	for i, re := range p.segs {
		switch {
		case re == nil:
			if segs[i] != p.lits[i] {
				return false
			}
		case segs[i] == "repodata" || strings.HasPrefix(segs[i], ".") || !re.MatchString(segs[i]):
			return false
		}
	}
	return true
}

// The documents a hosted rpm repository's operators upload next to its
// packages (ADR 0050's amendment), by the path each is uploaded and
// stored at, and the one version each is stored as.
const (
	RPMUpdateinfoFile  = "repodata/updateinfo.xml"
	RPMCompsFile       = "repodata/comps.xml"
	RPMModulesFile     = "repodata/modules.yaml"
	RPMMetadataVersion = "current"
)

// IsRPMMetadataVersion reports whether the hosted version name@version
// of a repository of format is one of those documents rather than a
// package: no rpm is named like a path, so no package can be one.
// Package policy does not judge it, on upload or on import.
func IsRPMMetadataVersion(format, name, version string) bool {
	return format == FormatRPM && version == RPMMetadataVersion && (name == RPMUpdateinfoFile || name == RPMCompsFile || name == RPMModulesFile)
}
