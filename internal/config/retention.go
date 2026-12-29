package config

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	pathpkg "path"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Retention modes (ADR 0040). A dry run reports what a run would delete and
// deletes nothing; delete mode applies the armed blocks.
const (
	RetentionModeDryRun = "dry-run"
	RetentionModeDelete = "delete"
)

// Audit granularities of a repository's retention block.
const (
	// RetentionAuditPerUnit writes one audit event per deleted unit.
	RetentionAuditPerUnit = "per_unit"
	// RetentionAuditPerPackage writes one audit event per package a run
	// deleted from; proxies only.
	RetentionAuditPerPackage = "per_package"
)

// Orders in which keep_last ranks the versions of a hosted npm or PyPI
// package, newest first.
const (
	// RetentionOrderPublish ranks by publish time, the default: "the last
	// 20 CI builds", with a backport published after 2.0.0 ranked newer.
	RetentionOrderPublish = "publish"
	// RetentionOrderVersion ranks by version: Semantic Versioning for npm,
	// PEP 440 for PyPI.
	RetentionOrderVersion = "version"
)

// Release types a block's release_type limits it to (ADR 0040, amendment
// of 2026-12-24).
const (
	// RetentionPrerelease selects pre-releases: a Semantic Versioning
	// pre-release, a PEP 440 pre-release or development release, a Maven
	// SNAPSHOT, alpha, beta, milestone or rc.
	RetentionPrerelease = "prerelease"
	// RetentionRelease selects releases. A version that is not known to be
	// either is selected by neither.
	RetentionRelease = "release"
)

// RetentionDistTagsAll is the protect.dist_tags value protecting every
// dist-tagged version.
const RetentionDistTagsAll = "all"

// MaxRetentionBatch is the largest retention.batch.
const MaxRetentionBatch = 10000

// MaxKeepSnapshotBuilds is the largest keep_snapshot_builds (ADR 0049,
// amendment of 2026-12-19). The conditional delete of one build checks,
// with the version's row locked, that the files of the N builds kept are
// still stored: N paths for each file of the build, once per build a run
// deletes. Measured on PostgreSQL 16 with 10,000 three-file builds in one
// version, that check takes 0.4 ms at N = 100, 4 ms at 1000 and 21 ms at
// 5000, and a deploy to the version waits for it.
const MaxKeepSnapshotBuilds = 100

// MaxRetentionBuilds is the largest retention.protect.builds.
const MaxRetentionBuilds = 1000

// Retention configures scheduled retention runs (ADR 0040, section 6). The
// block is read from the file only and applied on restart. Like gc, it is
// validated whether or not Enabled is set, because `stowhouse retention`
// run by hand uses the same values. Which repositories retention touches,
// and how, is each repository's own retention block.
type Retention struct {
	// Enabled runs retention on a schedule, every Interval, on whichever
	// replica holds the retention lock. Off by default; `stowhouse
	// retention` and the admin API run it on demand either way. YAML key
	// enabled.
	Enabled bool `yaml:"enabled"`
	// Mode is RetentionModeDryRun or RetentionModeDelete: what a scheduled
	// run does. YAML key mode. Default RetentionModeDryRun.
	Mode string `yaml:"mode"`
	// Interval is the time between scheduled runs; at least 1m. YAML key
	// interval. Default 24h.
	Interval Duration `yaml:"interval"`
	// MinAge is the global floor: nothing younger is ever deleted; at
	// least 1h. YAML key min_age. Default 24h.
	MinAge Duration `yaml:"min_age"`
	// ArmAfter is how long a changed repository block waits after its
	// first dry run before a delete-mode run applies it; at least
	// Interval. YAML key arm_after. Default 24h.
	ArmAfter Duration `yaml:"arm_after"`
	// MaxDeleteFraction is the per-repository brake: a run that would
	// delete more than this fraction of a repository's units deletes
	// nothing there unless forced. Greater than 0 and at most 1. YAML key
	// max_delete_fraction. Default 0.5.
	MaxDeleteFraction float64 `yaml:"max_delete_fraction"`
	// MaxDeleteUnits is the per-repository brake on the number of units;
	// not negative, and 0 means unset. YAML key max_delete_units.
	MaxDeleteUnits int64 `yaml:"max_delete_units"`
	// FactsGrace is how old an orphaned attestation must be before the
	// run's facts sweep deletes it; at least 1h. YAML key facts_grace.
	// Default 24h.
	FactsGrace Duration `yaml:"facts_grace"`
	// Batch is the number of package or image names read per page, from 1
	// to MaxRetentionBatch. YAML key batch. Default 200.
	Batch int `yaml:"batch"`
	// History is how long run reports are kept; positive. YAML key
	// history. Default 720h.
	History Duration `yaml:"history"`
}

// Access configures access tracking (ADR 0040, section 3): the time of the
// last download of each unit, which unused_for rules read, and the download
// counts (ADR 0081). On by default, whether or not any repository has a
// retention block. File only.
type Access struct {
	// Enabled records downloads. YAML key enabled. Default true.
	Enabled bool `yaml:"enabled"`
	// Resolution is how stale a recorded last use may be: a unit
	// persisted less than this long ago is not written again, but for its
	// download count. At least 1m. YAML key resolution. Default 1h.
	Resolution Duration `yaml:"resolution"`
	// FlushInterval is how often buffered downloads are written, and how
	// much of the counts a crash loses; at least 1s. Resolution plus FlushInterval must be less than
	// retention.min_age. YAML key flush_interval. Default 30s.
	FlushInterval Duration `yaml:"flush_interval"`
	// MaxPending bounds the buffer; a full buffer flushes at once, and
	// drops new downloads while flushing fails. From 1000 to 10000000.
	// YAML key max_pending. Default 100000.
	MaxPending int `yaml:"max_pending"`
}

const (
	defaultRetentionInterval    = 24 * time.Hour
	defaultRetentionMinAge      = 24 * time.Hour
	defaultRetentionArmAfter    = 24 * time.Hour
	defaultRetentionMaxFraction = 0.5
	defaultRetentionFactsGrace  = 24 * time.Hour
	defaultRetentionBatch       = 200
	defaultRetentionHistory     = 720 * time.Hour

	defaultAccessResolution = time.Hour
	defaultAccessFlush      = 30 * time.Second
	defaultAccessMaxPending = 100000

	minRetentionInterval = time.Minute
	minRetentionMinAge   = time.Hour
	minRetentionFacts    = time.Hour
	minAccessResolution  = time.Minute
	minAccessFlush       = time.Second
	minAccessPending     = 1000
	maxAccessPending     = 10000000

	// MinProxyUnusedFor and MinHostedUnusedFor are the floors of
	// unused_for: proxy content comes back from the upstream, hosted
	// content does not.
	MinProxyUnusedFor = 24 * time.Hour
	// MinHostedUnusedFor is the floor of unused_for on a hosted repository.
	MinHostedUnusedFor = 7 * 24 * time.Hour
	// minUntaggedAfter is the floor of untagged_after.
	minUntaggedAfter = time.Hour
)

func defaultRetention() Retention {
	return Retention{
		Mode:              RetentionModeDryRun,
		Interval:          Duration(defaultRetentionInterval),
		MinAge:            Duration(defaultRetentionMinAge),
		ArmAfter:          Duration(defaultRetentionArmAfter),
		MaxDeleteFraction: defaultRetentionMaxFraction,
		FactsGrace:        Duration(defaultRetentionFactsGrace),
		Batch:             defaultRetentionBatch,
		History:           Duration(defaultRetentionHistory),
	}
}

func defaultAccess() Access {
	return Access{
		Enabled:       true,
		Resolution:    Duration(defaultAccessResolution),
		FlushInterval: Duration(defaultAccessFlush),
		MaxPending:    defaultAccessMaxPending,
	}
}

// DefaultRetention returns the retention block's defaults, as a
// configuration file without one gets them.
func DefaultRetention() Retention { return defaultRetention() }

// DefaultAccess returns the access block's defaults.
func DefaultAccess() Access { return defaultAccess() }

// RepositoryRetention is a repository's retention block (ADR 0040,
// section 1): criteria, every one of which must agree before a unit is
// deleted, and protections, any one of which keeps it. Which criteria a
// repository supports depends on its type and format; validation names
// them.
type RepositoryRetention struct {
	// KeepLast keeps the newest N versions of each package (hosted npm,
	// PyPI), in Order, or files of each directory (hosted generic), by
	// publish time; 0 means unset, otherwise at least 1. YAML key
	// keep_last.
	KeepLast int `yaml:"keep_last,omitempty"`
	// Order is how the versions of a hosted npm or PyPI package rank for
	// KeepLast and for the newest version a package always keeps:
	// RetentionOrderPublish (the default when empty) or
	// RetentionOrderVersion. YAML key order.
	Order string `yaml:"order,omitempty"`
	// ReleaseType limits the block to the versions of one type,
	// RetentionPrerelease or RetentionRelease; empty means every version.
	// The other versions are kept and KeepLast does not count them. It
	// deletes nothing by itself: KeepLast, OlderThan or UnusedFor must be
	// set with it. Hosted npm, PyPI, Go, Cargo, Helm and Maven. YAML key
	// release_type.
	ReleaseType string `yaml:"release_type,omitempty"`
	// Versions limits the block to the versions (hosted OCI: tags) matching
	// one of these path patterns (MatchPathPattern); empty means every
	// version. The others are kept, KeepLast and KeepLastTags do not count
	// them, and KeepSnapshotBuilds leaves their builds alone. It deletes
	// nothing by itself. Every hosted format but generic, whose files have
	// no version (ADR 0129). YAML key versions.
	Versions []string `yaml:"versions,omitempty"`
	// OlderThan keeps what was published (or promoted in) less than this
	// long ago; 0 means unset. Hosted npm, PyPI and generic. YAML key
	// older_than.
	OlderThan Duration `yaml:"older_than,omitempty"`
	// UnusedFor keeps what was downloaded less than this long ago; 0
	// means unset, otherwise at least MinProxyUnusedFor on a proxy and
	// MinHostedUnusedFor on a hosted repository. YAML key unused_for.
	UnusedFor Duration `yaml:"unused_for,omitempty"`
	// KeepLastTags keeps the newest N tags of each image (hosted OCI), by
	// the time each was last pushed; 0 means unset. YAML key
	// keep_last_tags.
	KeepLastTags int `yaml:"keep_last_tags,omitempty"`
	// UntaggedAfter deletes manifests no kept tag reaches once their last
	// use is this old (hosted OCI); 0 means unset, otherwise at least 1h.
	// YAML key untagged_after.
	UntaggedAfter Duration `yaml:"untagged_after,omitempty"`
	// KeepSnapshotBuilds keeps the newest N timestamped builds of each
	// SNAPSHOT version (hosted Maven, ADR 0049) and deletes the files of
	// older builds; 0 means unset, otherwise 1 to MaxKeepSnapshotBuilds.
	// N is counted per file kind (classifier and extension), over the
	// builds their POM calls complete, so an incomplete build does not
	// stand in for a complete one. It is a criterion of its own: the
	// version-level criteria decide whole versions, this one the builds
	// inside a SNAPSHOT version they keep. YAML key keep_snapshot_builds.
	KeepSnapshotBuilds int `yaml:"keep_snapshot_builds,omitempty"`
	// Packages limits the block to package names (generic: paths)
	// matching one of these path patterns; empty means every package.
	// YAML key packages.
	Packages []string `yaml:"packages,omitempty"`
	// Protect lists what is never deleted. YAML key protect.
	Protect RetentionProtect `yaml:"protect,omitempty"`
	// DryRun makes every run only report on this repository. YAML key
	// dry_run.
	DryRun bool `yaml:"dry_run,omitempty"`
	// Audit is RetentionAuditPerUnit (the default when empty) or
	// RetentionAuditPerPackage (proxies only). YAML key audit.
	Audit string `yaml:"audit,omitempty"`
}

// RetentionProtect lists what a retention block never deletes.
type RetentionProtect struct {
	// DistTags names the npm dist-tags whose versions are protected: nil
	// (omitted) or RetentionDistTagsAll protects every tagged version, a
	// list only those tags. YAML key dist_tags.
	DistTags *RetentionDistTags `yaml:"dist_tags,omitempty"`
	// Promoted protects versions promoted into the repository; nil means
	// true. YAML key promoted.
	Promoted *bool `yaml:"promoted,omitempty"`
	// Packages are path patterns of protected packages (generic: paths).
	// YAML key packages.
	Packages []string `yaml:"packages,omitempty"`
	// Versions are protected version strings, exactly. YAML key versions.
	Versions []string `yaml:"versions,omitempty"`
	// Tags are protected OCI tag patterns (path.Match syntax). YAML key
	// tags.
	Tags []string `yaml:"tags,omitempty"`
	// Digests are protected OCI manifests, "sha256:<hex>". YAML key
	// digests.
	Digests []string `yaml:"digests,omitempty"`
	// Builds protects what the last N builds of each build name recorded in
	// the repository (hosted, ADR 0112); 0 means unset, otherwise at most
	// MaxRetentionBuilds. YAML key builds.
	Builds int `yaml:"builds,omitempty"`
}

// RetentionDistTags is protect.dist_tags: the scalar "all", or a list of
// tags.
type RetentionDistTags struct {
	All  bool
	Tags []string
}

// UnmarshalYAML implements yaml.Unmarshaler.
func (d *RetentionDistTags) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.ScalarNode:
		if n.Value != RetentionDistTagsAll {
			return fmt.Errorf("line %d: dist_tags must be %q or a list of tags", n.Line, RetentionDistTagsAll)
		}
		*d = RetentionDistTags{All: true}
		return nil
	case yaml.SequenceNode:
		var tags []string
		if err := n.Decode(&tags); err != nil {
			return err
		}
		if tags == nil {
			tags = []string{}
		}
		*d = RetentionDistTags{Tags: tags}
		return nil
	default:
		return fmt.Errorf("line %d: dist_tags must be %q or a list of tags", n.Line, RetentionDistTagsAll)
	}
}

// MarshalYAML implements yaml.Marshaler.
func (d RetentionDistTags) MarshalYAML() (any, error) {
	if d.All {
		return RetentionDistTagsAll, nil
	}
	if d.Tags == nil {
		return []string{}, nil
	}
	return d.Tags, nil
}

// AllDistTags reports whether every dist-tag protects its version.
func (p RetentionProtect) AllDistTags() bool { return p.DistTags == nil || p.DistTags.All }

// ProtectsDistTag reports whether tag protects the version it names.
func (p RetentionProtect) ProtectsDistTag(tag string) bool {
	if p.AllDistTags() {
		return true
	}
	for _, t := range p.DistTags.Tags {
		if t == tag {
			return true
		}
	}
	return false
}

// ProtectsPromoted reports whether versions promoted into the repository
// are protected.
func (p RetentionProtect) ProtectsPromoted() bool { return p.Promoted == nil || *p.Promoted }

// clone returns a deep copy of r.
func (r *RepositoryRetention) clone() *RepositoryRetention {
	if r == nil {
		return nil
	}
	c := *r
	c.Versions = cloneStrings(r.Versions)
	c.Packages = cloneStrings(r.Packages)
	p := &c.Protect
	if r.Protect.DistTags != nil {
		d := *r.Protect.DistTags
		d.Tags = cloneStrings(d.Tags)
		p.DistTags = &d
	}
	if r.Protect.Promoted != nil {
		b := *r.Protect.Promoted
		p.Promoted = &b
	}
	p.Packages = cloneStrings(r.Protect.Packages)
	p.Versions = cloneStrings(r.Protect.Versions)
	p.Tags = cloneStrings(r.Protect.Tags)
	p.Digests = cloneStrings(r.Protect.Digests)
	return &c
}

func cloneStrings(s []string) []string {
	if s == nil {
		return nil
	}
	return append([]string{}, s...)
}

// Hash is a short digest of the block's effective content, which arming
// compares: a run applies a block only after a dry run of exactly this
// hash (ADR 0040, section 4). The empty block of a repository without one
// hashes to "".
func (r *RepositoryRetention) Hash() string {
	if r == nil {
		return ""
	}
	b, err := yaml.Marshal(r)
	if err != nil {
		// Every field marshals; a failure would make every block one
		// hash, which only delays arming.
		return "unhashable"
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

// repositoryRetention validates the retention block of r at path.
func (v *validator) repositoryRetention(path string, r *Repository) {
	rr := r.Retention
	if rr == nil {
		return
	}
	path += ".retention"
	if r.Type == TypeGroup {
		v.add(path, "set only when type is %s or %s: a group holds nothing of its own", TypeProxy, TypeHosted)
		return
	}
	kind := retentionKind(r)
	allowed := retentionCriteria[kind]
	set := map[string]bool{
		"keep_last":            rr.KeepLast != 0,
		"older_than":           rr.OlderThan != 0,
		"unused_for":           rr.UnusedFor != 0,
		"keep_last_tags":       rr.KeepLastTags != 0,
		"untagged_after":       rr.UntaggedAfter != 0,
		"keep_snapshot_builds": rr.KeepSnapshotBuilds != 0,
	}
	anySet := false
	for _, c := range retentionCriteriaOrder {
		if !set[c] {
			continue
		}
		anySet = true
		if !strings.Contains(" "+allowed+" ", " "+c+" ") {
			v.add(path+"."+c, "not supported for a %s %s repository; it supports %s", r.Type, r.Format, strings.ReplaceAll(allowed, " ", ", "))
		}
	}
	if !anySet {
		v.add(path, "needs at least one criterion (%s)", strings.ReplaceAll(allowed, " ", ", "))
	}
	if rr.KeepLast < 0 {
		v.add(path+".keep_last", "must be at least 1, or 0 for unset")
	}
	if rr.KeepLastTags < 0 {
		v.add(path+".keep_last_tags", "must be at least 1, or 0 for unset")
	}
	switch {
	case rr.KeepSnapshotBuilds < 0:
		v.add(path+".keep_snapshot_builds", "must be at least 1, or 0 for unset")
	case rr.KeepSnapshotBuilds > MaxKeepSnapshotBuilds:
		v.add(path+".keep_snapshot_builds", "must be at most %d, got %d: each build a run deletes is checked against the files of the N builds kept, with the version locked",
			MaxKeepSnapshotBuilds, rr.KeepSnapshotBuilds)
	}
	if rr.OlderThan < 0 {
		v.add(path+".older_than", "must not be negative")
	}
	floor := MinHostedUnusedFor
	if r.Type == TypeProxy {
		floor = MinProxyUnusedFor
	}
	if rr.UnusedFor != 0 && rr.UnusedFor.Std() < floor {
		v.add(path+".unused_for", "must be at least %s on a %s repository, got %s", Duration(floor), r.Type, rr.UnusedFor)
	}
	if rr.UntaggedAfter != 0 && rr.UntaggedAfter.Std() < minUntaggedAfter {
		v.add(path+".untagged_after", "must be at least %s, got %s", Duration(minUntaggedAfter), rr.UntaggedAfter)
	}
	for i, p := range rr.Packages {
		if msg := checkPathPattern(p); msg != "" {
			v.add(fmt.Sprintf("%s.packages[%d]", path, i), "%s", msg)
		}
	}
	switch rr.Order {
	case "", RetentionOrderPublish:
	case RetentionOrderVersion:
		if kind != retentionNPM && kind != retentionPyPI {
			v.add(path+".order", "%s is allowed only on a hosted npm or pypi repository, whose units have versions", RetentionOrderVersion)
		}
	default:
		v.add(path+".order", "must be %s or %s, got %q", RetentionOrderPublish, RetentionOrderVersion, rr.Order)
	}
	v.retentionReleaseType(path, r, rr, anySet)
	v.retentionVersions(path, r, rr, anySet)
	switch rr.Audit {
	case "", RetentionAuditPerUnit:
	case RetentionAuditPerPackage:
		if r.Type != TypeProxy {
			v.add(path+".audit", "%s is allowed only on a proxy, whose content comes back from the upstream", RetentionAuditPerPackage)
		}
	default:
		v.add(path+".audit", "must be %s or %s, got %q", RetentionAuditPerUnit, RetentionAuditPerPackage, rr.Audit)
	}
	v.retentionProtect(path+".protect", kind, &rr.Protect)
}

// retentionReleaseType validates release_type of rr, the block of r at
// path; anySet reports that the block has a criterion.
func (v *validator) retentionReleaseType(path string, r *Repository, rr *RepositoryRetention, anySet bool) {
	path += ".release_type"
	switch rr.ReleaseType {
	case "":
		return
	case RetentionPrerelease, RetentionRelease:
	default:
		v.add(path, "must be %s or %s, got %q", RetentionPrerelease, RetentionRelease, rr.ReleaseType)
		return
	}
	if r.Type != TypeHosted || !retentionReleaseTypeFormats[r.Format] {
		v.add(path, "not supported for a %s %s repository: only the versions of a hosted npm, pypi, go, cargo, helm or maven repository are known to be pre-releases or releases", r.Type, r.Format)
		return
	}
	if anySet && rr.KeepLast == 0 && rr.OlderThan == 0 && rr.UnusedFor == 0 {
		v.add(path, "needs keep_last, older_than or unused_for: it limits which versions they judge")
	}
	if rr.ReleaseType == RetentionRelease && rr.KeepSnapshotBuilds != 0 {
		v.add(path, "%s cannot be combined with keep_snapshot_builds, which deletes builds of SNAPSHOT versions: those are pre-releases", RetentionRelease)
	}
}

// retentionVersions validates versions of rr, the block of r at path; anySet
// reports that the block has a criterion.
func (v *validator) retentionVersions(path string, r *Repository, rr *RepositoryRetention, anySet bool) {
	if len(rr.Versions) == 0 {
		return
	}
	path += ".versions"
	switch {
	case r.Type != TypeHosted:
		v.add(path, "not supported for a %s repository: set it on a hosted one", r.Type)
		return
	case r.Format == FormatGeneric:
		v.add(path, "not supported for a hosted generic repository, whose files have no version: packages matches their paths")
		return
	case r.Format == FormatOCI && anySet && rr.KeepLastTags == 0:
		v.add(path, "needs keep_last_tags: it limits which tags that counts, and untagged_after judges manifests, not tags")
	}
	for i, p := range rr.Versions {
		if msg := checkPathPattern(p); msg != "" {
			v.add(fmt.Sprintf("%s[%d]", path, i), "%s", msg)
		}
	}
}

// retentionProtect validates protect of a block of kind.
func (v *validator) retentionProtect(path, kind string, p *RetentionProtect) {
	only := func(field string, ok bool, kinds string) {
		if !ok {
			v.add(path+"."+field, "set only on %s", kinds)
		}
	}
	if p.DistTags != nil {
		only("dist_tags", kind == retentionNPM, "a hosted npm repository")
		for i, t := range p.DistTags.Tags {
			if !isToken(t) {
				v.add(fmt.Sprintf("%s.dist_tags[%d]", path, i), "%q must be non-empty with no whitespace or control characters", t)
			}
		}
	}
	if p.Builds != 0 {
		only("builds", kind != retentionProxy, "a hosted repository")
		if p.Builds < 0 || p.Builds > MaxRetentionBuilds {
			v.add(path+".builds", "must be 1 to %d, or 0 for unset, got %d", MaxRetentionBuilds, p.Builds)
		}
	}
	if p.Promoted != nil {
		only("promoted", kind == retentionNPM || kind == retentionPyPI, "a hosted npm or pypi repository")
	}
	if len(p.Versions) > 0 {
		only("versions", kind == retentionNPM || kind == retentionPyPI || kind == retentionProxy, "a hosted npm or pypi repository or a proxy")
	}
	for i, s := range p.Versions {
		if !isToken(s) {
			v.add(fmt.Sprintf("%s.versions[%d]", path, i), "%q must be non-empty with no whitespace or control characters", s)
		}
	}
	for i, s := range p.Packages {
		if msg := checkPathPattern(s); msg != "" {
			v.add(fmt.Sprintf("%s.packages[%d]", path, i), "%s", msg)
		}
	}
	if len(p.Tags) > 0 {
		only("tags", kind == retentionOCI, "a hosted oci repository")
	}
	for i, t := range p.Tags {
		if _, err := pathpkg.Match(t, ""); err != nil || t == "" {
			v.add(fmt.Sprintf("%s.tags[%d]", path, i), "%q is not a tag pattern (path.Match syntax)", t)
		}
	}
	if len(p.Digests) > 0 {
		only("digests", kind == retentionOCI, "a hosted oci repository")
	}
	for i, d := range p.Digests {
		if !validSHA256Digest(d) {
			v.add(fmt.Sprintf("%s.digests[%d]", path, i), "%q is not sha256:<64 lowercase hex digits>", d)
		}
	}
}

// validSHA256Digest reports whether s is "sha256:" and 64 lowercase hex
// digits.
func validSHA256Digest(s string) bool {
	h, ok := strings.CutPrefix(s, "sha256:")
	if !ok || len(h) != 64 {
		return false
	}
	for _, c := range h {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// Retention kinds: what a block's units are.
const (
	retentionProxy   = "proxy"
	retentionNPM     = "npm"
	retentionPyPI    = "pypi"
	retentionGeneric = "generic"
	retentionOCI     = "oci"
	retentionMaven   = "maven"
	retentionGitLFS  = "gitlfs"
)

var retentionCriteriaOrder = []string{"keep_last", "older_than", "unused_for", "keep_last_tags", "untagged_after", "keep_snapshot_builds"}

// retentionCriteria are the criteria each kind supports, space-separated.
var retentionCriteria = map[string]string{
	retentionProxy:   "unused_for",
	retentionNPM:     "keep_last older_than unused_for",
	retentionPyPI:    "keep_last older_than unused_for",
	retentionGeneric: "keep_last older_than unused_for",
	retentionOCI:     "keep_last_tags untagged_after",
	retentionMaven:   "keep_last older_than unused_for keep_snapshot_builds",
	// A version is one object, and which objects the history of a Git
	// repository still names is not known here: no count and no age says
	// that an object is done with (ADR 0148).
	retentionGitLFS: "unused_for",
}

// retentionReleaseTypeFormats are the formats whose version scheme says
// what a pre-release is, and that internal/version parses.
var retentionReleaseTypeFormats = map[string]bool{
	FormatNPM: true, FormatPyPI: true, FormatGo: true, FormatCargo: true, FormatHelm: true, FormatMaven: true, FormatPub: true, FormatSwift: true,
}

func retentionKind(r *Repository) string {
	if r.Type == TypeProxy {
		return retentionProxy
	}
	switch r.Format {
	case FormatNPM:
		return retentionNPM
	case FormatPyPI:
		return retentionPyPI
	case FormatOCI:
		return retentionOCI
	case FormatMaven:
		return retentionMaven
	case FormatGitLFS:
		return retentionGitLFS
	default:
		return retentionGeneric
	}
}

// retention validates the retention block.
func (v *validator) retention(c *Config) {
	g := &c.Retention
	switch g.Mode {
	case RetentionModeDryRun, RetentionModeDelete:
	default:
		v.add("retention.mode", "must be %s or %s, got %q", RetentionModeDryRun, RetentionModeDelete, g.Mode)
	}
	intervalOK := v.gcAtLeast("retention.interval", g.Interval, minRetentionInterval)
	minAgeOK := v.gcAtLeast("retention.min_age", g.MinAge, minRetentionMinAge)
	if intervalOK && g.ArmAfter < g.Interval {
		v.add("retention.arm_after", "must be at least interval (%s), got %s", g.Interval, g.ArmAfter)
	}
	v.gcFraction("retention.max_delete_fraction", g.MaxDeleteFraction)
	if g.MaxDeleteUnits < 0 {
		v.add("retention.max_delete_units", "must not be negative; 0 means no unit limit")
	}
	v.gcAtLeast("retention.facts_grace", g.FactsGrace, minRetentionFacts)
	if g.Batch < 1 || g.Batch > MaxRetentionBatch {
		v.add("retention.batch", "must be from 1 to %d, got %d", MaxRetentionBatch, g.Batch)
	}
	if g.History <= 0 {
		v.add("retention.history", "must be positive")
	}
	a := &c.Access
	resOK := v.gcAtLeast("access.resolution", a.Resolution, minAccessResolution)
	flushOK := v.gcAtLeast("access.flush_interval", a.FlushInterval, minAccessFlush)
	if a.MaxPending < minAccessPending || a.MaxPending > maxAccessPending {
		v.add("access.max_pending", "must be from %d to %d, got %d", minAccessPending, maxAccessPending, a.MaxPending)
	}
	// A replica skips a key it wrote within resolution and the store skips
	// a row another replica wrote within resolution, so a recorded last use
	// can lag the real one by up to twice resolution, plus a flush.
	if resOK && flushOK && minAgeOK && 2*a.Resolution+a.FlushInterval >= g.MinAge {
		v.add("access.resolution", "twice resolution plus flush_interval (%s) must be less than retention.min_age (%s), or a download could be lost past the floor",
			2*a.Resolution+a.FlushInterval, g.MinAge)
	}
	if !a.Enabled {
		for i := range c.Repositories {
			if rr := c.Repositories[i].Retention; rr != nil && (rr.UnusedFor > 0 || rr.UntaggedAfter > 0) {
				what := "unused_for"
				if rr.UntaggedAfter > 0 {
					what = "untagged_after"
				}
				v.add(fmt.Sprintf("repositories[%d].retention.%s", i, what),
					"needs access tracking: access.enabled is false, so every unit would look unused")
			}
		}
	}
}

// ValidateRetention checks r's retention block alone, with paths relative
// to the repository: for a runtime repository read back from the store by
// a command that does not apply the runtime rules its policy may name.
func ValidateRetention(r Repository) error {
	v := &validator{}
	v.repositoryRetention("", &r)
	for _, e := range v.errs {
		if fe, ok := errors.AsType[*FieldError](e); ok {
			fe.Path = strings.TrimPrefix(fe.Path, ".")
		}
	}
	return errors.Join(v.errs...)
}
