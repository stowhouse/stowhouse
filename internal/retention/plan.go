package retention

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format/maven"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/version"
)

// unit is one unit of content as a plan sees it, with its decision: kept
// when deleteReason is empty, protected when protectedBy is also set,
// nominated for deletion otherwise. apply runs its conditional delete.
type unit struct {
	kind, eco, name, version string
	// evict is set on a unit eviction nominated (evict.go): it is deleted
	// only while the proxy is still over its target.
	evict        bool
	bytes        int64
	age, lastUse time.Time
	// rank is the unit's position, newest first, among the units its
	// keep_last ranks (1 is the newest), 0 when not ranked.
	rank int
	// protectedBy names the protection that keeps it ("dist-tag latest",
	// "promoted", ...), deleteReason why the criteria would delete it.
	protectedBy  string
	deleteReason string
	// keptBecause, when set, is why release_type or versions leaves the
	// unit out: it is kept whatever the criteria say.
	keptBecause string
	// files are what the unit holds (hosted files, cached artifacts), for
	// the audit event.
	files []meta.RetentionFile
	// digest is the manifest a tag names.
	digest blob.Digest
	apply  func(ctx context.Context) error
}

func (u unit) nominated() bool { return u.deleteReason != "" && u.protectedBy == "" }

func (u unit) protected() bool { return u.deleteReason != "" && u.protectedBy != "" }

// planner holds what every plan of one repository compares against.
type planner struct {
	repo  config.Repository
	block *config.RepositoryRetention
	store Store
	// blobs reads a SNAPSHOT build's POM; nil reads none.
	blobs BlobReader
	// asOf is the database clock at the start of the run; minAgeCut is
	// asOf less retention.min_age; since is when access tracking began.
	asOf, minAgeCut, since time.Time
	// latest computes npm's "latest" of versions without the tag.
	latest func([]string) string
	// inBuild are the versions, files (version "") and image digests that
	// protect.builds keeps; loadBuilds reads them.
	inBuild map[[2]string]bool
}

// loadBuilds reads what protect.builds protects.
func (p *planner) loadBuilds(ctx context.Context) error {
	us, err := p.store.RecentBuildUnits(ctx, p.repo.Name, p.block.Protect.Builds)
	if err != nil {
		return err
	}
	p.inBuild = make(map[[2]string]bool, len(us))
	for _, u := range us {
		p.inBuild[[2]string{u.Name, u.Version}] = true
	}
	return nil
}

// protectedBuild returns the protection of a unit that one of the last builds
// recorded, or "".
func (p *planner) protectedBuild(name, version string) string {
	if p.inBuild[[2]string{name, version}] {
		return fmt.Sprintf("in one of the last %d builds", p.block.Protect.Builds)
	}
	return ""
}

// cut returns asOf less d, or the zero time when d is zero (unset).
func (p *planner) cut(d config.Duration) time.Time {
	if d == 0 {
		return time.Time{}
	}
	return p.asOf.Add(-d.Std())
}

// earlier returns the earlier of a and b, ignoring a zero b.
func earlier(a, b time.Time) time.Time {
	if !b.IsZero() && b.Before(a) {
		return b
	}
	return a
}

func dateOf(t time.Time) string { return t.UTC().Format(time.DateOnly) }

// inScope reports whether the block applies to package name.
func (p *planner) inScope(name string) bool {
	if len(p.block.Packages) == 0 {
		return true
	}
	for _, pat := range p.block.Packages {
		if config.MatchPathPattern(pat, name) {
			return true
		}
	}
	return false
}

// protectedPackage returns the protection naming package name, or "".
func (p *planner) protectedPackage(name string) string {
	for _, pat := range p.block.Protect.Packages {
		if config.MatchPathPattern(pat, name) {
			return "package " + pat
		}
	}
	return ""
}

func (p *planner) protectedVersion(v string) string {
	if slices.Contains(p.block.Protect.Versions, v) {
		return "version " + v
	}
	return ""
}

// versionPattern returns the pattern of the block's versions that version v
// (hosted OCI: a tag) matches, or "".
func (p *planner) versionPattern(v string) string {
	for _, pat := range p.block.Versions {
		if config.MatchPathPattern(pat, v) {
			return pat
		}
	}
	return ""
}

// leavesOut returns why the block's release_type or versions leaves version
// v (hosted OCI: a tag) out, or "" when the block judges it. The plan and the
// condition checked again under the lock both ask it, so that they rank and
// count the same versions.
func (p *planner) leavesOut(v string) string {
	b := p.block
	if b.ReleaseType != "" {
		if why := releaseTypeKeeps(p.repo.Format, b.ReleaseType, v); why != "" {
			return why
		}
	}
	if len(b.Versions) > 0 && p.versionPattern(v) == "" {
		return "versions: none of the patterns matches"
	}
	return ""
}

// reasons collects the criteria that agree to delete; every set criterion
// must agree (ADR 0040, section 1).
type reasons struct {
	parts []string
	no    bool
}

func (r *reasons) need(ok bool, format string, args ...any) {
	if !ok {
		r.no = true
		return
	}
	r.parts = append(r.parts, fmt.Sprintf(format, args...))
}

func (r *reasons) String() string {
	if r.no || len(r.parts) == 0 {
		return ""
	}
	return strings.Join(r.parts, "; ")
}

// planHostedPackage plans one package of a hosted npm, PyPI or Maven
// repository: its versions, then (Maven, keep_snapshot_builds) the
// timestamped builds of the SNAPSHOT versions it keeps.
func (p *planner) planHostedPackage(ctx context.Context, name string) ([]unit, error) {
	vs, err := p.store.RetentionHostedVersions(ctx, p.repo.Name, name)
	if err != nil {
		return nil, err
	}
	b := p.block
	npm := p.repo.Format == config.FormatNPM
	var byVersion func(a, b meta.VersionTime) bool
	if b.Order == config.RetentionOrderVersion {
		byVersion = versionNewer(p.repo.Format)
	}
	// With release_type or versions the block judges, ranks and counts only
	// the versions they select: keep_last is "the newest N pre-releases",
	// and other versions are kept.
	var counts func(version string) bool
	ranked := slices.Clone(vs)
	if b.ReleaseType != "" || len(b.Versions) > 0 {
		counts = func(v string) bool { return p.leavesOut(v) == "" }
		ranked = slices.DeleteFunc(ranked, func(v meta.RetentionVersion) bool { return !counts(v.Version) })
	}
	slices.SortFunc(ranked, func(a, b meta.RetentionVersion) int {
		newer := meta.Newer(a.CreatedAt, a.Version, b.CreatedAt, b.Version)
		if byVersion != nil {
			newer = byVersion(meta.VersionTime{Version: a.Version, CreatedAt: a.CreatedAt}, meta.VersionTime{Version: b.Version, CreatedAt: b.CreatedAt})
		}
		if newer {
			return -1
		}
		return 1
	})
	rank := make(map[string]int, len(ranked))
	for i, v := range ranked {
		rank[v.Version] = i + 1
	}
	hasLatest := false
	versions := make([]string, len(vs))
	for i, v := range vs {
		versions[i] = v.Version
		hasLatest = hasLatest || slices.Contains(v.DistTags, "latest")
	}
	computed := ""
	if npm && !hasLatest && p.latest != nil {
		computed = p.latest(versions)
	}
	keep := max(b.KeepLast, 1)
	// A Maven block may hold keep_snapshot_builds alone: it then judges
	// no version. Validation refuses release_type and versions without a
	// criterion; here they delete nothing.
	judged := b.KeepLast != 0 || b.OlderThan != 0 || b.UnusedFor != 0 || (b.KeepSnapshotBuilds == 0 && counts == nil)
	olderCut, unusedCut := p.cut(b.OlderThan), p.cut(b.UnusedFor)
	ageBefore := earlier(p.minAgeCut, olderCut)
	pkgProtect := p.protectedPackage(name)
	units := make([]unit, 0, len(vs))
	for _, v := range vs {
		age := meta.AgeFrom(v.CreatedAt, v.ImportedAt)
		if v.PromotedAt.After(age) {
			age = v.PromotedAt
		}
		u := unit{kind: meta.RetentionKindVersion, eco: p.repo.Format, name: name, version: v.Version, age: age,
			lastUse: meta.LastUse(v.LastAccessed, age, p.since), rank: rank[v.Version], files: v.Files}
		for _, f := range v.Files {
			u.bytes += f.Size
		}
		var r reasons
		r.need(age.Before(p.minAgeCut), "older than min_age")
		r.need(u.rank > keep, "keep_last %d: rank %d", keep, u.rank)
		if !olderCut.IsZero() {
			r.need(age.Before(olderCut), "older_than %s: age %s", b.OlderThan, dateOf(age))
		}
		if !unusedCut.IsZero() {
			r.need(u.lastUse.Before(unusedCut), "unused_for %s: last used %s", b.UnusedFor, dateOf(u.lastUse))
		}
		if counts != nil {
			u.keptBecause = p.leavesOut(v.Version)
			left := u.keptBecause != ""
			if b.ReleaseType != "" {
				r.need(!left, "release_type %s", b.ReleaseType)
			}
			if len(b.Versions) > 0 {
				r.need(!left, "versions %s", p.versionPattern(v.Version))
			}
		}
		if judged {
			u.deleteReason = r.String()
		}
		u.protectedBy = cmp.Or(pkgProtect, p.protectedVersion(v.Version), p.protectedBuild(name, v.Version))
		for _, t := range v.DistTags {
			if u.protectedBy == "" && (!npm || b.Protect.ProtectsDistTag(t)) {
				u.protectedBy = "dist-tag " + t
			}
		}
		if u.protectedBy == "" && v.Version == computed {
			u.protectedBy = "computed latest"
		}
		if u.protectedBy == "" && !v.PromotedAt.IsZero() && b.Protect.ProtectsPromoted() {
			u.protectedBy = "promoted"
		}
		c := meta.HostedVersionCond{Repo: p.repo.Name, Name: name, Version: v.Version, CreatedAt: v.CreatedAt,
			AgeBefore: ageBefore, UnusedBefore: unusedCut, KeepNewer: keep, NewerThan: byVersion, Counts: counts,
			ProtectPromoted: b.Protect.ProtectsPromoted(), RequireLatestTag: npm && hasLatest, KeepBuilds: b.Protect.Builds}
		if npm {
			c.ProtectTag = b.Protect.ProtectsDistTag
			c.ComputedLatest = p.latest
		}
		u.apply = func(ctx context.Context) error {
			_, err := p.store.DeleteHostedVersionIf(ctx, c)
			return err
		}
		units = append(units, u)
	}
	if p.repo.Format == config.FormatMaven && b.KeepSnapshotBuilds > 0 && pkgProtect == "" {
		for _, u := range slices.Clone(units) {
			if u.nominated() {
				// The whole version goes: its builds are not units of
				// their own.
				continue
			}
			if p.leavesOut(u.version) != "" {
				// A block limited to other versions touches no build of
				// this one.
				continue
			}
			bs, err := p.planSnapshotBuilds(ctx, name, u.version, vs)
			if err != nil {
				return nil, err
			}
			units = append(units, bs...)
		}
	}
	return units, nil
}

// maxSnapshotFiles bounds the files read of one SNAPSHOT version. A
// version with more has no build planned at all: a partial inventory
// could split a build or miss a newer one. A variable for the tests.
var maxSnapshotFiles = 100_000

// snapshotQuiet is how long a build's newest file must have been stored
// before the build counts toward the builds kept. A deploy uploads its
// files in separate requests, so a build whose first file just arrived is
// not yet one a client can resolve: it is kept, and so are the
// keep_snapshot_builds settled builds before it.
const snapshotQuiet = time.Hour

// planSnapshotBuilds plans the timestamped builds of the SNAPSHOT version
// of a hosted Maven package (ADR 0049): a build is every file whose name
// spells the same timestamp and build number. Builds rank in the order
// the version's metadata picks its newest (build number, then timestamp).
// A build is deleted once every file of it is older than min_age and
// each of its files has keep_snapshot_builds newer settled builds holding
// a file of the same kind (classifier and extension), which is what the
// metadata resolves. So the newest keep_snapshot_builds complete builds
// stay, and a deploy that stopped after its POM, however old, does not
// stand in for the last build with a jar. Files that are not named as a
// timestamped build belong to none and stay. A build counts as one of
// those newer builds only when it is settled (snapshotQuiet) and its own
// POM says it is complete (snapshotBuildComplete). version is one of vs;
// a version that is not a SNAPSHOT has no builds.
func (p *planner) planSnapshotBuilds(ctx context.Context, name, version string, vs []meta.RetentionVersion) ([]unit, error) {
	if !strings.HasSuffix(version, "-SNAPSHOT") {
		return nil, nil
	}
	group, artifact, ok := strings.Cut(name, ":")
	if !ok {
		return nil, nil
	}
	var imported time.Time
	stored := -1
	for _, v := range vs {
		if v.Version == version {
			imported, stored = v.ImportedAt, len(v.Files)
		}
	}
	type build struct {
		id    maven.SnapshotBuild
		files []meta.RetentionFile
		// kinds[i] is which file of the build files[i] is.
		kinds  []string
		bytes  int64
		newest time.Time
	}
	byID := map[maven.SnapshotBuild]*build{}
	// Only the version's own directory is listed, so other versions do
	// not count toward the bound.
	f := meta.HostedFileFilter{Repo: p.repo.Name, Name: name, Limit: 1000,
		Prefix: strings.ReplaceAll(group, ".", "/") + "/" + artifact + "/" + version + "/"}
	listed, ofVersion := 0, 0
	for {
		page, err := p.store.ListHostedFiles(ctx, f)
		if err != nil {
			return nil, err
		}
		if listed += len(page); listed > maxSnapshotFiles {
			return nil, nil
		}
		for _, hf := range page {
			if hf.Version != version {
				continue
			}
			ofVersion++
			id, kind, ok := maven.SnapshotBuildOf(hf.Path, name, version)
			if !ok {
				continue
			}
			bd := byID[id]
			if bd == nil {
				bd = &build{id: id}
				byID[id] = bd
			}
			bd.files = append(bd.files, meta.RetentionFile{Path: hf.Path, Digest: hf.Digest, Size: hf.Size})
			bd.kinds = append(bd.kinds, kind)
			bd.bytes += hf.Size
			if age := meta.AgeFrom(hf.CreatedAt, imported); age.After(bd.newest) {
				bd.newest = age
			}
		}
		if len(page) < f.Limit {
			break
		}
		f.After = page[len(page)-1].Path
	}
	if ofVersion != stored {
		// The listing is not the version's whole inventory (files outside
		// its directory, or a deploy between the two reads): plan nothing
		// rather than judge builds from part of it.
		return nil, nil
	}
	builds := make([]*build, 0, len(byID))
	for _, bd := range byID {
		builds = append(builds, bd)
	}
	slices.SortFunc(builds, func(a, b *build) int {
		if a.id.Newer(b.id) {
			return -1
		}
		return 1
	})
	keep := p.block.KeepSnapshotBuilds
	quietCut := p.asOf.Add(-snapshotQuiet)
	units := make([]unit, 0, len(builds))
	// holders are, by file kind, the files of that kind in the newest
	// settled builds that hold one, at most keep of them.
	holders := map[string][]string{}
	for i, bd := range builds {
		u := unit{kind: meta.RetentionKindSnapshotBuild, eco: p.repo.Format, name: name, version: bd.id.Version(version),
			bytes: bd.bytes, age: bd.newest, lastUse: bd.newest, rank: i + 1, files: bd.files}
		covered := true
		for _, k := range bd.kinds {
			covered = covered && len(holders[k]) >= keep
		}
		if !covered {
			// Kept: a file of it is among the newest keep of its kind.
			// Only a settled, complete build counts for the builds
			// after it: one still being deployed, or one whose deploy
			// stopped before its POM or its main artifact, must not
			// push out the last build a client can resolve.
			if bd.newest.Before(quietCut) && p.snapshotBuildComplete(ctx, bd.files, bd.kinds) {
				for j, k := range bd.kinds {
					if len(holders[k]) < keep {
						holders[k] = append(holders[k], bd.files[j].Path)
					}
				}
			}
			units = append(units, u)
			continue
		}
		// A build has one file of a kind, so the paths are distinct.
		newer := make([]string, 0, keep*len(bd.kinds))
		for _, k := range bd.kinds {
			newer = append(newer, holders[k]...)
		}
		var r reasons
		r.need(bd.newest.Before(p.minAgeCut), "older than min_age")
		r.need(true, "keep_snapshot_builds %d: build rank %d of %s, each file of it in %d newer settled builds", keep, u.rank, version, keep)
		u.deleteReason = r.String()
		c := meta.SnapshotBuildCond{Repo: p.repo.Name, Name: name, Version: version, Files: bd.files, AgeBefore: p.minAgeCut, Newer: newer}
		u.apply = func(ctx context.Context) error {
			_, err := p.store.DeleteSnapshotBuildIf(ctx, c)
			return err
		}
		units = append(units, u)
	}
	return units, nil
}

// snapshotBuildComplete reports whether the build of files, kinds[i]
// which file of it files[i] is, holds what its own POM says a deploy of
// it holds at least: the POM and the main artifact of its packaging
// (maven.SnapshotBuildComplete). It fails closed: a build without a POM,
// or whose POM is not stored, too large, not a POM or not readable now,
// is not complete, so it counts toward no build kept and nothing is
// deleted on its account.
func (p *planner) snapshotBuildComplete(ctx context.Context, files []meta.RetentionFile, kinds []string) bool {
	i := slices.Index(kinds, ".pom")
	if i < 0 || p.blobs == nil || files[i].Size > maven.MaxPackagingPOMBytes {
		return false
	}
	rc, _, err := p.blobs.Get(ctx, files[i].Digest)
	if err != nil {
		return false
	}
	defer func() { _ = rc.Close() }()
	packaging, err := maven.PackagingOf(io.LimitReader(rc, maven.MaxPackagingPOMBytes))
	return err == nil && maven.SnapshotBuildComplete(packaging, kinds)
}

// versionNewer is order: version's ranking of a package's versions in a
// repository of format: a ranks newer than b when its version is higher,
// by Semantic Versioning for npm and PEP 440 for PyPI. A version that does
// not parse ranks below every one that does, and versions that compare
// equal ("1.0.0+a", "1.0.0+b") rank by publish time, so the order is
// total and the plan and the conditional delete agree on it.
func versionNewer(format string) func(a, b meta.VersionTime) bool {
	if format == config.FormatPyPI {
		return newerBy(version.ParsePEP440, version.PEP440.Compare)
	}
	return newerBy(version.ParseSemVer, version.SemVer.Compare)
}

// newerBy is versionNewer in the order of parse and compare.
func newerBy[V any](parse func(string) (V, error), compare func(a, b V) int) func(a, b meta.VersionTime) bool {
	return func(a, b meta.VersionTime) bool {
		av, aerr := parse(a.Version)
		bv, berr := parse(b.Version)
		if (aerr == nil) != (berr == nil) {
			return aerr == nil
		}
		if aerr == nil {
			if c := compare(av, bv); c != 0 {
				return c > 0
			}
		}
		return meta.Newer(a.CreatedAt, a.Version, b.CreatedAt, b.Version)
	}
}

// planGeneric plans the files of a generic repository, ranked per
// directory.
func (p *planner) planGeneric(files []meta.RetentionHostedFile) []unit {
	b := p.block
	olderCut, unusedCut := p.cut(b.OlderThan), p.cut(b.UnusedFor)
	ageBefore := earlier(p.minAgeCut, olderCut)
	byDir := map[string][]meta.RetentionHostedFile{}
	for _, f := range files {
		if p.inScope(f.Path) {
			byDir[meta.Dir(f.Path)] = append(byDir[meta.Dir(f.Path)], f)
		}
	}
	dirs := make([]string, 0, len(byDir))
	for d := range byDir {
		dirs = append(dirs, d)
	}
	slices.Sort(dirs)
	var units []unit
	for _, d := range dirs {
		fs := byDir[d]
		slices.SortFunc(fs, func(a, b meta.RetentionHostedFile) int {
			if meta.Newer(a.CreatedAt, a.Path, b.CreatedAt, b.Path) {
				return -1
			}
			return 1
		})
		for i, f := range fs {
			age := meta.AgeFrom(meta.AgeFrom(f.CreatedAt, f.ImportedAt), f.PromotedAt)
			u := unit{kind: meta.RetentionKindFile, eco: config.FormatGeneric, name: f.Path, bytes: f.Size, age: age,
				lastUse: meta.LastUse(f.LastAccessed, age, p.since), files: []meta.RetentionFile{f.RetentionFile}}
			var r reasons
			r.need(age.Before(p.minAgeCut), "older than min_age")
			if b.KeepLast > 0 {
				u.rank = i + 1
				r.need(u.rank > b.KeepLast, "keep_last %d: rank %d in %s", b.KeepLast, u.rank, cmp.Or(d, "/"))
			}
			if !olderCut.IsZero() {
				r.need(age.Before(olderCut), "older_than %s: age %s", b.OlderThan, dateOf(age))
			}
			if !unusedCut.IsZero() {
				r.need(u.lastUse.Before(unusedCut), "unused_for %s: last used %s", b.UnusedFor, dateOf(u.lastUse))
			}
			u.deleteReason = r.String()
			u.protectedBy = cmp.Or(p.protectedPackage(f.Path), p.protectedBuild(f.Path, ""))
			c := meta.HostedFileCond{Repo: p.repo.Name, Path: f.Path, Digest: f.Digest, CreatedAt: f.CreatedAt,
				AgeBefore: ageBefore, UnusedBefore: unusedCut, KeepNewer: b.KeepLast, KeepBuilds: b.Protect.Builds}
			u.apply = func(ctx context.Context) error {
				_, err := p.store.DeleteHostedFileIf(ctx, c)
				return err
			}
			units = append(units, u)
		}
	}
	return units
}

// planCachedPackage plans one package of a proxy.
func (p *planner) planCachedPackage(ctx context.Context, name string) ([]unit, error) {
	cs, err := p.store.RetentionCachedVersions(ctx, p.repo.Name, name)
	if err != nil {
		return nil, err
	}
	b := p.block
	unusedCut := p.cut(b.UnusedFor)
	// An OCI proxy's blobs are units of their own that downloads never
	// touch: an image's content is used while any of it is.
	nameWide := p.repo.Format == config.FormatOCI
	var newest time.Time
	for _, c := range cs {
		if c.LastAccessed.After(newest) {
			newest = c.LastAccessed
		}
	}
	pkgProtect := p.protectedPackage(name)
	units := make([]unit, 0, len(cs))
	for _, c := range cs {
		accessed := c.LastAccessed
		if nameWide {
			accessed = newest
		}
		age := meta.AgeFrom(c.CreatedAt, c.ImportedAt)
		u := unit{kind: meta.RetentionKindCached, eco: c.Ecosystem, name: name, version: c.Version, age: age,
			lastUse: meta.LastUse(accessed, age, p.since), files: c.Files}
		for _, f := range c.Files {
			u.bytes += f.Size
		}
		var r reasons
		r.need(age.Before(p.minAgeCut), "older than min_age")
		r.need(u.lastUse.Before(unusedCut), "unused_for %s: last used %s", b.UnusedFor, dateOf(u.lastUse))
		u.deleteReason = r.String()
		u.protectedBy = cmp.Or(pkgProtect, p.protectedVersion(c.Version))
		cond := meta.CachedCond{Repo: p.repo.Name, Ecosystem: c.Ecosystem, Name: name, Version: c.Version,
			CreatedBefore: p.minAgeCut, UnusedBefore: unusedCut, NameWide: nameWide}
		u.apply = func(ctx context.Context) error {
			_, err := p.store.DeleteArtifactsIf(ctx, cond)
			return err
		}
		units = append(units, u)
	}
	return units, nil
}

// planOCIImage plans one image of a hosted oci repository: its tags, then
// its manifests by reachability, then its blob links, in the order they
// must be applied (ADR 0040, section 2).
func (p *planner) planOCIImage(name string, img meta.RetentionOCIImage) []unit {
	b := p.block
	var immutable []string
	if p.repo.OCI != nil {
		immutable = p.repo.OCI.ImmutableTags
	}
	counts := func(tag string) bool {
		return !meta.IsFallbackTag(tag) && !meta.MatchOCITag(b.Protect.Tags, tag) && !meta.MatchOCITag(immutable, tag) && p.leavesOut(tag) == ""
	}
	var ranked []meta.RetentionOCITag
	for _, t := range img.Tags {
		if counts(t.Tag) {
			ranked = append(ranked, t)
		}
	}
	slices.SortFunc(ranked, func(a, b meta.RetentionOCITag) int {
		if meta.Newer(a.UpdatedAt, a.Tag, b.UpdatedAt, b.Tag) {
			return -1
		}
		return 1
	})
	var units []unit
	// roots are the manifests kept tags name. Protected, immutable and
	// fallback tags and those the block's versions leave out are not
	// ranked: a fallback tag follows the manifest it names, the others are
	// always kept.
	roots := map[blob.Digest]bool{}
	for _, t := range img.Tags {
		if !counts(t.Tag) && !meta.IsFallbackTag(t.Tag) || meta.MatchOCITag(immutable, t.Tag) {
			roots[t.Digest] = true
		}
	}
	for i, t := range ranked {
		u := unit{kind: meta.RetentionKindTag, eco: config.FormatOCI, name: name, version: t.Tag, age: t.UpdatedAt,
			lastUse: t.UpdatedAt, digest: t.Digest, rank: i + 1}
		if b.KeepLastTags > 0 {
			var r reasons
			r.need(t.UpdatedAt.Before(p.minAgeCut), "older than min_age")
			r.need(u.rank > b.KeepLastTags, "keep_last_tags %d: rank %d", b.KeepLastTags, u.rank)
			if len(b.Versions) > 0 {
				r.need(true, "versions %s", p.versionPattern(t.Tag))
			}
			u.deleteReason = r.String()
			u.protectedBy = p.protectedBuild(name, meta.OCIDigestVersion(t.Digest))
		}
		if !u.nominated() {
			roots[t.Digest] = true
			if u.protected() {
				units = append(units, u)
			}
			continue
		}
		cond := meta.OCITagCond{Repo: p.repo.Name, Name: name, Tag: t.Tag, Digest: t.Digest, UpdatedAt: t.UpdatedAt,
			UpdatedBefore: p.minAgeCut, KeepNewer: b.KeepLastTags, Counts: counts, Immutable: immutable, KeepBuilds: b.Protect.Builds}
		u.apply = func(ctx context.Context) error { return p.store.DeleteOCITagIf(ctx, cond) }
		units = append(units, u)
	}
	if b.UntaggedAfter == 0 {
		return units
	}
	untaggedCut := p.cut(b.UntaggedAfter)
	byDigest := make(map[blob.Digest]meta.RetentionOCIManifest, len(img.Manifests))
	for _, m := range img.Manifests {
		byDigest[m.Digest] = m
		lastUse := meta.LastUse(m.LastAccessed, m.CreatedAt, p.since)
		if !m.CreatedAt.Before(p.minAgeCut) || !lastUse.Before(untaggedCut) ||
			slices.Contains(b.Protect.Digests, m.Digest.String()) || p.protectedBuild(name, meta.OCIDigestVersion(m.Digest)) != "" {
			roots[m.Digest] = true
		}
	}
	live := reachable(img.Manifests, roots, ociSubjects(img))
	dead := deadInOrder(img.Manifests, live)
	for _, d := range dead {
		m := byDigest[d]
		u := unit{kind: meta.RetentionKindManifest, eco: config.FormatOCI, name: name, version: meta.OCIDigestVersion(d),
			bytes: m.Size, age: m.CreatedAt, lastUse: meta.LastUse(m.LastAccessed, m.CreatedAt, p.since),
			deleteReason: fmt.Sprintf("untagged_after %s: unreachable, last used %s", b.UntaggedAfter, dateOf(meta.LastUse(m.LastAccessed, m.CreatedAt, p.since)))}
		cond := meta.OCIManifestCond{Repo: p.repo.Name, Name: name, Digest: d, CreatedBefore: p.minAgeCut,
			UnusedBefore: untaggedCut, Immutable: immutable, KeepBuilds: b.Protect.Builds}
		u.apply = func(ctx context.Context) error {
			_, err := p.store.DeleteOCIManifestIf(ctx, cond)
			return err
		}
		units = append(units, u)
	}
	used := map[blob.Digest]bool{}
	for _, m := range img.Manifests {
		if live[m.Digest] {
			for _, bd := range m.Blobs {
				used[bd] = true
			}
		}
	}
	for _, l := range img.Links {
		if used[l.Digest] || !l.CreatedAt.Before(p.minAgeCut) {
			continue
		}
		u := unit{kind: meta.RetentionKindBlobLink, eco: config.FormatOCI, name: name, version: l.Digest.String(),
			age: l.CreatedAt, lastUse: l.CreatedAt, deleteReason: "no remaining manifest references it"}
		cond := meta.OCILinkCond{Repo: p.repo.Name, Name: name, Digest: l.Digest, CreatedBefore: p.minAgeCut}
		u.apply = func(ctx context.Context) error { return p.store.DeleteOCIBlobLinkIf(ctx, cond) }
		units = append(units, u)
	}
	return units
}

// ociSubjects returns, for each manifest of img, the manifests it refers
// to as a referrer: its subject field, and the digest any cosign fallback
// tag naming it points at (cosign's tag scheme stores signatures and
// attestations with no subject, tagged sha256-<hex>.sig).
func ociSubjects(img meta.RetentionOCIImage) map[blob.Digest][]blob.Digest {
	out := map[blob.Digest][]blob.Digest{}
	for _, m := range img.Manifests {
		if !m.Subject.IsZero() {
			out[m.Digest] = append(out[m.Digest], m.Subject)
		}
	}
	for _, t := range img.Tags {
		if d, ok := meta.FallbackTagSubject(t.Tag); ok && d != t.Digest {
			out[t.Digest] = append(out[t.Digest], d)
		}
	}
	return out
}

// reachable returns the manifests reachable from roots: through an
// index's children, and backwards through subjects (a referrer of a live
// manifest is live).
func reachable(ms []meta.RetentionOCIManifest, roots map[blob.Digest]bool, subjects map[blob.Digest][]blob.Digest) map[blob.Digest]bool {
	held := make(map[blob.Digest]meta.RetentionOCIManifest, len(ms))
	for _, m := range ms {
		held[m.Digest] = m
	}
	referrers := map[blob.Digest][]blob.Digest{}
	for d, sds := range subjects {
		for _, sd := range sds {
			referrers[sd] = append(referrers[sd], d)
		}
	}
	live := map[blob.Digest]bool{}
	var queue []blob.Digest
	mark := func(d blob.Digest) {
		if _, ok := held[d]; ok && !live[d] {
			live[d] = true
			queue = append(queue, d)
		}
	}
	for d := range roots {
		mark(d)
	}
	for len(queue) > 0 {
		d := queue[0]
		queue = queue[1:]
		for _, c := range held[d].Children {
			mark(c)
		}
		for _, r := range referrers[d] {
			mark(r)
		}
	}
	return live
}

// deadInOrder returns the manifests not in live, each before its children,
// so an index is deleted before the children it references.
func deadInOrder(ms []meta.RetentionOCIManifest, live map[blob.Digest]bool) []blob.Digest {
	held := make(map[blob.Digest]meta.RetentionOCIManifest, len(ms))
	for _, m := range ms {
		held[m.Digest] = m
	}
	var post []blob.Digest
	seen := map[blob.Digest]bool{}
	var visit func(d blob.Digest)
	visit = func(d blob.Digest) {
		if seen[d] || live[d] {
			return
		}
		seen[d] = true
		for _, c := range held[d].Children {
			if _, ok := held[c]; ok {
				visit(c)
			}
		}
		post = append(post, d)
	}
	for _, m := range ms {
		visit(m.Digest)
	}
	slices.Reverse(post)
	return post
}
