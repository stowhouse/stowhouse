package bundle

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format/ansible"
	"github.com/stowhouse/stowhouse/internal/format/apk"
	"github.com/stowhouse/stowhouse/internal/format/apt"
	"github.com/stowhouse/stowhouse/internal/format/composer"
	"github.com/stowhouse/stowhouse/internal/format/conan"
	"github.com/stowhouse/stowhouse/internal/format/conda"
	"github.com/stowhouse/stowhouse/internal/format/cran"
	"github.com/stowhouse/stowhouse/internal/format/gitlfs"
	"github.com/stowhouse/stowhouse/internal/format/helm"
	"github.com/stowhouse/stowhouse/internal/format/hex"
	"github.com/stowhouse/stowhouse/internal/format/huggingface"
	"github.com/stowhouse/stowhouse/internal/format/maven"
	"github.com/stowhouse/stowhouse/internal/format/nuget"
	"github.com/stowhouse/stowhouse/internal/format/pub"
	"github.com/stowhouse/stowhouse/internal/format/pypi"
	"github.com/stowhouse/stowhouse/internal/format/rpm"
	"github.com/stowhouse/stowhouse/internal/format/rubygems"
	"github.com/stowhouse/stowhouse/internal/format/swift"
	"github.com/stowhouse/stowhouse/internal/format/terraform"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/promote"
)

// outcome is what a batch does with one record.
type outcome int

const (
	outIdentical outcome = iota
	outWrite
	outConflict
	outRefused
	// outDeferred is a name claim waiting for a version of its name
	// (planClaim): counted when written or refused, not with its batch.
	outDeferred
)

// plan is one record's outcome, decided before any write of its batch.
type plan struct {
	kind  string
	key   []string
	out   outcome
	issue Issue
	// write writes the record; it reports false when the store found
	// the row there already (an identical claim, log row or fact).
	write func(ctx context.Context) (bool, error)
	// touch is the access row of a written unit; activity its audit
	// event, in repo.
	touch    *meta.AccessTouch
	repo     string
	activity *audit.Activity
	// refuses is the refusedKey a refusal of the write marks, so that
	// what depends on the unit is refused too.
	refuses string
	// resv is what the plan reserved of the batch's pending bytes.
	resv reservation
	// blocked gives, when the unit is about to be written, the reason it
	// no longer can be: something it lists was refused by its own write
	// after this plan was made. "" lets the write go on.
	blocked func() string
}

// reservation is the net bytes a planned unit holds of its batch's
// pending counts (importer.pending, importer.pendingNS) from the plan
// until its write is tried: the store's usage does not show them yet.
type reservation struct {
	repo string
	// ns is the namespace's refusedKey(repo, namespace); "" for none.
	ns  string
	add int64
}

// release takes r out of the pending counts: its unit was written, and
// the store's usage shows its bytes, or was not, and they never come.
func (im *importer) release(r reservation) {
	if r.repo == "" {
		return
	}
	im.pending[r.repo] -= r.add
	if r.ns != "" {
		im.pendingNS[r.ns] -= r.add
		// Whatever the write did, the counter is read again by the next
		// unit that asks.
		delete(im.usedNS, r.ns)
	}
}

// maxBytes is the quota an import write to repo passes to its
// transaction (ADR 0044): the repository's quota.max_bytes, or none
// under IgnoreQuota.
func (im *importer) maxBytes(repo string) int64 {
	if im.opts.IgnoreQuota {
		return 0
	}
	return im.repos[repo].QuotaBytes()
}

// namespaceMaxBytes is the namespace limits an import write to repo
// passes to its transaction (ADR 0044, amendment): the repository's
// quota.namespaces, or none under IgnoreQuota.
func (im *importer) namespaceMaxBytes(repo string) map[string]int64 {
	if im.opts.IgnoreQuota {
		return nil
	}
	return im.repos[repo].NamespaceQuotas()
}

// wellFormed checks what a record claims about its content against the
// content and the layout of its repository, before anything of it is
// judged or written (ADR 0044): the quotas count the sizes a record
// declares and the namespace of the name it gives, and policy and access
// go by that name, so neither may differ from what the repository would
// store and serve.
//
//   - Every declared size of a hosted file or a manifest is the size of
//     the blob it names.
//   - A hosted version's files lie where the handler of the repository's
//     format keeps the files of that version of that package
//     (misplacedFile): the handler serves, and authorizes, a file as the
//     package its path spells.
//
// A generic file's name is its path (record.HostedFile.Validate), and
// OCI content is stored under the image name its record gives.
//
// repo is the record's repository when it is known; a nil repo checks the
// sizes only.
func (im *importer) wellFormed(ctx context.Context, rec record.Record, repo *config.Repository) error {
	size := func(what string, d blob.Digest, declared int64) error {
		got, err := im.blobSize(ctx, d)
		if err != nil {
			return err
		}
		if got != declared {
			return fmt.Errorf("%w: %s declares %d bytes, but blob %s has %d", ErrInvalid, what, declared, d, got)
		}
		return nil
	}
	switch r := rec.(type) {
	case *record.HostedVersion:
		for _, f := range r.Files {
			if repo != nil && misplacedFile(repo.Format, r.Name, r.Version, f.Path) {
				return fmt.Errorf("%w: %w", ErrInvalid, misplacedError(repo.Format, r, f.Path))
			}
			if err := size(fmt.Sprintf("file %q", f.Path), f.Digest, f.Size); err != nil {
				return err
			}
		}
	case *record.HostedFile:
		return size(fmt.Sprintf("file %q", r.Path), r.Digest, r.Size)
	case *record.OCIManifest:
		return size("the manifest", r.Digest, r.Size)
	}
	return nil
}

// misplacedError says that the file at path is not where a repository of
// format keeps the files of r.
func misplacedError(format string, r *record.HostedVersion, path string) error {
	return fmt.Errorf("file %q is not where a %s repository keeps the files of %s %s", path, format, r.Name, r.Version)
}

// placedFormats are the formats whose hosted versions misplacedFile
// checks: every format a hosted_version record may go into (needVersion).
var placedFormats = []string{config.FormatMaven, config.FormatNPM, config.FormatPyPI, config.FormatApt, config.FormatRPM, config.FormatHelm, config.FormatNuGet, config.FormatConda, config.FormatRubyGems, config.FormatTerraform, config.FormatComposer, config.FormatConan, config.FormatAPK, config.FormatHuggingFace, config.FormatGitLFS, config.FormatPub, config.FormatSwift, config.FormatAnsible, config.FormatCRAN, config.FormatHex}

// misplacedFile reports whether path is not where a hosted repository of
// format keeps a file of version of name. Every handler derives the
// package it serves, authorizes and judges a file as from the file's
// path, so a file stored under another package's path would be served as
// that package while the record's name is what the quotas count and the
// import's policy judges:
//
//   - Maven: "<group path>/<artifactId>/<version>/<file>", the file named
//     "<artifactId>-<version>..." (maven.HostedFilePath);
//   - npm: the tarball "<name>/-/<base>-<version>.tgz";
//   - PyPI: "<project>/<version as spelled>/<file>", a distribution file
//     of the project at that release (pypi.HostedFilePath);
//   - apt: "pool/<component>/<prefix>/<package>/<package>_<version>_<arch>.deb"
//     (apt.HostedFilePath);
//   - rpm: "Packages/<letter>/<name>-<version>-<release>.<arch>.rpm", or
//     an uploaded document at the path that is its name
//     (rpm.HostedFilePath);
//   - Helm: "charts/<chart>/<chart>-<version>.tgz", or its ".prov"
//     (helm.HostedFilePath);
//   - conda: "<subdir>/<name>-<version>-<build>.conda", or ".tar.bz2"
//     (conda.HostedFilePath);
//   - RubyGems: "gems/<name>-<version>.gem", the version with its
//     platform (rubygems.HostedFilePath);
//   - Terraform: a provider's zips or a module's archive below
//     v1/providers/ or v1/modules/ (terraform.HostedFilePath);
//   - Composer: "dists/<vendor>/<package>/<version>.zip"
//     (composer.HostedFilePath);
//   - Conan: "v2/conans/<name>/<version>/<user>/<channel>/revisions/<rrev>/...",
//     the files of the recipe and of its binaries (conan.HostedFilePath);
//   - apk: "<arch>/<name>-<version>.apk" (apk.HostedFilePath);
//   - NuGet: "v3/flatcontainer/<id>/<version>/<id>.<version>.nupkg", id and
//     version in the form they are compared in (nuget.HostedFilePath);
//   - Hugging Face: "<name>/resolve/<revision>/<file>"
//     (huggingface.HostedFilePath);
//   - Git LFS: "<project>/objects/<oid>", the version being the OID
//     (gitlfs.HostedFilePath);
//   - Ansible: "download/<namespace>-<name>-<version>.tar.gz"
//     (ansible.HostedFilePath);
//   - pub: "packages/<name>/versions/<version>.tar.gz" (pub.HostedFilePath);
//   - CRAN: "src/contrib/<name>_<version>.tar.gz", or a binary in the
//     directory its version names (cran.HostedFilePath);
//   - Hex: "tarballs/<name>-<version>.tar" (hex.HostedFilePath).
func misplacedFile(format, name, version, path string) bool {
	switch format {
	case config.FormatMaven:
		return !maven.HostedFilePath(name, version, path)
	case config.FormatNPM:
		return !npmVersionFile(name, version, path)
	case config.FormatPyPI:
		return !pypi.HostedFilePath(name, version, path)
	case config.FormatApt:
		return !apt.HostedFilePath(name, version, path)
	case config.FormatRPM:
		return !rpm.HostedFilePath(name, version, path)
	case config.FormatHelm:
		return !helm.HostedFilePath(name, version, path)
	case config.FormatConda:
		return !conda.HostedFilePath(name, version, path)
	case config.FormatRubyGems:
		return !rubygems.HostedFilePath(name, version, path)
	case config.FormatTerraform:
		return !terraform.HostedFilePath(name, version, path)
	case config.FormatComposer:
		return !composer.HostedFilePath(name, version, path)
	case config.FormatConan:
		return !conan.HostedFilePath(name, version, path)
	case config.FormatAPK:
		return !apk.HostedFilePath(name, version, path)
	case config.FormatNuGet:
		return !nuget.HostedFilePath(name, version, path)
	case config.FormatHuggingFace:
		return !huggingface.HostedFilePath(name, version, path)
	case config.FormatGitLFS:
		return !gitlfs.HostedFilePath(name, version, path)
	case config.FormatAnsible:
		return !ansible.HostedFilePath(name, version, path)
	case config.FormatCRAN:
		return !cran.HostedFilePath(name, version, path)
	case config.FormatHex:
		return !hex.HostedFilePath(name, version, path)
	case config.FormatPub:
		return !pub.HostedFilePath(name, version, path)
	case config.FormatSwift:
		return !swift.HostedFilePath(name, version, path)
	}
	return false
}

// npmVersionFile reports whether path is the tarball of version of the
// npm package name, "<name>/-/<base>-<version>.tgz", where name is "pkg"
// or "@scope/pkg" and base its package part.
func npmVersionFile(name, version, path string) bool {
	base := name
	if rest, ok := strings.CutPrefix(name, "@"); ok {
		scope, pkg, found := strings.Cut(rest, "/")
		if !found || scope == "" {
			return false
		}
		base = pkg
	}
	if base == "" || version == "" || strings.ContainsAny(base+version, "/\\") {
		return false
	}
	return path == name+"/-/"+base+"-"+version+".tgz"
}

// quotaRule names the setting behind a write's quota refusal:
// quota.namespaces when a namespace's limit refused it, quota.max_bytes
// otherwise.
func quotaRule(err error) string {
	var qe *meta.QuotaError
	if errors.As(err, &qe) && qe.Namespace != "" {
		return "quota.namespaces"
	}
	return "quota.max_bytes"
}

// actor is the actor of the runtime changes and tags import writes.
func (im *importer) actor() string {
	if im.batch {
		return im.opts.Actor
	}
	return "import:" + im.run.BundleID
}

// from names where the records come from in audit reasons: the bundle,
// or the actor of a page (ApplyPage).
func (im *importer) from() string {
	if im.batch {
		return im.opts.Actor
	}
	return "bundle " + im.run.BundleID
}

// fromAttr is from as an audit attribute.
func (im *importer) fromAttr() slog.Attr {
	if im.merge {
		return slog.String("migration", im.opts.Actor)
	}
	if im.batch {
		return slog.String("replication", im.opts.Actor)
	}
	return slog.String("bundle", im.run.BundleID)
}

// apply is section 4's step 3: every record, kind by kind, in batches.
func (im *importer) apply(ctx context.Context) error { return im.applyRecords(ctx, im.eachRecord) }

// applyRecords applies the records each yields, in kind order, kind by
// kind in batches, recording a bundle run's progress after each batch.
func (im *importer) applyRecords(ctx context.Context, each func(context.Context, func(int, int64, record.Record) error) error) error {
	var batch []record.Record
	// resumed marks the batch's records a previous run of the bundle
	// committed: planned again (they come back identical, and a refusal
	// is decided again for what depends on it), counted as resumed.
	var resumed []bool
	kind := -1
	var lastPos int64
	n := 0
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		n++
		if err := im.applyBatch(ctx, record.Kinds[kind].Name, n, batch, resumed); err != nil {
			return err
		}
		batch, resumed = batch[:0], resumed[:0]
		if im.batch {
			return nil
		}
		im.run.ProgressKind, im.run.ProgressRecords = record.Kinds[kind].Name, lastPos
		counts, err := json.Marshal(im.report.Counts)
		if err != nil {
			return err
		}
		im.run.Counts = counts
		if err := im.opts.Store.UpdateBundleImport(ctx, im.run); err != nil {
			return fmt.Errorf("bundle: recording progress: %w", err)
		}
		im.releasePins(ctx)
		if len(im.arrived) >= maxArrived {
			im.indexArrived(ctx)
		}
		return nil
	}
	// Late records name others of their kind that may sort after them:
	// a runtime group its member repositories, an OCI referrer its
	// subject manifest. They are applied after the kind's other records,
	// so the records they name are decided (written or refused) first.
	var late []lateRecord
	flushLate := func() error {
		late = orderLate(late)
		for len(late) > 0 {
			n := min(len(late), im.opts.BatchSize)
			for _, l := range late[:n] {
				batch, resumed = append(batch, l.rec), append(resumed, l.resumed)
			}
			late = late[n:]
			if err := flush(); err != nil {
				return err
			}
		}
		return nil
	}
	// The claims still deferred when the run ends, however it ends, are
	// refused and counted: the report never leaves them out.
	defer im.refuseBareClaims(context.WithoutCancel(ctx))
	err := each(ctx, func(k int, pos int64, rec record.Record) error {
		if k != kind {
			if err := flush(); err != nil {
				return err
			}
			if err := flushLate(); err != nil {
				return err
			}
			kind = k
		}
		lastPos = pos
		wasResumed := resumable(rec.Kind()) && (k < im.resumeKind || k == im.resumeKind && pos <= im.resumeRecords)
		if isLate(rec) {
			late = append(late, lateRecord{rec, wasResumed})
			return nil
		}
		batch = append(batch, rec)
		resumed = append(resumed, wasResumed)
		if len(batch) >= im.opts.BatchSize {
			return flush()
		}
		return nil
	})
	if err != nil {
		return err
	}
	if err := flush(); err != nil {
		return err
	}
	return flushLate()
}

// planClaim plans a hosted name claim. A claim only keeps clients from
// resolving the name elsewhere (ADR 0019, 0041), so a bundle's claim is
// written only for a name the target holds a version of, now or once the
// import writes one: a bare claim, or one whose every version the target
// refused, would let a bundle shadow a public name behind a group.
//
// An oci image name is claimed by the store with its first upload
// session, blob link or manifest, and keeps the claim when its content is
// deleted (ADR 0041, as amended), so its claim is legitimately bare at the
// source and is written as it is: a deleted internal image name stays
// internal on the target too. It gives a bundle nothing a blob link of
// the name, which imports without a manifest, does not. The same holds for
// a generic file's path, which has no version and is claimed with its first
// file (ADR 0066).
//
// The target's store also claims an image name by itself, with the first
// content written under it, for that content's writer and time. Where
// content reached the target before the source's claim record (a bundle
// or a feed page of a source that did not claim names yet), that claim
// is not the source's. Under ConflictReplace, which replication always
// applies with, the record's writer and time are written over it, as the
// bundle's row replaces the target's for every other kind; under the
// other modes the target's claim is kept as it was, and no conflict is
// reported, because the name is claimed either way.
func (im *importer) planClaim(ctx context.Context, r *record.HostedName) (plan, error) {
	c := r.Meta()
	if f := im.repos[c.Repo].Format; f == config.FormatOCI || f == config.FormatGeneric {
		write := func(ctx context.Context) (bool, error) { return im.opts.Store.ImportHostedClaim(ctx, c) }
		if im.opts.OnConflict == ConflictReplace {
			write = func(ctx context.Context) (bool, error) {
				created, replaced, err := im.opts.Store.ReplaceHostedClaim(ctx, c)
				return created || replaced, err
			}
		}
		return plan{out: outWrite, repo: c.Repo, activity: im.claimActivity(c), write: write}, nil
	}
	vs, err := im.opts.Store.ListHostedVersions(ctx, c.Repo, c.Name)
	if err != nil {
		return plan{}, err
	}
	if len(vs) == 0 {
		im.deferredClaims[refusedKey(c.Repo, c.Name)] = c
		return plan{out: outDeferred}, nil
	}
	return plan{out: outWrite, repo: c.Repo, activity: im.claimActivity(c),
		write: func(ctx context.Context) (bool, error) { return im.opts.Store.ImportHostedClaim(ctx, c) }}, nil
}

// claimActivity is the audit event of an imported name claim.
func (im *importer) claimActivity(c meta.HostedClaim) *audit.Activity {
	repo := im.repos[c.Repo]
	return &audit.Activity{Action: meta.ActionImport, Coordinates: coord.Coordinates{Ecosystem: repo.Format, Name: c.Name},
		Reason: fmt.Sprintf("imported the claim of %s in %s from %s", c.Name, c.Repo, im.from()),
		Attrs:  []slog.Attr{im.fromAttr(), slog.String("claim", c.ClaimedBy)}}
}

// putVersion writes pub, and first the bundle's deferred claim of its
// name, if any, so the claim keeps the source's time and actor. If the
// version is not written, a claim this call wrote is removed again and
// stays deferred: a claim exists only with a version of its name.
//
// A page's version is written with meta.HostedPublish.ExactFiles, and the
// files that removed are audited as the deletes they are.
func (im *importer) putVersion(ctx context.Context, pub meta.HostedPublish) error {
	k := refusedKey(pub.Repo, pub.Name)
	c, deferred := im.deferredClaims[k]
	wroteClaim := false
	if deferred {
		var err error
		if wroteClaim, err = im.opts.Store.ImportHostedClaim(ctx, c); err != nil {
			return fmt.Errorf("claim of %s: %w", c.Name, err)
		}
	}
	res, err := im.opts.Store.PutHosted(ctx, pub)
	if err != nil {
		if wroteClaim {
			if _, derr := im.opts.Store.DeleteHostedClaim(context.WithoutCancel(ctx), c.Repo, c.Name); derr != nil {
				err = errors.Join(err, fmt.Errorf("removing the claim of %s again: %w", c.Name, derr))
			}
		}
		return err
	}
	vc := coord.Coordinates{Ecosystem: im.repos[pub.Repo].Format, Name: pub.Name, Version: pub.Version.Version}
	for _, f := range res.Removed {
		im.audit(ctx, pub.Repo, audit.Activity{Action: meta.ActionHostedDelete, Coordinates: vc,
			Reason: fmt.Sprintf("deleted %s of %s as %s: the source no longer holds it", f.Path, vc, im.from()),
			Attrs:  []slog.Attr{im.fromAttr(), slog.String("path", f.Path), slog.String("digest", f.Digest.String()), slog.Int64("size", f.Size)}})
	}
	if !deferred {
		return nil
	}
	delete(im.deferredClaims, k)
	n := im.report.count(record.KindHostedName)
	if !wroteClaim {
		n.Identical++
		return nil
	}
	n.Written++
	im.audit(ctx, c.Repo, *im.claimActivity(c))
	return nil
}

// refuseBareClaims refuses the claims no version was written for.
func (im *importer) refuseBareClaims(ctx context.Context) {
	for _, k := range slices.Sorted(maps.Keys(im.deferredClaims)) {
		c := im.deferredClaims[k]
		im.report.count(record.KindHostedName).Refused++
		im.refuse(ctx, plan{kind: record.KindHostedName, key: []string{c.Repo, c.Name}, repo: c.Repo, activity: im.claimActivity(c),
			issue: Issue{Kind: record.KindHostedName, Key: []string{c.Repo, c.Name}, Repo: c.Repo, Stage: "dependency", Rule: "-",
				Reason: fmt.Sprintf("no version of %s is in %s or was imported, so its claim is not", c.Name, c.Repo)}})
	}
	clear(im.deferredClaims)
}

// lateRecord is a record isLate held back, with whether it was resumed.
type lateRecord struct {
	rec     record.Record
	resumed bool
}

// orderLate orders the late OCI referrers so that a referrer whose
// subject is itself a late referrer comes after it (a signature of an
// SBOM attached to an image); groups keep their order. A cycle, which
// content addressing rules out, keeps the remaining order.
func orderLate(late []lateRecord) []lateRecord {
	pending := map[string]bool{}
	key := func(m *record.OCIManifest) string { return refusedKey(m.Repo, m.Name, m.Digest.String()) }
	for _, l := range late {
		if m, ok := l.rec.(*record.OCIManifest); ok {
			pending[key(m)] = true
		}
	}
	out := make([]lateRecord, 0, len(late))
	rest := late
	for len(rest) > 0 {
		var next []lateRecord
		for _, l := range rest {
			m, ok := l.rec.(*record.OCIManifest)
			if ok && m.Subject != nil && pending[refusedKey(m.Repo, m.Name, m.Subject.String())] {
				next = append(next, l)
				continue
			}
			out = append(out, l)
		}
		if len(next) == len(rest) {
			return append(out, next...)
		}
		for _, l := range out[len(out)-(len(rest)-len(next)):] {
			if m, ok := l.rec.(*record.OCIManifest); ok {
				delete(pending, key(m))
			}
		}
		rest = next
	}
	return out
}

// isLate reports whether rec waits for the rest of its kind (apply).
func isLate(rec record.Record) bool {
	switch r := rec.(type) {
	case *record.RuntimeRepository:
		return len(meta.GroupMembers(r.Spec)) > 0
	case *record.OCIManifest:
		return r.Subject != nil
	}
	return false
}

// resumable reports whether records of kind that the previous run
// committed count as resumed. The runtime configuration kinds (groups
// wait for their members, out of position) and OSV snapshots (applied
// whole) are not.
func resumable(kind string) bool {
	switch kind {
	case record.KindRuntimeRule, record.KindRuntimeRepository, record.KindFederationRule, record.KindOSVFeed:
		return false
	}
	return true
}

// applyBatch applies one batch, retrying it once when a pin lapsed before
// its writes committed (ADR 0039 section 6).
func (im *importer) applyBatch(ctx context.Context, kind string, n int, recs []record.Record, resumed []bool) error {
	err := im.tryBatch(ctx, kind, n, recs, resumed)
	if errors.Is(err, meta.ErrBlobUnpinned) {
		im.opts.Logger.WarnContext(ctx, "bundle import: a pin lapsed before the batch committed; retrying it", "kind", kind, "batch", n, "err", err)
		err = im.tryBatch(ctx, kind, n, recs, resumed)
	}
	if err != nil && !errors.Is(err, ErrStopped) {
		return fmt.Errorf("bundle: %s batch %d: %w", kind, n, err)
	}
	return err
}

// tryBatch pins and copies the batch's blobs, plans every record, stops
// before writing anything under ConflictFail when one conflicts or is
// refused, marks the units it is about to write as imported and then
// writes the batch.
func (im *importer) tryBatch(ctx context.Context, kind string, n int, recs []record.Record, resumed []bool) (err error) {
	pins, err := im.ensureBlobs(ctx, recs)
	if err != nil {
		return err
	}
	im.pending, im.pendingNS, im.usedNS = map[string]int64{}, map[string]int64{}, map[string]int64{}
	plans := make([]plan, len(recs))
	for i, rec := range recs {
		if plans[i], err = im.planRecord(ctx, rec, pins); err != nil {
			return err
		}
	}
	if im.opts.OnConflict == ConflictFail {
		for _, p := range plans {
			if p.out == outConflict || p.out == outRefused {
				if p.out == outRefused {
					im.refuse(ctx, p)
				}
				return fmt.Errorf("%w: %s", ErrStopped, p.issue)
			}
		}
	}
	if im.opts.beforeWrite != nil {
		if err := im.opts.beforeWrite(kind, n); err != nil {
			return err
		}
	}
	// Every unit the batch is about to write is marked imported before
	// the first of them is written (ADR 0039, amendment of 2026-12-19): a
	// unit is written with its source's times, and a retention run that
	// met it between its write and a mark made afterwards would age it
	// from those and delete what had just arrived. A unit whose write is
	// then refused or fails keeps the mark, which only keeps: the target's
	// own copy, if it has one, is as young as the import for retention,
	// and a mark of nothing is swept with the other orphan access rows.
	var mark []meta.AccessTouch
	for _, p := range plans {
		if p.out == outWrite && p.touch != nil {
			mark = append(mark, *p.touch)
		}
	}
	if len(mark) > 0 {
		if err := im.opts.Store.MarkImported(ctx, mark, false); err != nil {
			return fmt.Errorf("access: %w", err)
		}
	}
	// Every unit written is marked again whatever ends the batch (a
	// stop, a store error, a cancelled context): a client's delete
	// between the first mark and the write takes the mark with it, and a
	// unit left unmarked would be found identical by the next run and
	// never marked, and so be retention-eligible at once. An identical
	// unit is marked only if it never was, which heals a target an
	// earlier run left unmarked.
	var touches, heal []meta.AccessTouch
	defer func() {
		mctx := context.WithoutCancel(ctx)
		var merr error
		if len(touches) > 0 {
			merr = im.opts.Store.MarkImported(mctx, touches, false)
		}
		if len(heal) > 0 {
			merr = errors.Join(merr, im.opts.Store.MarkImported(mctx, heal, true))
		}
		if merr != nil {
			err = errors.Join(err, fmt.Errorf("access: %w", merr))
		}
	}()
	// released is set once a unit the plan had admitted bytes for was
	// not written after all (its transaction refused it, a client wrote
	// its key first, what it lists was refused): its bytes left the
	// pending counts and never reached the store's usage, so what the
	// plans refused on their account, and what depends on that, is
	// planned again when the loop reaches it.
	released := false
	for i, p := range plans {
		if released && p.out == outRefused && (p.issue.Stage == "quota" || p.issue.Stage == "dependency") {
			if p, err = im.planAgain(ctx, recs[i], p, pins); err != nil {
				return err
			}
			if p.out == outWrite && p.touch != nil {
				if err := im.opts.Store.MarkImported(ctx, []meta.AccessTouch{*p.touch}, false); err != nil {
					return fmt.Errorf("access: %w", err)
				}
			}
		}
		c := im.report.count(p.kind)
		switch p.out {
		case outDeferred:
			continue
		case outIdentical:
			if p.touch != nil {
				heal = append(heal, *p.touch)
			}
			if resumed[i] {
				c.Resumed++
			} else {
				c.Identical++
			}
			continue
		case outConflict:
			c.Conflicts++
			im.report.Conflicts = append(im.report.Conflicts, p.issue)
			continue
		case outRefused:
			c.Refused++
			im.refuse(ctx, p)
			continue
		}
		if p.blocked != nil {
			if reason := p.blocked(); reason != "" {
				// What the unit lists was admitted when the batch was
				// planned and refused by its own write since (the
				// binding quota check): a dependency refusal, where the
				// store would answer ErrOCIRefUnknown.
				im.release(p.resv)
				released = released || p.resv.add > 0
				p.issue.Repo, p.issue.Stage, p.issue.Rule, p.issue.Reason = p.repo, "dependency", "-", reason
				if p.refuses != "" {
					im.refused[p.refuses] = true
				}
				c.Refused++
				im.refuse(ctx, p)
				continue
			}
		}
		wrote, err := p.write(ctx)
		// Written, its bytes are in the store's usage; refused or
		// failed, they never come. Either way they are pending no more.
		im.release(p.resv)
		released = released || err != nil && p.resv.add > 0
		switch {
		case errors.Is(err, meta.ErrConflict) && !errors.Is(err, meta.ErrBlobUnpinned):
			// A client wrote the key between the plan and the write.
			p.issue.Reason = "written in the target during the import: " + err.Error()
			if im.opts.OnConflict == ConflictFail {
				return fmt.Errorf("%w: %s", ErrStopped, p.issue)
			}
			c.Conflicts++
			im.report.Conflicts = append(im.report.Conflicts, p.issue)
			continue
		case errors.Is(err, meta.ErrQuotaExceeded):
			// The binding check (ADR 0044): the repository filled between
			// the early check and the write. Nothing was written.
			p.issue.Repo, p.issue.Stage, p.issue.Rule, p.issue.Reason = p.repo, "quota", quotaRule(err), err.Error()
			if p.refuses != "" {
				im.refused[p.refuses] = true
			}
			c.Refused++
			im.refuse(ctx, p)
			if im.opts.OnConflict == ConflictFail {
				return fmt.Errorf("%w: %s", ErrStopped, p.issue)
			}
			continue
		case im.batch && errors.Is(err, meta.ErrOCIRefUnknown):
			// A page's manifest lists content the target does not hold:
			// a child or link refused, or held back for retry (a blob
			// gone from the source), in this page or an earlier one. A
			// dependency refusal, retried with what it lists.
			p.issue.Repo, p.issue.Stage, p.issue.Rule = p.repo, "dependency", "-"
			p.issue.Reason = "lists content the target does not hold: " + err.Error()
			if p.refuses != "" {
				im.refused[p.refuses] = true
			}
			c.Refused++
			im.refuse(ctx, p)
			continue
		case errors.Is(err, meta.ErrNotFound) && (p.kind == record.KindOCITag || p.kind == record.KindHostedDistTag):
			// What the tag names is not in the target (refused, or
			// removed by a client meanwhile): a dependency refusal.
			p.issue.Repo, p.issue.Stage, p.issue.Rule = p.repo, "dependency", "-"
			p.issue.Reason = "names something the target does not hold: " + err.Error()
			c.Refused++
			im.refuse(ctx, p)
			if im.opts.OnConflict == ConflictFail {
				return fmt.Errorf("%w: %s", ErrStopped, p.issue)
			}
			continue
		case err != nil:
			return fmt.Errorf("%s %q: %w", p.kind, p.key, err)
		case !wrote:
			c.Identical++
			if p.touch != nil {
				heal = append(heal, *p.touch)
			}
			continue
		}
		c.Written++
		im.noteArrived(recs[i])
		if p.touch != nil {
			touches = append(touches, *p.touch)
		}
		if p.activity != nil {
			im.audit(ctx, p.repo, *p.activity)
		}
	}
	return nil
}

// planRecord plans rec and names the plan after it. A failure fails the
// batch.
func (im *importer) planRecord(ctx context.Context, rec record.Record, pins map[blob.Digest]blob.PinID) (plan, error) {
	im.resv = reservation{}
	p, err := im.plan(ctx, rec, pins)
	if err != nil {
		return plan{}, fmt.Errorf("%s %q: %w", rec.Kind(), rec.Key(), err)
	}
	p.kind, p.key = rec.Kind(), rec.Key()
	p.issue.Kind, p.issue.Key = p.kind, p.key
	p.resv, im.resv = im.resv, reservation{}
	return p, nil
}

// planAgain plans rec once more, in place of old, a refusal made when the
// batch was planned: bytes the batch had reserved were released since (a
// write its transaction refused), so a quota refusal may no longer hold,
// nor a refusal for depending on a unit that is planned again. The pending
// counts hold what the units after this one reserved and the store's
// usage what those before it wrote, so the answer is the one a batch
// planned without the refused write would have given.
func (im *importer) planAgain(ctx context.Context, rec record.Record, old plan, pins map[blob.Digest]blob.PinID) (plan, error) {
	if k := unitKey(rec); k != "" {
		delete(im.refused, k)
	}
	findings := len(im.report.DryRun)
	p, err := im.planRecord(ctx, rec, pins)
	if err != nil {
		return plan{}, err
	}
	if old.issue.Stage == "quota" {
		// The first plan passed the policy stages and reported their
		// dry-run findings already.
		im.report.DryRun = im.report.DryRun[:findings]
	}
	return p, nil
}

// unitKey is the refusedKey a refusal of rec is recorded under, "" for a
// record nothing depends on.
func unitKey(rec record.Record) string {
	switch r := rec.(type) {
	case *record.HostedVersion:
		return refusedKey(r.Repo, r.Name, r.Version)
	case *record.OCIBlobLink:
		return refusedKey(r.Repo, r.Name, r.Digest.String())
	case *record.OCIManifest:
		return refusedKey(r.Repo, r.Name, r.Digest.String())
	}
	return ""
}

// refuse records and audits a refused unit.
func (im *importer) refuse(ctx context.Context, p plan) {
	im.report.Refusals = append(im.report.Refusals, p.issue)
	if im.retried != nil && p.issue.Stage == "dependency" {
		// A retried record that still only follows from another's
		// refusal: audited when it was first refused (Page.Retried).
		if prev, ok := im.retried(p.issue.Kind, p.issue.Key); ok && prev == p.issue.RefusalReason() {
			return
		}
	}
	c := coord.Coordinates{Ecosystem: meta.AuditEcosystemBundle, Name: im.run.BundleID}
	if im.batch {
		c.Name = im.from()
	}
	if p.activity != nil {
		c = p.activity.Coordinates
	}
	im.audit(ctx, p.repo, audit.Activity{Action: meta.ActionImportRefuse, Coordinates: c, Reason: p.issue.String(),
		Attrs: []slog.Attr{im.fromAttr(), slog.String("stage", p.issue.Stage), slog.String("rule", p.issue.Rule)}})
}

// ensureBlobs pins every digest the batch references and copies from the
// bundle those the target does not hold (or must upload again: the pin's
// force flag), returning each digest's pin.
func (im *importer) ensureBlobs(ctx context.Context, recs []record.Record) (map[blob.Digest]blob.PinID, error) {
	if im.batch {
		return im.pagePins(recs)
	}
	pins := map[blob.Digest]blob.PinID{}
	for _, rec := range recs {
		for _, d := range rec.Digests() {
			if _, ok := pins[d]; ok {
				continue
			}
			pin, force, err := im.opts.Store.PinBlob(ctx, d, im.opts.PinTTL)
			if err != nil {
				return nil, fmt.Errorf("pin %s: %w", d, err)
			}
			pins[d] = pin
			if !force {
				ok, err := im.opts.Blobs.Exists(ctx, d)
				if err != nil {
					return nil, fmt.Errorf("blob %s: %w", d, err)
				}
				if ok {
					im.report.BlobsPresent++
					continue
				}
			}
			if im.expected[d] {
				return nil, fmt.Errorf("bundle: blob %s, which the incremental bundle expects the target to hold from an earlier bundle, is not in the target", d)
			}
			r, err := im.blobReader(d)
			if err != nil {
				return nil, err
			}
			if _, err := im.opts.Blobs.Put(ctx, r, d); err != nil {
				return nil, fmt.Errorf("blob %s: %w", d, err)
			}
			im.report.BlobsWritten++
		}
	}
	return pins, nil
}

// diff collects the names of differing fields.
type diff []string

func (d *diff) check(name string, same bool) {
	if !same {
		*d = append(*d, name)
	}
}

func (d diff) reason() string { return "differs from the target in " + strings.Join(d, ", ") }

// sameJSON reports whether a and b are the same JSON value (the stores
// may reorder an object's keys and drop white space).
func sameJSON(a, b []byte) bool {
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return bytes.Equal(a, b)
	}
	return reflect.DeepEqual(x, y)
}

// differs decides a record whose key the target holds with the fields d
// differing: identical when d is empty, a conflict unless replacing.
func (im *importer) differs(d diff) (out outcome, replace bool, issue Issue) {
	switch {
	case len(d) == 0:
		return outIdentical, false, Issue{}
	case im.opts.OnConflict == ConflictReplace:
		return outWrite, true, Issue{}
	}
	return outConflict, false, Issue{Reason: d.reason()}
}

// plan decides what to do with rec.
func (im *importer) plan(ctx context.Context, rec record.Record, pins map[blob.Digest]blob.PinID) (plan, error) {
	switch r := rec.(type) {
	case *record.RuntimeRule, *record.RuntimeRepository, *record.FederationRule:
		return im.planRuntime(ctx, rec)
	case *record.Attestation:
		return im.planAttestation(ctx, r, pins)
	case *record.SBOM:
		return im.planSBOM(ctx, r, pins)
	case *record.HostedName:
		return im.planClaim(ctx, r)
	case *record.HostedVersion:
		return im.planVersion(ctx, r, pins)
	case *record.HostedFile:
		return im.planGenericFile(ctx, r, pins)
	case *record.HostedDistTag:
		return im.planDistTag(ctx, r)
	case *record.OCIBlobLink:
		return im.planBlobLink(ctx, r, pins)
	case *record.OCIManifest:
		return im.planManifest(ctx, r, pins)
	case *record.OCITag:
		return im.planTag(ctx, r)
	case *record.Promotion:
		if im.batch {
			return im.planPagePromotion(ctx, r)
		}
		p := r.Meta()
		p.Origin = r.Origin
		return plan{out: outWrite, write: func(ctx context.Context) (bool, error) { return im.opts.Store.ImportPromotion(ctx, p) }}, nil
	case *record.Document:
		return im.planDocument(ctx, r, pins)
	case *record.Artifact:
		return im.planArtifact(ctx, r, pins)
	case *record.OSVFeed:
		return im.planOSV(ctx, r)
	}
	return plan{}, fmt.Errorf("no import for kind %s", rec.Kind())
}

// specRow are the fields every runtime record has.
type specRow struct {
	spec                 []byte
	createdBy, updatedBy string
	createdAt, updatedAt time.Time
}

func (a specRow) diff(b specRow) diff {
	var d diff
	d.check("spec", sameJSON(a.spec, b.spec))
	d.check("created_by", a.createdBy == b.createdBy)
	d.check("created_at", a.createdAt.Equal(b.createdAt))
	d.check("updated_by", a.updatedBy == b.updatedBy)
	d.check("updated_at", a.updatedAt.Equal(b.updatedAt))
	return d
}

// runtimeRepositoryDiff is how the target's runtime repository cur differs
// from the bundle's r: empty when the import does not write r. The
// preflight and the apply phase both decide by it.
func runtimeRepositoryDiff(cur meta.RuntimeRepository, r *record.RuntimeRepository) diff {
	d := specRow{cur.Spec, cur.CreatedBy, cur.UpdatedBy, cur.CreatedAt, cur.UpdatedAt}.
		diff(specRow{r.Spec, r.CreatedBy, r.UpdatedBy, r.CreatedAt, r.UpdatedAt})
	d.check("rule_refs", slices.Equal(cur.RuleRefs, r.RuleRefs) || len(cur.RuleRefs)+len(r.RuleRefs) == 0)
	return d
}

// checkWritten is the preflight's validation of a runtime repository
// (against the target's file and effective rules, a group against the
// repositories it may name; that its upstream credential variables are
// ones the target lists, and usable where the command runs), made again
// for a runtime repository the import is about to write. The preflight
// validates the bundle's repository only where it judged that the import
// would write it, and leaves the credential variables of one the target
// held identically unchecked. The import lock does not keep an admin from
// deleting or changing such a repository before the import reaches it,
// and the bundle's must not then be written as the preflight judged the
// target's: unvalidated, with unchecked credentials, or as a repository
// of another type or format than the one the bundle's content was checked
// against. The run fails; nothing of r is written.
func (im *importer) checkWritten(r *record.RuntimeRepository) error {
	if im.eff == nil {
		return nil
	}
	against := im.eff
	if spec, err := config.ParseRepositoryJSON(r.Spec); err == nil && spec.Type == config.TypeGroup && im.geff != nil {
		against = im.geff
	}
	merged, err := mergeRuntimeRepository(against, r.Name, r.Spec)
	if err == nil {
		err = im.checkCredentials(merged)
	}
	if judged, ok := im.repos[r.Name]; err == nil && ok && (judged.Type != merged.Type || judged.Format != merged.Format) {
		err = fmt.Errorf("the bundle's is a %s %s repository, and the import checked the bundle's content against the target's %s %s one",
			merged.Type, merged.Format, judged.Type, judged.Format)
	}
	if err != nil {
		return fmt.Errorf("bundle: runtime repository %q, which the target no longer holds as it did when the import checked it: %w", r.Name, err)
	}
	im.repos[r.Name] = merged
	return nil
}

// planRuntime plans a runtime rule, runtime repository or federation rule.
func (im *importer) planRuntime(ctx context.Context, rec record.Record) (plan, error) {
	w := meta.RuntimeImport{Actor: im.actor(), Time: im.opts.Now()}
	var bundle, target specRow
	var err error
	var repoDiff diff
	var write func(context.Context, meta.RuntimeImport) error
	switch r := rec.(type) {
	case *record.RuntimeRule:
		bundle = specRow{r.Spec, r.CreatedBy, r.UpdatedBy, r.CreatedAt, r.UpdatedAt}
		var cur meta.RuntimeRule
		if cur, err = im.opts.Store.GetRuntimeRule(ctx, r.Name); err == nil {
			target = specRow{cur.Spec, cur.CreatedBy, cur.UpdatedBy, cur.CreatedAt, cur.UpdatedAt}
		}
		write = func(ctx context.Context, w meta.RuntimeImport) error {
			_, err := im.opts.Store.ImportRuntimeRule(ctx, w)
			return err
		}
	case *record.RuntimeRepository:
		bundle = specRow{r.Spec, r.CreatedBy, r.UpdatedBy, r.CreatedAt, r.UpdatedAt}
		var cur meta.RuntimeRepository
		if cur, err = im.opts.Store.GetRuntimeRepository(ctx, r.Name); err == nil {
			repoDiff = runtimeRepositoryDiff(cur, r)
		}
		w.RuleRefs, w.MemberRefs = r.RuleRefs, im.memberRefs(r.Spec)
		write = func(ctx context.Context, w meta.RuntimeImport) error {
			_, err := im.opts.Store.ImportRuntimeRepository(ctx, w)
			return err
		}
	case *record.FederationRule:
		bundle = specRow{r.Spec, r.CreatedBy, r.UpdatedBy, r.CreatedAt, r.UpdatedAt}
		var cur meta.FederationRule
		if cur, err = im.opts.Store.GetFederationRule(ctx, r.Name); err == nil {
			target = specRow{cur.Spec, cur.CreatedBy, cur.UpdatedBy, cur.CreatedAt, cur.UpdatedAt}
		}
		write = func(ctx context.Context, w meta.RuntimeImport) error {
			_, err := im.opts.Store.ImportFederationRule(ctx, w)
			return err
		}
	}
	p := plan{out: outWrite}
	switch {
	case errors.Is(err, meta.ErrNotFound):
	case err != nil:
		return plan{}, err
	default:
		d := repoDiff
		if _, ok := rec.(*record.RuntimeRepository); !ok {
			d = target.diff(bundle)
		}
		p.out, w.Replace, p.issue = im.differs(d)
	}
	w.Name, w.Spec = rec.Key()[0], bundle.spec
	if r, ok := rec.(*record.RuntimeRepository); ok && p.out == outWrite {
		if err := im.checkWritten(r); err != nil {
			return plan{}, err
		}
	}
	w.CreatedBy, w.CreatedAt, w.UpdatedBy, w.UpdatedAt = bundle.createdBy, bundle.createdAt, bundle.updatedBy, bundle.updatedAt
	p.write = func(ctx context.Context) (bool, error) { return true, write(ctx, w) }
	// Configuration is audited row by row: it decides access.
	p.activity = &audit.Activity{Action: meta.ActionImport,
		Coordinates: coord.Coordinates{Ecosystem: meta.AuditEcosystemBundle, Name: rec.Kind() + "/" + w.Name},
		Reason:      fmt.Sprintf("imported %s %q from bundle %s", rec.Kind(), w.Name, im.run.BundleID),
		Attrs:       []slog.Attr{slog.String("bundle", im.run.BundleID), slog.Bool("replaced", w.Replace)}}
	return p, nil
}

func (im *importer) planAttestation(ctx context.Context, r *record.Attestation, pins map[blob.Digest]blob.PinID) (plan, error) {
	a := r.Meta()
	have, err := im.opts.Store.ListAttestations(ctx, a.Coordinates)
	if err != nil {
		return plan{}, err
	}
	for _, h := range have {
		if h.ArtifactDigest == a.ArtifactDigest && h.BundleDigest == a.BundleDigest {
			// Keyed by the bundle's digest: the same bytes; the
			// verification fields are the target's own.
			return plan{out: outIdentical}, nil
		}
	}
	a.Pin = pins[a.BundleDigest]
	// The source's verification is not the target's: the target verifies
	// the bytes against its own trusted root when a rule reads them.
	a.Verified, a.Result, a.TrustedRootID, a.VerifiedAt = false, json.RawMessage(`{}`), "", time.Time{}
	return plan{out: outWrite, write: func(ctx context.Context) (bool, error) {
		_, err := im.opts.Store.PutAttestation(ctx, a)
		return true, err
	}}, nil
}

func (im *importer) planSBOM(ctx context.Context, r *record.SBOM, pins map[blob.Digest]blob.PinID) (plan, error) {
	sb, comps := r.Meta()
	have, err := im.opts.Store.ListSBOMs(ctx, meta.SBOMFilter{Coordinates: sb.Coordinates, ArtifactDigest: sb.ArtifactDigest})
	if err != nil {
		return plan{}, err
	}
	for _, h := range have {
		if h.DocumentDigest == sb.DocumentDigest && (h.Trusted() || !sb.Trusted()) {
			return plan{out: outIdentical}, nil
		}
	}
	sb.Pin = pins[sb.DocumentDigest]
	return plan{out: outWrite, write: func(ctx context.Context) (bool, error) {
		_, created, err := im.opts.Store.PutSBOM(ctx, sb, comps)
		return created, err
	}}, nil
}

// fileDiff names the fields in which the target's file a differs from b.
func fileDiff(a, b meta.HostedFile) diff {
	var d diff
	d.check("name", a.Name == b.Name)
	d.check("version", a.Version == b.Version)
	d.check("digest", a.Digest == b.Digest)
	d.check("size", a.Size == b.Size)
	d.check("content_type", a.ContentType == b.ContentType)
	d.check("sha1", bytes.Equal(a.SHA1, b.SHA1))
	d.check("sha512", bytes.Equal(a.SHA512, b.SHA512))
	d.check("created_at", a.CreatedAt.Equal(b.CreatedAt))
	d.check("created_by", a.CreatedBy == b.CreatedBy)
	return d
}

// filesDiff compares files with the target's files at their paths;
// missing is set when one of them is not there, and held is the size of
// those that are (what a replacement frees). With keepNewer, the files
// are written with meta.HostedPublish.KeepNewerFileTimes, so a target
// file dated later than the bundle's is what such a write leaves and no
// difference: importing a bundle again stays a no-op.
func (im *importer) filesDiff(ctx context.Context, repo string, files []meta.HostedFile, keepNewer bool) (d diff, missing bool, held int64, err error) {
	for _, f := range files {
		cur, err := im.opts.Store.GetHostedFile(ctx, repo, f.Path)
		switch {
		case errors.Is(err, meta.ErrNotFound):
			missing = true
			continue
		case err != nil:
			return nil, false, 0, err
		}
		held += cur.Size
		if keepNewer && cur.CreatedAt.After(f.CreatedAt) {
			f.CreatedAt = cur.CreatedAt
		}
		for _, field := range fileDiff(cur, f) {
			d = append(d, "file "+f.Path+" "+field)
		}
	}
	return d, missing, held, nil
}

// unlistedFiles returns the target's files of version v stored at paths
// files does not hold.
func (im *importer) unlistedFiles(ctx context.Context, v meta.HostedVersion, files []meta.HostedFile) ([]meta.HostedFile, error) {
	listed := make(map[string]bool, len(files))
	for _, f := range files {
		listed[f.Path] = true
	}
	var out []meta.HostedFile
	for after := ""; ; {
		page, err := im.opts.Store.ListHostedFiles(ctx, meta.HostedFileFilter{Repo: v.Repo, Name: v.Name, Version: v.Version, After: after, Limit: meta.DefaultArtifactLimit})
		if err != nil {
			return nil, err
		}
		for _, f := range page {
			if !listed[f.Path] {
				out = append(out, f)
			}
		}
		if len(page) < meta.DefaultArtifactLimit {
			return out, nil
		}
		after = page[len(page)-1].Path
	}
}

// judge runs the target's promote and publish stages over infos (unless
// SkipPublishPolicy), and the quota over add bytes (unless IgnoreQuota):
// the limit of namespace ns (quota.namespaces; "" is no namespace), over
// the namespace's committed usage and what the batch has admitted to it,
// and then the repository's. Both are the early answer; the write's
// transaction binds.
// A refusal is returned as the plan's issue with ok false.
func (im *importer) judge(ctx context.Context, repo config.Repository, ns string, add int64, infos []policy.VersionInfo, publishOnly bool) (issue Issue, ok bool, err error) {
	issue.Repo = repo.Name
	if !im.opts.SkipPublishPolicy && len(infos) > 0 {
		eng, err := im.engine(repo)
		if err != nil {
			return issue, false, err
		}
		var findings []string
		var reason string
		if publishOnly {
			for _, info := range infos {
				res, err := eng.EvaluatePublish(ctx, info)
				if err != nil {
					return issue, false, err
				}
				if res.Refused() {
					issue.Stage, issue.Rule, issue.Reason = promote.StagePublish, res.Rule, res.Reason
					return issue, false, nil
				}
				findings, reason = append(findings, res.DryRunFindings...), res.Reason
			}
		} else {
			findings, reason, err = promote.Judge(ctx, repo, eng, infos)
			var re *promote.RefusedError
			switch {
			case errors.As(err, &re):
				issue.Stage, issue.Rule, issue.Reason = re.Stage, re.Rule, re.Reason
				return issue, false, nil
			case err != nil:
				return issue, false, err
			}
		}
		if len(findings) > 0 {
			im.report.DryRun = append(im.report.DryRun, Issue{Repo: repo.Name, Rule: strings.Join(findings, ","), Reason: reason})
		}
	}
	if !im.opts.IgnoreQuota {
		// The namespace first: a unit its namespace refuses reserves
		// nothing of the repository's quota, so it cannot crowd out the
		// units of other namespaces in its batch.
		nsKey := refusedKey(repo.Name, ns)
		// Every unit that grows its namespace is checked, as its write
		// is: one that follows a shrink of the same batch is held to
		// what the namespace holds after the shrink, which may still be
		// over a lowered limit.
		if limit := meta.NamespaceLimit(im.namespaceMaxBytes(repo.Name), ns); limit > 0 && add > 0 {
			used, err := im.namespaceBytes(ctx, repo.Name, ns)
			if err != nil {
				return Issue{}, false, fmt.Errorf("bundle: namespace quota of %s: %w", repo.Name, err)
			}
			if used += im.pendingNS[nsKey]; used+add > limit {
				qe := &meta.QuotaError{Repo: repo.Name, Namespace: ns, Used: used, Adding: add, Max: limit}
				issue.Stage, issue.Rule, issue.Reason = "quota", "quota.namespaces", qe.Error()
				return issue, false, nil
			}
		}
		err := im.opts.Quota.CheckImport(ctx, repo, im.pending[repo.Name], add)
		switch {
		case errors.Is(err, ErrOverQuota):
			issue.Stage, issue.Rule, issue.Reason = "quota", "quota.max_bytes", err.Error()
			return issue, false, nil
		case err != nil:
			return Issue{}, false, fmt.Errorf("bundle: quota of %s: %w", repo.Name, err)
		}
		im.pending[repo.Name] += add
		im.resv = reservation{repo: repo.Name, add: add}
		if ns != "" {
			im.pendingNS[nsKey] += add
			im.resv.ns = nsKey
		}
	}
	return issue, true, nil
}

// namespaceBytes is the committed usage of namespace ns of repo, as it
// was when the batch first asked for it: the one counter is read
// (meta.Usage.GetNamespaceUsage), once per batch and namespace rather
// than once per unit, and again after a write of the batch changed it
// (release).
func (im *importer) namespaceBytes(ctx context.Context, repo, ns string) (int64, error) {
	k := refusedKey(repo, ns)
	used, ok := im.usedNS[k]
	if !ok {
		u, err := im.opts.Store.GetNamespaceUsage(ctx, repo, ns)
		if err != nil {
			return 0, err
		}
		used = u.Bytes
		im.usedNS[k] = used
	}
	return used, nil
}

func (im *importer) planVersion(ctx context.Context, r *record.HostedVersion, pins map[blob.Digest]blob.PinID) (plan, error) {
	repo := im.repos[r.Repo]
	v, files := r.Meta()
	c := coord.Coordinates{Ecosystem: repo.Format, Name: v.Name, Version: v.Version}
	p := plan{out: outWrite, repo: repo.Name}
	cur, err := im.opts.Store.GetHostedVersion(ctx, v.Repo, v.Name, v.Version)
	exists := err == nil
	if err != nil && !errors.Is(err, meta.ErrNotFound) {
		return plan{}, err
	}
	if im.merge {
		// Only what the target does not hold byte for byte is planned.
		var issue Issue
		if files, issue, err = im.mergeFiles(ctx, repo, v, files); err != nil {
			return plan{}, err
		}
		if issue.Reason != "" {
			im.refused[refusedKey(repo.Name, v.Name, v.Version)] = true
			return plan{out: outConflict, repo: repo.Name, issue: issue}, nil
		}
		if exists && len(files) == 0 {
			return plan{out: outIdentical, touch: &meta.AccessTouch{Repo: v.Repo, Name: v.Name, Version: v.Version, At: im.opts.Now()}}, nil
		}
	}
	var d diff
	if exists && !im.merge {
		d.check("metadata", sameJSON(cur.Metadata, v.Metadata))
		d.check("deprecated", cur.Deprecated == v.Deprecated)
		d.check("created_at", cur.CreatedAt.Equal(v.CreatedAt))
		d.check("created_by", cur.CreatedBy == v.CreatedBy)
	}
	// A document's time dates the repository's signed repomd.xml: one
	// that replaces a newer document keeps the newer time, in the same
	// transaction, and importing the same bundle again stays a no-op
	// (filesDiff). The repository's revision marker moves forward with
	// the write either way (meta.Hosted.HostedRevision).
	keepNewer := config.IsRPMMetadataVersion(repo.Format, v.Name, v.Version)
	fd, missing, held, err := im.filesDiff(ctx, v.Repo, files, keepNewer)
	if err != nil {
		return plan{}, err
	}
	d = append(d, fd...)
	if exists && missing && !im.merge {
		d = append(d, "files")
	}
	// A page's record is the version as its source holds it now, every
	// file of it: a file the target holds beside them is one the source
	// deleted (retention trimming a SNAPSHOT build, a DELETE of one
	// file), and the write removes it (ADR 0045, amendment of
	// 2026-12-19). A bundle's target may hold files of its own, which an
	// import leaves.
	if exists && im.batch && !im.merge {
		extra, err := im.unlistedFiles(ctx, v, files)
		if err != nil {
			return plan{}, err
		}
		for _, f := range extra {
			d = append(d, "file "+f.Path+" not in the source")
			held += f.Size
		}
	}
	replace := false
	touch := &meta.AccessTouch{Repo: v.Repo, Name: v.Name, Version: v.Version, At: im.opts.Now()}
	switch {
	case exists && len(d) == 0 && !im.merge:
		return im.planProperties(repo, c, touch, cur.Properties, r.Properties), nil
	case len(d) > 0:
		var issue Issue
		if p.out, replace, issue = im.differs(d); p.out == outConflict {
			p.issue = issue
			p.issue.Repo = repo.Name
			// The target keeps its own version: what names it in the
			// bundle (dist-tags) meant the bundle's, so it is left out
			// as for a refused version.
			im.refused[refusedKey(repo.Name, v.Name, v.Version)] = true
			return p, nil
		}
	}
	if exists {
		v.Properties = keptProperties(d, cur.Properties, r.Properties)
	}
	var size int64
	for i := range files {
		files[i].Pin = pins[files[i].Digest]
		size += files[i].Size
	}
	infos, err := promote.VersionInfos(ctx, im.opts.Blobs, im.opts.Store, repo, v, files)
	if err != nil {
		return plan{}, err
	}
	act := &audit.Activity{Action: meta.ActionImport, Coordinates: c}
	p.activity = act
	if config.IsRPMMetadataVersion(repo.Format, v.Name, v.Version) && len(files) == 1 && files[0].Path == v.Name {
		// A hosted rpm repository's uploaded updateinfo or comps (ADR
		// 0050): not a package, so package policy does not judge it, as
		// on upload. The quota still counts it. Only the document's own
		// file earns this: a version of that name carrying anything else
		// (a package under Packages/, which the repository would index)
		// is judged like any version.
		infos = nil
		// What an upload is held to instead: its size and that it is
		// the XML its path names. The target's metadata builds read the
		// document whole, and sign and serve it.
		err := rpm.CheckStoredDocument(ctx, im.opts.Blobs, files[0])
		switch {
		case errors.Is(err, rpm.ErrDocument):
			im.refused[refusedKey(repo.Name, v.Name, v.Version)] = true
			return plan{out: outRefused, repo: repo.Name, activity: act,
				issue: Issue{Repo: repo.Name, Stage: StageFormat, Rule: RuleRPMDocument, Reason: err.Error()}}, nil
		case err != nil:
			return plan{}, err
		}
	}
	issue, ok, err := im.judge(ctx, repo, meta.HostedNamespace(v.Name), size-held, infos, false)
	if err != nil {
		return plan{}, err
	}
	if !ok {
		im.refused[refusedKey(repo.Name, v.Name, v.Version)] = true
		return plan{out: outRefused, issue: issue, repo: repo.Name, activity: act}, nil
	}
	pub := meta.HostedPublish{Repo: v.Repo, Name: v.Name,
		Version: &meta.HostedVersion{Version: v.Version, Metadata: v.Metadata, Deprecated: v.Deprecated, Properties: v.Properties},
		Files:   files, KeepFileTimes: true, KeepNewerFileTimes: keepNewer, Redeploy: replace, ExactFiles: im.batch && !im.merge, Forget: judgedCoordinates(infos),
		Claim: claimsNames(repo.Format),
		Actor: v.CreatedBy, Time: v.CreatedAt, MaxBytes: im.maxBytes(v.Repo), NamespaceMaxBytes: im.namespaceMaxBytes(v.Repo)}
	if im.merge && !replace {
		// The version is created, or its missing files are added to it.
		pub.AddToVersion = true
		if repo.Format == config.FormatPyPI {
			pub.SameFile = pypi.SameFile
		}
	}
	act.Reason = fmt.Sprintf("imported %s from %s", c, im.from())
	act.Attrs = im.unitAttrs(repo, replace)
	p.touch, p.refuses = touch, refusedKey(repo.Name, v.Name, v.Version)
	p.write = func(ctx context.Context) (bool, error) { return true, im.putVersion(ctx, pub) }
	return p, nil
}

// planProperties decides what the record of a unit the target holds as it
// is does to its custom properties (ADR 0098). want nil says nothing about
// them. Properties are no part of what is served or judged, so policy is not
// asked again, and a target that keeps its own still holds the source's
// version: what names it, a dist-tag, is imported.
func (im *importer) planProperties(repo config.Repository, c coord.Coordinates, touch *meta.AccessTouch, cur, want meta.Properties) plan {
	if want == nil || maps.Equal(cur, want) {
		return plan{out: outIdentical, touch: touch}
	}
	// Properties the target does not have contradict none of its own.
	if len(cur) > 0 {
		if out, _, issue := im.differs(diff{"properties"}); out == outConflict {
			issue.Repo = repo.Name
			return plan{out: out, repo: repo.Name, issue: issue}
		}
	}
	act := &audit.Activity{Action: meta.ActionImport, Coordinates: c,
		Reason: fmt.Sprintf("imported the properties of %s from %s", cmp.Or(c.Version, c.Name), im.from()), Attrs: []slog.Attr{im.fromAttr()}}
	return plan{out: outWrite, repo: repo.Name, touch: touch, activity: act, write: func(ctx context.Context) (bool, error) {
		_, err := im.opts.Store.ChangeHostedProperties(ctx, repo.Name, c.Name, c.Version, meta.PropertyChange{Set: want, Replace: true})
		return true, err
	}}
}

// keptProperties are the properties of a unit written over the target's:
// the record's, or when it says nothing the target's own, unless d names
// bytes that change.
func keptProperties(d diff, cur, want meta.Properties) meta.Properties {
	if want == nil && !slices.ContainsFunc(d, func(s string) bool { return strings.HasSuffix(s, " digest") }) {
		return cur
	}
	return want
}

// mergeFiles returns the files of version v that a merged page has to
// write: those the target does not hold, and under ConflictReplace those it
// holds with other bytes. A conflict is returned as the issue. A path the
// target holds for another version is one under either mode, since
// replacing it would take the file from that version.
func (im *importer) mergeFiles(ctx context.Context, repo config.Repository, v meta.HostedVersion, files []meta.HostedFile) (out []meta.HostedFile, issue Issue, err error) {
	var d diff
	for _, f := range files {
		cur, err := im.opts.Store.GetHostedFile(ctx, v.Repo, f.Path)
		switch {
		case errors.Is(err, meta.ErrNotFound):
			out = append(out, f)
		case err != nil:
			return nil, Issue{}, err
		case cur.Name != v.Name || cur.Version != v.Version:
			return nil, Issue{Repo: repo.Name, Reason: fmt.Sprintf("the target holds %s for %s %s", f.Path, cur.Name, cur.Version)}, nil
		case cur.Digest != f.Digest:
			d = append(d, "file "+f.Path+" digest")
			out = append(out, f)
		}
	}
	if len(d) > 0 && im.opts.OnConflict != ConflictReplace {
		return nil, Issue{Repo: repo.Name, Reason: d.reason()}, nil
	}
	if len(d) > 0 {
		// The version's row is replaced with its files, so that metadata
		// made from the bytes (an npm integrity) follows them.
		return files, Issue{}, nil
	}
	return out, Issue{}, nil
}

// judgedCoordinates is a version write's HostedPublish.Forget: the
// coordinates the version was judged by (a PyPI file's version is
// normalised from its path, PEP 440), as a promotion forgets them. The
// store forgets them when the write replaces the target's version, whose
// decisions were reached on the bytes it replaces, or creates it, when
// any decision left was reached on a copy the target deleted.
func judgedCoordinates(infos []policy.VersionInfo) []coord.Coordinates {
	var out []coord.Coordinates
	for _, i := range infos {
		if i.Coordinates.Version != "" && !slices.Contains(out, i.Coordinates) {
			out = append(out, i.Coordinates)
		}
	}
	return out
}

// unitAttrs are the audit attributes of a written unit: the bundle, and
// whether it replaced the target's own in a repository whose deployment
// does not allow that (an admin override).
func (im *importer) unitAttrs(repo config.Repository, replace bool) []slog.Attr {
	attrs := []slog.Attr{im.fromAttr(), slog.Bool("replaced", replace)}
	// A replica is read-only to clients and replaced by its source as a
	// matter of course: no override.
	if replace && !im.batch && repo.Hosted != nil && repo.Hosted.Deployment != config.DeployAllowRedeploy {
		attrs = append(attrs, slog.String("override", "replaced under hosted.deployment "+repo.Hosted.Deployment))
	}
	return attrs
}

func (im *importer) planGenericFile(ctx context.Context, r *record.HostedFile, pins map[blob.Digest]blob.PinID) (plan, error) {
	repo := im.repos[r.Repo]
	f := r.Meta()
	// A generic file's name is its path: usage and namespace quotas are
	// counted by the name and the file is served by the path, so a record
	// naming one namespace and stored under another would escape the
	// limit of the one it is served from (ADR 0044, amendment).
	if repo.Format == config.FormatGeneric && f.Name != f.Path {
		return plan{}, fmt.Errorf("%w: generic file %q of %s is named %q; a generic file's name is its path", ErrInvalid, f.Path, f.Repo, f.Name)
	}
	p := plan{out: outWrite, repo: repo.Name}
	d, missing, held, err := im.filesDiff(ctx, f.Repo, []meta.HostedFile{f}, false)
	if err != nil {
		return plan{}, err
	}
	if im.merge && !slices.Contains(d, "file "+f.Path+" digest") {
		d = nil
	}
	replace := false
	c := coord.Coordinates{Ecosystem: config.FormatGeneric, Name: f.Path}
	touch := &meta.AccessTouch{Repo: f.Repo, Name: f.Name, At: im.opts.Now()}
	switch {
	case !missing && len(d) == 0:
		if im.merge {
			return plan{out: outIdentical, touch: touch}, nil
		}
		cur, err := im.opts.Store.GetHostedFile(ctx, f.Repo, f.Path)
		if err != nil {
			return plan{}, err
		}
		return im.planProperties(repo, c, touch, cur.Properties, r.Properties), nil
	case len(d) > 0:
		var issue Issue
		if p.out, replace, issue = im.differs(d); p.out == outConflict {
			p.issue = issue
			p.issue.Repo = repo.Name
			return p, nil
		}
	}
	act := &audit.Activity{Action: meta.ActionImport, Coordinates: c}
	p.activity = act
	// Generic files have no version, so no rule judges them (ADR 0018);
	// the quota does.
	issue, ok, err := im.judge(ctx, repo, meta.HostedNamespace(f.Name), f.Size-held, nil, false)
	if err != nil {
		return plan{}, err
	}
	if !ok {
		return plan{out: outRefused, issue: issue, repo: repo.Name, activity: act}, nil
	}
	f.Pin = pins[f.Digest]
	pub := meta.HostedPublish{Repo: f.Repo, Name: f.Name, Files: []meta.HostedFile{f}, KeepFileTimes: true, Redeploy: replace, Claim: claimsNames(repo.Format),
		Actor: f.CreatedBy, Time: f.CreatedAt, MaxBytes: im.maxBytes(f.Repo), NamespaceMaxBytes: im.namespaceMaxBytes(f.Repo)}
	act.Reason = fmt.Sprintf("imported %s from %s", f.Path, im.from())
	act.Attrs = im.unitAttrs(repo, replace)
	p.touch = touch
	p.write = func(ctx context.Context) (bool, error) {
		_, err := im.opts.Store.PutHosted(ctx, pub)
		return true, err
	}
	return p, nil
}

func (im *importer) planDistTag(ctx context.Context, r *record.HostedDistTag) (plan, error) {
	t := r.Meta()
	act := &audit.Activity{Action: meta.ActionImport, Coordinates: coord.Coordinates{Ecosystem: config.FormatNPM, Name: t.Name, Version: t.Version},
		Reason: fmt.Sprintf("imported dist-tag %s of %s to %s from %s", t.Tag, t.Name, t.Version, im.from()),
		Attrs:  []slog.Attr{im.fromAttr(), slog.String("tag", t.Tag)}}
	if im.refused[refusedKey(t.Repo, t.Name, t.Version)] {
		return plan{out: outRefused, repo: t.Repo, activity: act, issue: Issue{Repo: t.Repo, Stage: "dependency", Rule: "-",
			Reason: fmt.Sprintf("names version %s, which the import refused or left as the target's", t.Version)}}, nil
	}
	tags, err := im.opts.Store.GetHostedDistTags(ctx, t.Repo, t.Name)
	if err != nil {
		return plan{}, err
	}
	p := plan{out: outWrite, repo: t.Repo, activity: act}
	if cur, ok := tags[t.Tag]; ok {
		var d diff
		d.check("version", cur == t.Version)
		if p.out, _, p.issue = im.differs(d); p.out != outWrite {
			p.issue.Repo = t.Repo
			return p, nil
		}
	}
	p.write = func(ctx context.Context) (bool, error) {
		return true, im.opts.Store.SetHostedDistTag(ctx, t.Repo, t.Name, t.Tag, t.Version)
	}
	return p, nil
}

func (im *importer) planBlobLink(ctx context.Context, r *record.OCIBlobLink, pins map[blob.Digest]blob.PinID) (plan, error) {
	l := r.Meta()
	_, err := im.opts.Store.GetOCIBlobLink(ctx, l.Repo, l.Name, l.Digest)
	switch {
	case err == nil:
		// A link's only fact is that the image may serve the blob.
		return plan{out: outIdentical}, nil
	case !errors.Is(err, meta.ErrNotFound):
		return plan{}, err
	}
	// The size of the blob, which the repository's usage counts (ADR
	// 0044).
	size, err := im.blobSize(ctx, l.Digest)
	if err != nil {
		return plan{}, err
	}
	l.Size, l.Pin, l.MaxBytes = size, pins[l.Digest], im.maxBytes(l.Repo)
	l.NamespaceMaxBytes = im.namespaceMaxBytes(l.Repo)
	key := refusedKey(l.Repo, l.Name, l.Digest.String())
	issue, ok, err := im.judge(ctx, im.repos[l.Repo], meta.OCINamespace(l.Name), size, nil, true)
	if err != nil {
		return plan{}, err
	}
	if !ok {
		im.refused[key] = true
		return plan{out: outRefused, issue: issue, repo: l.Repo, activity: &audit.Activity{Action: meta.ActionImport,
			Coordinates: coord.Coordinates{Ecosystem: config.FormatOCI, Name: l.Name, Version: l.Digest.String()}}}, nil
	}
	return plan{out: outWrite, repo: l.Repo, refuses: key, write: func(ctx context.Context) (bool, error) {
		return true, im.opts.Store.LinkOCIBlob(ctx, l)
	}}, nil
}

func (im *importer) planManifest(ctx context.Context, r *record.OCIManifest, pins map[blob.Digest]blob.PinID) (plan, error) {
	repo := im.repos[r.Repo]
	m, refs := r.Meta()
	c := coord.Coordinates{Ecosystem: config.FormatOCI, Name: m.Name, Version: m.Digest.String()}
	touch := &meta.AccessTouch{Repo: m.Repo, Name: m.Name, Version: m.Digest.String(), At: im.opts.Now()}
	_, err := im.opts.Store.GetOCIManifest(ctx, m.Repo, m.Name, m.Digest)
	switch {
	case err == nil:
		// Content-addressed: the same digest is the same manifest.
		return plan{out: outIdentical, touch: touch}, nil
	case !errors.Is(err, meta.ErrNotFound):
		return plan{}, err
	}
	act := &audit.Activity{Action: meta.ActionImport, Coordinates: c}
	key := refusedKey(m.Repo, m.Name, m.Digest.String())
	// blocked is asked now, and again when the manifest is about to be
	// written: a child of its own batch may be refused by its write.
	blocked := func() string {
		if !m.Subject.IsZero() && im.refused[refusedKey(m.Repo, m.Name, m.Subject.String())] {
			return fmt.Sprintf("refers to manifest %s, which the import refused", m.Subject)
		}
		for _, ref := range refs {
			if im.refused[refusedKey(m.Repo, m.Name, ref.Digest.String())] {
				what := "manifest"
				if ref.Kind != meta.OCIRefManifest {
					what = "blob"
				}
				return fmt.Sprintf("lists %s %s, which the import refused", what, ref.Digest)
			}
		}
		return ""
	}
	if reason := blocked(); reason != "" {
		im.refused[key] = true
		return plan{out: outRefused, repo: repo.Name, activity: act, issue: Issue{Repo: repo.Name, Stage: "dependency", Rule: "-", Reason: reason}}, nil
	}
	// As the OCI push path judges a manifest: the publish stage.
	issue, ok, err := im.judge(ctx, repo, meta.OCINamespace(m.Name), m.Size, []policy.VersionInfo{{Coordinates: c, ArtifactDigest: m.Digest.String(), Published: m.CreatedAt}}, true)
	if err != nil {
		return plan{}, err
	}
	if !ok {
		im.refused[key] = true
		return plan{out: outRefused, issue: issue, repo: repo.Name, activity: act}, nil
	}
	put := meta.OCIManifestPut{Manifest: m, Refs: refs, Actor: m.CreatedBy, Time: m.CreatedAt, Pin: pins[m.Digest],
		MaxBytes: im.maxBytes(m.Repo), NamespaceMaxBytes: im.namespaceMaxBytes(m.Repo)}
	return plan{out: outWrite, repo: repo.Name, refuses: key, blocked: blocked,
		touch: touch,
		write: func(ctx context.Context) (bool, error) {
			res, err := im.opts.Store.PutOCIManifest(ctx, put)
			return res.Created, err
		}}, nil
}

func (im *importer) planTag(ctx context.Context, r *record.OCITag) (plan, error) {
	t := r.Meta()
	repo := im.repos[t.Repo]
	if im.refused[refusedKey(t.Repo, t.Name, t.Digest.String())] {
		return plan{out: outRefused, repo: t.Repo, activity: &audit.Activity{Action: meta.ActionImport,
			Coordinates: coord.Coordinates{Ecosystem: config.FormatOCI, Name: t.Name, Version: t.Digest.String()}},
			issue: Issue{Repo: t.Repo, Stage: "dependency", Rule: "-",
				Reason: fmt.Sprintf("names manifest %s, which the import refused", t.Digest)}}, nil
	}
	p := plan{out: outWrite, repo: repo.Name}
	cur, err := im.opts.Store.GetOCITag(ctx, t.Repo, t.Name, t.Tag)
	replace := false
	switch {
	case err == nil:
		var d diff
		d.check("digest", cur == t.Digest)
		if p.out, replace, p.issue = im.differs(d); p.out != outWrite {
			p.issue.Repo = repo.Name
			return p, nil
		}
	case !errors.Is(err, meta.ErrNotFound):
		return plan{}, err
	}
	act := &audit.Activity{Action: meta.ActionImport, Coordinates: coord.Coordinates{Ecosystem: config.FormatOCI, Name: t.Name, Version: t.Digest.String()},
		Reason: fmt.Sprintf("imported tag %s:%s to %s from %s", t.Name, t.Tag, t.Digest, im.from()),
		Attrs:  append(im.unitAttrs(repo, replace), slog.String("tag", t.Tag))}
	if replace && repo.OCI != nil && meta.MatchOCITag(repo.OCI.ImmutableTags, t.Tag) {
		act.Attrs = append(act.Attrs, slog.String("override", "moved an immutable tag"))
	}
	p.activity = act
	p.write = func(ctx context.Context) (bool, error) {
		// The tag keeps its source's time (oci_tag v2), so retention plans
		// the same deletions on the target as on the source. A v1 line
		// carries none: that tag is pushed at the import, as a client's
		// push would be, so retention neither deletes it at once (min_age)
		// nor ranks a tag the import moved as the oldest (keep_last_tags).
		// A time ahead of this clock is taken as now.
		at := im.opts.Now()
		if !t.UpdatedAt.IsZero() && t.UpdatedAt.Before(at) {
			at = t.UpdatedAt
		}
		m, err := im.opts.Store.GetOCIManifest(ctx, t.Repo, t.Name, t.Digest)
		if err != nil {
			return false, err
		}
		_, err = im.opts.Store.PutOCIManifest(ctx, meta.OCIManifestPut{Manifest: m, Tag: t.Tag, MoveTag: replace,
			Actor: im.actor(), Time: at, MaxBytes: im.maxBytes(t.Repo), NamespaceMaxBytes: im.namespaceMaxBytes(t.Repo)})
		return true, err
	}
	return p, nil
}

func (im *importer) planDocument(ctx context.Context, r *record.Document, pins map[blob.Digest]blob.PinID) (plan, error) {
	doc := r.Meta()
	p := plan{out: outWrite}
	cur, err := im.opts.Store.GetDocument(ctx, doc.Repo, doc.Key)
	switch {
	case err == nil:
		var d diff
		d.check("etag", cur.ETag == doc.ETag)
		d.check("last_modified", cur.LastModified == doc.LastModified)
		d.check("content_type", cur.ContentType == doc.ContentType)
		d.check("fetched_at", cur.FetchedAt.Equal(doc.FetchedAt))
		d.check("not_found", cur.NotFound == doc.NotFound)
		d.check("digest", cur.Digest == doc.Digest)
		d.check("size", cur.Size == doc.Size)
		if p.out, _, p.issue = im.differs(d); p.out != outWrite {
			p.issue.Repo = doc.Repo
			return p, nil
		}
	case !errors.Is(err, meta.ErrNotFound):
		return plan{}, err
	}
	// fetched_at is kept: max_stale measures from it (ADR 0039 section 4).
	doc.Pin = pins[doc.Digest]
	p.write = func(ctx context.Context) (bool, error) { return true, im.opts.Store.PutDocument(ctx, doc) }
	return p, nil
}

func (im *importer) planArtifact(ctx context.Context, r *record.Artifact, pins map[blob.Digest]blob.PinID) (plan, error) {
	a := r.Meta()
	p := plan{out: outWrite, touch: &meta.AccessTouch{Repo: a.Repo, Name: a.Coordinates.Name, Version: a.Coordinates.Version, At: im.opts.Now()}}
	cur, err := im.opts.Store.GetArtifact(ctx, a.ArtifactKey)
	switch {
	case err == nil:
		var d diff
		d.check("digest", cur.Digest == a.Digest)
		d.check("size", cur.Size == a.Size)
		d.check("upstream_url", cur.UpstreamURL == a.UpstreamURL)
		d.check("created_at", cur.CreatedAt.Equal(a.CreatedAt))
		if p.out, _, p.issue = im.differs(d); p.out != outWrite {
			p.issue.Repo = a.Repo
			return p, nil
		}
	case !errors.Is(err, meta.ErrNotFound):
		return plan{}, err
	}
	a.Pin = pins[a.Digest]
	p.write = func(ctx context.Context) (bool, error) { return true, im.opts.Store.PutArtifact(ctx, a) }
	return p, nil
}

// osvBuffer collects one ecosystem's OSV parts until the last.
type osvBuffer struct {
	state   meta.FeedState
	records []meta.MaliciousRecord
}

// planOSV buffers an OSV part; the last part of an ecosystem replaces the
// target's snapshot when the bundle's last success is newer, whatever the
// conflict mode (ADR 0039 section 4). The earlier parts count as
// identical: the snapshot is one unit, counted on its last part.
func (im *importer) planOSV(ctx context.Context, r *record.OSVFeed) (plan, error) {
	st, recs := r.Meta()
	if r.Part == 1 {
		im.osv = osvBuffer{}
	}
	im.osv.state = st
	im.osv.records = append(im.osv.records, recs...)
	if r.Part < r.Parts {
		return plan{out: outIdentical}, nil
	}
	buf := im.osv
	im.osv = osvBuffer{}
	cur, err := im.opts.Store.GetFeedState(ctx, buf.state.Ecosystem)
	switch {
	case err == nil && !buf.state.LastSuccess.After(cur.LastSuccess):
		return plan{out: outIdentical}, nil
	case err != nil && !errors.Is(err, meta.ErrNotFound):
		return plan{}, err
	}
	return plan{out: outWrite, write: func(ctx context.Context) (bool, error) {
		return true, im.opts.Store.ReplaceMalicious(ctx, buf.state.Ecosystem, buf.records, buf.state)
	}}, nil
}

// PolicyEngines is the EngineFunc of a target: each repository's rules as
// its effective configuration names them, in its dry-run mode, with the
// target's decision store, the facts (attestations, SBOMs) rules read and
// the claims of the configuration file's hosted repositories for
// dependency-confusion rules. sboms, at most one, is what licence rules
// read of the stored SBOMs; without it a rule that names them
// (licence.sources) is an error. The waivers of the target, as they are when
// an engine is built, hold for an import as for a promotion (ADR 0101); no
// other approval does.
func PolicyEngines(store meta.Store, facts policy.Facts, sboms ...policy.SBOMLicences) EngineFunc {
	var sl policy.SBOMLicences
	if len(sboms) > 0 {
		sl = sboms[0]
	}
	return func(cfg *config.Config, repo config.Repository) (*policy.Engine, error) {
		waivers, err := targetWaivers(store, cfg)
		if err != nil {
			return nil, err
		}
		return policy.New(policy.Options{Repo: repo.Name, Rules: cfg.RulesFor(repo), DecisionCacheTTL: cfg.Policy.DecisionCacheTTL.Std(),
			Store: store, Facts: facts, SBOMs: sl, Claims: fileClaims{store: store, cfg: cfg}, Approvals: waivers, DryRun: cfg.DryRunFor(repo)})
	}
}

// waiverReadTimeout bounds targetWaivers.
const waiverReadTimeout = 10 * time.Second

// targetWaivers returns the waivers of cfg and those live in store.
func targetWaivers(store meta.PolicyApprovals, cfg *config.Config) (policy.StaticApprovals, error) {
	ctx, cancel := context.WithTimeout(context.Background(), waiverReadTimeout)
	defer cancel()
	stored, _, err := store.ListLivePolicyApprovals(ctx, time.Now())
	if err != nil {
		return nil, fmt.Errorf("bundle: waivers of the target: %w", err)
	}
	as := policy.ConfiguredApprovals(cfg.Policy.Approvals)
	for _, p := range stored {
		as = append(as, policy.StoredApproval(p))
	}
	return slices.DeleteFunc(policy.StaticApprovals(as), func(a policy.Approval) bool { return a.Advisory == "" }), nil
}

// fileClaims lists the claims of the configuration file's hosted
// repositories of an ecosystem (policy.ClaimSource).
type fileClaims struct {
	store meta.Store
	cfg   *config.Config
}

func (c fileClaims) HostedClaims(ctx context.Context, ecosystem string) ([]meta.HostedClaim, error) {
	var repos []string
	for _, r := range c.cfg.Repositories {
		if r.Type == config.TypeHosted && r.Ecosystem() == ecosystem {
			repos = append(repos, r.Name)
		}
	}
	if len(repos) == 0 {
		return nil, nil
	}
	slices.Sort(repos)
	return c.store.ListHostedClaimsIn(ctx, repos)
}

// ClaimGeneration implements policy.ClaimSource: import's engines live
// for one run and reload claims on the policy's own schedule.
func (fileClaims) ClaimGeneration() uint64 { return 0 }

// claimsNames reports whether a hosted repository of format claims the
// names published to it (meta.HostedClaim), as its handler's publishes
// do: needClaim's formats but oci, whose claims are written by their own
// path.
func claimsNames(format string) bool {
	return format != config.FormatOCI && slices.Contains(needClaim.formats, format)
}
