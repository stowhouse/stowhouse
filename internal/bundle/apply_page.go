package bundle

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/provenance"
)

// ErrPage wraps the refusal of a page that does not fit its repository:
// a record of another repository, of a kind the repository does not
// hold, or of a kind a page does not carry. Nothing of it was written.
var ErrPage = errors.New("bundle: the page does not fit its repository")

// Page is one page of a repository's change feed (ADR 0045 section 7)
// for ApplyPage.
type Page struct {
	// Repo is the target repository, a hosted repository of the
	// configuration file; every record that names a repository names it.
	Repo string
	// Lines are the page's lines in order: puts, attestations and SBOMs
	// among them, and deletes (*record.Deleted).
	Lines []record.Line
	// Pins hold every digest the puts reference, which the caller has
	// stored in the blob store (ADR 0038 rule P).
	Pins map[blob.Digest]blob.PinID
	// Actor is who the writes are attributed to.
	Actor string
	// SkipPublishPolicy turns the promote and publish stages off.
	SkipPublishPolicy bool
	// Retried reports, for a record the caller applies again because an
	// earlier page refused it, the reason it was last refused with
	// (Issue.RefusalReason). A record refused again as a dependency, for
	// the same reason, is reported but not audited again: nothing was
	// decided about it, and the refusal it follows from is audited (a
	// bare claim refused with its version, a dist-tag of a refused
	// version). A refusal by policy or quota is a decision made afresh
	// and is audited every time. Nil for a page applied for the first
	// time.
	Retried func(kind string, key []string) (reason string, ok bool)
	// Merge says the page is not the whole truth about its repository,
	// which clients of the target may publish to as well (a migration,
	// ADR 0074): files the target holds beside the page's stay; content
	// is the same when its bytes are, whatever its times and metadata say;
	// a file of a version the target holds already is added to it; and
	// what differs is decided by OnConflict. A page of deletes is refused.
	Merge bool
	// OnConflict, with Merge, is ConflictSkip (also when empty) or
	// ConflictReplace. Without Merge a page always replaces.
	OnConflict OnConflict
	// IgnoreQuota, with Merge, writes past the target's quotas, as an
	// import's does.
	IgnoreQuota bool
}

// PageOptions are the target's stores, configuration and judges for
// ApplyPage.
type PageOptions struct {
	Store  meta.Store
	Blobs  blob.Store
	Config *config.Config
	// Engines builds the policy engines that judge hosted and OCI units;
	// it is required unless a page skips publish policy.
	Engines EngineFunc
	// Quota is the early quota check; nil is UsageQuota over Store.
	Quota QuotaChecker
	// Audit records what a page wrote, deleted and refused; nil records
	// nothing.
	Audit  *audit.Recorder
	Logger *slog.Logger
	Now    func() time.Time
}

// PageReport is what ApplyPage did.
type PageReport struct {
	// Counts are the puts by kind, as an import counts them.
	Counts map[string]*KindCounts
	// Deleted are the deletes that removed something; the others named a
	// key the target does not hold.
	Deleted int
	// Refusals are the puts not written: refused by the target's policy
	// or quota, or depending on one that was. A page is applied with
	// ConflictReplace, so a conflict is a key a client wrote during the
	// page, and is among them too.
	Refusals []Issue
	// Conflicts are, for a Merge page, the puts the target holds with
	// other content and kept; they are not among Refusals then.
	Conflicts []Issue
	// Kept are the deletes the target could not apply because something
	// of its own still refers to the key (a name claim with versions, a
	// manifest an index lists).
	Kept []Issue
}

// ApplyPage applies one page of replicated records to the target with
// import's apply path (ADR 0039 sections 4 to 6) under ConflictReplace:
// the same plans, invariant checks, GC guard, policy and quota judgement,
// claims, retention marks and audit. It records no bundle_imports run and
// takes no lock: the caller holds the repository's replication lock.
//
// The page's deletes are applied first, in order (dependants first, as
// the feed sends them), each through the store's delete method of its
// kind, a no-op when the target does not hold the key. Its puts follow
// in kind order, as a bundle's are, so a fact is written before the
// version it is judged with and a version before its dist-tags.
func ApplyPage(ctx context.Context, o PageOptions, p Page) (*PageReport, error) {
	if o.Store == nil || o.Blobs == nil || o.Config == nil {
		return nil, errors.New("bundle: applying a page needs a metadata store, a blob store and the target's configuration")
	}
	if o.Engines == nil && !p.SkipPublishPolicy {
		return nil, errors.New("bundle: applying a page needs policy engines unless publish policy is skipped")
	}
	if p.Actor == "" {
		return nil, errors.New("bundle: applying a page needs an actor")
	}
	mode := ConflictReplace
	switch {
	case p.Merge && (p.OnConflict == "" || p.OnConflict == ConflictSkip):
		mode = ConflictSkip
	case p.Merge && p.OnConflict != ConflictReplace:
		return nil, fmt.Errorf("bundle: a merged page cannot be applied with conflict mode %q", p.OnConflict)
	case !p.Merge && (p.OnConflict != "" || p.IgnoreQuota):
		return nil, errors.New("bundle: only a merged page chooses its conflict mode or ignores the quota")
	}
	if o.Quota == nil {
		o.Quota = UsageQuota{Usage: o.Store}
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	im := &importer{opts: ImportOptions{Store: o.Store, Blobs: o.Blobs, Config: o.Config, OnConflict: mode, IgnoreQuota: p.IgnoreQuota,
		SkipPublishPolicy: p.SkipPublishPolicy, Engines: o.Engines, Quota: o.Quota, Audit: o.Audit, Actor: p.Actor,
		BatchSize: DefaultBatchSize, Logger: o.Logger, Now: o.Now},
		report:  &ImportReport{Counts: map[string]*KindCounts{}},
		refused: map[string]bool{}, engines: map[string]*policy.Engine{}, deferredClaims: map[string]meta.HostedClaim{},
		resumeKind: -1, batch: true, merge: p.Merge, pins: p.Pins, pageRepo: p.Repo, retried: p.Retried}
	defer im.closeEngines()
	if err := im.resolveConfig(ctx); err != nil {
		return nil, fmt.Errorf("bundle: the target's configuration: %w", err)
	}
	var deletes []*record.Deleted
	var puts []record.Record
	for _, l := range p.Lines {
		if err := im.fits(p.Repo, l.Rec); err != nil {
			return nil, fmt.Errorf("%w: %s %q: %w", ErrPage, l.Kind, l.Rec.Key(), err)
		}
		if _, ok := l.Rec.(*record.Deleted); !ok {
			if repo, ok := im.repos[p.Repo]; ok {
				if err := im.wellFormed(ctx, l.Rec, &repo); err != nil {
					return nil, fmt.Errorf("%w: %s %q: %w", ErrPage, l.Kind, l.Rec.Key(), err)
				}
			}
		}
		if d, ok := l.Rec.(*record.Deleted); ok {
			if p.Merge {
				return nil, fmt.Errorf("%w: %s %q: a merged page deletes nothing", ErrPage, d.Kind(), d.Key())
			}
			deletes = append(deletes, d)
			continue
		}
		puts = append(puts, l.Rec)
	}
	rep := &PageReport{}
	// Whatever ends the page, what it wrote is there.
	defer im.indexArrived(ctx)
	for _, d := range deletes {
		deleted, kept, err := im.applyDelete(ctx, d)
		switch {
		case err != nil:
			return rep, fmt.Errorf("bundle: deleting %s %q: %w", d.Kind(), d.Key(), err)
		case kept != nil:
			rep.Kept = append(rep.Kept, *kept)
		case deleted:
			rep.Deleted++
		}
	}
	// Kind order, keeping the page's order within a kind: dependencies
	// sort before what depends on them (record.Kinds), and a child
	// manifest before the index that lists it.
	kindIdx := func(r record.Record) int {
		_, i, _ := record.LookupKind(r.Kind())
		return i
	}
	slices.SortStableFunc(puts, func(a, b record.Record) int { return cmp.Compare(kindIdx(a), kindIdx(b)) })
	apply := func(recs []record.Record) error {
		return im.applyRecords(ctx, func(_ context.Context, fn func(int, int64, record.Record) error) error {
			for i, r := range recs {
				if err := fn(kindIdx(r), int64(i+1), r); err != nil {
					return err
				}
			}
			return nil
		})
	}
	// SBOMs are held until their unit is written: they are keyed by
	// coordinates across repositories and read unverified by SBOM rules,
	// so an SBOM of a version the target refused would describe that
	// version for every repository holding the same coordinates. As on a
	// client's upload, an SBOM follows its version. Attestations go first:
	// rules judging the version read them, and every read verifies them
	// against the target's own trusted root.
	sboms := slices.DeleteFunc(slices.Clone(puts), func(r record.Record) bool { return r.Kind() != record.KindSBOM })
	puts = slices.DeleteFunc(puts, func(r record.Record) bool { return r.Kind() == record.KindSBOM })
	err := apply(puts)
	if err == nil && len(sboms) > 0 {
		var held []record.Record
		if held, err = im.heldSBOMs(ctx, p.Repo, sboms); err == nil {
			err = apply(held)
		}
	}
	rep.Counts = im.report.Counts
	if p.Merge {
		rep.Refusals, rep.Conflicts = im.report.Refusals, im.report.Conflicts
		return rep, err
	}
	rep.Refusals = append(slices.Clone(im.report.Refusals), im.report.Conflicts...)
	return rep, err
}

// heldSBOMs returns the SBOMs whose unit (a version of repo in its
// ecosystem, by release key, or a manifest of an OCI repo) the target
// holds and the page did not refuse; each other one is refused as a
// dependency, so the puller retries it with its unit.
func (im *importer) heldSBOMs(ctx context.Context, repo string, sboms []record.Record) ([]record.Record, error) {
	r := im.repos[repo]
	var out []record.Record
	for _, rec := range sboms {
		s := rec.(*record.SBOM)
		c := coord.Coordinates{Ecosystem: s.Ecosystem, Name: s.Name, Version: s.Version}
		var err error
		held := false
		switch {
		case r.Format == config.FormatOCI && s.Ecosystem == config.FormatOCI:
			d, perr := blob.ParseDigest(s.Version)
			if perr != nil || im.refused[refusedKey(repo, s.Name, s.Version)] {
				break
			}
			_, err = im.opts.Store.GetOCIManifest(ctx, repo, s.Name, d)
			held = err == nil
		case r.Format != config.FormatOCI && s.Ecosystem == r.Ecosystem():
			rc := provenance.ReleaseCoordinates(c)
			if im.refused[refusedKey(repo, rc.Name, rc.Version)] {
				break
			}
			_, err = im.opts.Store.GetHostedVersion(ctx, repo, rc.Name, rc.Version)
			held = err == nil
		}
		switch {
		case err != nil && !errors.Is(err, meta.ErrNotFound):
			return nil, err
		case held:
			out = append(out, rec)
			continue
		}
		im.report.count(record.KindSBOM).Refused++
		issue := Issue{Kind: record.KindSBOM, Key: rec.Key(), Repo: repo, Stage: "dependency", Rule: "-",
			Reason: fmt.Sprintf("describes %s, which the target refused or does not hold", c)}
		im.refuse(ctx, plan{kind: record.KindSBOM, key: rec.Key(), repo: repo, issue: issue,
			activity: &audit.Activity{Action: meta.ActionImport, Coordinates: c}})
	}
	return out, nil
}

// planPagePromotion plans a promotions log row of a page: it follows its
// unit, as an SBOM does. The row is written once the page's repository
// holds the hosted version it names, or a manifest it lists, and the
// page did not refuse that unit; otherwise it is refused as a
// dependency, so the puller retries it with its unit and the log never
// names a promotion of something the target's policy keeps out.
func (im *importer) planPagePromotion(ctx context.Context, r *record.Promotion) (plan, error) {
	p := r.Meta()
	p.Origin = r.Origin
	repo := im.repos[im.pageRepo]
	held := false
	var err error
	if repo.Format == config.FormatOCI {
		for _, ds := range meta.PromotedManifests(p) {
			d, perr := blob.ParseDigest(ds)
			if perr != nil || im.refused[refusedKey(repo.Name, r.Name, ds)] {
				continue
			}
			if _, err = im.opts.Store.GetOCIManifest(ctx, repo.Name, r.Name, d); err == nil {
				held = true
				break
			}
			if !errors.Is(err, meta.ErrNotFound) {
				return plan{}, err
			}
		}
	} else if !im.refused[refusedKey(repo.Name, r.Name, r.Version)] {
		_, err = im.opts.Store.GetHostedVersion(ctx, repo.Name, r.Name, r.Version)
		if err != nil && !errors.Is(err, meta.ErrNotFound) {
			return plan{}, err
		}
		held = err == nil
	}
	if !held {
		return plan{out: outRefused, repo: repo.Name,
			activity: &audit.Activity{Action: meta.ActionImport, Coordinates: coord.Coordinates{Ecosystem: repo.Ecosystem(), Name: r.Name, Version: r.Version}},
			issue: Issue{Repo: repo.Name, Stage: "dependency", Rule: "-",
				Reason: fmt.Sprintf("logs a promotion of %s %s, which the target refused or does not hold", r.Name, r.Version)}}, nil
	}
	return plan{out: outWrite, write: func(ctx context.Context) (bool, error) { return im.opts.Store.ImportPromotion(ctx, p) }}, nil
}

// fits checks that rec may be applied to the hosted repository repo: it
// names repo, and repo has the type and format its kind needs. Facts name
// no repository.
func (im *importer) fits(repo string, rec record.Record) error {
	r, ok := im.repos[repo]
	if !ok {
		return fmt.Errorf("the target has no repository %q", repo)
	}
	if d, ok := rec.(*record.Deleted); ok {
		n, ok := deleteNeed[d.Kind()]
		switch {
		case !ok:
			return fmt.Errorf("a page does not delete %s records", d.Kind())
		case d.Fields[0] != repo:
			return fmt.Errorf("names repository %q, not %q", d.Fields[0], repo)
		}
		return n.check(d.Kind(), r)
	}
	switch p := rec.(type) {
	case *record.Attestation, *record.SBOM:
		return nil
	case *record.Promotion:
		// A log row of the repository: from it or to it.
		if p.From != repo && p.To != repo {
			return fmt.Errorf("is a promotion from %q to %q, neither of them %q", p.From, p.To, repo)
		}
		return nil
	case *record.Document, *record.Artifact:
		return fmt.Errorf("a page does not carry %s records", rec.Kind())
	}
	name, n, ok := recordNeed(rec)
	switch {
	case !ok:
		return fmt.Errorf("a page does not carry %s records", rec.Kind())
	case name != repo:
		return fmt.Errorf("names repository %q, not %q", name, repo)
	}
	return n.check(rec.Kind(), r)
}

// deleteNeed is what a delete record of each kind asks of its repository.
var deleteNeed = map[string]need{
	record.KindHostedName:    needClaim,
	record.KindHostedVersion: needVersion,
	record.KindHostedFile:    needGeneric,
	record.KindHostedDistTag: needDistTag,
	record.KindOCIBlobLink:   needOCI,
	record.KindOCIManifest:   needOCI,
	record.KindOCITag:        needOCI,
}

// applyDelete removes d's key through the store's delete method of its
// kind, as the source's client and admin paths do: a hosted version with
// its files and dist-tags, a manifest with its tags. deleted is false
// when the target does not hold the key. kept is set, and nothing
// removed, when the target still refers to the key: a claim whose name
// has versions, a manifest an index lists, a blob link a manifest
// references. The source removes those only after what refers to them,
// so this is a target that holds content the source no longer does.
func (im *importer) applyDelete(ctx context.Context, d *record.Deleted) (deleted bool, kept *Issue, err error) {
	k := d.Fields
	repo := im.repos[k[0]]
	c := coord.Coordinates{Ecosystem: repo.Ecosystem(), Name: k[1]}
	var files []meta.HostedFile
	switch d.Kind() {
	case record.KindHostedVersion:
		c.Version = k[2]
		files, err = im.opts.Store.DeleteHostedVersion(ctx, k[0], k[1], k[2])
	case record.KindHostedFile:
		var f meta.HostedFile
		if f, err = im.opts.Store.DeleteHostedFile(ctx, k[0], k[1]); err == nil {
			c.Name, c.Version, files = f.Name, f.Version, []meta.HostedFile{f}
		}
	case record.KindHostedDistTag:
		err = im.opts.Store.DeleteHostedDistTag(ctx, k[0], k[1], k[2])
	case record.KindHostedName:
		_, err = im.opts.Store.DeleteHostedClaim(ctx, k[0], k[1])
	case record.KindOCITag:
		_, err = im.opts.Store.DeleteOCITag(ctx, k[0], k[1], k[2])
	case record.KindOCIManifest:
		dg, _ := blob.ParseDigest(k[2]) // Validated by the decoder.
		c.Version = k[2]
		_, err = im.opts.Store.DeleteOCIManifest(ctx, meta.OCIManifestDelete{Repo: k[0], Name: k[1], Digest: dg})
	case record.KindOCIBlobLink:
		dg, _ := blob.ParseDigest(k[2])
		c.Version = k[2]
		err = im.opts.Store.DeleteOCIBlobLink(ctx, k[0], k[1], dg)
	}
	var referenced *meta.OCIReferencedError
	switch {
	case errors.Is(err, meta.ErrNotFound):
		return false, nil, nil
	case errors.Is(err, meta.ErrClaimInUse) || errors.As(err, &referenced):
		issue := Issue{Kind: d.Kind(), Key: d.Key(), Repo: k[0], Reason: "kept: " + err.Error()}
		im.opts.Logger.WarnContext(ctx, "replication: a deleted key is kept on the target", "kind", d.Kind(), "key", d.Key(), "err", err)
		return false, &issue, nil
	case err != nil:
		return false, nil, err
	}
	if len(files) > 0 || d.Kind() == record.KindHostedVersion || d.Kind() == record.KindHostedDistTag {
		// At once: the backfill does not find an entry that has nothing left.
		if perr := meta.PruneSearchEntry(ctx, im.opts.Store, im.opts.Store, k[0], c.Name); perr != nil {
			im.opts.Logger.ErrorContext(ctx, "replication: search index", "repo", k[0], "name", c.Name, "err", perr)
		}
		im.noteArrivedName(k[0], c.Name)
	}
	what := d.Kind() + " " + c.String()
	if d.Kind() == record.KindHostedDistTag || d.Kind() == record.KindOCITag {
		what = d.Kind() + " " + k[2] + " of " + k[1]
	}
	im.audit(ctx, k[0], audit.Activity{Action: meta.ActionHostedDelete, Coordinates: c,
		Reason: fmt.Sprintf("deleted %s as %s", what, im.from()), Attrs: []slog.Attr{im.fromAttr(), slog.Int("files", len(files))}})
	return true, nil, nil
}

// pagePins returns the caller's pins of every digest recs reference; a
// digest without one fails the batch, as an unpinned write would.
func (im *importer) pagePins(recs []record.Record) (map[blob.Digest]blob.PinID, error) {
	for _, rec := range recs {
		for _, d := range rec.Digests() {
			if _, ok := im.pins[d]; !ok {
				return nil, fmt.Errorf("%w: the page holds no pin of blob %s", meta.ErrBlobUnpinned, d)
			}
		}
	}
	return im.pins, nil
}

// blobSize is the size of blob d: as the bundle streams it, or as the
// blob store holds it for a page (whose caller stored it).
func (im *importer) blobSize(ctx context.Context, d blob.Digest) (int64, error) {
	if im.batch || im.expected[d] {
		info, err := im.opts.Blobs.Stat(ctx, d)
		if err != nil {
			return 0, fmt.Errorf("bundle: blob %s: %w", d, err)
		}
		return info.Size, nil
	}
	_, size, ok, err := im.idx.lookup(d)
	switch {
	case err != nil:
		return 0, err
	case !ok:
		return 0, fmt.Errorf("bundle: blob %s is not in the bundle's index", d)
	}
	return size, nil
}
