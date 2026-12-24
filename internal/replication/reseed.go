package replication

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// reseedDeleteBatch is how many deletes of what the source no longer
// holds one Applier call takes.
const reseedDeleteBatch = 1000

// errStop ends an inventory early.
var errStop = errors.New("stop")

// ReseedOptions configures Puller.Reseed.
type ReseedOptions struct {
	// Apply makes the re-seed write: without it the source's feed is
	// read, nothing is fetched, written or deleted, no state is stored,
	// and the report lists what a run with Apply would delete.
	Apply bool
	// LockWait is how long to keep asking for the repository's
	// replication lock, which a running puller holds for a round at a
	// time; zero asks once.
	LockWait time.Duration
}

// Key names a record of the target repository.
type Key struct {
	Kind string
	Key  []string
}

// ReseedReport is what a re-seed did, or without Apply would do.
type ReseedReport struct {
	// Applied is ReseedOptions.Apply.
	Applied bool
	// InstallID is the source installation, Cursor the sequence number
	// the feed was read up to and Horizon the source's re-seed horizon
	// while it was read.
	InstallID string
	Cursor    int64
	Horizon   int64
	// Pages is the number of feed pages read, Puts and Deletes their
	// lines, and SourceKeys the keys the source holds at the cursor.
	Pages, Puts, Deletes int
	SourceKeys           int
	// Extra are the keys the target holds and the source does not, in
	// the order they are deleted: removed with Apply (but for Kept),
	// listed without.
	Extra []Key
	// Kept are the deletes of Extra the target could not apply because
	// something of its own still refers to the key.
	Kept []Refusal
	// Refused is the number of the source's records the target's policy
	// or quota refused; they are stored for the puller to retry.
	Refused int
}

// Reseed makes the target repository its source's copy in place (ADR
// 0045 section 4, as amended): under the repository's replication lock
// it reads the source's whole feed from cursor 0, applying every page
// as a round does, then deletes every key the target holds that the feed
// did not name as held, and only then stores the state: the cursor the
// feed was read up to, the source's installation and the horizon the
// read started under. It is the remedy for ErrReseedRequired,
// ErrSourceChanged and ErrTargetNotEmpty.
//
// Why the result is the source's state at the cursor: a feed read from 0
// names every key the source holds (a key touched during the read moves
// above the reader's cursor, never below it) and a key deleted during
// the read as a delete or above the final cursor, where the puller finds
// it. The pruned deletes the feed no longer names are exactly keys the
// source does not hold, and those are removed by the comparison. The
// source serves the later pages of the read only while its horizon is
// the first page's, as for any initial sync, so a tombstone pruned
// mid-read fails the re-seed rather than leaving a key behind. A put of
// a hosted version removes the files the target holds under it and the
// source does not list (ADR 0045, amendment of 2026-12-19), so versions
// the target keeps converge too. Attestations and SBOMs are never
// deleted, as the feed never deletes them.
//
// A failed re-seed stores nothing: what it applied is the source's
// content, the repository's state is as it was, and it is run again.
// Without o.Apply nothing is written at all.
func (p *Puller) Reseed(ctx context.Context, o ReseedOptions) (*ReseedReport, error) {
	repo := p.o.Repo.Name
	lockCtx, unlock, err := p.lockFor(ctx, repo, o.LockWait)
	if err != nil {
		return nil, err
	}
	defer unlock()
	ctx = lockCtx

	rep := &ReseedReport{Applied: o.Apply}
	st := meta.ReplicationState{Repo: repo, SourceURL: p.rp.SourceURL, SourceRepo: p.source}
	held := map[string]bool{}
	if o.Apply {
		// The read re-sends every key the source holds: what the target
		// refused before is refused again, or admitted.
		p.retry, p.retryPins = nil, nil
	}
	for {
		f, _, err := p.fetchPage(ctx, &st)
		switch {
		case errors.Is(err, ErrReseedRequired) && rep.Pages > 0:
			return nil, fmt.Errorf("replication: %s pruned tombstones of %s while the re-seed was reading its feed; nothing was deleted, run it again: %w",
				p.rp.SourceURL, p.source, err)
		case err != nil:
			return nil, err
		case rep.Pages > 0 && f.installID != st.SourceInstallID:
			return nil, fmt.Errorf("%w: %s answered as installation %s and then as %s during the re-seed of %s; nothing was deleted, run it again",
				ErrSourceChanged, p.rp.SourceURL, st.SourceInstallID, f.installID, repo)
		case f.next == st.Cursor && f.head > st.Cursor:
			return nil, fmt.Errorf("replication: %s returned no changes after %d although its head is %d", p.rp.SourceURL, st.Cursor, f.head)
		}
		if rep.Pages == 0 {
			st.SourceInstallID, st.BootstrapHorizon = f.installID, f.horizon
		}
		for _, l := range f.lines {
			switch {
			case !record.Deletable(l.Kind):
			case l.Op == record.OpDelete:
				rep.Deletes++
				delete(held, id(l.Kind, l.Rec.Key()))
			default:
				held[id(l.Kind, l.Rec.Key())] = true
			}
			if l.Op != record.OpDelete {
				rep.Puts++
			}
		}
		if o.Apply && len(f.lines) > 0 {
			pins, err := p.holdBlobs(meta.WithPinOwner(ctx, PinOwner(repo)), f.lines, nil)
			if err != nil {
				return nil, err
			}
			p.dropRetry(repo, f.lines)
			ar, err := p.apply(ctx, repo, f.lines, pins, nil)
			if err != nil {
				return nil, fmt.Errorf("replication: re-seeding %s, applying the page after %d: %w", repo, st.Cursor, err)
			}
			p.addRetry(ctx, repo, f.lines, f.next, nil, pins, ar)
			p.releasePage(ctx, repo, pins)
		}
		st.Cursor = f.next
		rep.Pages++
		if f.next >= f.head {
			break
		}
	}
	rep.InstallID, rep.Cursor, rep.Horizon, rep.SourceKeys = st.SourceInstallID, st.Cursor, st.BootstrapHorizon, len(held)

	extra, err := p.extra(ctx, repo, held)
	if err != nil {
		return nil, err
	}
	for _, l := range extra {
		rep.Extra = append(rep.Extra, Key{Kind: l.Kind, Key: l.Rec.Key()})
	}
	if !o.Apply {
		return rep, nil
	}
	if rep.Kept, err = p.deleteExtra(ctx, repo, extra); err != nil {
		return nil, err
	}
	now := p.o.Now()
	st.LastSuccess, st.LastError, st.UpdatedAt = now, "", now
	refusals, err := p.refusals()
	if err != nil {
		return nil, err
	}
	rep.Refused = len(refusals)
	if err := p.o.Store.PutReplicationProgress(ctx, st, refusals); err != nil {
		return nil, err
	}
	p.o.Logger.InfoContext(ctx, "replication: re-seeded in place", "repo", repo, "source", p.rp.SourceURL, "cursor", st.Cursor,
		"source_keys", rep.SourceKeys, "deleted", len(rep.Extra)-len(rep.Kept), "kept", len(rep.Kept), "refused", rep.Refused)
	return rep, nil
}

// lockFor takes repo's replication lock, asking again for up to wait
// while a puller's round holds it.
func (p *Puller) lockFor(ctx context.Context, repo string, wait time.Duration) (context.Context, func(), error) {
	deadline := time.Now().Add(wait)
	for {
		lockCtx, unlock, ok, err := meta.TryLockContext(ctx, p.o.Store, meta.LockReplication(repo))
		switch {
		case err != nil:
			return nil, nil, err
		case ok:
			return lockCtx, unlock, nil
		case !time.Now().Before(deadline):
			return nil, nil, fmt.Errorf("%w: %s", ErrLocked, repo)
		}
		select {
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
}

// inventory calls fn with every key of the kinds a feed carries that the
// target holds under repo, kind by kind, each kind in key order.
func (p *Puller) inventory(ctx context.Context, repo string, fn func(kind string, key ...string) error) error {
	repos := []string{repo}
	return p.o.Store.ExportSnapshot(ctx, func(s meta.ExportSnapshot) error {
		if err := s.HostedDistTags(ctx, repos, func(t meta.HostedDistTag) error {
			return fn(record.KindHostedDistTag, repo, t.Name, t.Tag)
		}); err != nil {
			return err
		}
		if err := s.OCITags(ctx, repos, func(t meta.OCITag) error {
			return fn(record.KindOCITag, repo, t.Name, t.Tag)
		}); err != nil {
			return err
		}
		if err := s.HostedVersions(ctx, repos, func(v meta.HostedVersion, _ []meta.HostedFile) error {
			return fn(record.KindHostedVersion, repo, v.Name, v.Version)
		}); err != nil {
			return err
		}
		if err := s.HostedFiles(ctx, repos, func(f meta.HostedFile) error {
			return fn(record.KindHostedFile, repo, f.Path)
		}); err != nil {
			return err
		}
		if err := s.OCIManifests(ctx, repos, func(m meta.OCIManifest, _ []meta.OCIRef) error {
			return fn(record.KindOCIManifest, repo, m.Name, m.Digest.String())
		}); err != nil {
			return err
		}
		if err := s.OCIBlobLinks(ctx, repos, func(l meta.OCIBlobLink) error {
			return fn(record.KindOCIBlobLink, repo, l.Name, l.Digest.String())
		}); err != nil {
			return err
		}
		return s.HostedClaims(ctx, repos, func(c meta.HostedClaim) error {
			return fn(record.KindHostedName, repo, c.Name)
		})
	})
}

// holdsContent names one record the target holds under repo, or returns
// "" when it holds none of the kinds a feed carries.
func (p *Puller) holdsContent(ctx context.Context, repo string) (string, error) {
	// The first row answers the question. The listing is ended by
	// cancelling it, so that a store that streams its rows abandons the
	// rest instead of reading a large repository to the end.
	ictx, cancel := context.WithCancel(ctx)
	defer cancel()
	found := ""
	err := p.inventory(ictx, repo, func(kind string, key ...string) error {
		found = kind + " " + strings.Join(key[1:], " ")
		cancel()
		return errStop
	})
	if err != nil && found == "" {
		return "", fmt.Errorf("replication: listing what %s holds: %w", repo, err)
	}
	return found, nil
}

// extra returns the delete lines of the keys the target holds under repo
// that held does not name, dependants first (deleteRank), as a page
// carries its deletes.
func (p *Puller) extra(ctx context.Context, repo string, held map[string]bool) ([]record.Line, error) {
	var out []record.Line
	err := p.inventory(ctx, repo, func(kind string, key ...string) error {
		if held[id(kind, key)] {
			return nil
		}
		d, err := record.NewDeleted(kind, key)
		if err != nil {
			return err
		}
		k, _, _ := record.LookupKind(kind)
		out = append(out, record.Line{Kind: kind, V: k.V, Op: record.OpDelete, Rec: d})
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("replication: listing what %s holds: %w", repo, err)
	}
	slices.SortStableFunc(out, func(a, b record.Line) int { return cmp.Compare(deleteRank[a.Kind], deleteRank[b.Kind]) })
	return out, nil
}

// deleteExtra applies the delete lines in batches and returns those the
// target kept. A manifest an index lists is kept until the index is
// gone, and both have the same rank, so the kept ones are applied again
// for as long as a pass removes some.
func (p *Puller) deleteExtra(ctx context.Context, repo string, lines []record.Line) ([]Refusal, error) {
	for {
		var kept []Refusal
		for batch := range slices.Chunk(lines, reseedDeleteBatch) {
			ar, err := p.apply(ctx, repo, batch, nil, nil)
			if err != nil {
				return nil, fmt.Errorf("replication: re-seeding %s, deleting what the source does not hold: %w", repo, err)
			}
			kept = append(kept, ar.Kept...)
		}
		if len(kept) == 0 || len(kept) == len(lines) {
			return kept, nil
		}
		again := make(map[string]bool, len(kept))
		for _, k := range kept {
			again[id(k.Kind, k.Key)] = true
		}
		lines = slices.DeleteFunc(slices.Clone(lines), func(l record.Line) bool { return !again[id(l.Kind, l.Rec.Key())] })
	}
}

// BundleSeed is what a bundle's manifest says of the export it holds
// (bundle.Manifest's source and selection).
type BundleSeed struct {
	// InstallID is the source installation and ChangesSeq the highest
	// sequence number of its change feed in the export's snapshot.
	InstallID  string
	ChangesSeq int64
	// Repos are the repositories the export was asked for; empty means
	// every repository.
	Repos []string
}

// Seed installs a bundle's cursor as the target repository's state (ADR
// 0045 section 4, "a bundle seed"), so that the puller follows the
// source's feed from the export's snapshot instead of from 0. It refuses,
// writing nothing, unless the cursor is the right one for what the
// repository holds, as far as the target can tell:
//
//   - the bundle holds the source repository: its selection is every
//     repository or lists source_repo. ChangesSeq is the installation's
//     highest sequence number whatever was selected, so the cursor of a
//     bundle of other repositories would move the target past everything
//     its source holds;
//   - the target repository's name is source_repo: import writes each
//     repository under the name it has in the bundle;
//   - the source was recording changes when it exported (ChangesSeq above
//     0): a version exported before that and deleted since left no
//     change;
//   - the repository holds content: an import of this bundle that filled
//     it. An empty one pulls from the beginning;
//   - the repository has not started replicating: a state that names a
//     source is the puller's, and is replaced only by a re-seed.
//
// The caller checks what only it can: that the bundle was imported here,
// completely (cmd/stowhouse).
func (p *Puller) Seed(ctx context.Context, s BundleSeed, lockWait time.Duration) (meta.ReplicationState, error) {
	repo := p.o.Repo.Name
	refuse := func(format string, args ...any) (meta.ReplicationState, error) {
		return meta.ReplicationState{}, fmt.Errorf("%w: %s", ErrSeedRefused, fmt.Sprintf(format, args...))
	}
	switch {
	case s.InstallID == "":
		return refuse("the bundle names no source installation")
	case s.ChangesSeq <= 0:
		return refuse("the bundle's source.changes_seq is %d: it was exported before its source recorded changes. Make one feed request to the source, export again and import that bundle, or run `stowhouse replication reseed %s`",
			s.ChangesSeq, repo)
	case p.source != repo:
		return refuse("repository %s replicates %s, and an import writes each repository under the name it has in the bundle, so no bundle fills %s from %s; run `stowhouse replication reseed %s` or let it pull from the beginning",
			repo, p.source, repo, p.source, repo)
	case len(s.Repos) > 0 && !slices.Contains(s.Repos, p.source):
		return refuse("the bundle was exported with -repos %s, which does not list %s; its cursor would move %s past everything its source holds",
			strings.Join(s.Repos, ","), p.source, repo)
	}
	lockCtx, unlock, err := p.lockFor(ctx, repo, lockWait)
	if err != nil {
		return meta.ReplicationState{}, err
	}
	defer unlock()
	old, err := p.o.Store.GetReplicationState(lockCtx, repo)
	switch {
	case errors.Is(err, meta.ErrNotFound):
	case err != nil:
		return meta.ReplicationState{}, err
	case old.Started():
		return refuse("%s already follows %s#%s at cursor %d; a state the puller wrote is replaced only by `stowhouse replication reseed %s`",
			repo, old.SourceURL, old.SourceRepo, old.Cursor, repo)
	}
	held, err := p.holdsContent(lockCtx, repo)
	if err != nil {
		return meta.ReplicationState{}, err
	}
	if held == "" {
		return refuse("%s holds nothing: the bundle did not fill it. An empty repository pulls from the beginning without a seed", repo)
	}
	now := p.o.Now()
	st := meta.ReplicationState{Repo: repo, SourceURL: p.rp.SourceURL, SourceRepo: p.source, SourceInstallID: s.InstallID,
		Cursor: s.ChangesSeq, UpdatedAt: now}
	if err := p.o.Store.PutReplicationState(lockCtx, st); err != nil {
		return meta.ReplicationState{}, err
	}
	p.o.Logger.InfoContext(ctx, "replication: installed a bundle's cursor", "repo", repo, "source", p.rp.SourceURL,
		"install_id", s.InstallID, "cursor", s.ChangesSeq)
	return st, nil
}

// ErrSeedRefused is wrapped by the error of a Seed whose conditions do
// not hold. Nothing was written.
var ErrSeedRefused = errors.New("replication: the bundle's cursor is not installed")
