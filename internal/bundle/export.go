package bundle

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	pep440 "github.com/stowhouse/stowhouse/internal/version"
)

// DefaultPinTTL is how long export's pins live when ExportOptions.PinTTL
// is zero: gc.pin_ttl's default.
const DefaultPinTTL = 24 * time.Hour

// ExportOptions configures Export.
type ExportOptions struct {
	// Store is the source's metadata store and Blobs its blob store.
	Store meta.Store
	Blobs blob.Store
	// Repositories are the configuration file's repositories, which
	// Repos may name besides the runtime ones.
	Repositories []config.Repository
	// Repos selects repositories by name; empty selects every repository.
	// A group holds nothing (ADR 0019): naming one selects its members,
	// each once (ExportReport.Expanded says which).
	Repos []string
	// IncludeConfig adds every runtime rule, runtime repository and
	// federation rule; IncludeCache the proxy cache of the selected
	// repositories; IncludeOSV the whole OSV snapshot.
	IncludeConfig bool
	IncludeCache  bool
	IncludeOSV    bool
	// SkipMissingCache drops cache records whose blob is missing and
	// reports them, instead of failing. Hosted, OCI and attestation
	// records are never dropped.
	SkipMissingCache bool
	// Signers sign the manifest, in order. Unsigned must be set to write a
	// bundle without any.
	Signers []ed25519.PrivateKey
	// Keyless adds a sigstore signature of the manifest (internal/sigstore
	// SignBlob), next to any Signers'. Unsigned must be set to write a
	// bundle with neither.
	Keyless  KeylessSigner
	Unsigned bool
	// Since makes the export incremental: only the records that differ
	// from the Bases' and the blobs the Bases did not carry are written
	// (ReadBase).
	Since []*Base
	// Version is the stowhouse version the manifest names.
	Version string
	// PinTTL is the lifetime of the pins export takes on the blobs it is
	// about to read (gc.pin_ttl); zero means DefaultPinTTL.
	PinTTL time.Duration

	// partLimit, pinBatch, now, newID and renewTick (the background
	// renewal's ticks) replace the defaults in tests, and afterRecords
	// runs between the record pass and the blob pass.
	partLimit    int
	pinBatch     int
	renewTick    <-chan time.Time
	now          func() time.Time
	newID        func() string
	afterRecords func()
}

// ExportReport is what Export wrote.
type ExportReport struct {
	Manifest Manifest
	// KeyIDs are the ids of the keys that signed it.
	KeyIDs []string
	// Dropped names the cache records SkipMissingCache dropped, as
	// "<kind> <key>: <digest>".
	Dropped []string
	// Keyless is set when a sigstore signature signed the manifest.
	Keyless bool
	// Expanded maps each group named in Repos to the members that replaced
	// it.
	Expanded map[string][]string
	// Unchanged is the number of records an incremental export left out
	// because the base carried them as they are.
	Unchanged int64
}

// Export writes a bundle of opts' selection to w (ADR 0039). Rows are read
// in one snapshot (meta.Exporter); each blob a record references is pinned
// and checked present as its record is written, so garbage collection
// cannot sweep it before the blob pass reads it, after every record. The
// output streams: memory holds one record part, one image's manifests and
// the set of referenced digests (about 100 bytes per blob).
//
// A failed export leaves w holding a tar without a manifest, which every
// reader refuses.
func Export(ctx context.Context, w io.Writer, opts ExportOptions) (*ExportReport, error) {
	if opts.Store == nil || opts.Blobs == nil {
		return nil, errors.New("bundle: export needs a metadata store and a blob store")
	}
	if len(opts.Signers) == 0 && opts.Keyless == nil && !opts.Unsigned {
		return nil, errors.New("bundle: export needs a signing key or keyless signer, or Unsigned for a bundle without a signature")
	}
	if opts.PinTTL <= 0 {
		opts.PinTTL = DefaultPinTTL
	}
	if opts.partLimit <= 0 {
		opts.partLimit = record.MaxLine
	}
	if opts.now == nil {
		opts.now = time.Now
	}
	if opts.newID == nil {
		opts.newID = newUUID
	}
	e := &exporter{opts: opts, blobs: map[blob.Digest]*blobState{}}
	e.manifest = Manifest{Format: FormatName, FormatVersion: FormatVersion, BundleID: opts.newID(),
		CreatedAt: opts.now().UTC().Truncate(time.Second), Records: []Part{},
		Selection: Selection{Repos: []string{}, IncludeConfig: opts.IncludeConfig, IncludeCache: opts.IncludeCache, IncludeOSV: opts.IncludeOSV},
		Source:    Source{StowhouseVersion: opts.Version}}
	if len(opts.Repos) > 0 {
		e.repos = slices.Compact(slices.Sorted(slices.Values(opts.Repos)))
		e.manifest.Selection.Repos = e.repos
	}
	// Export's pins guard only its reads: they go when it returns, after
	// the background renewal has stopped, however it ends.
	ctx = meta.WithPinOwner(ctx, ExportPinOwner(e.manifest.BundleID))
	defer e.releasePins(context.WithoutCancel(ctx))
	stop := e.renewInBackground(ctx)
	defer stop()
	e.tw = newTarWriter(w, e.manifest.CreatedAt)
	if err := e.tw.bytesEntry(MagicEntry, magic); err != nil {
		return nil, err
	}
	if err := opts.Store.ExportSnapshot(ctx, func(snap meta.ExportSnapshot) error { return e.records(ctx, snap) }); err != nil {
		return nil, err
	}
	if opts.afterRecords != nil {
		opts.afterRecords()
	}
	list, err := e.writeBlobs(ctx)
	if err != nil {
		return nil, err
	}
	e.manifest.Blobs = list
	if e.base != nil {
		if e.expected == nil {
			e.expected = []blob.Digest{}
		}
		e.manifest.Incremental = &Incremental{Since: e.base.ID, ExpectedBlobs: e.expected}
	}
	mb, err := encodeManifest(e.manifest)
	if err != nil {
		return nil, err
	}
	sig, err := signWith(ctx, mb, opts.Signers, opts.Keyless)
	if err != nil {
		return nil, err
	}
	if err := e.tw.bytesEntry(ManifestEntry, mb); err != nil {
		return nil, err
	}
	if err := e.tw.bytesEntry(SignatureEntry, sig); err != nil {
		return nil, err
	}
	if err := e.tw.close(); err != nil {
		return nil, err
	}
	rep := &ExportReport{Manifest: e.manifest, Dropped: e.dropped, Keyless: opts.Keyless != nil, Expanded: e.expanded, Unchanged: e.unchanged}
	for _, k := range opts.Signers {
		rep.KeyIDs = append(rep.KeyIDs, KeyID(k.Public().(ed25519.PublicKey)))
	}
	return rep, nil
}

// ExportPinOwner is the owner of the pins the export of bundle id takes
// (meta.WithPinOwner). Export releases them when it returns; an operator
// may release those of an export that was killed.
func ExportPinOwner(id string) string { return "export:" + id }

// releasePins releases the export's pins. A failure does not fail the
// export, whose bundle is written: the pins it leaves expire.
func (e *exporter) releasePins(ctx context.Context) {
	_, _ = e.opts.Store.ReleasePins(ctx, meta.PinOwner(ctx))
}

// newUUID returns a random (version 4) UUID.
func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// blobState is what export knows of a referenced digest.
type blobState struct {
	size     int64
	pinnedAt time.Time
	missing  bool
	// read is set once the blob pass has copied the blob: its pin need
	// not be renewed any more.
	read bool
}

type exporter struct {
	opts     ExportOptions
	repos    []string // nil: every repository
	manifest Manifest
	tw       *tarWriter
	blobs    map[blob.Digest]*blobState
	// mu guards pins, the blobs map's writes and each state's pinnedAt
	// and read against the background renewal.
	mu sync.Mutex
	// renewErr is the background renewal's first failure.
	renewErr error
	// pins holds the digests whose pins export keeps alive, oldest pin
	// first (renewPins).
	pins    []blob.Digest
	dropped []string
	// expected are the blobs an incremental export leaves out.
	expected []blob.Digest
	// groupMembers are the members of each group repository, and expanded
	// the groups the selection named, with their members.
	groupMembers map[string][]string
	expanded     map[string][]string
	// base is the merged Base of an incremental export. changed holds the
	// units (an OCI image, an OSV ecosystem) with a record that differs
	// from it; unchanged counts the records left out.
	base      *Base
	changed   map[string]bool
	unchanged int64
}

// repoInfo is what export knows of a repository: its format and type.
type repoInfo struct{ format, typ string }

// records writes every record part from snap.
func (e *exporter) records(ctx context.Context, snap meta.ExportSnapshot) error {
	info, err := snap.Info(ctx)
	if err != nil {
		return err
	}
	e.manifest.Source.InstallID, e.manifest.Source.SchemaMigration = info.InstallID, info.SchemaMigration
	e.manifest.Source.ChangesSeq = info.ChangesSeq
	repos, err := e.repositories(ctx, snap)
	if err != nil {
		return err
	}
	if err := e.expandSelection(repos); err != nil {
		return err
	}
	if len(e.opts.Since) > 0 {
		if e.base, err = mergeBases(e.opts.Since); err != nil {
			return err
		}
		if e.base.InstallID != info.InstallID {
			return fmt.Errorf("bundle: export: the base bundle %s comes from installation %q, not this one (%q)", e.base.ID, e.base.InstallID, info.InstallID)
		}
		e.changed = map[string]bool{}
	}
	if e.opts.IncludeConfig {
		if err := e.kind(ctx, record.KindRuntimeRule, func(add func(record.Record) error) error {
			return snap.RuntimeRules(ctx, func(r meta.RuntimeRule) error { return add(record.FromRuntimeRule(r)) })
		}); err != nil {
			return err
		}
		if err := e.kind(ctx, record.KindRuntimeRepository, func(add func(record.Record) error) error {
			return snap.RuntimeRepositories(ctx, func(r meta.RuntimeRepository) error { return add(record.FromRuntimeRepository(r)) })
		}); err != nil {
			return err
		}
		if err := e.kind(ctx, record.KindFederationRule, func(add func(record.Record) error) error {
			return snap.FederationRules(ctx, func(r meta.FederationRule) error { return add(record.FromFederationRule(r)) })
		}); err != nil {
			return err
		}
	}
	keep, err := e.attestationFilter(ctx, snap, repos)
	if err != nil {
		return err
	}
	steps := []step{
		{record.KindAttestation, func(add func(record.Record) error) error {
			return snap.Attestations(ctx, func(a meta.Attestation) error {
				if !keep(a.Coordinates) {
					return nil
				}
				return add(record.FromAttestation(a))
			})
		}},
		{record.KindSBOM, func(add func(record.Record) error) error {
			return snap.SBOMs(ctx, func(s meta.SBOM, cs []meta.SBOMComponent) error {
				// One an upstream sent along stays: a release that does not
				// know the source would take it for the operator's.
				if !keep(s.Coordinates) || !s.Trusted() {
					return nil
				}
				return add(record.FromSBOM(s, cs))
			})
		}},
		{record.KindHostedName, func(add func(record.Record) error) error {
			return snap.HostedClaims(ctx, e.repos, func(c meta.HostedClaim) error { return add(record.FromHostedClaim(c)) })
		}},
		{record.KindHostedVersion, func(add func(record.Record) error) error {
			return snap.HostedVersions(ctx, e.repos, func(v meta.HostedVersion, fs []meta.HostedFile) error {
				return add(record.FromHostedVersion(v, fs))
			})
		}},
		{record.KindHostedFile, func(add func(record.Record) error) error {
			return snap.HostedFiles(ctx, e.repos, func(f meta.HostedFile) error { return add(record.FromHostedFile(f)) })
		}},
		{record.KindHostedDistTag, func(add func(record.Record) error) error {
			return snap.HostedDistTags(ctx, e.repos, func(t meta.HostedDistTag) error { return add(record.FromHostedDistTag(t)) })
		}},
		{record.KindOCIBlobLink, func(add func(record.Record) error) error {
			return snap.OCIBlobLinks(ctx, e.repos, func(l meta.OCIBlobLink) error { return add(record.FromOCIBlobLink(l)) })
		}},
		{record.KindOCIManifest, func(add func(record.Record) error) error { return e.manifests(ctx, snap, add) }},
		{record.KindOCITag, func(add func(record.Record) error) error {
			return snap.OCITags(ctx, e.repos, func(t meta.OCITag) error { return add(record.FromOCITag(t)) })
		}},
		{record.KindPromotion, func(add func(record.Record) error) error {
			return snap.Promotions(ctx, e.repos, func(p meta.Promotion) error { return add(record.FromPromotion(info.InstallID, p)) })
		}},
	}
	if e.opts.IncludeCache {
		steps = append(steps, step{record.KindDocument, func(add func(record.Record) error) error {
			return snap.Documents(ctx, e.repos, func(d meta.Document) error { return add(record.FromDocument(d)) })
		}}, step{record.KindArtifact, func(add func(record.Record) error) error {
			return snap.Artifacts(ctx, e.repos, func(a meta.Artifact) error { return add(record.FromArtifact(a)) })
		}})
	}
	if e.opts.IncludeOSV {
		steps = append(steps, step{record.KindOSVFeed, func(add func(record.Record) error) error { return e.osv(ctx, snap, add) }})
	}
	if e.base != nil {
		if err := e.markChanged(steps); err != nil {
			return err
		}
	}
	for _, s := range steps {
		if err := e.kind(ctx, s.kind, s.run); err != nil {
			return err
		}
	}
	return nil
}

// unitOf returns the unit rec belongs to when records of its kind are not
// independent: an OCI image (links, manifests and tags: the reader checks
// each against the others) and an OSV ecosystem (its parts). An
// incremental bundle carries a unit whole or not at all.
func unitOf(rec record.Record) (string, bool) {
	switch r := rec.(type) {
	case *record.OCIBlobLink:
		return "oci\x00" + r.Repo + "\x00" + r.Name, true
	case *record.OCIManifest:
		return "oci\x00" + r.Repo + "\x00" + r.Name, true
	case *record.OCITag:
		return "oci\x00" + r.Repo + "\x00" + r.Name, true
	case *record.OSVFeed:
		return "osv\x00" + r.Ecosystem, true
	}
	return "", false
}

// markChanged reads the records of the kinds that form units once, to find
// the units with a record the base does not carry as it is.
func (e *exporter) markChanged(steps []step) error {
	for _, s := range steps {
		if k, _, ok := record.LookupKind(s.kind); !ok || (k.Name != record.KindOCIBlobLink && k.Name != record.KindOCIManifest &&
			k.Name != record.KindOCITag && k.Name != record.KindOSVFeed) {
			continue
		}
		err := s.run(func(rec record.Record) error {
			unit, _ := unitOf(rec)
			if e.changed[unit] {
				return nil
			}
			d, err := e.base.differs(rec)
			e.changed[unit] = d
			return err
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// wanted reports whether an incremental export carries rec.
func (e *exporter) wanted(rec record.Record) (bool, error) {
	if unit, ok := unitOf(rec); ok {
		return e.changed[unit], nil
	}
	return e.base.differs(rec)
}

// step writes one kind: run calls add for each record, in the kind's
// order.
type step struct {
	kind string
	run  func(add func(record.Record) error) error
}

// kind writes the parts of one kind: run calls add for each record, in
// the kind's order.
//
// Records wait in a batch of at most pinBatch until the new digests they
// reference are pinned together (meta.BlobGC.PinBlobs, one transaction)
// and Stat'd; then each is checked and written in order.
func (e *exporter) kind(ctx context.Context, name string, run func(add func(record.Record) error) error) error {
	k, _, _ := record.LookupKind(name)
	pw := newPartWriter(e.tw, k, e.opts.partLimit)
	var pending []record.Record
	var fresh []blob.Digest
	queued := map[blob.Digest]bool{}
	flush := func() error {
		if err := e.holdNew(ctx, fresh); err != nil {
			return err
		}
		fresh = fresh[:0]
		clear(queued)
		for _, rec := range pending {
			ok, err := e.holdBlobs(rec)
			if err != nil {
				return err
			}
			if ok {
				if err := pw.add(rec); err != nil {
					return err
				}
			}
		}
		pending = pending[:0]
		return nil
	}
	err := run(func(rec record.Record) error {
		if e.base != nil {
			ok, err := e.wanted(rec)
			if err != nil {
				return err
			}
			if !ok {
				e.unchanged++
				return nil
			}
		}
		if err := e.renewPins(ctx); err != nil {
			return err
		}
		for _, d := range rec.Digests() {
			if _, ok := e.blobs[d]; !ok && !queued[d] {
				queued[d] = true
				fresh = append(fresh, d)
			}
		}
		pending = append(pending, rec)
		if len(fresh) >= e.pinBatch() || len(pending) >= e.pinBatch() {
			return flush()
		}
		return nil
	})
	if err == nil {
		err = flush()
	}
	if err != nil {
		return err
	}
	if err := pw.flush(); err != nil {
		return err
	}
	e.manifest.Records = append(e.manifest.Records, pw.parts...)
	return nil
}

// cacheKind reports whether records of kind may be dropped for a missing
// blob under SkipMissingCache.
func cacheKind(kind string) bool { return kind == record.KindDocument || kind == record.KindArtifact }

// pinBatch is how many records or new digests wait for one PinBlobs.
func (e *exporter) pinBatch() int {
	if e.opts.pinBatch > 0 {
		return e.opts.pinBatch
	}
	return defaultPinBatch
}

// defaultPinBatch is the records or new digests export pins at once.
const defaultPinBatch = 500

// holdBlobs checks every blob rec references, which holdNew has pinned and
// Stat'd. It reports false when rec is dropped (a cache record whose blob
// is missing, under SkipMissingCache).
//
// The pin (ADR 0038's TP, meta.PinBlob) waits out a deletion in progress
// and then keeps the sweeper from deleting the digest while it lives. A
// blob the Stat finds present therefore stays readable until the blob
// pass, even if the row that referenced it was deleted on the live
// database after the snapshot began. When the pin's force flag says not to
// trust the Stat, the blob pass relies on Get's digest check, as ADR 0038
// directs.
func (e *exporter) holdBlobs(rec record.Record) (bool, error) {
	for _, d := range rec.Digests() {
		st := e.blobs[d]
		if !st.missing {
			continue
		}
		if cacheKind(rec.Kind()) && e.opts.SkipMissingCache {
			e.dropped = append(e.dropped, fmt.Sprintf("%s %q: %s", rec.Kind(), rec.Key(), d))
			return false, nil
		}
		return false, fmt.Errorf("bundle: export: blob %s, referenced by %s %q, is missing from the blob store",
			d, rec.Kind(), rec.Key())
	}
	return true, nil
}

// holdNew pins ds in one batch and Stats each.
func (e *exporter) holdNew(ctx context.Context, ds []blob.Digest) error {
	if len(ds) == 0 {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, _, err := e.opts.Store.PinBlobs(ctx, ds, e.opts.PinTTL); err != nil {
		return fmt.Errorf("bundle: export: pin %d blobs from %s: %w", len(ds), ds[0], err)
	}
	now := e.opts.now()
	stats := blob.Lookup(len(ds), func(i int) (blob.Info, error) { return e.opts.Blobs.Stat(ctx, ds[i]) })
	for i, d := range ds {
		st := &blobState{pinnedAt: now}
		info, err := stats[i].Val, stats[i].Err
		switch {
		case errors.Is(err, blob.ErrNotFound):
			st.missing = true
		case err != nil:
			return fmt.Errorf("bundle: export: stat %s: %w", d, err)
		default:
			st.size = info.Size
			e.pins = append(e.pins, d)
		}
		e.blobs[d] = st
	}
	return nil
}

// renewPins renews every pin export still needs that is older than a
// quarter of its lifetime, oldest first, so no pin lapses however long the
// record pass, the blob pass or one blob's copy takes: it runs before every
// record, before every blob and every renewEvery bytes of a blob's copy.
// e.pins is ordered by pin time, so it stops at the first young pin.
func (e *exporter) renewPins(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.renewErr != nil {
		return e.renewErr
	}
	now := e.opts.now()
	for {
		var due []blob.Digest
		for len(e.pins) > 0 && len(due) < meta.MaxPinBatch {
			st := e.blobs[e.pins[0]]
			if !st.read && now.Sub(st.pinnedAt) < e.opts.PinTTL/4 {
				break
			}
			if !st.read {
				due = append(due, e.pins[0])
			}
			e.pins = e.pins[1:]
		}
		if len(due) == 0 {
			return nil
		}
		if _, _, err := e.opts.Store.PinBlobs(ctx, due, e.opts.PinTTL); err != nil {
			return fmt.Errorf("bundle: export: renew the pins of %d blobs from %s: %w", len(due), due[0], err)
		}
		for _, d := range due {
			e.blobs[d].pinnedAt = now
		}
		e.pins = append(e.pins, due...)
	}
}

// renewInBackground renews pins every eighth of their lifetime from a
// goroutine, so they stay alive while the export is blocked (a stdout
// consumer that stalls, a slow medium) and calls none of the renewal
// points on its own path. It covers only a short sleep of the host: the
// ticker runs on the monotonic clock, which does not count the sleep, while
// a pin expires by the database's clock, which does. A pin is renewed at
// the first tick after it is a quarter of its lifetime old, with ticks an
// eighth apart, so it can be three eighths old at that tick; a sleep just
// before the tick postpones it by the whole sleep, so a sleep longer than
// about five eighths of the pin lifetime (gc.pin_ttl) can let pins lapse
// before the export renews them. Its first failure fails the
// export at the next renewal point. The returned func stops it.
func (e *exporter) renewInBackground(ctx context.Context) func() {
	tick := e.opts.renewTick
	var t *time.Ticker
	if tick == nil {
		t = time.NewTicker(max(e.opts.PinTTL/8, time.Second))
		tick = t.C
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick:
				if err := e.renewPins(ctx); err != nil && ctx.Err() == nil {
					e.mu.Lock()
					e.renewErr = err
					e.mu.Unlock()
					return
				}
			}
		}
	}()
	return func() {
		cancel()
		<-done
		if t != nil {
			t.Stop()
		}
	}
}

// renewEvery is how many bytes of one blob's copy may pass between pin
// renewals.
const renewEvery = 64 << 20

// writeBlobs writes every referenced, present blob in digest order and
// returns the manifest's blob description.
func (e *exporter) writeBlobs(ctx context.Context) (Blobs, error) {
	list := newBlobList()
	digests := make([]blob.Digest, 0, len(e.blobs))
	for d, st := range e.blobs {
		if !st.missing {
			digests = append(digests, d)
		}
	}
	slices.SortFunc(digests, func(a, b blob.Digest) int { return bytes.Compare(a[:], b[:]) })
	for _, d := range digests {
		if e.base != nil && e.base.blobs[d] {
			// The target holds it if it imported the base.
			e.expected = append(e.expected, d)
			continue
		}
		if err := e.renewPins(ctx); err != nil {
			return Blobs{}, err
		}
		st := e.blobs[d]
		if err := e.writeBlob(ctx, d, st.size); err != nil {
			return Blobs{}, err
		}
		e.mu.Lock()
		st.read = true
		e.mu.Unlock()
		list.add(d, st.size)
	}
	return list.blobs(), nil
}

// writeBlob streams one blob into its entry. Get checks the content's
// digest at the end of the stream, so a corrupted or vanished blob fails
// the export.
func (e *exporter) writeBlob(ctx context.Context, d blob.Digest, size int64) error {
	rc, info, err := e.opts.Blobs.Get(ctx, d)
	if err != nil {
		return fmt.Errorf("bundle: export: read blob %s: %w", d, err)
	}
	defer func() { _ = rc.Close() }()
	if info.Size != size {
		return fmt.Errorf("bundle: export: blob %s has %d bytes, %d when it was pinned", d, info.Size, size)
	}
	return e.tw.entry(BlobPath(d), size, &renewingReader{r: rc, renew: func() error { return e.renewPins(ctx) }})
}

// renewingReader calls renew every renewEvery bytes read.
type renewingReader struct {
	r     io.Reader
	renew func() error
	n     int64
}

func (r *renewingReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	r.n += int64(n)
	if r.n >= renewEvery {
		r.n = 0
		if rerr := r.renew(); rerr != nil {
			return n, rerr
		}
	}
	return n, err
}

// repositories returns every repository the source knows, file and
// runtime, by name.
func (e *exporter) repositories(ctx context.Context, snap meta.ExportSnapshot) (map[string]repoInfo, error) {
	out := map[string]repoInfo{}
	members := map[string][]string{}
	for _, r := range e.opts.Repositories {
		out[r.Name] = repoInfo{format: r.Format, typ: r.Type}
		if r.Group != nil {
			members[r.Name] = r.Group.Members
		}
	}
	err := snap.RuntimeRepositories(ctx, func(rr meta.RuntimeRepository) error {
		r, err := config.ParseRepositoryJSON(rr.Spec)
		if err != nil {
			// An unreadable spec still names a repository; its format is
			// unknown, so its versions' attestations are not selected.
			out[rr.Name] = repoInfo{}
			return nil //nolint:nilerr // The repository is kept without a format.
		}
		out[rr.Name] = repoInfo{format: r.Format, typ: r.Type}
		if r.Group != nil {
			members[rr.Name] = r.Group.Members
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	e.groupMembers = members
	return out, nil
}

// expandSelection refuses a named repository the source does not know and
// replaces a named group by its members (ADR 0039, amendment of #167): a
// group holds nothing, so exporting it means exporting what it serves. The
// manifest's selection names the repositories exported, not the groups.
func (e *exporter) expandSelection(repos map[string]repoInfo) error {
	if e.repos == nil {
		return nil
	}
	var out []string
	for _, name := range e.repos {
		r, ok := repos[name]
		switch {
		case !ok:
			return fmt.Errorf("bundle: export: repository %q is neither in the configuration file nor a runtime repository", name)
		case r.typ != config.TypeGroup:
			out = append(out, name)
			continue
		}
		members := e.groupMembers[name]
		if len(members) == 0 {
			return fmt.Errorf("bundle: export: group %q has no members", name)
		}
		for _, m := range members {
			if _, ok := repos[m]; !ok {
				return fmt.Errorf("bundle: export: group %q names member %q, which is neither in the configuration file nor a runtime repository", name, m)
			}
		}
		if e.expanded == nil {
			e.expanded = map[string][]string{}
		}
		e.expanded[name] = members
		out = append(out, members...)
	}
	e.repos = slices.Compact(slices.Sorted(slices.Values(out)))
	e.manifest.Selection.Repos = e.repos
	return nil
}

// attestationFilter returns which attestations and SBOMs to carry: every one when
// no repository is named; otherwise those of a version the selection
// holds, a hosted version, an OCI manifest or (with the cache) a cached
// artifact. Carrying a few extra facts is harmless; missing one would
// change a policy decision.
func (e *exporter) attestationFilter(ctx context.Context, snap meta.ExportSnapshot, repos map[string]repoInfo) (func(coord.Coordinates) bool, error) {
	if e.repos == nil {
		return func(coord.Coordinates) bool { return true }, nil
	}
	type version struct{ ecosystem, name, version string }
	set := map[version]bool{}
	err := snap.Versions(ctx, e.repos, e.opts.IncludeCache, func(v meta.ExportVersion) error {
		switch v.Kind {
		case meta.ExportVersionArtifact:
			set[version{v.Ecosystem, v.Name, v.Version}] = true
		case meta.ExportVersionOCI:
			set[version{config.FormatOCI, v.Name, v.Version}] = true
		default:
			if f := repos[v.Repo].format; f != "" {
				set[version{f, v.Name, v.Version}] = true
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return func(c coord.Coordinates) bool {
		if set[version{c.Ecosystem, c.Name, c.Version}] {
			return true
		}
		// A PyPI attestation may be filed under its file's PEP 440
		// version ("1.0.0") while the hosted release is keyed by its
		// release key ("1"); the reader looks under both (ADR 0034).
		r, ok := pep440.PEP440Release(c.Version)
		return c.Ecosystem == config.FormatPyPI && ok && set[version{c.Ecosystem, c.Name, r}]
	}, nil
}

// manifests writes the OCI manifests image by image, children first: a
// reader never meets an index before the manifests it lists. Within an
// image, manifests are ordered by depth (a manifest with no manifest
// children is depth 0, an index one more than its deepest child) and then
// by digest, which is deterministic.
func (e *exporter) manifests(ctx context.Context, snap meta.ExportSnapshot, add func(record.Record) error) error {
	var image []*record.OCIManifest
	flush := func() error {
		sorted, err := childrenFirst(image)
		if err != nil {
			return err
		}
		for _, m := range sorted {
			if err := add(m); err != nil {
				return err
			}
		}
		image = image[:0]
		return nil
	}
	err := snap.OCIManifests(ctx, e.repos, func(m meta.OCIManifest, refs []meta.OCIRef) error {
		if len(image) > 0 && (image[0].Repo != m.Repo || image[0].Name != m.Name) {
			if err := flush(); err != nil {
				return err
			}
		}
		image = append(image, record.FromOCIManifest(m, refs))
		return nil
	})
	if err != nil {
		return err
	}
	return flush()
}

// childrenFirst orders one image's manifests by depth, then digest.
func childrenFirst(image []*record.OCIManifest) ([]*record.OCIManifest, error) {
	byDigest := make(map[blob.Digest]*record.OCIManifest, len(image))
	for _, m := range image {
		byDigest[m.Digest] = m
	}
	depth := make(map[blob.Digest]int, len(image))
	const visiting = -1
	var visit func(m *record.OCIManifest) (int, error)
	visit = func(m *record.OCIManifest) (int, error) {
		switch d, ok := depth[m.Digest]; {
		case ok && d == visiting:
			return 0, fmt.Errorf("bundle: export: oci manifest %s %s %s is part of a reference cycle", m.Repo, m.Name, m.Digest)
		case ok:
			return d, nil
		}
		depth[m.Digest] = visiting
		d := 0
		for _, r := range m.Refs {
			if r.Kind != meta.OCIRefManifest {
				continue
			}
			child, ok := byDigest[r.Digest]
			if !ok {
				return 0, fmt.Errorf("bundle: export: oci manifest %s %s %s lists manifest %s, which the image does not hold",
					m.Repo, m.Name, m.Digest, r.Digest)
			}
			cd, err := visit(child)
			if err != nil {
				return 0, err
			}
			d = max(d, cd+1)
		}
		depth[m.Digest] = d
		return d, nil
	}
	for _, m := range image {
		if _, err := visit(m); err != nil {
			return nil, err
		}
	}
	out := slices.Clone(image)
	slices.SortFunc(out, func(a, b *record.OCIManifest) int {
		return cmp.Or(cmp.Compare(depth[a.Digest], depth[b.Digest]), bytes.Compare(a.Digest[:], b.Digest[:]))
	})
	return out, nil
}

// osv writes each ecosystem's feed state and records in lines of at most
// record.MaxOSVPart records.
func (e *exporter) osv(ctx context.Context, snap meta.ExportSnapshot, add func(record.Record) error) error {
	var feeds []meta.FeedState
	if err := snap.FeedStates(ctx, func(st meta.FeedState) error { feeds = append(feeds, st); return nil }); err != nil {
		return err
	}
	for _, st := range feeds {
		parts := max(1, (st.Records+record.MaxOSVPart-1)/record.MaxOSVPart)
		part, n := 1, 0
		recs := make([]meta.MaliciousRecord, 0, min(st.Records, record.MaxOSVPart))
		err := snap.Malicious(ctx, st.Ecosystem, func(r meta.MaliciousRecord) error {
			n++
			recs = append(recs, r)
			if n > st.Records {
				return fmt.Errorf("bundle: export: osv %s holds more records than its feed state's %d", st.Ecosystem, st.Records)
			}
			if len(recs) < record.MaxOSVPart || part == parts {
				return nil
			}
			err := add(record.FromFeedState(st, part, parts, recs))
			part++
			recs = recs[:0]
			return err
		})
		if err != nil {
			return err
		}
		if n != st.Records {
			return fmt.Errorf("bundle: export: osv %s holds %d records, its feed state says %d", st.Ecosystem, n, st.Records)
		}
		if err := add(record.FromFeedState(st, part, parts, recs)); err != nil {
			return err
		}
	}
	return nil
}
