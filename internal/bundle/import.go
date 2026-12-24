package bundle

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// OnConflict is what import does with a record whose key the target holds
// with different fields (ADR 0039 section 4).
type OnConflict string

// Conflict modes.
const (
	// ConflictFail stops the import before writing the batch, naming the
	// record and the fields that differ. Batches already committed stay.
	ConflictFail OnConflict = "fail"
	// ConflictSkip keeps the target's row and reports the record.
	ConflictSkip OnConflict = "skip"
	// ConflictReplace writes the bundle's row over the target's.
	ConflictReplace OnConflict = "replace"
)

// ParseOnConflict parses an -on-conflict value.
func ParseOnConflict(s string) (OnConflict, error) {
	switch m := OnConflict(s); m {
	case ConflictFail, ConflictSkip, ConflictReplace:
		return m, nil
	}
	return "", fmt.Errorf("bundle: on-conflict %q is not fail, skip or replace", s)
}

// Errors of Import.
var (
	// ErrNotSeekable is returned for a bundle that is not a seekable file:
	// import reads it in passes.
	ErrNotSeekable = errors.New("bundle: import needs a seekable file (not a pipe)")
	// ErrPreflight wraps a refusal of the preflight against the target:
	// nothing was written.
	ErrPreflight = errors.New("bundle: the target refuses the bundle")
	// ErrStopped wraps a conflict or a refusal under ConflictFail: the
	// batch that met it was not written, earlier batches were.
	ErrStopped = errors.New("bundle: import stopped")
	// ErrLocked is returned when another import holds the cluster lock.
	ErrLocked = errors.New("bundle: another import is running")
)

// QuotaChecker decides whether a hosted or OCI unit of an import may take
// its repository past its quota (ADR 0039 section 5, ADR 0044 section 3).
// It is the early, advisory answer: the binding check is the quota every
// import write passes to its transaction (MaxBytes), unless IgnoreQuota.
type QuotaChecker interface {
	// CheckImport is asked before a unit is written to repo. add is the
	// unit's net change in bytes (negative when a replacement is smaller)
	// and pending the net bytes of the units of the same batch already
	// admitted to repo but not yet written, which the store's usage does
	// not show yet: the check is usage + pending + add. An error wrapping
	// ErrOverQuota refuses the unit, handled as a policy refusal is, with
	// the error's text as the reason; any other error fails the import.
	CheckImport(ctx context.Context, repo config.Repository, pending, add int64) error
}

// ErrOverQuota is what a QuotaChecker's refusal wraps.
var ErrOverQuota = errors.New("over quota")

// NoQuota is the QuotaChecker of a target without quotas.
type NoQuota struct{}

// CheckImport implements QuotaChecker.
func (NoQuota) CheckImport(context.Context, config.Repository, int64, int64) error { return nil }

// UsageQuota is the QuotaChecker over the store's usage: the repository's
// committed usage, plus the batch's pending bytes, plus add, against its
// quota.max_bytes. A unit that adds nothing is never refused; one that
// adds bytes is checked as its write is, also when the batch's earlier
// units shrank the repository by more (pending is negative): a
// repository over a lowered quota refuses growth until it is below it.
type UsageQuota struct{ Usage meta.Usage }

// CheckImport implements QuotaChecker.
func (q UsageQuota) CheckImport(ctx context.Context, repo config.Repository, pending, add int64) error {
	limit := repo.QuotaBytes()
	if add <= 0 || limit <= 0 {
		return nil
	}
	cur, err := q.Usage.GetUsage(ctx, repo.Name)
	if err != nil {
		return fmt.Errorf("meta: usage of %s: %w", repo.Name, err)
	}
	if used := cur.Bytes + pending; used+add > limit {
		return fmt.Errorf("%w: %w", ErrOverQuota, &meta.QuotaError{Repo: repo.Name, Used: used, Adding: add, Max: limit})
	}
	return nil
}

// EngineFunc builds the policy engine of a hosted or OCI repository of
// the target, whose effective configuration (the file and its runtime
// rules) is cfg.
type EngineFunc func(cfg *config.Config, repo config.Repository) (*policy.Engine, error)

// DefaultBatchSize is how many records import applies per batch.
const DefaultBatchSize = 500

// ImportOptions configures Import.
type ImportOptions struct {
	// Store and Blobs are the target's metadata and blob stores.
	Store meta.Store
	Blobs blob.Store
	// Config is the target's configuration file, validated.
	Config *config.Config
	// TrustedKeys, Sigstore and AllowUnsigned are Verify's.
	TrustedKeys   []ed25519.PublicKey
	Sigstore      *SigstoreTrust
	AllowUnsigned bool
	// Map imports the records of repository src under the target's
	// repository dst (ADR 0039, amendment of #167): for each key, every
	// record naming it is written to the repository named by its value,
	// which must exist in the target with the type and format the records
	// need. A bundle carrying runtime configuration is refused with a Map:
	// that configuration names repositories inside its specifications.
	Map map[string]string
	// CredentialEnv reads the environment the target's replicas run with,
	// for the check that the upstream credential variables of the
	// bundle's runtime repositories are set and usable there
	// (upstream.CheckRuntimeCredentials, ADR 0022). Nil skips the check:
	// the caller does not know that environment.
	CredentialEnv func(string) string
	// Credentials is the upstream_credentials.dir the target's replicas
	// have (ADR 0088), for the same check of the credentials the
	// repositories name. Nil: there is none. Without CredentialEnv it is
	// not looked at.
	Credentials *upstream.CredentialDir
	// OnConflict is the conflict mode; "" is ConflictFail.
	OnConflict OnConflict
	// SkipPublishPolicy turns the promote and publish stages off for the
	// run (an admin restoring a backup); IgnoreQuota lifts the quota
	// check. Both are recorded on the run and audited.
	SkipPublishPolicy bool
	IgnoreQuota       bool
	// ImportConfig applies the bundle's runtime rules and runtime
	// repositories, and ImportFederation (which needs ImportConfig) its
	// federation rules. Configuration decides who may read and write what
	// and where proxies fetch from, so without them a bundle that carries
	// any is refused at the preflight; an unsigned bundle's is refused
	// even with them.
	ImportConfig     bool
	ImportFederation bool
	// Engines builds the policy engines that judge hosted and OCI units;
	// it is required unless SkipPublishPolicy.
	Engines EngineFunc
	// Quota is the early quota check; nil is UsageQuota over Store.
	Quota QuotaChecker
	// Audit records the run and what it wrote and refused; nil records
	// nothing.
	Audit *audit.Recorder
	// Actor is who runs the import, recorded on the run; "" is "import".
	Actor string
	// PinTTL is the lifetime of the pins import takes (gc.pin_ttl); zero
	// is DefaultPinTTL.
	PinTTL time.Duration
	// BatchSize is the records per batch; zero is DefaultBatchSize.
	BatchSize int
	// TempDir holds the blob offset index; "" is the system's.
	TempDir string
	// Logger receives progress; nil discards.
	Logger *slog.Logger
	// Now is the clock; nil is time.Now.
	Now func() time.Time

	// beforeWrite runs before each batch is written, in tests (a crash
	// between batches, a GC sweep racing the import).
	beforeWrite func(kind string, batch int) error
}

// KindCounts are what import did with the records of one kind.
type KindCounts struct {
	// Written were written; Identical the target already held exactly.
	Written   int64 `json:"written"`
	Identical int64 `json:"identical"`
	// Conflicts differed and were skipped (ConflictSkip); Refused the
	// target's policy or quota refused, with the records depending on
	// them.
	Conflicts int64 `json:"conflicts"`
	Refused   int64 `json:"refused"`
	// Resumed were left out because the previous, unfinished run of the
	// bundle had committed them.
	Resumed int64 `json:"resumed"`
}

// Issue is one record import did not write: a conflict or a refusal.
type Issue struct {
	Kind string
	Key  []string
	Repo string
	// Reason says why: the differing fields of a conflict, the rule's
	// reason of a refusal.
	Reason string
	// Stage and Rule name a refusal's policy stage ("promote", "publish"
	// or "quota") and rule, or StageFormat and what the format refused.
	Stage, Rule string
}

// StageFormat and RuleRPMDocument are the Stage and Rule of the refusal
// of a hosted rpm repository's uploaded document (updateinfo, comps: ADR
// 0050) that is over the size an upload may have or is not the XML its
// path names: no policy rule, but what the format's own upload refuses.
const (
	StageFormat     = "format"
	RuleRPMDocument = "rpm.metadata_document"
)

func (i Issue) String() string {
	s := fmt.Sprintf("%s %q", i.Kind, i.Key)
	if i.Rule != "" {
		s += fmt.Sprintf(" refused by %s rule %s", i.Stage, i.Rule)
	}
	return s + ": " + i.Reason
}

// RefusalReason is the reason of a page's refusal as its caller keeps it
// (the puller's retry list, replication_refusals): the stage and rule
// that refused, then why.
func (i Issue) RefusalReason() string {
	switch {
	case i.Rule != "" && i.Rule != "-":
		return fmt.Sprintf("refused by %s rule %s: %s", i.Stage, i.Rule, i.Reason)
	case i.Stage != "":
		return i.Stage + ": " + i.Reason
	}
	return i.Reason
}

// ImportReport is what Import did.
type ImportReport struct {
	// RunID is the bundle_imports row of the run.
	RunID    int64
	BundleID string
	// KeyID is the key whose signature verified; Unsigned is set for an
	// unsigned bundle AllowUnsigned accepted.
	KeyID    string
	Unsigned bool
	// Resumed is set when the run continued an unfinished one.
	Resumed bool
	Counts  map[string]*KindCounts
	// Conflicts and Refusals are the records not written; DryRun the
	// would-be refusals of repositories in policy dry-run.
	Conflicts []Issue
	Refusals  []Issue
	DryRun    []Issue
	// BlobsWritten were copied from the bundle; BlobsPresent the target
	// held already.
	BlobsWritten, BlobsPresent int64
	// Since is the id of the bundle an incremental bundle builds on;
	// BaseImported says whether this target has a finished import of it.
	// A false BaseImported is a warning, not a refusal: the target may
	// have the base's content some other way, and the preflight has
	// checked every blob the bundle leaves out.
	Since        string
	BaseImported bool
}

func (r *ImportReport) count(kind string) *KindCounts {
	c := r.Counts[kind]
	if c == nil {
		c = &KindCounts{}
		r.Counts[kind] = c
	}
	return c
}

// seekableFile is what Import reads a bundle from: a file it can read in
// passes.
type seekableFile interface {
	io.ReaderAt
	io.Seeker
}

// Import applies the bundle in f to the target (ADR 0039 sections 4 to 6):
//
//  1. It verifies the whole bundle (Verify) and builds an on-disk index
//     of its blob entries; any failure refuses it with nothing written.
//  2. A preflight checks that every repository the records name exists in
//     the target with the right type and format, and that the bundle's
//     runtime configuration validates against the target's file;
//     ErrPreflight otherwise, with nothing written.
//  3. Under the cluster lock meta.LockBundleImport, it stores bundle.json
//     and bundle.sig as blobs, records the run in bundle_imports and
//     applies the records kind by kind in batches: it pins each digest,
//     copies the blobs the target lacks, drops records identical to the
//     target's rows, judges each remaining hosted or OCI unit by the
//     target's promote and publish stages and its quota, and writes the
//     batch through the store's write methods, which keep the source's
//     times and actors and run the client paths' invariant checks and
//     blob guard.
//
// Import never deletes. Re-running a finished import writes and judges
// nothing; re-running an interrupted one resumes after its last committed
// batch, and every write being an idempotent upsert, at most one batch is
// redone. A batch whose pins lapse before it commits is retried once.
func Import(ctx context.Context, f seekableFile, opts ImportOptions) (*ImportReport, error) {
	if opts.Store == nil || opts.Blobs == nil || opts.Config == nil {
		return nil, errors.New("bundle: import needs a metadata store, a blob store and the target's configuration")
	}
	if opts.Engines == nil && !opts.SkipPublishPolicy {
		return nil, errors.New("bundle: import needs policy engines unless publish policy is skipped")
	}
	if opts.OnConflict == "" {
		opts.OnConflict = ConflictFail
	}
	if _, err := ParseOnConflict(string(opts.OnConflict)); err != nil {
		return nil, err
	}
	if err := checkMap(opts.Map); err != nil {
		return nil, err
	}
	if opts.Quota == nil {
		opts.Quota = UsageQuota{Usage: opts.Store}
	}
	if opts.Actor == "" {
		opts.Actor = "import"
	}
	if opts.PinTTL <= 0 {
		opts.PinTTL = DefaultPinTTL
	}
	if opts.BatchSize <= 0 {
		opts.BatchSize = DefaultBatchSize
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	size, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNotSeekable, err)
	}

	idx, err := newBlobIndex(opts.TempDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = idx.close() }()
	vr, err := Verify(ctx, io.NewSectionReader(f, 0, size), VerifyOptions{TrustedKeys: opts.TrustedKeys,
		AllowUnsigned: opts.AllowUnsigned, Sigstore: opts.Sigstore, onBlob: idx.add})
	if err != nil {
		return nil, err
	}
	if err := idx.finish(); err != nil {
		return nil, err
	}
	im := &importer{opts: opts, mapped: map[string]bool{}, f: f, size: size, idx: idx, vr: vr,
		report:  &ImportReport{BundleID: vr.Manifest.BundleID, KeyID: vr.KeyID, Unsigned: vr.Unsigned, Counts: map[string]*KindCounts{}},
		refused: map[string]bool{}, engines: map[string]*policy.Engine{}, deferredClaims: map[string]meta.HostedClaim{}}
	defer im.closeEngines()
	// The lock is taken before the preflight reads the target's runtime
	// configuration, so another import cannot change it in between.
	unlock, ok, err := opts.Store.TryLock(ctx, meta.LockBundleImport)
	switch {
	case err != nil:
		return nil, fmt.Errorf("bundle: import lock: %w", err)
	case !ok:
		return nil, ErrLocked
	}
	defer unlock()
	ctx = meta.WithPinOwner(ctx, ImportPinOwner(vr.Manifest.BundleID))
	defer im.releasePins(context.WithoutCancel(ctx))
	if err := im.preflight(ctx); err != nil {
		return nil, err
	}
	if err := im.start(ctx); err != nil {
		return nil, err
	}
	err = im.apply(ctx)
	im.indexArrived(ctx)
	return im.finish(ctx, err)
}

// importer is one run of Import.
type importer struct {
	opts   ImportOptions
	f      io.ReaderAt
	size   int64
	idx    *blobIndex
	vr     *VerifyReport
	report *ImportReport
	run    meta.BundleImport

	// repos are the target's effective repositories by name, and eff its
	// effective configuration (the file and the runtime rules) once the
	// bundle's configuration records are applied.
	repos map[string]config.Repository
	eff   *config.Config
	// runtime are the bundle's configuration records, which the preflight
	// validated, by kind and name.
	runtime map[string]map[string]record.Record
	engines map[string]*policy.Engine
	// refused holds the units refused or failed, by refusedKey, so that
	// the records naming them are skipped.
	refused map[string]bool
	// pending is the net bytes admitted per repository in the current
	// batch and not yet written (QuotaChecker).
	pending map[string]int64
	// pendingNS is the same per namespace, by refusedKey(repo,
	// namespace), for the namespace limits (quota.namespaces).
	pendingNS map[string]int64
	// usedNS is the committed usage of each namespace the current batch
	// has asked about, by refusedKey(repo, namespace): one counter, read
	// once per batch, and again after a write of the batch changed it.
	usedNS map[string]int64
	// resv is what the plan being made reserved of pending and pendingNS
	// (judge); planRecord hands it to the plan.
	resv reservation
	// geff is the effective configuration the preflight validated the
	// bundle's groups against: eff with the runtime repositories a group
	// may name.
	geff *config.Config
	// deferredClaims are the bundle's name claims waiting for a version
	// of their name, by refusedKey(repo, name) (planClaim).
	deferredClaims map[string]meta.HostedClaim
	// resumeKind and resumeRecords are the position the previous run of
	// the bundle committed; -1 when not resuming.
	resumeKind    int
	resumeRecords int64
	osv           osvBuffer

	// batch is set for ApplyPage: no bundle file and no run; the caller
	// holds the blobs, pinned by pins.
	batch bool
	// merge is Page.Merge.
	merge bool
	pins  map[blob.Digest]blob.PinID
	// pageRepo is the repository of the page a batch applies.
	pageRepo string
	// retried is Page.Retried.
	retried func(kind string, key []string) (string, bool)

	// expected are the blobs an incremental bundle leaves to the target.
	expected map[blob.Digest]bool

	// arrived are the packages written or deleted that search is not told
	// of yet (indexArrived).
	arrived map[arrivedPackage]bool

	// mapped are the keys of opts.Map whose repository a record named.
	mapped map[string]bool
}

// checkMap refuses a repository renaming that is empty, names a repository
// twice as a source or a destination, or renames one to itself.
func checkMap(m map[string]string) error {
	dsts := map[string]string{}
	for src, dst := range m {
		switch {
		case src == "" || dst == "":
			return errors.New("bundle: import: a repository mapping needs a source and a destination name")
		case src == dst:
			return fmt.Errorf("bundle: import: repository %q is mapped to itself", src)
		}
		if prev, ok := dsts[dst]; ok {
			return fmt.Errorf("bundle: import: repositories %q and %q are both mapped to %q; each destination takes one source", min(prev, src), max(prev, src), dst)
		}
		dsts[dst] = src
	}
	return nil
}

// mapRepo is the name repo has in the target.
func (im *importer) mapRepo(repo string) string {
	if dst, ok := im.opts.Map[repo]; ok {
		im.mapped[repo] = true
		return dst
	}
	return repo
}

func refusedKey(parts ...string) string { return strings.Join(parts, "\x00") }

// ErrChanged is returned when the bundle file no longer matches what
// Verify checked: someone wrote it after verification.
var ErrChanged = errors.New("bundle: the file changed since it was verified")

// eachRecord streams the bundle's record parts in order and calls fn for
// each record with its kind's index and its position in the kind, from 1.
// Each part is read whole and checked against the verified manifest's
// part (path, size, SHA-256 and record count, in order) before any of
// its records is passed on: the file is read again after Verify, and
// what was not verified is never applied. It stops after the manifest's
// last part.
func (im *importer) eachRecord(ctx context.Context, fn func(kindIdx int, pos int64, rec record.Record) error) error {
	tr := tar.NewReader(io.NewSectionReader(im.f, 0, im.size))
	pos := map[string]int64{}
	parts := im.vr.Manifest.Records
	for i := 0; i < len(parts); {
		if err := ctx.Err(); err != nil {
			return err
		}
		h, err := tr.Next()
		if err != nil {
			return fmt.Errorf("%w: reading records: %w", ErrChanged, err)
		}
		if h.Name == MagicEntry {
			continue
		}
		want := parts[i]
		i++
		if h.Name != want.Path || h.Size != want.Size {
			return fmt.Errorf("%w: entry %q of %d bytes where the manifest has %q of %d", ErrChanged, h.Name, h.Size, want.Path, want.Size)
		}
		kind, _, ok := parsePartPath(h.Name)
		_, kindIdx, known := record.LookupKind(kind)
		if !ok || !known || kind != want.Kind {
			return fmt.Errorf("%w: %q is not a part of kind %s", ErrChanged, h.Name, want.Kind)
		}
		b, err := io.ReadAll(io.LimitReader(tr, MaxPart))
		if err != nil {
			return fmt.Errorf("%w: reading %s: %w", ErrChanged, h.Name, err)
		}
		if sum := sha256.Sum256(b); int64(len(b)) != want.Size || hex.EncodeToString(sum[:]) != want.SHA256 {
			return fmt.Errorf("%w: %s does not hash to the manifest's digest", ErrChanged, h.Name)
		}
		var recs []record.Record
		for line := range bytes.SplitSeq(bytes.TrimSuffix(b, []byte("\n")), []byte("\n")) {
			l, err := record.Decode(line, record.OpPut)
			switch {
			case err != nil:
				return fmt.Errorf("%w: %s: %w", ErrChanged, h.Name, err)
			case l.Kind != kind:
				return fmt.Errorf("%w: %s holds a %s record", ErrChanged, h.Name, l.Kind)
			}
			if len(im.opts.Map) > 0 {
				if record.NamesNoRepository(l.Rec) {
					return fmt.Errorf("%w: the bundle carries %s records, which name repositories inside their specifications and cannot be renamed; import the bundle without -map, or export the configuration separately", ErrPreflight, l.Kind)
				}
				record.RenameRepos(l.Rec, im.mapRepo)
				if p, ok := l.Rec.(*record.Promotion); ok && p.From == p.To {
					return fmt.Errorf("%w: the mapping makes promotion %q go from and to the same repository, %s", ErrPreflight, p.Origin, p.From)
				}
			}
			recs = append(recs, l.Rec)
		}
		if int64(len(recs)) != want.Count {
			return fmt.Errorf("%w: %s holds %d records, the manifest %d", ErrChanged, h.Name, len(recs), want.Count)
		}
		for _, rec := range recs {
			pos[kind]++
			if err := fn(kindIdx, pos[kind], rec); err != nil {
				return err
			}
		}
	}
	return nil
}

// blobReader opens d's content in the bundle.
func (im *importer) blobReader(d blob.Digest) (io.Reader, error) {
	off, n, ok, err := im.idx.lookup(d)
	switch {
	case err != nil:
		return nil, err
	case !ok:
		return nil, fmt.Errorf("bundle: blob %s is not in the bundle's index", d)
	case off+n > im.size:
		return nil, fmt.Errorf("%w: blob %s lies past the end of the file", errIndexCorrupt, d)
	}
	return io.NewSectionReader(im.f, off, n), nil
}

// importOptions are the run's options as bundle_imports records them.
type importOptions struct {
	OnConflict        OnConflict `json:"on_conflict"`
	SkipPublishPolicy bool       `json:"skip_publish_policy"`
	IgnoreQuota       bool       `json:"ignore_quota"`
	AllowUnsigned     bool       `json:"allow_unsigned"`
	ImportConfig      bool       `json:"import_config"`
	ImportFederation  bool       `json:"import_federation"`
	Selection         Selection  `json:"selection"`
	// SkipCredentialEnvCheck records that the run did not check the
	// upstream credential variables of runtime repositories
	// (ImportOptions.CredentialEnv nil). Omitted when false, so a run
	// recorded before the option existed still resumes with the check on.
	SkipCredentialEnvCheck bool `json:"skip_credential_env_check,omitempty"`
	// Map is the run's repository renaming (ImportOptions.Map), omitted
	// when empty so a run recorded before the option existed still resumes.
	Map map[string]string `json:"map,omitempty"`
}

// RunRenames returns the repository renaming (ImportOptions.Map) the run
// was made with; nil when it had none.
func RunRenames(run meta.BundleImport) (map[string]string, error) {
	var o importOptions
	if err := json.Unmarshal(run.Options, &o); err != nil {
		return nil, fmt.Errorf("bundle: the options of import run %d: %w", run.ID, err)
	}
	return o.Map, nil
}

// start stores the manifest and signature, finds an unfinished run of the
// same bundle to resume and records the new run.
func (im *importer) start(ctx context.Context) error {
	im.resumeKind = -1
	md, mpin, err := im.putBytes(ctx, im.vr.ManifestBytes)
	if err != nil {
		return fmt.Errorf("bundle: storing bundle.json: %w", err)
	}
	sd, spin, err := im.putBytes(ctx, im.vr.SignatureBytes)
	if err != nil {
		return fmt.Errorf("bundle: storing bundle.sig: %w", err)
	}
	o, err := json.Marshal(importOptions{OnConflict: im.opts.OnConflict, SkipPublishPolicy: im.opts.SkipPublishPolicy,
		IgnoreQuota: im.opts.IgnoreQuota, AllowUnsigned: im.vr.Unsigned, ImportConfig: im.opts.ImportConfig,
		ImportFederation: im.opts.ImportFederation, Selection: im.vr.Manifest.Selection,
		SkipCredentialEnvCheck: im.opts.CredentialEnv == nil, Map: im.opts.Map})
	if err != nil {
		return err
	}
	prev, err := im.opts.Store.ListBundleImports(ctx, im.vr.Manifest.BundleID, 1)
	if err != nil {
		return fmt.Errorf("bundle: previous runs: %w", err)
	}
	// A run resumes the previous one only with the same bundle bytes and
	// the same options; with others it is a new run from the start.
	if len(prev) == 1 && prev[0].State != meta.BundleImportDone && prev[0].ManifestDigest == md && prev[0].ProgressKind != "" &&
		sameJSON(prev[0].Options, o) {
		if _, k, ok := record.LookupKind(prev[0].ProgressKind); ok {
			im.resumeKind, im.resumeRecords, im.report.Resumed = k, prev[0].ProgressRecords, true
		}
	}
	im.run = meta.BundleImport{BundleID: im.vr.Manifest.BundleID, ManifestDigest: md, SignatureDigest: sd,
		ManifestPin: mpin, SignaturePin: spin, KeyID: im.vr.KeyID, Options: o, State: meta.BundleImportRunning,
		StartedAt: im.opts.Now(), Actor: im.opts.Actor}
	if im.run.ID, err = im.opts.Store.StartBundleImport(ctx, im.run); err != nil {
		return fmt.Errorf("bundle: recording the run: %w", err)
	}
	im.report.RunID = im.run.ID
	if im.opts.SkipPublishPolicy || im.opts.IgnoreQuota || im.vr.Unsigned {
		im.opts.Logger.WarnContext(ctx, "bundle import overrides", "bundle", im.run.BundleID,
			"skip_publish_policy", im.opts.SkipPublishPolicy, "ignore_quota", im.opts.IgnoreQuota, "unsigned", im.vr.Unsigned)
	}
	return nil
}

// ImportPinOwner is the owner of the pins an import of bundle id takes
// (meta.WithPinOwner). Import releases them after each batch it
// commits, and when it returns; an operator may release those of an
// import that was killed. A bundle id too long for an owner is cut to
// fit: imports run one at a time (LockBundleImport), so a cut owner
// cannot be another run's.
func ImportPinOwner(id string) string {
	o := "import:" + id
	if len(o) > meta.MaxPinOwner {
		o = strings.ToValidUTF8(o[:meta.MaxPinOwner], "")
	}
	return o
}

// releasePins releases the run's pins: those of the batches it has
// committed, whose references now hold their blobs, and of the run's
// manifest and signature, which its row references. A failure is
// logged: the pins expire.
func (im *importer) releasePins(ctx context.Context) {
	if _, err := im.opts.Store.ReleasePins(ctx, meta.PinOwner(ctx)); err != nil {
		im.opts.Logger.WarnContext(ctx, "bundle import: releasing its pins; they are left to expire", "bundle", im.vr.Manifest.BundleID, "err", err)
	}
}

// putBytes stores b as a blob under a pin of its own.
func (im *importer) putBytes(ctx context.Context, b []byte) (blob.Digest, blob.PinID, error) {
	d := blob.Sum(b)
	pin, _, err := im.opts.Store.PinBlob(ctx, d, im.opts.PinTTL)
	if err != nil {
		return d, 0, err
	}
	if _, err := im.opts.Blobs.Put(ctx, bytes.NewReader(b), d); err != nil {
		return d, 0, err
	}
	return d, pin, nil
}

// finish records the run's outcome and audits it.
func (im *importer) finish(ctx context.Context, runErr error) (*ImportReport, error) {
	im.run.State, im.run.FinishedAt = meta.BundleImportDone, im.opts.Now()
	if runErr != nil {
		im.run.State, im.run.Error = meta.BundleImportFailed, runErr.Error()
	}
	counts, err := json.Marshal(im.report.Counts)
	if err == nil {
		im.run.Counts = counts
		// A cancelled run is recorded with a context of its own.
		err = im.opts.Store.UpdateBundleImport(context.WithoutCancel(ctx), im.run)
	}
	im.auditRun(context.WithoutCancel(ctx), runErr)
	if runErr != nil {
		return im.report, errors.Join(runErr, err)
	}
	if err != nil {
		return im.report, fmt.Errorf("bundle: recording the run: %w", err)
	}
	return im.report, nil
}

// auditRun records the run's import event.
func (im *importer) auditRun(ctx context.Context, runErr error) {
	result := "done"
	if runErr != nil {
		result = "failed: " + runErr.Error()
	}
	var conflicts, refused, written int64
	for _, c := range im.report.Counts {
		conflicts += c.Conflicts
		refused += c.Refused
		written += c.Written
	}
	attrs := []slog.Attr{slog.Int64("run", im.run.ID), slog.String("key_id", im.vr.KeyID), slog.Bool("unsigned", im.vr.Unsigned),
		slog.String("on_conflict", string(im.opts.OnConflict)), slog.Bool("skip_publish_policy", im.opts.SkipPublishPolicy),
		slog.Bool("ignore_quota", im.opts.IgnoreQuota), slog.Bool("skip_credential_env_check", im.opts.CredentialEnv == nil), slog.Bool("resumed", im.report.Resumed), slog.Any("counts", im.report.Counts)}
	im.audit(ctx, "", audit.Activity{Action: meta.ActionImport,
		Coordinates: coord.Coordinates{Ecosystem: meta.AuditEcosystemBundle, Name: im.run.BundleID},
		Reason:      fmt.Sprintf("import of bundle %s %s: %d written, %d conflicts, %d refused", im.run.BundleID, result, written, conflicts, refused),
		Attrs:       attrs})
}

// audit records a, logging a failure.
func (im *importer) audit(ctx context.Context, repo string, a audit.Activity) {
	if im.opts.Audit == nil {
		return
	}
	if err := im.opts.Audit.Activity(ctx, audit.Request{Repo: repo, Principal: im.opts.Actor}, a); err != nil {
		im.opts.Logger.ErrorContext(ctx, "bundle import: audit", "action", a.Action, "err", err)
	}
}

// closeEngines releases the policy engines built for the run.
func (im *importer) closeEngines() {
	for _, e := range im.engines {
		e.Close()
	}
}

// engine returns repo's policy engine, built once per run.
func (im *importer) engine(repo config.Repository) (*policy.Engine, error) {
	if e, ok := im.engines[repo.Name]; ok {
		return e, nil
	}
	e, err := im.opts.Engines(im.eff, repo)
	if err != nil {
		return nil, fmt.Errorf("bundle: policy of repository %s: %w", repo.Name, err)
	}
	im.engines[repo.Name] = e
	return e, nil
}
