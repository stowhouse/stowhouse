package migrate

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/sync/errgroup"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/bundle"
	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/format/npm"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/netguard"
)

const (
	// DefaultConcurrency is how many units are read from the source at a
	// time.
	DefaultConcurrency = 4
	// MaxConcurrency bounds Options.Concurrency.
	MaxConcurrency = 64
	// A batch is written once it has batchUnits units, batchBytes stated
	// bytes or, of images, whose size the listing does not say,
	// batchImages.
	batchUnits  = 100
	batchImages = 8
	batchBytes  = 4 << 30
	// maxUnitFiles splits a version of very many files: the parts are
	// merged in the target.
	maxUnitFiles = 512
	// maxCachedDocs is how many packuments and index files are kept for
	// the versions that follow.
	maxCachedDocs = 8
	// progressEvery is how often a long run says where it is.
	progressEvery = time.Minute
)

// ErrLocked is returned when an import or another migration holds the
// cluster lock.
var ErrLocked = errors.New("migrate: an import or another migration is running")

// UpstreamCredential names the environment variables of the server that
// hold a proxy's upstream credentials: a username and password, or a bearer
// token.
type UpstreamCredential struct{ UsernameEnv, PasswordEnv, TokenEnv string }

// Options configure Run.
type Options struct {
	Source Source
	Client *Client
	Store  meta.Store
	// Blobs is the target's blob store, which pins what it is given in
	// Store.
	Blobs  blob.Store
	Config *config.Config
	// Engines judge hosted content, as an import's do.
	Engines bundle.EngineFunc
	Audit   *audit.Recorder
	PinTTL  time.Duration

	// Repos are the source repositories to migrate; none is all.
	Repos []string
	// Map renames source repositories.
	Map map[string]string
	// UpstreamCredentials are by source repository.
	UpstreamCredentials map[string]UpstreamCredential
	// Apply writes. Without it Run plans.
	Apply bool
	// DefinitionsOnly leaves the content out.
	DefinitionsOnly bool
	// OnConflict is bundle.ConflictSkip (also when empty) or
	// bundle.ConflictReplace.
	OnConflict        bundle.OnConflict
	SkipPublishPolicy bool
	IgnoreQuota       bool
	// Concurrency is DefaultConcurrency when zero.
	Concurrency int

	// Detail is called with every item, one at a time. Nil skips it.
	Detail func(Item) error
	Logger *slog.Logger
	Now    func() time.Time
	// Resolver resolves upstream hosts for the address check of a proxy's
	// definition. Nil is net.DefaultResolver.
	Resolver netguard.Resolver
}

type run struct {
	o      *Options
	src    Source
	client *Client
	rec    *recorder
	owner  string
	layers *digestLocks
}

// Run plans or applies a migration. The report is returned with an error as
// well, with what was done until then.
func Run(ctx context.Context, o Options) (*Report, error) {
	switch {
	case o.Source == nil || o.Client == nil || o.Store == nil || o.Config == nil:
		return nil, errors.New("migrate: a source, its client, a metadata store and a configuration are required")
	case o.Apply && !o.DefinitionsOnly && (o.Blobs == nil || o.Engines == nil && !o.SkipPublishPolicy):
		return nil, errors.New("migrate: applying needs a blob store and policy engines")
	case o.OnConflict != "" && o.OnConflict != bundle.ConflictSkip && o.OnConflict != bundle.ConflictReplace:
		return nil, fmt.Errorf("migrate: conflict mode %q is not skip or replace", o.OnConflict)
	case o.Concurrency < 0 || o.Concurrency > MaxConcurrency:
		return nil, fmt.Errorf("migrate: the concurrency must be 1 to %d", MaxConcurrency)
	}
	if o.Concurrency == 0 {
		o.Concurrency = DefaultConcurrency
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	id := make([]byte, 8)
	if _, err := rand.Read(id); err != nil {
		return nil, fmt.Errorf("migrate: %w", err)
	}
	rep := &Report{Product: o.Source.Product(), Applied: o.Apply}
	r := &run{o: &o, src: o.Source, client: o.Client, rec: &recorder{rep: rep, detail: o.Detail},
		owner: "migrate/" + hex.EncodeToString(id), layers: &digestLocks{m: map[blob.Digest]*digestLock{}}}
	var err error
	if rep.Version, err = r.src.Ping(ctx); err != nil {
		return rep, err
	}
	if o.Apply {
		unlock, ok, err := o.Store.TryLock(ctx, meta.LockBundleImport)
		if err != nil {
			return rep, fmt.Errorf("migrate: %w", err)
		}
		if !ok {
			return rep, ErrLocked
		}
		defer unlock()
		r.auditStart(ctx)
	}
	repos, err := r.src.Repositories(ctx)
	if err != nil {
		return rep, err
	}
	slices.SortFunc(repos, func(a, b SourceRepo) int { return strings.Compare(a.Name, b.Name) })
	svc, err := admin.New(admin.Options{Config: o.Config, Store: o.Store, Search: o.Store, Now: o.Now, Logger: o.Logger, Resolver: o.Resolver})
	if err != nil {
		return rep, fmt.Errorf("migrate: %w", err)
	}
	p := &planner{o: &o, admin: svc, format: r.src.Format, existing: map[string]admin.Repository{}}
	existing, err := svc.List(ctx)
	if err != nil {
		return rep, fmt.Errorf("migrate: listing the target's repositories: %w", err)
	}
	for _, e := range existing {
		p.existing[e.Name] = e
	}
	if rep.Repositories, err = p.planRepositories(ctx, repos); err != nil {
		return rep, err
	}
	if o.Apply {
		if err := p.create(ctx, rep.Repositories, r.actor("")); err != nil {
			return rep, err
		}
	}
	if o.DefinitionsOnly {
		return rep, nil
	}
	for _, rr := range rep.Repositories {
		if rr.Type != config.TypeHosted || rr.Action == ActionSkip || o.Apply && rr.Action == ActionFile {
			continue
		}
		var target config.Repository
		if rr.Action == ActionExists {
			target = p.existing[rr.Target].Config
		} else {
			target = rr.Definition.WithDefaults()
		}
		if err := r.content(ctx, rr, target); err != nil {
			return rep, err
		}
	}
	return rep, r.rec.failure()
}

// auditStart records that a run may write, and which checks it was told to
// leave out. It is recorded first, so that a run that is killed has it too;
// what is written has events of its own.
func (r *run) auditStart(ctx context.Context) {
	if r.o.Audit == nil {
		return
	}
	reason := "started a migration from " + r.src.Product()
	if r.o.SkipPublishPolicy {
		reason += ", publish policy skipped"
	}
	if r.o.IgnoreQuota {
		reason += ", quota ignored"
	}
	if err := r.o.Audit.Activity(ctx, audit.Request{Principal: r.actor("")}, audit.Activity{Action: meta.ActionImport,
		Coordinates: coord.Coordinates{Ecosystem: meta.AuditEcosystemBundle, Name: r.actor("")}, Reason: reason,
		Attrs: []slog.Attr{slog.Bool("skip_publish_policy", r.o.SkipPublishPolicy), slog.Bool("ignore_quota", r.o.IgnoreQuota)}}); err != nil {
		r.o.Logger.ErrorContext(ctx, "migrate: audit", "err", err)
	}
}

// actor is who wrote something: the migration, with the source's account
// where that is a name that can be stored and shown.
func (r *run) actor(by string) string {
	a := "migrate:" + r.src.Product()
	if by == "" || len(by) > 128 || strings.ContainsFunc(by, func(c rune) bool { return !unicode.IsGraphic(c) || c == unicode.ReplacementChar }) {
		return a
	}
	return a + "/" + by
}

// when is a time the source states, or now for one it does not or that has
// not come: the target's age rules read it.
func (r *run) when(t time.Time) time.Time {
	now := r.o.Now()
	if t.IsZero() || t.After(now) {
		return now
	}
	return t
}

// repoRun is the replay of one repository.
type repoRun struct {
	*run
	source   string
	target   config.Repository
	counts   *Counts
	lay      layout
	planOnly bool
	// known is whether the target has the repository, and so may hold
	// content of it.
	known bool

	batch      []*unit
	batchBytes int64
	batches    int
	logged     time.Time

	mu   sync.Mutex
	pins map[blob.Digest]blob.PinID
	docs map[string]*cachedDoc
	// order are the keys of docs, oldest first.
	order []string
}

func (r *repoRun) item(status, path, reason string, size int64) {
	r.rec.add(r.counts, Item{Repo: r.source, Path: path, Status: status, Reason: reason}, size)
}

func (r *repoRun) pin(d blob.Digest, id blob.PinID) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pins[d] = id
}

// content replays, or plans, what one hosted repository holds. An error of
// the source about this repository alone is reported and does not stop the
// others.
func (r *run) content(ctx context.Context, rr *RepoReport, target config.Repository) error {
	rr.Content = &Counts{}
	rp := &repoRun{run: r, source: rr.Source.Name, target: target, counts: rr.Content, planOnly: !r.o.Apply,
		known: r.o.Apply || rr.Action == ActionExists, logged: r.o.Now(),
		pins: map[blob.Digest]blob.PinID{}, docs: map[string]*cachedDoc{}, lay: layouts[target.Format](r.src.Product(), target)}
	r.o.Logger.InfoContext(ctx, "migrate: reading a repository", "source", rp.source, "target", target.Name)
	err := rp.replay(ctx)
	if err != nil && !fatal(err) && ctx.Err() == nil && r.rec.failure() == nil {
		rp.item(StatusFailed, "", "the listing stopped: "+oneLine(err), 0)
		err = nil
	}
	c := rr.Content
	r.o.Logger.InfoContext(ctx, "migrate: repository done", "source", rp.source, "files", c.Files, "held", c.Held, "copied", c.Copied,
		"planned", c.Planned, "conflicts", c.Conflicts, "refused", c.Refused, "failed", c.Failed)
	return err
}

func (r *repoRun) replay(ctx context.Context) error {
	var cur *unit
	err := r.src.Files(ctx, r.source, func(f SourceFile) error {
		if err := r.rec.failure(); err != nil {
			return err
		}
		p := r.lay.place(f)
		if p.generated {
			r.rec.generated(r.counts)
			return nil
		}
		if !p.ref {
			r.rec.listed(r.counts, f.Size)
		}
		switch {
		case p.unsupported != "":
			r.item(StatusUnsupported, f.Path, p.unsupported, f.Size)
			return nil
		case !f.Sums.strong() && p.image == nil:
			// Nothing to check the bytes against.
			if !p.ref {
				r.item(StatusFailed, f.Path, "the source states no SHA-1, SHA-256 or SHA-512 of it", f.Size)
			}
			return nil
		case p.deferred:
			return nil
		}
		if cur != nil && (cur.files[0].key != p.key || len(cur.files) >= maxUnitFiles) {
			if err := r.add(ctx, cur); err != nil {
				return err
			}
			cur = nil
		}
		if cur == nil {
			cur = &unit{name: p.name, version: p.version, image: p.image}
		}
		cur.files = append(cur.files, &placed{SourceFile: f, placement: p})
		return nil
	})
	// What was listed before an error is still worth writing.
	if cur != nil && (err == nil || !fatal(err)) {
		err = errors.Join(err, r.add(ctx, cur))
	}
	if err == nil || !fatal(err) {
		err = errors.Join(err, r.flush(ctx))
	}
	if err != nil {
		return err
	}
	if f, ok := r.lay.(finisher); ok {
		if err := f.finish(ctx, r, func(u *unit) error { return r.add(ctx, u) }); err != nil {
			return err
		}
	}
	return r.flush(ctx)
}

// add puts u in the batch and writes the batch when it is full.
func (r *repoRun) add(ctx context.Context, u *unit) error {
	r.batch = append(r.batch, u)
	for _, f := range u.files {
		r.batchBytes += max(f.Size, 0)
	}
	if len(r.batch) >= batchUnits || r.batchBytes >= batchBytes || u.image != nil && len(r.batch) >= batchImages {
		return r.flush(ctx)
	}
	return nil
}

// flush reads the batch's units from the source, writes what the target
// does not hold in one page, and releases the page's pins.
func (r *repoRun) flush(ctx context.Context) error {
	batch := r.batch
	r.batch, r.batchBytes = nil, 0
	if len(batch) == 0 {
		return nil
	}
	r.batches++
	owner := fmt.Sprintf("%s/%s/%d", r.owner, r.target.Name, r.batches)
	bctx := meta.WithPinOwner(ctx, owner)
	built := make([]*builtUnit, len(batch))
	g, gctx := errgroup.WithContext(bctx)
	g.SetLimit(r.o.Concurrency)
	for i, u := range batch {
		g.Go(func() error {
			b, err := r.read(gctx, u)
			built[i] = b
			return err
		})
	}
	err := g.Wait()
	if err == nil && !r.planOnly {
		if built = slices.DeleteFunc(built, func(b *builtUnit) bool { return b == nil }); len(built) > 0 {
			err = r.write(bctx, built)
		}
	}
	if !r.planOnly {
		r.mu.Lock()
		clear(r.pins)
		r.mu.Unlock()
		if _, rerr := r.o.Store.ReleasePins(context.WithoutCancel(ctx), owner); rerr != nil {
			r.o.Logger.ErrorContext(ctx, "migrate: releasing pins (they expire by themselves)", "owner", owner, "err", rerr)
		}
	}
	if now := r.o.Now(); now.Sub(r.logged) >= progressEvery {
		r.logged = now
		r.rec.mu.Lock()
		c := *r.counts
		r.rec.mu.Unlock()
		r.o.Logger.InfoContext(ctx, "migrate: progress", "source", r.source, "files", c.Files, "held", c.Held, "copied", c.Copied,
			"bytes", c.CopiedBytes, "failed", c.Failed)
	}
	return err
}

// builtUnit is a unit ready to be written.
type builtUnit struct {
	*unit
	recs []record.Record
	desc format.Description
}

// read decides which files of u the target lacks and, when applying, reads
// them. It returns nil when there is nothing to write.
func (r *repoRun) read(ctx context.Context, u *unit) (*builtUnit, error) {
	if len(u.files) > 0 && !slices.ContainsFunc(u.files, func(f *placed) bool { return !f.ref }) {
		r.rec.listed(r.counts, u.files[0].Size)
		r.item(StatusUnsupported, u.files[0].Path, "the source lists nothing for it to belong to", u.files[0].Size)
		return nil, nil
	}
	if err := r.dropHeld(ctx, u); err != nil {
		return nil, err
	}
	if u.tags == nil && !slices.ContainsFunc(u.files, func(f *placed) bool { return !f.ref }) {
		return nil, nil
	}
	if r.planOnly {
		for _, f := range u.files {
			if !f.ref {
				r.item(StatusPlanned, f.Path, "", f.Size)
			}
		}
		return nil, nil
	}
	if u.image == nil {
		if err := r.download(ctx, u); err != nil {
			return nil, err
		}
		if u.tags == nil && !slices.ContainsFunc(u.files, func(f *placed) bool { return !f.ref }) {
			return nil, nil
		}
	}
	recs, desc, err := r.lay.build(ctx, r, u)
	if err == nil {
		for _, rec := range recs {
			if err = rec.Validate(); err != nil {
				break
			}
		}
	}
	var conflict *conflictError
	switch {
	case err == nil:
		return &builtUnit{unit: u, recs: recs, desc: desc}, nil
	case fatal(err) || ctx.Err() != nil:
		return nil, err
	case errors.As(err, &conflict):
		r.unit(u, StatusConflict, conflict.reason)
	case errors.Is(err, errUnsupported):
		r.unit(u, StatusUnsupported, oneLine(err))
	default:
		r.unit(u, StatusFailed, oneLine(err))
	}
	return nil, nil
}

// unit records one outcome for every file or tag of u.
func (r *repoRun) unit(u *unit, status, reason string) {
	for _, f := range u.files {
		if f.ref {
			continue
		}
		size := f.Size
		if f.st != nil {
			size = f.st.size
		}
		if u.image != nil && status == StatusCopied {
			size = u.bytes
		}
		r.item(status, f.Path, reason, size)
	}
}

// dropHeld takes the files the target holds out of u, and those it holds
// with other content unless they are to be replaced.
func (r *repoRun) dropHeld(ctx context.Context, u *unit) error {
	if !r.known {
		return nil
	}
	replace := r.o.OnConflict == bundle.ConflictReplace
	if u.image != nil {
		held, conflict, err := r.heldImage(ctx, u)
		switch {
		case err != nil:
			return err
		case held:
			r.unit(u, StatusHeld, "")
			u.files = nil
		case conflict != "" && !replace:
			r.unit(u, StatusConflict, conflict)
			u.files = nil
		}
		return nil
	}
	var kept []*placed
	for _, f := range u.files {
		if f.ref {
			kept = append(kept, f)
			continue
		}
		paths := f.guesses
		if f.target != "" {
			paths = []string{f.target}
		}
		drop := false
		for _, p := range paths {
			have, err := r.o.Store.GetHostedFile(ctx, r.target.Name, p)
			if errors.Is(err, meta.ErrNotFound) {
				continue
			}
			if err != nil {
				return inStore("looking for "+p, err)
			}
			switch equal, known := same(f.Sums, f.Size, have); {
			case equal && known:
				r.item(StatusHeld, f.Path, "", f.Size)
				r.arrived(u.name)
				drop = true
			case f.target != "" && !replace:
				r.item(StatusConflict, f.Path, "the target holds other content under the path", f.Size)
				drop = true
			}
			if drop {
				break
			}
		}
		if !drop {
			kept = append(kept, f)
		}
	}
	u.files = kept
	return nil
}

// arrived tells the layout that the target holds a version of name.
func (r *repoRun) arrived(name string) {
	if l, ok := r.lay.(interface{ arrived(string) }); ok && !r.planOnly {
		l.arrived(name)
	}
}

// download stores the files of u. One the source cannot supply is reported
// and left out.
func (r *repoRun) download(ctx context.Context, u *unit) error {
	var kept []*placed
	for _, f := range u.files {
		if f.ref {
			kept = append(kept, f)
			continue
		}
		req, err := r.src.File(r.source, f.Path)
		if err == nil {
			f.st, err = r.fetch(ctx, req, f.Sums, f.Size, r.target.Hosted.MaxUploadBytes)
		}
		switch {
		case err == nil:
			r.pin(f.st.digest, f.st.pin)
			kept = append(kept, f)
		case fatal(err) || ctx.Err() != nil:
			return err
		default:
			r.item(StatusFailed, f.Path, oneLine(err), f.Size)
		}
	}
	u.files = kept
	return nil
}

func recordKey(kind string, key []string) string { return kind + "\x00" + strings.Join(key, "\x00") }

// write applies the units' records in one page. When the page is refused as
// a whole, for one record that does not fit, the units are applied one by
// one, so that only that one fails.
func (r *repoRun) write(ctx context.Context, units []*builtUnit) error {
	byKey := map[string][]*builtUnit{}
	var lines []record.Line
	for i, u := range units {
		for _, rec := range u.recs {
			k := recordKey(rec.Kind(), rec.Key())
			if _, ok := rec.(*record.HostedVersion); ok && len(byKey[k]) > 0 {
				// Two files of one version from two places: the second
				// is merged into what the first wrote.
				if err := r.write(ctx, units[:i]); err != nil {
					return err
				}
				return r.write(ctx, units[i:])
			}
			if len(byKey[k]) == 0 {
				lines = append(lines, record.Line{Kind: rec.Kind(), V: 1, Op: record.OpPut, Rec: rec})
			}
			byKey[k] = append(byKey[k], u)
		}
	}
	r.mu.Lock()
	pins := maps.Clone(r.pins)
	r.mu.Unlock()
	rep, err := bundle.ApplyPage(ctx, bundle.PageOptions{Store: r.o.Store, Blobs: r.o.Blobs, Config: r.o.Config, Engines: r.o.Engines,
		Audit: r.o.Audit, Logger: r.o.Logger, Now: r.o.Now},
		bundle.Page{Repo: r.target.Name, Lines: lines, Pins: pins, Actor: r.actor(""), SkipPublishPolicy: r.o.SkipPublishPolicy,
			Merge: true, OnConflict: r.o.OnConflict, IgnoreQuota: r.o.IgnoreQuota})
	switch {
	case err == nil:
	case ctx.Err() != nil:
		return ctx.Err()
	case len(units) > 1:
		for _, u := range units {
			if err := r.write(ctx, []*builtUnit{u}); err != nil {
				return err
			}
		}
		return nil
	case errors.Is(err, bundle.ErrPage) || errors.Is(err, meta.ErrInvalid):
		if units[0].tags != nil {
			r.item(StatusFailed, units[0].name, "its dist-tags: "+oneLine(err), 0)
		}
		r.unit(units[0].unit, StatusFailed, oneLine(err))
		return nil
	default:
		return inStore("writing to "+r.target.Name, err)
	}
	return r.settle(ctx, units, byKey, rep)
}

// settle reports what became of each unit of a page.
func (r *repoRun) settle(ctx context.Context, units []*builtUnit, byKey map[string][]*builtUnit, rep *bundle.PageReport) error {
	type outcome struct{ status, reason string }
	outcomes := map[*builtUnit]outcome{}
	for _, l := range []struct {
		status string
		issues []bundle.Issue
	}{{StatusConflict, rep.Conflicts}, {StatusRefused, rep.Refusals}} {
		for _, is := range l.issues {
			for _, u := range byKey[recordKey(is.Kind, is.Key)] {
				reason := issueReason(is)
				if u.tags != nil {
					r.item(l.status, u.name+"@"+is.Key[len(is.Key)-1], reason, 0)
				}
				// A refusal of the version itself says more than one of
				// what depends on it.
				if have, ok := outcomes[u]; !ok || have.status == l.status && is.Stage != "dependency" && strings.HasPrefix(have.reason, "dependency") {
					outcomes[u] = outcome{l.status, reason}
				}
			}
		}
	}
	for _, u := range units {
		out, bad := outcomes[u]
		switch {
		case bad && u.tags == nil:
			r.unit(u.unit, out.status, out.reason)
			continue
		case u.tags != nil:
			var refused int64
			for _, is := range slices.Concat(rep.Conflicts, rep.Refusals) {
				if slices.Contains(byKey[recordKey(is.Kind, is.Key)], u) {
					refused++
				}
			}
			r.rec.mu.Lock()
			r.counts.Tags += int64(len(u.tags)) - refused
			r.rec.mu.Unlock()
			continue
		}
		r.unit(u.unit, StatusCopied, "")
		r.arrived(u.name)
		if u.desc.Name == "" {
			continue
		}
		if err := r.o.Store.PutSearchEntry(ctx, u.desc.Entry(r.target.Name, r.target.Ecosystem(), r.o.Now())); err != nil {
			// As after a publish: the content is there, search is not
			// told.
			r.o.Logger.ErrorContext(ctx, "migrate: search index", "repo", r.target.Name, "name", u.desc.Name, "err", err)
		}
	}
	return nil
}

func issueReason(is bundle.Issue) string {
	reason := is.Reason
	if is.Stage != "" {
		rule := ""
		if is.Rule != "" && is.Rule != "-" {
			rule = " (rule " + is.Rule + ")"
		}
		reason = is.Stage + rule + ": " + reason
	}
	return strings.Join(strings.Fields(reason), " ")
}

// cachedDoc is a document several units read.
type cachedDoc struct {
	once sync.Once
	b    []byte
	err  error
}

// doc returns the answer to req, kept for the units after this one.
func (r *repoRun) doc(ctx context.Context, req request) ([]byte, error) {
	r.mu.Lock()
	d := r.docs[req.path]
	if d == nil {
		if len(r.order) >= maxCachedDocs {
			delete(r.docs, r.order[0])
			r.order = r.order[1:]
		}
		d = &cachedDoc{}
		r.docs[req.path] = d
		r.order = append(r.order, req.path)
	}
	r.mu.Unlock()
	d.once.Do(func() { d.b, _, d.err = r.client.getBytes(ctx, req, maxJSONBytes) })
	return d.b, d.err
}

func (r *repoRun) packument(ctx context.Context, name string) ([]byte, error) {
	return r.doc(ctx, r.src.Packument(r.source, npm.PackumentPath(name)))
}

func sortedKeys[V any](m map[string]V) []string { return slices.Sorted(maps.Keys(m)) }

// digestLocks lets one goroutine at a time work on a digest.
type digestLocks struct {
	mu sync.Mutex
	m  map[blob.Digest]*digestLock
}

type digestLock struct {
	mu      sync.Mutex
	waiters int
}

func (l *digestLocks) lock(d blob.Digest) (unlock func()) {
	l.mu.Lock()
	k := l.m[d]
	if k == nil {
		k = &digestLock{}
		l.m[d] = k
	}
	k.waiters++
	l.mu.Unlock()
	k.mu.Lock()
	return func() {
		k.mu.Unlock()
		l.mu.Lock()
		defer l.mu.Unlock()
		if k.waiters--; k.waiters == 0 {
			delete(l.m, d)
		}
	}
}
