// Package trash is the trash can of hosted repositories (ADR 0137): it
// decides which deletes keep what they remove, restores and purges
// entries, and runs the job that purges expired ones. The store does the
// moving (meta.Trash, meta.WithTrash); this package holds the policy, the
// audit events and the metrics around it.
package trash

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/jobs"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/metrics"
)

var (
	// ErrNotFound is wrapped by errors for an entry that does not exist,
	// or is not of the repository asked through.
	ErrNotFound = errors.New("trash entry not found")
	// ErrRepository is wrapped by the error of a restore into a
	// repository that cannot take it: it does not exist, is not hosted,
	// or is a replication target.
	ErrRepository = errors.New("the entry's repository cannot take a restore")
	// ErrConflict is wrapped by the error of a restore that would replace
	// something: a path of the entry holds a file, or its version was
	// published again.
	ErrConflict = errors.New("restore conflicts with what the repository holds")
)

// Store is what the service needs of the metadata store.
type Store interface {
	meta.Trash
	meta.Locker
}

// Auditor records the service's events. *audit.Recorder implements it.
type Auditor interface {
	Activity(ctx context.Context, req audit.Request, a audit.Activity) error
}

// Options configure a Service.
type Options struct {
	// Config is the validated file configuration, whose trash block the
	// service applies. Required.
	Config *config.Config
	// Store holds the entries and provides the purge job's lock.
	// Required.
	Store Store
	// Repository returns the effective configuration of a repository, file
	// or runtime, by name. Required.
	Repository func(name string) (config.Repository, bool)
	// Audit records moves, restores and purges. Nil records none.
	Audit Auditor
	// Metrics registers the trash metrics. Nil registers none.
	Metrics *metrics.Registry
	// Restored is called after a restore put content back into repo
	// under name, to index it for search again. Nil does nothing.
	Restored func(ctx context.Context, repo config.Repository, name string)
	// Now is the clock. Nil means time.Now.
	Now func() time.Time
	// Logger receives failures that do not fail an operation. Nil
	// discards.
	Logger *slog.Logger
	// Jobs records each run of the purge job (ADR 0116). Nil records
	// none.
	Jobs *jobs.Recorder
}

// Service is the trash can. It is safe for concurrent use.
type Service struct {
	cfg      *config.Config
	store    Store
	repo     func(name string) (config.Repository, bool)
	audit    Auditor
	m        *trashMetrics
	restored func(ctx context.Context, repo config.Repository, name string)
	now      func() time.Time
	log      *slog.Logger
	jobs     *jobs.Recorder
}

// New checks o and returns a Service.
func New(o Options) (*Service, error) {
	switch {
	case o.Config == nil:
		return nil, errors.New("trash: Options.Config is required")
	case o.Store == nil:
		return nil, errors.New("trash: Options.Store is required")
	case o.Repository == nil:
		return nil, errors.New("trash: Options.Repository is required")
	}
	s := &Service{cfg: o.Config, store: o.Store, repo: o.Repository, audit: o.Audit, restored: o.Restored, now: o.Now, log: o.Logger, jobs: o.Jobs}
	if o.Metrics != nil {
		s.m = newMetrics(o.Metrics)
	}
	if s.now == nil {
		s.now = time.Now
	}
	if s.log == nil {
		s.log = slog.New(slog.DiscardHandler)
	}
	return s, nil
}

// Interval is the time between runs of the purge job.
func (s *Service) Interval() time.Duration { return s.cfg.Trash.PurgeInterval.Std() }

// Enabled reports whether a delete in repo keeps what it removes, and for
// how long.
func (s *Service) Enabled(repo string) (time.Duration, bool) {
	r, ok := s.repo(repo)
	if !ok {
		return 0, false
	}
	return s.cfg.TrashFor(r)
}

// Context returns ctx for a delete in repo by actor, for cause (a
// meta.TrashCause constant): carrying the intent that makes the store keep
// what the delete removes, when the trash is on for repo, and ctx itself
// otherwise. A nil Service returns ctx.
func (s *Service) Context(ctx context.Context, repo, actor, cause string) context.Context {
	if s == nil {
		return ctx
	}
	keep, on := s.Enabled(repo)
	if !on {
		return ctx
	}
	return meta.WithTrash(ctx, meta.TrashIntent{Actor: actor, Cause: cause, Retention: keep, Now: s.now()})
}

// Moved records that a delete made under ctx, which Context returned,
// removed files of c: one ActionTrashMove event and the metric, when ctx
// carries an intent and there are files; nothing otherwise, so a caller
// need not ask whether the trash is on.
func (s *Service) Moved(ctx context.Context, req audit.Request, c coord.Coordinates, files []meta.HostedFile) {
	var size int64
	for _, f := range files {
		size += f.Size
	}
	s.MovedFiles(ctx, req, c, len(files), size)
}

// MovedFiles is Moved for a caller that knows only how many files of
// which size the delete removed.
func (s *Service) MovedFiles(ctx context.Context, req audit.Request, c coord.Coordinates, files int, size int64) {
	if s == nil || files == 0 {
		return
	}
	intent, on, err := meta.TrashFrom(ctx)
	if err != nil || !on {
		return
	}
	s.m.moved(intent.Cause)
	until := intent.Now.Add(intent.Retention).UTC().Format(time.RFC3339)
	s.record(ctx, req, audit.Activity{Action: meta.ActionTrashMove, Coordinates: c,
		Reason: fmt.Sprintf("moved %s to the trash until %s", c, until),
		Attrs:  []slog.Attr{slog.String("cause", intent.Cause), slog.Int("files", files), slog.Int64("size", size), slog.String("expires", until)}})
}

func (s *Service) record(ctx context.Context, req audit.Request, a audit.Activity) {
	if s.audit == nil {
		return
	}
	if err := s.audit.Activity(ctx, req, a); err != nil {
		s.log.LogAttrs(ctx, slog.LevelError, "trash: audit", slog.String("action", a.Action), slog.String("repo", req.Repo),
			slog.String("coords", a.Coordinates.String()), slog.String("error", err.Error()))
	}
}

// coords are e's coordinates for an audit event: in its repository's
// ecosystem, or in meta.AuditEcosystemTrash when the repository is gone.
func (s *Service) coords(e meta.TrashEntry) coord.Coordinates {
	eco := meta.AuditEcosystemTrash
	if r, ok := s.repo(e.Repo); ok {
		eco = r.Ecosystem()
	}
	return e.Coordinates(eco)
}

func entryAttrs(e meta.TrashEntry) []slog.Attr {
	return []slog.Attr{slog.Int64("entry", e.ID), slog.Int("files", e.Files), slog.Int64("size", e.Size),
		slog.String("deleted_by", e.DeletedBy), slog.String("cause", e.Cause), slog.Time("deleted_at", e.DeletedAt)}
}

// List returns the entries matching f, newest first, without content.
func (s *Service) List(ctx context.Context, f meta.TrashFilter) ([]meta.TrashEntry, error) {
	es, err := s.store.ListTrash(ctx, f)
	if err != nil {
		return nil, fmt.Errorf("trash: list: %w", err)
	}
	return es, nil
}

// Get returns the entry id of repo with its content, or an error wrapping
// ErrNotFound.
func (s *Service) Get(ctx context.Context, repo string, id int64) (meta.TrashEntry, error) {
	e, err := s.store.GetTrashEntry(ctx, id)
	if err == nil && e.Repo != repo {
		return meta.TrashEntry{}, fmt.Errorf("trash: entry %d of %q: %w", id, repo, ErrNotFound)
	}
	if err != nil {
		return meta.TrashEntry{}, storeErr(err, "entry %d of %q", id, repo)
	}
	return e, nil
}

// Usage returns what each repository holds in the trash.
func (s *Service) Usage(ctx context.Context) ([]meta.TrashUsage, error) {
	us, err := s.store.TrashUsage(ctx)
	if err != nil {
		return nil, fmt.Errorf("trash: usage: %w", err)
	}
	return us, nil
}

// Restore puts the entry id of repo back, as actor, and audits it. The
// restore replaces nothing (ErrConflict), counts against the repository's
// quotas (a *meta.QuotaError) and drops the cached policy decisions of
// what it restores, so the repository's rules judge it again when it is
// next asked for.
func (s *Service) Restore(ctx context.Context, actor, repo string, id int64) (meta.TrashRestored, error) {
	r, ok := s.repo(repo)
	switch {
	case !ok || r.Type != config.TypeHosted:
		return meta.TrashRestored{}, fmt.Errorf("trash: restore entry %d: %q is not a hosted repository: %w", id, repo, ErrRepository)
	case !config.TrashCovers(r):
		return meta.TrashRestored{}, fmt.Errorf("trash: restore entry %d: %q is a replication target or holds images: %w", id, repo, ErrRepository)
	}
	e, err := s.Get(ctx, repo, id)
	if err != nil {
		return meta.TrashRestored{}, err
	}
	req := meta.TrashRestore{ID: id, Repo: repo, Actor: actor, Now: s.now(), Claim: true,
		MaxBytes: r.QuotaBytes(), NamespaceMaxBytes: r.NamespaceQuotas()}
	if c := e.Coordinates(r.Ecosystem()); e.Version != "" {
		req.Forget = []coord.Coordinates{c}
	}
	res, err := s.store.RestoreTrash(ctx, req)
	if err != nil {
		return meta.TrashRestored{}, storeErr(err, "restore entry %d of %q", id, repo)
	}
	s.m.restored()
	reason := fmt.Sprintf("restored %s from the trash", s.coords(res.Entry))
	attrs := entryAttrs(res.Entry)
	if len(res.SkippedDistTags) > 0 {
		attrs = append(attrs, slog.Any("skipped_dist_tags", res.SkippedDistTags))
	}
	s.record(ctx, audit.Request{Repo: repo, Principal: actor}, audit.Activity{Action: meta.ActionTrashRestore, Coordinates: s.coords(res.Entry), Reason: reason, Attrs: attrs})
	if s.restored != nil {
		s.restored(ctx, r, res.Entry.Name)
	}
	s.refresh(ctx)
	return res, nil
}

// Purge deletes the entry id of repo for good, as actor, and audits it.
// The repository need not exist any more.
func (s *Service) Purge(ctx context.Context, actor, repo string, id int64) (meta.TrashEntry, error) {
	e, err := s.store.PurgeTrash(ctx, id, repo)
	if err != nil {
		return meta.TrashEntry{}, storeErr(err, "purge entry %d of %q", id, repo)
	}
	s.purged(ctx, actor, PurgeManual, []meta.TrashEntry{e})
	s.refresh(ctx)
	return e, nil
}

// Empty deletes every entry of repo for good, as actor, and audits each.
// It returns how many entries went and their bytes.
func (s *Service) Empty(ctx context.Context, actor, repo string) (entries int, bytes int64, err error) {
	if repo == "" {
		return 0, 0, fmt.Errorf("trash: empty: a repository is required: %w", meta.ErrInvalid)
	}
	defer s.refresh(ctx)
	for {
		es, err := s.store.PurgeTrashBefore(ctx, repo, time.Time{}, meta.MaxTrashLimit)
		if err != nil {
			return entries, bytes, fmt.Errorf("trash: empty %q: %w", repo, err)
		}
		s.purged(ctx, actor, PurgeEmptied, es)
		for _, e := range es {
			entries++
			bytes += e.Size
		}
		if len(es) < meta.MaxTrashLimit {
			return entries, bytes, nil
		}
	}
}

// Why an entry was purged: the reason label of
// stowhouse_trash_purged_total and an attribute of the audit event.
const (
	PurgeExpired = "expired"
	PurgeManual  = "manual"
	PurgeEmptied = "emptied"
)

func (s *Service) purged(ctx context.Context, actor, why string, es []meta.TrashEntry) {
	for _, e := range es {
		s.m.purged(why)
		c := s.coords(e)
		s.record(ctx, audit.Request{Repo: e.Repo, Principal: actor}, audit.Activity{Action: meta.ActionTrashPurge, Coordinates: c,
			Reason: fmt.Sprintf("purged %s from the trash (%s)", c, why), Attrs: append(entryAttrs(e), slog.String("reason", why))})
	}
}

// PurgeOnce purges every expired entry if no other replica is doing so.
// ran reports whether this replica held the lock and purged.
func (s *Service) PurgeOnce(ctx context.Context) (purged int64, ran bool, err error) {
	unlock, ok, err := s.store.TryLock(ctx, meta.LockTrashPurge)
	if err != nil {
		return 0, false, fmt.Errorf("trash: purge lock: %w", err)
	}
	if !ok {
		return 0, false, nil
	}
	defer unlock()
	start := time.Now()
	defer func() { s.jobs.Done(ctx, jobs.TrashPurge, start, err) }()
	defer s.refresh(ctx)
	for {
		es, err := s.store.PurgeTrashBefore(ctx, "", s.now(), meta.MaxTrashLimit)
		if err != nil {
			return purged, true, fmt.Errorf("trash: purge: %w", err)
		}
		s.purged(ctx, meta.AuditPrincipalSystem, PurgeExpired, es)
		purged += int64(len(es))
		if len(es) < meta.MaxTrashLimit {
			return purged, true, nil
		}
	}
}

// Run purges expired entries every Interval until ctx is done, and keeps
// this replica's gauges current. Failures are logged and retried on the
// next tick.
func (s *Service) Run(ctx context.Context) {
	s.refresh(ctx)
	t := time.NewTicker(s.Interval())
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		purged, ran, err := s.PurgeOnce(ctx)
		switch {
		case err != nil && ctx.Err() == nil:
			s.log.LogAttrs(ctx, slog.LevelWarn, "trash purge failed", slog.String("error", err.Error()))
		case purged > 0:
			s.log.LogAttrs(ctx, slog.LevelInfo, "trash purge", slog.Int64("purged", purged))
		}
		if !ran {
			s.refresh(ctx)
		}
	}
}

// refresh sets the gauges from the store. A failure leaves them as they
// are.
func (s *Service) refresh(ctx context.Context) {
	if s.m == nil {
		return
	}
	us, err := s.store.TrashUsage(context.WithoutCancel(ctx))
	if err != nil {
		if ctx.Err() == nil {
			s.log.LogAttrs(ctx, slog.LevelWarn, "trash: reading usage for the metrics", slog.String("error", err.Error()))
		}
		return
	}
	s.m.show(us)
}

// storeErr maps a store error to the service's.
func storeErr(err error, format string, args ...any) error {
	what := fmt.Sprintf(format, args...)
	var exists *meta.ExistsError
	switch {
	case errors.Is(err, meta.ErrNotFound):
		return fmt.Errorf("trash: %s: %w", what, ErrNotFound)
	case errors.As(err, &exists):
		return fmt.Errorf("trash: %s: %w: %w", what, ErrConflict, err)
	}
	return fmt.Errorf("trash: %s: %w", what, err)
}
