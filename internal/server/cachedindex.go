package server

import (
	"context"
	"io"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/jobs"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/searchindex"
)

// Bounds on indexing packages from their cached files (ADR 0075).
const (
	// maxCacheIndexers bounds the packages described at once, across the
	// server.
	maxCacheIndexers = 2
	// maxPendingCacheIndexes bounds the packages waiting; one more is not
	// queued, and the backfill finds it.
	maxPendingCacheIndexes = 4096
	// maxDescribedArtifacts is how many of a package's cached files, the
	// last cached first, a description is chosen from.
	maxDescribedArtifacts = 5000
	// searchBackfillDelay is how long after the start the first backfill
	// runs, and searchBackfillInterval how long after one the next does.
	searchBackfillDelay    = 10 * time.Second
	searchBackfillInterval = time.Hour
	// searchBackfillPage is how many names a backfill reads at once.
	searchBackfillPage = 500
)

// cachedPackage is a package of a proxy repository, to be described from
// its cached files.
type cachedPackage struct{ repo, name string }

// cacheIndexer describes packages from the files their proxies cached, in
// the background. A package queued twice before it is described is
// described once.
type cacheIndexer struct {
	ctx  context.Context
	stop context.CancelFunc
	wg   sync.WaitGroup

	mu      sync.Mutex
	pending map[cachedPackage]func(context.Context)
	order   []cachedPackage
	workers int
	closed  bool
}

func newCacheIndexer() *cacheIndexer {
	ctx, stop := context.WithCancel(context.Background())
	return &cacheIndexer{ctx: ctx, stop: stop, pending: map[cachedPackage]func(context.Context){}}
}

// add queues fn, which describes p, and reports whether it did: false when
// too many packages wait, or the server is closing.
func (x *cacheIndexer) add(p cachedPackage, fn func(context.Context)) bool {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.closed {
		return false
	}
	if _, ok := x.pending[p]; ok {
		return true
	}
	if len(x.pending) >= maxPendingCacheIndexes {
		return false
	}
	x.pending[p] = fn
	x.order = append(x.order, p)
	if x.workers < maxCacheIndexers {
		x.workers++
		x.wg.Go(x.work)
	}
	return true
}

// work describes packages until none waits.
func (x *cacheIndexer) work() {
	for {
		x.mu.Lock()
		if len(x.order) == 0 || x.closed {
			x.workers--
			x.mu.Unlock()
			return
		}
		p := x.order[0]
		x.order[0] = cachedPackage{}
		x.order = x.order[1:]
		if len(x.order) == 0 {
			x.order = nil
		}
		// Out of pending before it is described: a file cached meanwhile
		// queues the package again.
		fn := x.pending[p]
		delete(x.pending, p)
		x.mu.Unlock()
		fn(x.ctx)
	}
}

// wait blocks until every package queued has been described.
func (x *cacheIndexer) wait() { x.wg.Wait() }

// close drops what waits, cancels what runs, and blocks until it has finished.
func (x *cacheIndexer) close() {
	x.mu.Lock()
	x.closed = true
	clear(x.pending)
	x.order = nil
	x.mu.Unlock()
	x.stop()
	x.wg.Wait()
}

// cached returns the upstream.Options.OnCached hook of proxy repository
// repo. A fill may take the proxy over its cache budget: eviction on its
// own schedule checks it soon (ADR 0044, section 4a). And a file may be of
// a package search does not know, or a newer version of one it does (ADR
// 0075): where the format describes packages from their cached files, it is
// queued. The hook returns at once and a failure never affects the fetch.
func (s *Server) cached(f format.Format, repo config.Repository) func(meta.Artifact) {
	desc, _ := f.(format.CacheDescriber)
	return func(a meta.Artifact) {
		s.retention.Filled(repo.Name)
		if desc == nil || !desc.DescribesCached(a.ArtifactKey) {
			return
		}
		p := cachedPackage{repo.Name, a.Coordinates.Name}
		if !s.cacheIndex.add(p, func(ctx context.Context) { _ = s.indexCached(ctx, desc, repo, p.name) }) {
			s.search.observe(repo.Name, "dropped")
		}
	}
}

// indexCached describes package name of proxy repository repo from its
// cached files and writes its search entry. A file that cannot be read
// costs the description, not the entry. It reports whether it wrote one:
// name may be repository metadata, or evicted since.
func (s *Server) indexCached(ctx context.Context, desc format.CacheDescriber, repo config.Repository, name string) bool {
	ctx, cancel := context.WithTimeout(ctx, indexTimeout)
	defer cancel()
	arts, err := s.meta.ListPackageArtifacts(ctx, repo.Name, name, maxDescribedArtifacts)
	if err != nil {
		s.log.WarnContext(ctx, "search: index cached package", "repo", repo.Name, "name", name, "err", err)
		return false
	}
	files := arts[:0]
	for _, a := range arts {
		if a.Coordinates.Ecosystem == repo.Ecosystem() && desc.DescribesCached(a.ArtifactKey) {
			files = append(files, a)
		}
	}
	if len(files) == 0 {
		return false
	}
	d, err := desc.DescribeCached(files, func(a meta.Artifact) (io.ReadCloser, error) {
		rc, _, err := s.blobs.Get(ctx, a.Digest)
		return rc, err
	})
	if err != nil {
		s.log.WarnContext(ctx, "search: describe cached package", "repo", repo.Name, "name", name, "err", err)
	}
	if err := s.meta.PutSearchEntry(ctx, d.Entry(repo.Name, repo.Ecosystem(), time.Now())); err != nil {
		s.log.WarnContext(ctx, "search: index cached package", "repo", repo.Name, "name", name, "err", err)
		return false
	}
	return true
}

// runSearchBackfill indexes, soon after the start and then hourly, the
// packages search does not know, or not as they are now: those a proxy
// cached or a hosted repository took in before an upgrade, by a replica of
// an earlier release or a bundle import, while too many waited, or when
// indexing them failed. One replica does it at a time.
func (s *Server) runSearchBackfill(ctx context.Context) {
	t := time.NewTimer(searchBackfillDelay)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if !s.repositoriesComplete() {
			t.Reset(searchBackfillDelay)
			continue
		}
		t.Reset(searchBackfillInterval)
		n, err := s.backfillSearch(ctx)
		switch {
		case err != nil && ctx.Err() == nil:
			s.log.WarnContext(ctx, "search: backfill", "err", err)
		case n > 0:
			s.log.InfoContext(ctx, "search: indexed packages stored before", "packages", n)
		}
	}
}

// backfillSearch is one backfill; n is how many packages it described. It
// does nothing while another replica runs one.
func (s *Server) backfillSearch(runCtx context.Context) (n int, err error) {
	ctx, unlock, ok, err := meta.TryLockContext(runCtx, s.meta, meta.LockSearchBackfill)
	if err != nil || !ok {
		return 0, err
	}
	defer unlock()
	start := time.Now()
	defer func() { s.jobRuns.Done(runCtx, jobs.SearchBackfill, start, err) }()
	for _, repo := range s.repositories() {
		list, index := s.unindexed(repo)
		if list == nil {
			continue
		}
		for after := ""; ; {
			names, err := list(ctx, after)
			if err != nil {
				return n, err
			}
			for _, name := range names {
				if err := ctx.Err(); err != nil {
					return n, err
				}
				if index(ctx, name) {
					n++
				}
			}
			if len(names) < searchBackfillPage {
				break
			}
			after = names[len(names)-1]
		}
	}
	return n, nil
}

// unindexed returns what lists a page of the packages of repo to index and
// what indexes one, or nil for a repository the backfill has nothing to do
// in.
func (s *Server) unindexed(repo config.Repository) (list func(ctx context.Context, after string) ([]string, error), index func(ctx context.Context, name string) bool) {
	switch repo.Type {
	case config.TypeProxy:
		desc, ok := formats[repo.Format].(format.CacheDescriber)
		if !ok {
			return nil, nil
		}
		return func(ctx context.Context, after string) ([]string, error) {
				return s.meta.ListUnindexedPackages(ctx, repo.Name, repo.Ecosystem(), after, searchBackfillPage)
			}, func(ctx context.Context, name string) bool {
				return s.indexCached(ctx, desc, repo, name)
			}
	case config.TypeHosted:
		if !searchindex.Indexes(repo.Format) {
			return nil, nil
		}
		return func(ctx context.Context, after string) ([]string, error) {
				return s.meta.ListUnindexedHosted(ctx, repo.Name, after, searchBackfillPage)
			}, func(ctx context.Context, name string) bool {
				wrote, err := searchindex.Hosted(ctx, s.meta, s.blobs, repo.Format, repo.Name, name)
				if err != nil {
					s.log.WarnContext(ctx, "search: index hosted package", "repo", repo.Name, "name", name, "err", err)
				}
				return wrote
			}
	}
	return nil, nil
}

// indexRestored indexes the package name of the hosted repository repo
// for search again after a restore from the trash put content back: the
// delete removed its entry when it left the package with nothing. A
// failure is logged; the search backfill indexes what is missing.
func (s *Server) indexRestored(ctx context.Context, repo config.Repository, name string) {
	if !searchindex.Indexes(repo.Format) {
		return
	}
	if _, err := searchindex.Hosted(ctx, s.meta, s.blobs, repo.Format, repo.Name, name); err != nil {
		s.log.WarnContext(ctx, "search: index restored package", "repo", repo.Name, "name", name, "err", err)
	}
}
