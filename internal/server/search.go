package server

import (
	"context"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// Bounds on indexing upstream metadata for package search (ADR 0026).
const (
	// maxIndexedDocumentBytes is the largest document body a Describer
	// may read; a larger one is not indexed (a name the key gives is
	// still indexed by formats that need no body).
	maxIndexedDocumentBytes = 16 << 20
	// maxIndexers bounds the documents indexed at once, across the
	// server; a document stored while all are busy is not indexed at
	// once, but is kept (see maxPendingIndexes) and indexed when upstream
	// next confirms it unchanged, or at its next refresh.
	maxIndexers = 4
	// maxPendingIndexes bounds the skipped documents kept for a retry,
	// across the server; past it the oldest is given up, to be indexed at
	// its next refresh.
	maxPendingIndexes = 1024
	// indexTimeout bounds one indexing, which runs detached from the
	// request that fetched the document.
	indexTimeout = 10 * time.Second
)

// errTooLargeToIndex is the body opener's refusal of a document over
// maxIndexedDocumentBytes.
var errTooLargeToIndex = errors.New("document too large to index")

// searchIndexer runs the indexing of fetched documents in the background,
// at most maxIndexers at a time, lets Close wait for it, and keeps the
// documents it had no free slot for, so that a later 304 for the same
// unchanged document indexes it.
type searchIndexer struct {
	ctx   context.Context
	stop  context.CancelFunc
	slots chan struct{}
	wg    sync.WaitGroup
	obs   indexObserver // nil: no metrics

	// mu guards work, seq, running and closed. work holds one entry for
	// each document (repository and key) being indexed or waiting for a
	// free slot; it is empty when everything is indexed.
	mu      sync.Mutex
	work    map[indexKey]*indexWork
	seq     uint64
	running int
	closed  bool
}

// indexObserver receives the indexer's counts; *metrics.Metrics is one.
type indexObserver interface {
	ObserveSearchIndex(repo, result string)
	SetSearchIndexPending(n int)
}

// indexKey names a document of a proxy repository.
type indexKey struct{ repo, key string }

// indexWork is the indexing of one document: its newest stored record
// (the digest says which body), and whether a goroutine is running it.
// Only that newest record is ever indexed: one stored while an older
// one is running replaces it, so an older digest never overwrites the
// entry of a newer one.
type indexWork struct {
	desc    format.Describer
	repo    config.Repository
	doc     meta.Document
	seq     uint64 // when doc was stored, to give up the oldest
	running bool
}

func newSearchIndexer() *searchIndexer {
	ctx, stop := context.WithCancel(context.Background())
	return &searchIndexer{ctx: ctx, stop: stop, slots: make(chan struct{}, maxIndexers), work: map[indexKey]*indexWork{}}
}

// spawn runs fn in the background if a slot is free and reports whether
// it did.
func (x *searchIndexer) spawn(fn func(context.Context)) bool {
	select {
	case x.slots <- struct{}{}:
	default:
		return false
	}
	x.wg.Add(1)
	go func() {
		defer func() { <-x.slots; x.wg.Done() }()
		fn(x.ctx)
	}()
	return true
}

// wait blocks until every indexing started has finished.
func (x *searchIndexer) wait() { x.wg.Wait() }

// close stops accepting new indexing, cancels what runs, and blocks until
// every indexing started has finished.
func (x *searchIndexer) close() {
	x.mu.Lock()
	x.closed = true
	x.mu.Unlock()
	x.stop()
	x.wg.Wait()
}

// pendingLocked is the number of documents waiting for a slot; x.mu is
// held.
func (x *searchIndexer) pendingLocked() int { return len(x.work) - x.running }

// publishLocked reports the pending count; x.mu is held.
func (x *searchIndexer) publishLocked() {
	if x.obs != nil {
		x.obs.SetSearchIndexPending(x.pendingLocked())
	}
}

func (x *searchIndexer) observe(repo, result string) {
	if x.obs != nil {
		x.obs.ObserveSearchIndex(repo, result)
	}
}

// evictOldestLocked gives up the oldest waiting document to make room;
// x.mu is held.
func (x *searchIndexer) evictOldestLocked() {
	var oldest indexKey
	var found *indexWork
	for k, w := range x.work {
		if !w.running && (found == nil || w.seq < found.seq) {
			oldest, found = k, w
		}
	}
	if found != nil {
		delete(x.work, oldest)
		x.observe(oldest.repo, "dropped")
	}
}

// storeIndex records doc as the newest of its document and starts indexing it
// unless a goroutine already runs that document (which then indexes doc
// next) or no slot is free (the document waits for retry).
func (s *Server) storeIndex(ctx context.Context, desc format.Describer, repo config.Repository, key string, doc meta.Document) {
	x := s.search
	k := indexKey{repo.Name, key}
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.closed {
		return
	}
	w := x.work[k]
	if w == nil {
		if len(x.work) >= maxPendingIndexes {
			x.evictOldestLocked()
		}
		w = &indexWork{desc: desc, repo: repo}
		x.work[k] = w
	}
	x.seq++
	w.doc, w.seq = doc, x.seq
	if !w.running {
		s.startIndexLocked(ctx, k, w)
	}
	x.publishLocked()
}

// startIndexLocked runs w in the background if a slot is free, and
// otherwise leaves it waiting for a retry; x.mu is held.
func (s *Server) startIndexLocked(ctx context.Context, k indexKey, w *indexWork) bool {
	x := s.search
	w.running = true
	x.running++
	if x.spawn(func(ictx context.Context) { s.runIndex(ictx, k, w) }) {
		return true
	}
	w.running = false
	x.running--
	x.observe(k.repo, "skipped")
	s.log.DebugContext(ctx, "search: indexing busy, document skipped", "repo", k.repo, "key", k.key)
	return false
}

// runIndex indexes w's newest document, and again whenever a newer one
// was stored meanwhile, then forgets w.
func (s *Server) runIndex(ctx context.Context, k indexKey, w *indexWork) {
	x := s.search
	for {
		x.mu.Lock()
		doc := w.doc
		x.mu.Unlock()

		ictx, cancel := context.WithTimeout(ctx, indexTimeout)
		s.indexDocument(ictx, w.desc, w.repo, k.key, doc, func() bool {
			x.mu.Lock()
			defer x.mu.Unlock()
			return w.doc.Digest != doc.Digest
		})
		cancel()

		x.mu.Lock()
		if w.doc.Digest != doc.Digest && ctx.Err() == nil {
			x.mu.Unlock()
			continue
		}
		delete(x.work, k)
		w.running = false
		x.running--
		x.publishLocked()
		x.mu.Unlock()
		return
	}
}

// retryIndex starts the indexing of a document skipped for want of a
// slot, when upstream has just confirmed d, the body that was skipped,
// unchanged. A document that is not waiting, is running, or waits with
// another digest is left alone.
func (s *Server) retryIndex(ctx context.Context, repo, key string, d meta.Document) {
	x := s.search
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.closed {
		return
	}
	k := indexKey{repo, key}
	w := x.work[k]
	if w == nil || w.running || w.doc.Digest != d.Digest {
		return
	}
	if s.startIndexLocked(ctx, k, w) {
		x.observe(repo, "retried")
		x.publishLocked()
	}
}

// indexer returns the upstream.Options.OnStored hook of proxy repository
// repo, which records each package whose metadata stowhouse fetches from
// upstream in the package search index (ADR 0026), or nil when f is no
// format.Describer. The hook returns at once: the indexing runs in the
// background on a context detached from the request (a client that
// disconnects does not cancel it) with its own timeout, reading the body
// back from the blob store only when the format needs it and it is at
// most maxIndexedDocumentBytes. A failure is logged at warning level, a
// skip at debug level; neither affects the fetch. A document skipped for
// want of a free slot is kept (at most maxPendingIndexes of them), and
// indexed by the revalidated hook when upstream next answers 304 for it;
// without that, at its next refresh.
func (s *Server) indexer(f format.Format, repo config.Repository) func(ctx context.Context, key string, d meta.Document) {
	desc, ok := f.(format.Describer)
	if !ok {
		return nil
	}
	return func(ctx context.Context, key string, d meta.Document) {
		s.storeIndex(ctx, desc, repo, key, d)
	}
}

// revalidated returns the upstream.Options.OnRevalidated hook of proxy
// repository repo, or nil when f is no format.Describer: it retries the
// indexing of a document the indexer skipped, keyed by repository,
// document and digest, so a document upstream keeps answering 304 for
// still reaches the index.
func (s *Server) revalidated(f format.Format, repo config.Repository) func(ctx context.Context, key string, d meta.Document) {
	if _, ok := f.(format.Describer); !ok {
		return nil
	}
	return func(ctx context.Context, key string, d meta.Document) {
		s.retryIndex(ctx, repo.Name, key, d)
	}
}

// indexDocument describes one stored document and writes its entry,
// unless superseded reports before the write that a newer document has
// been stored.
func (s *Server) indexDocument(ctx context.Context, desc format.Describer, repo config.Repository, key string, d meta.Document, superseded func() bool) {
	body := func() (io.ReadCloser, error) {
		if d.Size > maxIndexedDocumentBytes {
			return nil, errTooLargeToIndex
		}
		rc, _, err := s.blobs.Get(ctx, d.Digest)
		return rc, err
	}
	pd, ok, err := desc.Describe(key, body)
	if err == nil && ok && pd.Name != "" && !superseded() {
		err = s.meta.PutSearchEntry(ctx, pd.Entry(repo.Name, repo.Ecosystem(), time.Now()))
	}
	switch {
	case errors.Is(err, errTooLargeToIndex):
		s.log.DebugContext(ctx, "search: document too large to index", "repo", repo.Name, "key", key, "size", d.Size)
	case err != nil:
		s.log.WarnContext(ctx, "search: index upstream metadata", "repo", repo.Name, "key", key, "err", err)
	}
}
