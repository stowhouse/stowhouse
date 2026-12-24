package blob

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"sync"
	"time"
)

// MoveMarkerStore is implemented by stores that hold a second small object
// outside the blob layout (all of them): what is known about the store
// while the blobs move to or from it (ADR 0121). It works as the marker of
// MarkerStore does.
type MoveMarkerStore interface {
	ReadMoveMarker(ctx context.Context) ([]byte, error)
	WriteMoveMarker(ctx context.Context, b []byte) error
}

// FullStore is everything the stores of this package implement.
type FullStore interface {
	Store
	RangeGetter
	Lister
	MarkerStore
	MoveMarkerStore
	PinnerSetter
}

// Dual is the Store of an installation whose blobs are moving from one
// store to another (ADR 0121). It writes to the first and reads what is not
// there from the second. A delete removes the blob from both, and a listing
// has the blobs of both.
//
// Put never looks at the second store, so a blob stored again is in the
// first afterwards, whether or not it has been copied.
type Dual struct {
	first, second FullStore
	// observe is told of each read that found nothing in the first store.
	observe func(found bool)

	// lists are the listings in progress, which List goes on with.
	mu    sync.Mutex
	lists []*dualList
}

var (
	_ FullStore = (*Dual)(nil)
	_ URLSigner = (*Dual)(nil)
)

// NewDual returns a Dual that writes to first. It owns both.
func NewDual(first, second FullStore) *Dual { return &Dual{first: first, second: second} }

// First returns the store that is written to, and Second the other one.
func (s *Dual) First() FullStore { return s.first }

// Second returns the store that is read when First does not have a blob.
func (s *Dual) Second() FullStore { return s.second }

// SetFallbackHook sets a function called once for each read that found
// nothing in the first store, with whether the second had the blob. Call it
// once, before the store is used.
func (s *Dual) SetFallbackHook(f func(found bool)) { s.observe = f }

// SetPinner implements PinnerSetter.
func (s *Dual) SetPinner(p Pinner) { s.first.SetPinner(p) }

// Put implements Store.
func (s *Dual) Put(ctx context.Context, r io.Reader, expect Digest) (Info, error) {
	return s.first.Put(ctx, r, expect)
}

// fallback runs read on the second store when err, from the first, says that
// the blob is not there. Any other error of the first store is returned: to
// serve from the second then would hide that the first does not work.
func (s *Dual) fallback(err error, read func(FullStore) error) error {
	if !errors.Is(err, ErrNotFound) {
		return err
	}
	err = read(s.second)
	if s.observe != nil && (err == nil || errors.Is(err, ErrNotFound)) {
		s.observe(err == nil)
	}
	return err
}

// Get implements Store.
func (s *Dual) Get(ctx context.Context, d Digest) (io.ReadCloser, Info, error) {
	rc, info, err := s.first.Get(ctx, d)
	err = s.fallback(err, func(o FullStore) (err error) {
		rc, info, err = o.Get(ctx, d)
		return err
	})
	return rc, info, err
}

// GetRange implements RangeGetter.
func (s *Dual) GetRange(ctx context.Context, d Digest, offset, length int64) (io.ReadCloser, Info, error) {
	rc, info, err := s.first.GetRange(ctx, d, offset, length)
	err = s.fallback(err, func(o FullStore) (err error) {
		rc, info, err = o.GetRange(ctx, d, offset, length)
		return err
	})
	return rc, info, err
}

// Stat implements Store.
func (s *Dual) Stat(ctx context.Context, d Digest) (Info, error) {
	info, err := s.first.Stat(ctx, d)
	err = s.fallback(err, func(o FullStore) (err error) {
		info, err = o.Stat(ctx, d)
		return err
	})
	return info, err
}

// SignURL implements URLSigner. The store that has the blob signs, so it
// is asked first: a URL of the other one would answer 404, which no client
// could recover from.
func (s *Dual) SignURL(ctx context.Context, d Digest, size int64) (*url.URL, error) {
	sign := func(o FullStore) (*url.URL, error) {
		signer, ok := o.(URLSigner)
		if _, err := o.Stat(ctx, d); err != nil || !ok {
			return nil, err
		}
		return signer.SignURL(ctx, d, size)
	}
	u, err := sign(s.first)
	if errors.Is(err, ErrNotFound) {
		// Not a read, so observe is not told.
		return sign(s.second)
	}
	return u, err
}

// StatBoth is Stat with the later of the two times when both stores have the
// blob, as List has it. Garbage collection asks this before a delete, which
// is in both stores.
func (s *Dual) StatBoth(ctx context.Context, d Digest) (Info, error) {
	a, err := s.first.Stat(ctx, d)
	if errors.Is(err, ErrNotFound) {
		return s.second.Stat(ctx, d)
	}
	if err != nil {
		return Info{}, err
	}
	b, err := s.second.Stat(ctx, d)
	if errors.Is(err, ErrNotFound) {
		return a, nil
	}
	if err != nil {
		return Info{}, fmt.Errorf("the other store of the move: %w", err)
	}
	a.ModTime = laterTime(a.ModTime, b.ModTime)
	return a, nil
}

// laterTime returns the later time, or zero when one is not known, which is
// never old enough to collect.
func laterTime(a, b time.Time) time.Time {
	if a.IsZero() || b.IsZero() {
		return time.Time{}
	}
	if b.After(a) {
		return b
	}
	return a
}

// Exists implements Store.
func (s *Dual) Exists(ctx context.Context, d Digest) (bool, error) {
	_, err := s.Stat(ctx, d)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

// Delete implements Store. It succeeds only when the blob is gone from both
// stores; the caller repeats a delete that failed.
func (s *Dual) Delete(ctx context.Context, d Digest) error {
	if err := s.second.Delete(ctx, d); err != nil {
		return fmt.Errorf("the other store of the move: %w", err)
	}
	return s.first.Delete(ctx, d)
}

// dualList is a listing of both stores that has returned everything up to
// after.
type dualList struct {
	after         Digest
	first, second *Pager
	at            time.Time
}

const (
	// maxDualLists is how many listings in progress a Dual remembers, and
	// dualListAge for how long: a listing nobody goes on with would later
	// answer with what the stores held then.
	maxDualLists = 4
	dualListAge  = 5 * time.Minute
)

// List implements Lister: the blobs of both stores, one that both have once,
// with the later of the two times, so that garbage collection never takes it
// for older than its newest copy.
//
// The two stores are at different places in a listing, and a store may be
// slow to find a place it did not stop at itself (Azure), so a listing in
// progress is remembered for the next call to go on with.
func (s *Dual) List(ctx context.Context, after Digest, limit int) ([]Info, error) {
	if err := checkLimit(limit); err != nil {
		return nil, err
	}
	l := s.takeList(after)
	if l == nil {
		l = &dualList{first: NewPager(s.first, after), second: NewPager(s.second, after)}
	}
	out := []Info{}
	for len(out) < limit {
		a, okA, err := l.first.Peek(ctx)
		if err != nil {
			return nil, err
		}
		b, okB, err := l.second.Peek(ctx)
		if err != nil {
			return nil, err
		}
		c := a.Digest.Compare(b.Digest)
		switch {
		case !okA && !okB:
			return out, nil
		case okA && (!okB || c < 0):
			l.first.Next()
			out = append(out, a)
		case okB && (!okA || c > 0):
			l.second.Next()
			out = append(out, b)
		default:
			l.first.Next()
			l.second.Next()
			a.ModTime = laterTime(a.ModTime, b.ModTime)
			out = append(out, a)
		}
	}
	l.after = out[len(out)-1].Digest
	s.putList(l)
	return out, nil
}

func (s *Dual) takeList(after Digest) *dualList {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, l := range s.lists {
		if l.after == after {
			s.lists = append(s.lists[:i:i], s.lists[i+1:]...)
			if time.Since(l.at) > dualListAge {
				return nil
			}
			return l
		}
	}
	return nil
}

func (s *Dual) putList(l *dualList) {
	l.at = time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.lists) == maxDualLists {
		s.lists = s.lists[1:]
	}
	s.lists = append(s.lists, l)
}

// ReadMarker implements MarkerStore with the marker of the first store, or
// of the second when the first has none.
func (s *Dual) ReadMarker(ctx context.Context) ([]byte, error) {
	b, err := s.first.ReadMarker(ctx)
	if errors.Is(err, ErrNotFound) {
		return s.second.ReadMarker(ctx)
	}
	return b, err
}

// WriteMarker implements MarkerStore. It writes the marker to both stores.
func (s *Dual) WriteMarker(ctx context.Context, b []byte) error {
	if err := s.second.WriteMarker(ctx, b); err != nil {
		return fmt.Errorf("the other store of the move: %w", err)
	}
	return s.first.WriteMarker(ctx, b)
}

// ReadMoveMarker and WriteMoveMarker are for one store and not for a pair.
func (s *Dual) ReadMoveMarker(context.Context) ([]byte, error) { return nil, errDualMarker }

// WriteMoveMarker is as ReadMoveMarker.
func (s *Dual) WriteMoveMarker(context.Context, []byte) error { return errDualMarker }

var errDualMarker = errors.New("blob: a pair of stores has no move marker of its own")

// Close implements Store.
func (s *Dual) Close() error { return errors.Join(s.first.Close(), s.second.Close()) }

// Pager reads a store's listing one blob at a time.
type Pager struct {
	l     Lister
	after Digest
	page  []Info
	done  bool
}

// NewPager returns a Pager of the blobs of l after after.
func NewPager(l Lister, after Digest) *Pager { return &Pager{l: l, after: after} }

// Peek returns the next blob without going past it; ok is false at the end.
func (p *Pager) Peek(ctx context.Context) (info Info, ok bool, err error) {
	if len(p.page) == 0 && !p.done {
		page, err := p.l.List(ctx, p.after, MaxListLimit)
		if err != nil {
			return Info{}, false, err
		}
		p.page, p.done = page, len(page) == 0
		if len(page) > 0 {
			p.after = page[len(page)-1].Digest
		}
	}
	if p.done {
		return Info{}, false, nil
	}
	return p.page[0], true, nil
}

// Next goes past the blob Peek returned.
func (p *Pager) Next() { p.page = p.page[1:] }
