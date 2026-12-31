// Package blobguard is the guard (R in ADR 0038) every Postgres write that
// adds a blob reference runs, and the Token that proves it ran.
//
// Guard takes each digest's GC lock shared, proves the blob present (the
// writer's own live pin, or an existing committed reference), drops a
// marked GC candidate so the digest's unreferenced time restarts, and
// tells the database's enforcement trigger which digests this transaction
// guarded. Only Guard returns a usable Token, and the metadata store's
// insert helpers for registered columns require one bound to the same
// transaction and covering every digest they write, so a write method
// cannot add a reference without the guard: it would not compile, and a
// token from elsewhere is refused at run time.
package blobguard

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/jackc/pgx/v5"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// ErrUnpinned is wrapped by Guard's errors for a digest it cannot prove
// present, and by a Token's for a digest it does not cover.
var ErrUnpinned = errors.New("blob reference not proven present (no live pin of the writer's, no existing reference, or being deleted)")

// ErrToken is wrapped by a Token's errors for a token of another
// transaction, or no token at all.
var ErrToken = errors.New("blob guard token does not belong to this transaction")

// Setting is the transaction-local setting naming the guarded digests,
// comma-separated lowercase hex, which the gc_guard_check trigger reads.
const Setting = "stowhouse.gc_guard"

// Ref is a digest a write references and the writer's own pin of it. A
// zero Pin claims an existing reference instead.
type Ref struct {
	Digest blob.Digest
	Pin    blob.PinID
}

// Spec is what Guard needs from the store.
type Spec struct {
	// LockKey is the advisory lock key of a digest's GC lock.
	LockKey func(blob.Digest) int64
	// RefExists is a boolean SQL expression true when a registered column
	// references the digest given as $1.
	RefExists string
}

// Token proves that Guard ran in a transaction for a set of digests.
type Token struct {
	tx      pgx.Tx
	covered map[blob.Digest]struct{}
}

// Tx is a transaction whose end its tokens observe: Commit and Rollback
// mark it ended before they reach the database. The store begins every
// transaction that runs the guard through Track.
type Tx struct {
	pgx.Tx
	ended atomic.Bool
}

// Track wraps tx so that tokens bound to it refuse once it has ended.
func Track(tx pgx.Tx) *Tx { return &Tx{Tx: tx} }

// Commit marks the transaction ended, then commits it.
func (t *Tx) Commit(ctx context.Context) error {
	t.ended.Store(true)
	return t.Tx.Commit(ctx)
}

// Rollback marks the transaction ended, then rolls it back.
func (t *Tx) Rollback(ctx context.Context) error {
	t.ended.Store(true)
	return t.Tx.Rollback(ctx)
}

// Ended reports whether Commit or Rollback has been called.
func (t *Tx) Ended() bool { return t.ended.Load() }

// Check returns nil if t was returned by Guard for tx and covers every
// digest of ds, and tx has not ended. It never sends a statement. Whether
// tx has ended is known only for a transaction begun through Track, whose
// end the token observes itself, so a token of an untracked transaction
// is refused: every guarded write runs in a tracked transaction.
func (t *Token) Check(tx pgx.Tx, ds ...blob.Digest) error {
	if t == nil || t.tx == nil || t.tx != tx {
		return ErrToken
	}
	tt, ok := tx.(*Tx)
	if !ok {
		return fmt.Errorf("%w: the transaction was not begun through blobguard.Track", ErrToken)
	}
	if tt.Ended() {
		return fmt.Errorf("%w: the transaction has ended", ErrToken)
	}
	for _, d := range ds {
		if _, ok := t.covered[d]; !ok {
			return fmt.Errorf("%w: %s was not guarded in this transaction", ErrUnpinned, d)
		}
	}
	return nil
}

// Guard runs the guard in tx for refs, before the transaction's own
// writes, and returns the token its writes need. Statements, in order: one
// shared lock per digest (sorted), each its own statement and before any
// read; then per digest the proof and the candidate drop; then the trigger
// setting. With no refs it returns a token covering nothing.
//
// They are sent as one batch, in one round trip. The server still runs them
// one after the other, and under READ COMMITTED each takes its snapshot when
// it starts, so a proof sees what was committed while a lock before it
// waited. A proof that fails is known only once the statements after it ran:
// the caller must roll back when Guard fails.
func Guard(ctx context.Context, tx pgx.Tx, spec Spec, refs []Ref) (*Token, error) {
	refs = normalize(refs)
	t := &Token{tx: tx, covered: make(map[blob.Digest]struct{}, len(refs))}
	if len(refs) == 0 {
		return t, nil
	}
	b := &pgx.Batch{}
	for _, r := range refs {
		if r.Digest.IsZero() {
			return nil, fmt.Errorf("%w: zero digest", ErrUnpinned)
		}
		b.Queue(`SELECT pg_advisory_xact_lock_shared($1)`, spec.LockKey(r.Digest))
	}
	hexes := make([]string, len(refs))
	for i, r := range refs {
		queueProof(b, spec, r)
		b.Queue(`DELETE FROM gc_candidates WHERE digest = $1 AND state = 'marked'`, r.Digest[:])
		t.covered[r.Digest] = struct{}{}
		hexes[i] = r.Digest.Hex()
	}
	b.Queue(`SELECT set_config('`+Setting+`',
		coalesce(nullif(current_setting('`+Setting+`', true), '') || ',', '') || $1, true)`, strings.Join(hexes, ","))
	res := tx.SendBatch(ctx, b)
	err := readGuard(res, refs)
	// Closed whatever err is: tx is usable, if only to roll back, only then.
	if closeErr := res.Close(); err == nil && closeErr != nil {
		err = fmt.Errorf("blob guard: %w", closeErr)
	}
	if err != nil {
		return nil, err
	}
	return t, nil
}

// readGuard reads the results of Guard's batch for refs, in its order, and
// returns the first failure.
func readGuard(res pgx.BatchResults, refs []Ref) error {
	for _, r := range refs {
		if _, err := res.Exec(); err != nil {
			return fmt.Errorf("blob guard: lock %s: %w", r.Digest, err)
		}
	}
	for _, r := range refs {
		if err := readProof(res, r); err != nil {
			return err
		}
		if _, err := res.Exec(); err != nil {
			return fmt.Errorf("blob guard: candidate %s: %w", r.Digest, err)
		}
	}
	if _, err := res.Exec(); err != nil {
		return fmt.Errorf("blob guard: setting: %w", err)
	}
	return nil
}

// queueProof queues the check that r's blob is present: not being deleted,
// and either the writer's own pin is live or a committed row references it.
// readProof reads its result.
func queueProof(b *pgx.Batch, spec Spec, r Ref) {
	q := `SELECT EXISTS (SELECT 1 FROM gc_candidates WHERE digest = $1 AND state = 'deleting'),
		EXISTS (SELECT 1 FROM gc_pins WHERE id = $2 AND digest = $1 AND expires_at > clock_timestamp())`
	args := []any{r.Digest[:], int64(r.Pin)}
	if r.Pin == 0 {
		q = `SELECT EXISTS (SELECT 1 FROM gc_candidates WHERE digest = $1 AND state = 'deleting'), ` + spec.RefExists
		args = args[:1]
	}
	b.Queue(q, args...)
}

// readProof reads the result of queueProof: nil when r's blob is present.
func readProof(res pgx.BatchResults, r Ref) error {
	var deleting, ok bool
	if err := res.QueryRow().Scan(&deleting, &ok); err != nil {
		return fmt.Errorf("blob guard: %s: %w", r.Digest, err)
	}
	switch {
	case deleting:
		return fmt.Errorf("%w: %s is being deleted", ErrUnpinned, r.Digest)
	case !ok && r.Pin != 0:
		return fmt.Errorf("%w: %s: pin %d is not this blob's live pin", ErrUnpinned, r.Digest, r.Pin)
	case !ok:
		return fmt.Errorf("%w: %s: nothing references it and no pin was given", ErrUnpinned, r.Digest)
	}
	return nil
}

// normalize sorts refs by digest and keeps one ref per digest, preferring
// one with a pin.
func normalize(refs []Ref) []Ref {
	out := slices.Clone(refs)
	slices.SortStableFunc(out, func(a, b Ref) int {
		if c := strings.Compare(string(a.Digest[:]), string(b.Digest[:])); c != 0 {
			return c
		}
		// Pinned refs first, so the compaction below keeps them.
		switch {
		case a.Pin != 0 && b.Pin == 0:
			return -1
		case a.Pin == 0 && b.Pin != 0:
			return 1
		}
		return 0
	})
	return slices.CompactFunc(out, func(a, b Ref) bool { return a.Digest == b.Digest })
}
