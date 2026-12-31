package meta

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// The Postgres half of blob GC (ADR 0038). Every transaction here takes
// its locks first, each in a statement of its own, before it reads
// protocol state (TX-1), compares times only with clock_timestamp()
// (P-2), and changes a candidate only conditionally on the state it read
// (P-3). TestGCSQLLockFirst and TestGCSQLUsesClockTimestamp check the SQL
// text of this file.

var _ BlobGC = (*Postgres)(nil)

// gcDigestKey is the advisory lock key of d's GC lock, L(d).
func (s *Postgres) gcDigestKey(d blob.Digest) int64 { return lockKey(lockSpaceGC, s.schema, d.Hex()) }

// errPinWait makes PinBlob's transaction roll back and wait: d is being
// deleted and its deadline has not passed.
var errPinWait = errors.New("meta: blob is being deleted")

// errPinRetry makes PinBlob's transaction roll back and run again at
// once: the deleting row it meant to take over changed.
var errPinRetry = errors.New("meta: candidate changed")

// pinWaitMax caps PinBlob's backoff while it waits out a deletion.
const pinWaitMax = time.Second

// PinBlob implements BlobGC (TP).
func (s *Postgres) PinBlob(ctx context.Context, d blob.Digest, ttl time.Duration) (blob.PinID, bool, error) {
	pins, force, err := s.pinBlobs(ctx, []blob.Digest{d}, ttl, gcWhat("pin %s", d))
	if err != nil {
		return 0, false, err
	}
	return pins[0], force[0], nil
}

// PinBlobs implements BlobGC: TP for every digest in one transaction,
// taking the digests' shared locks in ascending order.
func (s *Postgres) PinBlobs(ctx context.Context, ds []blob.Digest, ttl time.Duration) ([]blob.PinID, []bool, error) {
	if len(ds) > MaxPinBatch {
		return nil, nil, invalid("gc: pin %d digests: over %d", len(ds), MaxPinBatch)
	}
	if len(ds) == 0 {
		return nil, nil, nil
	}
	return s.pinBlobs(ctx, ds, ttl, gcWhat("pin %d digests from %s", len(ds), ds[0]))
}

func (s *Postgres) pinBlobs(ctx context.Context, ds []blob.Digest, ttl time.Duration, what string) ([]blob.PinID, []bool, error) {
	seen := make(map[blob.Digest]bool, len(ds))
	for _, d := range ds {
		if d.IsZero() {
			return nil, nil, errGCDigest("pin")
		}
		if seen[d] {
			return nil, nil, invalid("gc: pin %s: listed twice", d)
		}
		seen[d] = true
	}
	if ttl <= 0 {
		return nil, nil, invalid("gc: pin %s: ttl %s is not positive", ds[0], ttl)
	}
	owner := PinOwner(ctx)
	if err := checkPinOwner(owner); err != nil {
		return nil, nil, err
	}
	order := make([]int, len(ds))
	for i := range order {
		order[i] = i
	}
	slices.SortFunc(order, func(a, b int) int { return bytes.Compare(ds[a][:], ds[b][:]) })
	wait := 10 * time.Millisecond
	waited := false
	for {
		pins := make([]blob.PinID, len(ds))
		force := make([]bool, len(ds))
		err := s.inTx(ctx, what, func(tx pgx.Tx) error {
			// TX-1: every digest's lock first, in ascending order, each a
			// statement of its own; then what the pins depend on. Each
			// statement of a batch takes its snapshot when it starts, so the
			// reads see what was committed while a lock waited.
			b := &pgx.Batch{}
			for _, i := range order {
				b.Queue(`SELECT pg_advisory_xact_lock_shared($1)`, s.gcDigestKey(ds[i]))
			}
			for _, i := range order {
				b.Queue(`SELECT c.state, c.deadline, clock_timestamp(),
					EXISTS (SELECT 1 FROM gc_deleted WHERE digest = $1)
					FROM (SELECT 1) AS one LEFT JOIN gc_candidates c ON c.digest = $1`, ds[i][:])
			}
			states := make([]pinState, len(ds))
			if err := sendBatch(ctx, tx, b, what, func(res pgx.BatchResults, n int) error {
				if n < len(order) {
					if _, err := res.Exec(); err != nil {
						return fmt.Errorf("meta: %s: lock: %w", what, err)
					}
					return nil
				}
				st, err := scanPinState(res.QueryRow())
				if err != nil {
					return fmt.Errorf("meta: %s: %w", what, err)
				}
				states[order[n-len(order)]] = st
				return nil
			}); err != nil {
				return err
			}
			return pinLocked(ctx, tx, ds, order, states, ttl, owner, what, pins, force)
		})
		switch {
		case err == nil:
			return pins, force, nil
		case errors.Is(err, errPinRetry):
			continue
		case !errors.Is(err, errPinWait):
			return nil, nil, err
		}
		if !waited && s.pinWait != nil {
			s.pinWait()
		}
		waited = true
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, nil, fmt.Errorf("meta: %s: waiting for its deletion to finish: %w", what, context.Cause(ctx))
		case <-t.C:
		}
		wait = min(2*wait, pinWaitMax)
	}
}

// pinState is what TP reads of a digest under its lock: its candidate row's
// state and deadline, if it has one, the database's time and whether GC ever
// deleted it.
type pinState struct {
	state    pgtype.Text
	deadline pgtype.Timestamptz
	now      time.Time
	deleted  bool
}

func scanPinState(row pgx.Row) (pinState, error) {
	var st pinState
	err := row.Scan(&st.state, &st.deadline, &st.now, &st.deleted)
	return st, err
}

// deleting reports whether st's digest is being deleted, whether or not the
// deletion's deadline has passed.
func (st pinState) deleting() bool { return st.state.Valid && st.state.String == GCDeleting }

// pinLocked runs the rest of TP for ds inside tx, which holds their shared
// locks and read states under them: it sets pins[i] and force[i] for ds[i],
// working in order. It returns errPinWait while one of ds is being deleted
// and errPinRetry when a takeover it meant lost a race.
func pinLocked(ctx context.Context, tx pgx.Tx, ds []blob.Digest, order []int, states []pinState, ttl time.Duration, owner, what string,
	pins []blob.PinID, force []bool,
) error {
	for _, st := range states {
		if st.deleting() && st.deadline.Time.After(st.now) {
			return errPinWait
		}
	}
	b := &pgx.Batch{}
	var reads []func(pgx.BatchResults) error
	queue := func(read func(pgx.BatchResults) error, sql string, args ...any) {
		b.Queue(sql, args...)
		reads = append(reads, read)
	}
	for _, i := range order {
		d, st := ds[i], states[i]
		if st.deleting() {
			queue(func(res pgx.BatchResults) error {
				tag, err := res.Exec()
				if err != nil {
					return fmt.Errorf("meta: %s: take over: %w", what, err)
				}
				if tag.RowsAffected() != 1 {
					return errPinRetry
				}
				return nil
			}, `DELETE FROM gc_candidates WHERE digest = $1 AND state = 'deleting' AND deadline = $2`, d[:], st.deadline.Time)
			queue(func(res pgx.BatchResults) error {
				if _, err := res.Exec(); err != nil {
					return fmt.Errorf("meta: %s: take over: %w", what, err)
				}
				return nil
			}, `INSERT INTO gc_takeovers (digest, deadline, taken_at) VALUES ($1, $2, clock_timestamp())`, d[:], st.deadline.Time)
			force[i] = true
		} else {
			queue(func(res pgx.BatchResults) error {
				if _, err := res.Exec(); err != nil {
					return fmt.Errorf("meta: %s: candidate: %w", what, err)
				}
				return nil
			}, `DELETE FROM gc_candidates WHERE digest = $1 AND state = 'marked'`, d[:])
			force[i] = st.deleted
		}
		queue(func(res pgx.BatchResults) error {
			var pin int64
			if err := res.QueryRow().Scan(&pin); err != nil {
				return fmt.Errorf("meta: %s: %w", what, err)
			}
			pins[i] = blob.PinID(pin)
			return nil
		}, `INSERT INTO gc_pins (digest, created_at, expires_at, owner)
			VALUES ($1, clock_timestamp(), clock_timestamp() + $2 * interval '1 microsecond', $3) RETURNING id`,
			d[:], durationMicros(ttl), owner)
	}
	return sendBatch(ctx, tx, b, what, func(res pgx.BatchResults, n int) error { return reads[n](res) })
}

// GCClock implements BlobGC.
func (s *Postgres) GCClock(ctx context.Context) (time.Time, error) {
	var now time.Time
	if err := s.pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return time.Time{}, fmt.Errorf("meta: gc clock: %w", err)
	}
	return fromDB(now), nil
}

// MarkBlobs implements BlobGC (M). Each transaction try-locks at most
// maxGCMarkLocks digests exclusively, in one statement, then inserts the
// locked ones that are unreferenced and unpinned.
func (s *Postgres) MarkBlobs(ctx context.Context, marks []GCMark) (int, error) {
	total := 0
	for start := 0; start < len(marks); start += maxGCMarkLocks {
		batch := marks[start:min(start+maxGCMarkLocks, len(marks))]
		n, err := s.markBatch(ctx, batch)
		if err != nil {
			return total, err
		}
		total += n
	}
	return total, nil
}

func (s *Postgres) markBatch(ctx context.Context, marks []GCMark) (int, error) {
	keys := make([]int64, 0, len(marks))
	byKey := make(map[int64][]GCMark, len(marks))
	for _, m := range marks {
		if m.Digest.IsZero() {
			return 0, errGCDigest("mark")
		}
		if m.Size < 0 {
			return 0, invalid("gc: mark %s: negative size", m.Digest)
		}
		k := s.gcDigestKey(m.Digest)
		if _, dup := byKey[k]; !dup {
			keys = append(keys, k)
		}
		byKey[k] = append(byKey[k], m)
	}
	var n int
	err := s.inTx(ctx, "gc: mark", func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT k FROM unnest($1::bigint[]) AS k WHERE pg_try_advisory_xact_lock(k)`, keys)
		if err != nil {
			return fmt.Errorf("meta: gc: mark: lock: %w", err)
		}
		locked, err := pgx.CollectRows(rows, pgx.RowTo[int64])
		if err != nil {
			return fmt.Errorf("meta: gc: mark: lock: %w", err)
		}
		var ds [][]byte
		var sizes []int64
		var mtimes []time.Time
		for _, k := range locked {
			for _, m := range byKey[k] {
				ds = append(ds, m.Digest[:])
				sizes = append(sizes, m.Size)
				mtimes = append(mtimes, toDB(m.MTime))
			}
		}
		if len(ds) == 0 {
			return nil
		}
		tag, err := tx.Exec(ctx, `INSERT INTO gc_candidates (digest, size, mtime, marked_at, state)
			SELECT t.d, t.size, t.mtime, clock_timestamp(), 'marked'
			FROM unnest($1::bytea[], $2::bigint[], $3::timestamptz[]) AS t(d, size, mtime)
			WHERE NOT `+refExistsSQL("t.d")+`
			AND NOT EXISTS (SELECT 1 FROM gc_pins WHERE gc_pins.digest = t.d AND gc_pins.expires_at > clock_timestamp())
			ON CONFLICT (digest) DO NOTHING`, ds, sizes, mtimes)
		if err != nil {
			return fmt.Errorf("meta: gc: mark: %w", err)
		}
		n = int(tag.RowsAffected())
		return nil
	})
	return n, err
}

const gcCandidateColumns = `digest, size, mtime, marked_at, state, run_id, deadline`

func scanGCCandidate(row pgx.Row) (GCCandidate, error) {
	var c GCCandidate
	var d []byte
	var mtime, marked time.Time
	var run pgtype.Int8
	var deadline pgtype.Timestamptz
	if err := row.Scan(&d, &c.Size, &mtime, &marked, &c.State, &run, &deadline); err != nil {
		return GCCandidate{}, err
	}
	var err error
	if c.Digest, err = digestFromDB(d); err != nil {
		return GCCandidate{}, err
	}
	c.MTime, c.MarkedAt, c.RunID, c.Deadline = fromDB(mtime), fromDB(marked), run.Int64, fromNullDB(deadline)
	return c, nil
}

// eligibleWhere is the WHERE clause of the candidates that were eligible
// as of the database time in parameter asOf, with sweep_delay in
// microseconds in parameter delay (both "$n").
func eligibleWhere(delay, asOf string) string {
	return `((state = 'marked' AND marked_at <= ` + asOf + `::timestamptz - ` + delay + ` * interval '1 microsecond')
	OR (state = 'deleting' AND deadline < ` + asOf + `::timestamptz))`
}

// EligibleBlobCandidates implements BlobGC.
func (s *Postgres) EligibleBlobCandidates(ctx context.Context, asOf time.Time, sweepDelay time.Duration, after blob.Digest, limit int) ([]GCCandidate, error) {
	if err := validateGCLimit(limit); err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT `+gcCandidateColumns+` FROM gc_candidates
		WHERE digest > $2 AND `+eligibleWhere("$1", "$4")+` ORDER BY digest LIMIT $3`, durationMicros(sweepDelay), after[:], limit, toDB(asOf))
	if err != nil {
		return nil, fmt.Errorf("meta: gc: eligible candidates: %w", err)
	}
	cs, err := collect(rows, scanGCCandidate)
	if err != nil {
		return nil, fmt.Errorf("meta: gc: eligible candidates: %w", err)
	}
	return cs, nil
}

// CountEligibleBlobCandidates implements BlobGC.
func (s *Postgres) CountEligibleBlobCandidates(ctx context.Context, asOf time.Time, sweepDelay time.Duration) (int64, int64, error) {
	var n, bytes int64
	if err := s.pool.QueryRow(ctx, `SELECT count(*), coalesce(sum(size), 0)::bigint FROM gc_candidates
		WHERE `+eligibleWhere("$1", "$2"),
		durationMicros(sweepDelay), toDB(asOf)).Scan(&n, &bytes); err != nil {
		return 0, 0, fmt.Errorf("meta: gc: count eligible candidates: %w", err)
	}
	return n, bytes, nil
}

// ClearMarkedCandidates implements BlobGC. A marked row has no state the
// protocol depends on (dropping one only delays its digest), so no lock
// is needed.
func (s *Postgres) ClearMarkedCandidates(ctx context.Context) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM gc_candidates WHERE state = 'marked'`)
	if err != nil {
		return 0, fmt.Errorf("meta: gc: clear marked candidates: %w", err)
	}
	return tag.RowsAffected(), nil
}

// OlderTransactions implements BlobGC.
func (s *Postgres) OlderTransactions(ctx context.Context, before time.Time) (int, error) {
	var n int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity
		WHERE datname = current_database() AND pid <> pg_backend_pid() AND xact_start < $1`, toDB(before)).Scan(&n); err != nil {
		return 0, fmt.Errorf("meta: gc: older transactions: %w", err)
	}
	return n, nil
}

// SetPinWaitHook implements PinWaitObserver.
func (s *Postgres) SetPinWaitHook(f func()) { s.pinWait = f }

// syncStandbys reports whether the primary has synchronous standbys
// configured, which DecideBlobDelete then waits for (P-7).
func (s *Postgres) syncStandbys(ctx context.Context) (bool, error) {
	var names string
	if err := s.pool.QueryRow(ctx, `SELECT current_setting('synchronous_standby_names')`).Scan(&names); err != nil {
		return false, fmt.Errorf("meta: gc: synchronous_standby_names: %w", err)
	}
	return names != "", nil
}

// candidateCond is the WHERE condition matching c exactly as read: its
// state and the timestamp that state is conditional on ($1 digest, $2 the
// timestamp).
func candidateCond(c GCCandidate) (string, time.Time) {
	if c.State == GCDeleting {
		return `digest = $1 AND state = 'deleting' AND deadline = $2`, toDB(c.Deadline)
	}
	return `digest = $1 AND state = 'marked' AND marked_at = $2`, toDB(c.MarkedAt)
}

// DecideBlobDelete implements BlobGC (A).
func (s *Postgres) DecideBlobDelete(ctx context.Context, c GCCandidate, runID int64, sweepDelay, fence time.Duration) (GCDecision, error) {
	if c.Digest.IsZero() {
		return GCDecision{}, errGCDigest("decide")
	}
	if c.State != GCMarked && c.State != GCDeleting {
		return GCDecision{}, invalid("gc: decide %s: state %q", c.Digest, c.State)
	}
	if fence <= 0 || runID <= 0 {
		return GCDecision{}, invalid("gc: decide %s: fence %s and run %d must be positive", c.Digest, fence, runID)
	}
	sync, err := s.syncStandbys(ctx)
	if err != nil {
		return GCDecision{}, err
	}
	cond, seen := candidateCond(c)
	what := gcWhat("decide %s", c.Digest)
	var dec GCDecision
	err = s.inTx(ctx, what, func(tx pgx.Tx) error {
		dec = GCDecision{}
		if sync {
			if _, err := tx.Exec(ctx, `SET LOCAL synchronous_commit = remote_apply`); err != nil {
				return fmt.Errorf("meta: %s: synchronous commit: %w", what, err)
			}
		}
		var ok bool
		if err := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock($1)`, s.gcDigestKey(c.Digest)).Scan(&ok); err != nil {
			return fmt.Errorf("meta: %s: lock: %w", what, err)
		}
		if !ok {
			dec.Reason = GCSkipBusy
			return nil
		}
		var matches, eligible, referenced, pinned bool
		if err := tx.QueryRow(ctx, `SELECT
			EXISTS (SELECT 1 FROM gc_candidates WHERE `+cond+`),
			EXISTS (SELECT 1 FROM gc_candidates WHERE `+cond+` AND `+eligibleCondSQL+`),
			`+refExistsSQL("$1::bytea")+`,
			EXISTS (SELECT 1 FROM gc_pins WHERE digest = $1 AND expires_at > clock_timestamp())`,
			c.Digest[:], seen, durationMicros(sweepDelay)).Scan(&matches, &eligible, &referenced, &pinned); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		switch {
		case !matches:
			dec.Reason = GCSkipChanged
			return nil
		case referenced || pinned:
			dec.Reason = GCSkipReferenced
			if !referenced {
				dec.Reason = GCSkipPinned
			}
			// Live after all: drop the candidate, conditionally on the
			// state read. A deleting row is touched only past its
			// deadline, which eligible confirms.
			if c.State == GCDeleting && !eligible {
				dec.Reason = GCSkipDeadline
				return nil
			}
			if _, err := tx.Exec(ctx, `DELETE FROM gc_candidates WHERE `+cond, c.Digest[:], seen); err != nil {
				return fmt.Errorf("meta: %s: drop: %w", what, err)
			}
			return nil
		case !eligible:
			dec.Reason = GCSkipNotYet
			if c.State == GCDeleting {
				dec.Reason = GCSkipDeadline
			}
			return nil
		}
		if _, err := tx.Exec(ctx, `INSERT INTO gc_deleted (run_id, digest, size, state, attempted_at)
			SELECT $2, digest, size, 'attempted', clock_timestamp() FROM gc_candidates WHERE digest = $1
			ON CONFLICT (run_id, digest) DO NOTHING`, c.Digest[:], runID); err != nil {
			return fmt.Errorf("meta: %s: record: %w", what, err)
		}
		var deadline time.Time
		err := tx.QueryRow(ctx, `UPDATE gc_candidates SET state = 'deleting', run_id = $3,
			deadline = clock_timestamp() + $4 * interval '1 microsecond'
			WHERE `+cond+` RETURNING deadline`, c.Digest[:], seen, runID, durationMicros(fence)).Scan(&deadline)
		if err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		dec = GCDecision{Proceed: true, Deadline: fromDB(deadline)}
		return nil
	})
	if err != nil {
		return GCDecision{}, err
	}
	return dec, nil
}

// eligibleCondSQL is eligibleSQL with sweep_delay as $3, for
// DecideBlobDelete's read.
const eligibleCondSQL = `((state = 'marked' AND marked_at <= clock_timestamp() - $3 * interval '1 microsecond')
	OR (state = 'deleting' AND deadline < clock_timestamp()))`

// FinishBlobDelete implements BlobGC (B).
func (s *Postgres) FinishBlobDelete(ctx context.Context, runID int64, d blob.Digest, deadline time.Time) error {
	if d.IsZero() {
		return errGCDigest("finish")
	}
	what := gcWhat("finish %s", d)
	return s.inTx(ctx, what, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE gc_deleted SET state = 'done', deleted_at = clock_timestamp()
			WHERE run_id = $1 AND digest = $2`, runID, d[:]); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM gc_candidates WHERE digest = $2 AND state = 'deleting' AND run_id = $1 AND deadline = $3`,
			runID, d[:], toDB(deadline)); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		return nil
	})
}

// DropMarkedCandidate implements BlobGC.
func (s *Postgres) DropMarkedCandidate(ctx context.Context, c GCCandidate) error {
	if c.Digest.IsZero() {
		return errGCDigest("drop")
	}
	if _, err := s.pool.Exec(ctx, `DELETE FROM gc_candidates WHERE digest = $1 AND state = 'marked' AND marked_at = $2`,
		c.Digest[:], toDB(c.MarkedAt)); err != nil {
		return fmt.Errorf("meta: gc: drop %s: %w", c.Digest, err)
	}
	return nil
}

// PurgeExpiredPins implements BlobGC.
func (s *Postgres) PurgeExpiredPins(ctx context.Context) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM gc_pins WHERE expires_at <= clock_timestamp()`)
	if err != nil {
		return 0, fmt.Errorf("meta: gc: purge pins: %w", err)
	}
	return tag.RowsAffected(), nil
}

// ReleasePins implements BlobGC. It takes no digest lock: a pin's
// removal only lets M and A see what they would see once it expired.
func (s *Postgres) ReleasePins(ctx context.Context, owner string) (int64, error) {
	if owner == "" {
		return 0, invalid("gc: release pins: no owner")
	}
	if err := checkPinOwner(owner); err != nil {
		return 0, err
	}
	tag, err := s.pool.Exec(ctx, `DELETE FROM gc_pins WHERE owner = $1`, owner)
	if err != nil {
		return 0, fmt.Errorf("meta: gc: release the pins of %q: %w", owner, err)
	}
	return tag.RowsAffected(), nil
}

// LivePinCount implements BlobGC.
func (s *Postgres) LivePinCount(ctx context.Context) (int64, error) {
	var n int64
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM gc_pins WHERE expires_at > clock_timestamp()`).Scan(&n); err != nil {
		return 0, fmt.Errorf("meta: gc: count pins: %w", err)
	}
	return n, nil
}

// GCState implements BlobGC. The cluster's system identifier needs
// EXECUTE on pg_control_system(), which a role may be refused; it is then
// empty, and a delete run refuses with that reason.
func (s *Postgres) GCState(ctx context.Context) (GCState, error) {
	var st GCState
	if err := s.pool.QueryRow(ctx, `SELECT install_id, epoch, marker_written, enforce, dangling, dangling_seq,
		(SELECT oid::text FROM pg_database WHERE datname = current_database()), current_schema()
		FROM gc_state`).Scan(&st.InstallID, &st.Epoch, &st.MarkerWritten, &st.Enforce, &st.Dangling, &st.DanglingSeq, &st.DatabaseOID, &st.Schema); err != nil {
		return GCState{}, fmt.Errorf("meta: gc state: %w", err)
	}
	var id int64
	err := s.pool.QueryRow(ctx, `SELECT system_identifier FROM pg_control_system()`).Scan(&id)
	var pe *pgconn.PgError
	switch {
	case errors.As(err, &pe) && pe.Code == "42501":
	case err != nil:
		return GCState{}, fmt.Errorf("meta: gc state: system identifier: %w", err)
	default:
		st.SystemIdentifier = strconv.FormatUint(uint64(id), 10) //nolint:gosec // The identifier is unsigned; Postgres reports it as bigint.
	}
	return st, nil
}

// BumpGCEpoch implements BlobGC.
func (s *Postgres) BumpGCEpoch(ctx context.Context) (int64, error) {
	var e int64
	if err := s.pool.QueryRow(ctx, `UPDATE gc_state SET epoch = epoch + 1 RETURNING epoch`).Scan(&e); err != nil {
		return 0, fmt.Errorf("meta: gc: bump epoch: %w", err)
	}
	return e, nil
}

// SetGCMarkerWritten implements BlobGC.
func (s *Postgres) SetGCMarkerWritten(ctx context.Context, written bool) error {
	return s.setGCState(ctx, "marker_written", written)
}

// SetGCEnforce implements BlobGC.
func (s *Postgres) SetGCEnforce(ctx context.Context, on bool) error {
	return s.setGCState(ctx, "enforce", on)
}

// SetGCDangling implements BlobGC.
func (s *Postgres) SetGCDangling(ctx context.Context, reason string) error {
	if reason == "" || !storable(reason) {
		return invalid("gc: dangling reason is empty or not storable")
	}
	if _, err := s.pool.Exec(ctx, `UPDATE gc_state SET dangling = $1, dangling_seq = dangling_seq + 1`, reason); err != nil {
		return fmt.Errorf("meta: gc state dangling: %w", err)
	}
	return nil
}

// ClearGCDangling implements BlobGC.
func (s *Postgres) ClearGCDangling(ctx context.Context, seq int64) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE gc_state SET dangling = '' WHERE dangling <> '' AND dangling_seq = $1`, seq)
	if err != nil {
		return false, fmt.Errorf("meta: gc state: clear dangling: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// setGCState sets one column of gc_state; column is a constant.
func (s *Postgres) setGCState(ctx context.Context, column string, v any) error {
	if _, err := s.pool.Exec(ctx, `UPDATE gc_state SET `+column+` = $1`, v); err != nil {
		return fmt.Errorf("meta: gc state %s: %w", column, err)
	}
	return nil
}

// GCSchemaVersion implements BlobGC.
func (s *Postgres) GCSchemaVersion(ctx context.Context) (int, int, error) {
	var v int
	if err := s.pool.QueryRow(ctx, `SELECT coalesce(max(version), 0) FROM schema_migrations`).Scan(&v); err != nil {
		return 0, 0, fmt.Errorf("meta: gc: schema version: %w", err)
	}
	return v, s.latest, nil
}

// UntaggedSessions implements BlobGC.
func (s *Postgres) UntaggedSessions(ctx context.Context) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT application_name FROM pg_stat_activity
		WHERE datname = current_database() AND application_name LIKE 'stowhouse%'
		AND application_name NOT LIKE '%`+gcGuardTag+`' ORDER BY application_name`)
	if err != nil {
		return nil, fmt.Errorf("meta: gc: sessions: %w", err)
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("meta: gc: sessions: %w", err)
	}
	return names, nil
}

// PreRetentionSessions implements Retention.
func (s *Postgres) PreRetentionSessions(ctx context.Context) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT application_name FROM pg_stat_activity
		WHERE datname = current_database() AND application_name LIKE 'stowhouse%'
		AND application_name NOT LIKE '%`+retentionGuardTag+gcGuardTag+`' ORDER BY application_name`)
	if err != nil {
		return nil, fmt.Errorf("meta: retention: sessions: %w", err)
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("meta: retention: sessions: %w", err)
	}
	return names, nil
}

const gcRunColumns = `id, started_at, finished_at, mode, trigger, principal, listed, listed_bytes, eligible, eligible_bytes,
	marked, deleted, deleted_bytes, skipped, forced, error`

func scanGCRun(row pgx.Row) (GCRun, error) {
	var r GCRun
	var started time.Time
	var finished pgtype.Timestamptz
	var skipped []byte
	if err := row.Scan(&r.ID, &started, &finished, &r.Mode, &r.Trigger, &r.Principal, &r.Listed, &r.ListedBytes,
		&r.Eligible, &r.EligibleBytes, &r.Marked, &r.Deleted, &r.DeletedBytes, &skipped, &r.Forced, &r.Error); err != nil {
		return GCRun{}, err
	}
	r.StartedAt, r.FinishedAt = fromDB(started), fromNullDB(finished)
	if err := json.Unmarshal(skipped, &r.Skipped); err != nil {
		return GCRun{}, fmt.Errorf("skipped: %w", err)
	}
	return r, nil
}

func validateGCRun(r GCRun) error {
	switch {
	case r.Mode != GCModeDryRun && r.Mode != GCModeDelete:
		return invalid("gc run: mode %q", r.Mode)
	case !storable(r.Trigger) || !storable(r.Principal) || !storable(r.Error):
		return invalid("gc run: a field is not storable")
	}
	return nil
}

// StartGCRun implements BlobGC.
func (s *Postgres) StartGCRun(ctx context.Context, r GCRun) (int64, error) {
	if err := validateGCRun(r); err != nil {
		return 0, err
	}
	var id int64
	if err := s.pool.QueryRow(ctx, `INSERT INTO gc_runs (started_at, mode, trigger, principal, forced)
		VALUES (clock_timestamp(), $1, $2, $3, $4) RETURNING id`, r.Mode, r.Trigger, r.Principal, r.Forced).Scan(&id); err != nil {
		return 0, fmt.Errorf("meta: gc: start run: %w", err)
	}
	return id, nil
}

// FinishGCRun implements BlobGC.
func (s *Postgres) FinishGCRun(ctx context.Context, r GCRun) error {
	if err := validateGCRun(r); err != nil {
		return err
	}
	skipped := r.Skipped
	if skipped == nil {
		skipped = map[string]int64{}
	}
	b, err := json.Marshal(skipped)
	if err != nil {
		return fmt.Errorf("meta: gc: finish run %d: %w", r.ID, err)
	}
	tag, err := s.pool.Exec(ctx, `UPDATE gc_runs SET finished_at = clock_timestamp(), listed = $2, listed_bytes = $3,
		eligible = $4, eligible_bytes = $5, marked = $6, deleted = $7, deleted_bytes = $8, skipped = $9, forced = $10, error = $11
		WHERE id = $1`, r.ID, r.Listed, r.ListedBytes, r.Eligible, r.EligibleBytes, r.Marked, r.Deleted, r.DeletedBytes,
		b, r.Forced, r.Error)
	if err != nil {
		return fmt.Errorf("meta: gc: finish run %d: %w", r.ID, err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("meta: gc run %d: %w", r.ID, ErrNotFound)
	}
	return nil
}

// ListGCRuns implements BlobGC.
func (s *Postgres) ListGCRuns(ctx context.Context, limit int) ([]GCRun, error) {
	if err := validateGCLimit(limit); err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT `+gcRunColumns+` FROM gc_runs ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, fmt.Errorf("meta: gc runs: %w", err)
	}
	runs, err := collect(rows, scanGCRun)
	if err != nil {
		return nil, fmt.Errorf("meta: gc runs: %w", err)
	}
	return runs, nil
}

// GetGCRun implements BlobGC.
func (s *Postgres) GetGCRun(ctx context.Context, id int64) (GCRun, error) {
	r, err := scanGCRun(s.pool.QueryRow(ctx, `SELECT `+gcRunColumns+` FROM gc_runs WHERE id = $1`, id))
	if err != nil {
		return GCRun{}, wrapRead(err, "gc run %d", id)
	}
	return r, nil
}

// GCDeletedSince implements BlobGC.
func (s *Postgres) GCDeletedSince(ctx context.Context, since time.Time) (int64, int64, error) {
	var n, bytes int64
	if err := s.pool.QueryRow(ctx, `SELECT count(*), coalesce(sum(size), 0)::bigint FROM gc_deleted WHERE attempted_at >= $1`,
		toDB(since)).Scan(&n, &bytes); err != nil {
		return 0, 0, fmt.Errorf("meta: gc: deleted since: %w", err)
	}
	return n, bytes, nil
}

// GCRecheckDigests implements BlobGC.
func (s *Postgres) GCRecheckDigests(ctx context.Context, since time.Time) ([]blob.Digest, error) {
	rows, err := s.pool.Query(ctx, `SELECT x.d FROM (
		SELECT digest AS d FROM gc_deleted WHERE attempted_at >= $1
		UNION SELECT digest FROM gc_takeovers WHERE taken_at >= $1) AS x
		WHERE `+refExistsSQL("x.d")+` ORDER BY x.d`, toDB(since))
	if err != nil {
		return nil, fmt.Errorf("meta: gc: recheck digests: %w", err)
	}
	return collectDigests(rows, "gc: recheck digests")
}

func collectDigests(rows pgx.Rows, what string) ([]blob.Digest, error) {
	ds, err := collect(rows, func(row pgx.Row) (blob.Digest, error) {
		var b []byte
		if err := row.Scan(&b); err != nil {
			return blob.Digest{}, err
		}
		return digestFromDB(b)
	})
	if err != nil {
		return nil, fmt.Errorf("meta: %s: %w", what, err)
	}
	return ds, nil
}

// PurgeGCHistory implements BlobGC. Unfinished runs and attempted deletes
// are kept whatever their age: they are what the post-delete check and an
// operator investigating a stalled delete need.
func (s *Postgres) PurgeGCHistory(ctx context.Context, before time.Time) error {
	return s.inTx(ctx, "gc: purge history", func(tx pgx.Tx) error {
		for _, q := range []string{
			`DELETE FROM gc_runs WHERE started_at < $1 AND finished_at IS NOT NULL`,
			`DELETE FROM gc_deleted WHERE attempted_at < $1 AND state = 'done'`,
			`DELETE FROM gc_takeovers WHERE taken_at < $1`,
		} {
			if _, err := tx.Exec(ctx, q, toDB(before)); err != nil {
				return fmt.Errorf("meta: gc: purge history: %w", err)
			}
		}
		return nil
	})
}

// ExplainBlob implements BlobGC.
func (s *Postgres) ExplainBlob(ctx context.Context, d blob.Digest) (GCExplanation, error) {
	if d.IsZero() {
		return GCExplanation{}, errGCDigest("explain")
	}
	e := GCExplanation{Digest: d, References: []string{}}
	for _, c := range BlobRefColumns {
		var found bool
		if err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM `+c.Table+` WHERE `+c.refMatch("$1::bytea")+`)`, d[:]).Scan(&found); err != nil {
			return GCExplanation{}, fmt.Errorf("meta: gc: explain %s: %w", d, err)
		}
		if found {
			e.References = append(e.References, c.Table+"."+c.Column)
		}
	}
	if err := s.pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM gc_pins WHERE digest = $1 AND expires_at > clock_timestamp()),
		(SELECT count(*) FROM gc_pins WHERE digest = $1),
		(SELECT count(*) FROM gc_deleted WHERE digest = $1),
		(SELECT count(*) FROM gc_takeovers WHERE digest = $1)`, d[:]).Scan(&e.LivePins, &e.Pins, &e.Deleted, &e.Takeovers); err != nil {
		return GCExplanation{}, fmt.Errorf("meta: gc: explain %s: %w", d, err)
	}
	c, err := scanGCCandidate(s.pool.QueryRow(ctx, `SELECT `+gcCandidateColumns+` FROM gc_candidates WHERE digest = $1`, d[:]))
	switch {
	case errors.Is(err, pgx.ErrNoRows):
	case err != nil:
		return GCExplanation{}, fmt.Errorf("meta: gc: explain %s: %w", d, err)
	default:
		e.Candidate = &c
	}
	return e, nil
}

// ListReferencedDigests implements BlobGC.
func (s *Postgres) ListReferencedDigests(ctx context.Context, after blob.Digest, limit int) ([]blob.Digest, error) {
	if err := validateGCLimit(limit); err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, referencedDigestsSQL(), after[:], limit)
	if err != nil {
		return nil, fmt.Errorf("meta: gc: referenced digests: %w", err)
	}
	return collectDigests(rows, "gc: referenced digests")
}
