package meta

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

var _ AuditChain = (*Postgres)(nil)

// auditChainDelete is how many links one statement deletes behind the
// anchor.
const auditChainDelete = 10000

// auditPrunable is the condition under which retention may delete or strip
// a row of audit_log (ADR 0146): the chain is off, or the sealer has passed
// the row and it has no link, because the anchor moved past it.
const auditPrunable = `(NOT (SELECT active FROM audit_chain_state)
	OR (audit_log.id <= (SELECT low_id FROM audit_chain_state)
		AND NOT EXISTS (SELECT 1 FROM audit_chain WHERE audit_chain.audit_id = audit_log.id)))`

const auditEventSelect = `SELECT id, occurred_at, repo, action, ecosystem, name, version, decision, rule, reason, dry_run, client_ip, principal,
	COALESCE(owner_user_id, 0), CASE WHEN listed THEN '` + AskedListing + `' WHEN NOT listed THEN '` + AskedVersion + `' ELSE '' END,
	COALESCE(agent_run, 0), COALESCE(agent_name, ''), COALESCE(run_id, '')
	FROM audit_log`

func scanAuditEvent(row pgx.CollectableRow) (AuditEvent, error) {
	var e AuditEvent
	var t time.Time
	c := &e.Coordinates
	err := row.Scan(&e.ID, &t, &e.Repo, &e.Action, &c.Ecosystem, &c.Name, &c.Version,
		&e.Decision, &e.Rule, &e.Reason, &e.DryRun, &e.ClientIP, &e.Principal, &e.OwnerUserID, &e.Asked,
		&e.AgentRun, &e.AgentName, &e.RunID)
	e.Time = fromDB(t)
	return e, err
}

// SetAuditChainActive implements AuditChain.
func (s *Postgres) SetAuditChainActive(ctx context.Context, active bool) error {
	if _, err := s.pool.Exec(ctx, `UPDATE audit_chain_state SET active = $1 WHERE active <> $1`, active); err != nil {
		return fmt.Errorf("meta: audit chain: %w", err)
	}
	return nil
}

// AuditChainState implements AuditChain.
func (s *Postgres) AuditChainState(ctx context.Context) (AuditChainState, error) {
	var st AuditChainState
	var head []byte
	var now time.Time
	var at pgtype.Timestamptz
	err := s.pool.QueryRow(ctx, `SELECT active, low_id, head_seq, head_hash, head_max_id, anchor_seq, anchor_id, clock_timestamp(),
			COALESCE((SELECT max(seq) FROM audit_chain_checkpoints), 0),
			(SELECT created_at FROM audit_chain_checkpoints ORDER BY seq DESC LIMIT 1)
		FROM audit_chain_state`).Scan(&st.Active, &st.LowID, &st.HeadSeq, &head, &st.HeadMaxID, &st.AnchorSeq, &st.AnchorID, &now, &st.CheckpointSeq, &at)
	if err != nil {
		return AuditChainState{}, fmt.Errorf("meta: audit chain state: %w", err)
	}
	st.HeadHash, st.Now = hex.EncodeToString(head), fromDB(now)
	if at.Valid {
		st.CheckpointAt = fromDB(at.Time)
	}
	return st, nil
}

// SealAudit implements AuditChain. The lock of the state's row makes two
// sealers take turns even without the advisory lock, so the chain cannot
// fork; nothing an insert into audit_log needs is locked.
func (s *Postgres) SealAudit(ctx context.Context, settledID int64, limit int) (int, error) {
	if limit <= 0 {
		return 0, fmt.Errorf("%w: seal audit: limit %d", ErrInvalid, limit)
	}
	var n int
	err := s.inTx(ctx, "seal audit log", func(tx pgx.Tx) error {
		var low, seq, maxID int64
		var head []byte
		if err := tx.QueryRow(ctx, `SELECT low_id, head_seq, head_hash, head_max_id FROM audit_chain_state FOR UPDATE`).Scan(&low, &seq, &head, &maxID); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, auditEventSelect+` WHERE id > $1
			AND NOT EXISTS (SELECT 1 FROM audit_chain WHERE audit_chain.audit_id = audit_log.id)
			ORDER BY id LIMIT $2`, low, int64(limit))
		if err != nil {
			return err
		}
		events, err := pgx.CollectRows(rows, scanAuditEvent)
		if err != nil {
			return err
		}
		n = len(events)
		prev := hex.EncodeToString(head)
		seqs, ids, hashes := make([]int64, n), make([]int64, n), make([][]byte, n)
		for i, e := range events {
			seq++
			if prev, err = AuditChainHash(prev, seq, e); err != nil {
				return err
			}
			seqs[i], ids[i] = seq, e.ID
			hashes[i], _ = hex.DecodeString(prev)
			maxID = max(maxID, e.ID)
		}
		// Rows up to here need no second look: those that were visible
		// have a link, and no other becomes visible at or before settledID.
		through := settledID
		if n == limit {
			through = min(through, ids[n-1])
		}
		low = max(low, through)
		if n > 0 {
			if _, err := tx.Exec(ctx, `INSERT INTO audit_chain (seq, audit_id, hash)
				SELECT * FROM unnest($1::bigint[], $2::bigint[], $3::bytea[])`, seqs, ids, hashes); err != nil {
				return err
			}
			head = hashes[n-1]
		}
		_, err = tx.Exec(ctx, `UPDATE audit_chain_state SET low_id = $1, head_seq = $2, head_hash = $3, head_max_id = $4`, low, seq, head, maxID)
		return err
	})
	if err != nil {
		return 0, err
	}
	return n, nil
}

// AuditChainEntries implements AuditChain.
func (s *Postgres) AuditChainEntries(ctx context.Context, afterSeq int64, limit int) ([]AuditChainEntry, error) {
	rows, err := s.pool.Query(ctx, `SELECT seq, audit_id, hash FROM audit_chain WHERE seq > $1 ORDER BY seq LIMIT $2`, afterSeq, int64(limit))
	if err != nil {
		return nil, fmt.Errorf("meta: audit chain: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (AuditChainEntry, error) {
		var e AuditChainEntry
		var h []byte
		err := row.Scan(&e.Seq, &e.AuditID, &h)
		e.Hash = hex.EncodeToString(h)
		return e, err
	})
	if err != nil {
		return nil, fmt.Errorf("meta: audit chain: %w", err)
	}
	ids := make([]int64, len(out))
	for i, e := range out {
		ids[i] = e.AuditID
	}
	rows, err = s.pool.Query(ctx, auditEventSelect+` WHERE id = ANY($1)`, ids)
	if err != nil {
		return nil, fmt.Errorf("meta: audit chain: %w", err)
	}
	events, err := pgx.CollectRows(rows, scanAuditEvent)
	if err != nil {
		return nil, fmt.Errorf("meta: audit chain: %w", err)
	}
	byID := make(map[int64]*AuditEvent, len(events))
	for i := range events {
		byID[events[i].ID] = &events[i]
	}
	for i := range out {
		out[i].Event = byID[out[i].AuditID]
	}
	return out, nil
}

// AuditChainLinks implements AuditChain.
func (s *Postgres) AuditChainLinks(ctx context.Context, ids []int64) (map[int64]AuditChainLink, int64, error) {
	out := map[int64]AuditChainLink{}
	var low int64
	if err := s.pool.QueryRow(ctx, `SELECT low_id FROM audit_chain_state`).Scan(&low); err != nil {
		return nil, 0, fmt.Errorf("meta: audit chain links: %w", err)
	}
	rows, err := s.pool.Query(ctx, `SELECT audit_id, seq, hash FROM audit_chain WHERE audit_id = ANY($1)`, ids)
	if err != nil {
		return nil, 0, fmt.Errorf("meta: audit chain links: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var l AuditChainLink
		var h []byte
		if err := rows.Scan(&id, &l.Seq, &h); err != nil {
			return nil, 0, fmt.Errorf("meta: audit chain links: %w", err)
		}
		l.Hash = hex.EncodeToString(h)
		out[id] = l
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("meta: audit chain links: %w", err)
	}
	return out, low, nil
}

// AuditUnchained implements AuditChain.
func (s *Postgres) AuditUnchained(ctx context.Context, afterID, throughID int64) (first, n int64, err error) {
	err = s.pool.QueryRow(ctx, `SELECT COALESCE(min(id), 0), count(*) FROM audit_log
		WHERE id > $1 AND id <= $2 AND NOT EXISTS (SELECT 1 FROM audit_chain WHERE audit_chain.audit_id = audit_log.id)`,
		afterID, throughID).Scan(&first, &n)
	if err != nil {
		return 0, 0, fmt.Errorf("meta: audit rows without a link: %w", err)
	}
	return first, n, nil
}

// PutAuditCheckpoint implements AuditChain.
func (s *Postgres) PutAuditCheckpoint(ctx context.Context, c AuditCheckpoint) error {
	if err := c.Validate(); err != nil {
		return err
	}
	hash, _ := hex.DecodeString(c.Hash)
	return s.inTx(ctx, "put audit checkpoint", func(tx pgx.Tx) error {
		var ok bool
		err := tx.QueryRow(ctx, `SELECT head_seq = $1 AND head_hash = $2 AND head_max_id = $3 FROM audit_chain_state FOR UPDATE`,
			c.Seq, hash, c.MaxID).Scan(&ok)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%w: the audit chain's head is not at %d any more", ErrConflict, c.Seq)
		}
		_, err = tx.Exec(ctx, `INSERT INTO audit_chain_checkpoints (seq, hash, max_id, created_at, key_id, signature)
			VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (seq) DO NOTHING`, c.Seq, hash, c.MaxID, toDB(c.Time), c.KeyID, c.Signature)
		return err
	})
}

// AuditCheckpoints implements AuditChain.
func (s *Postgres) AuditCheckpoints(ctx context.Context, fromSeq int64, limit int) ([]AuditCheckpoint, error) {
	rows, err := s.pool.Query(ctx, `SELECT seq, hash, max_id, created_at, key_id, signature FROM audit_chain_checkpoints
		WHERE seq >= $1 ORDER BY seq LIMIT $2`, fromSeq, int64(limit))
	if err != nil {
		return nil, fmt.Errorf("meta: audit checkpoints: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (AuditCheckpoint, error) {
		var c AuditCheckpoint
		var h []byte
		var t time.Time
		err := row.Scan(&c.Seq, &h, &c.MaxID, &t, &c.KeyID, &c.Signature)
		c.Hash, c.Time = hex.EncodeToString(h), fromDB(t)
		return c, err
	})
	if err != nil {
		return nil, fmt.Errorf("meta: audit checkpoints: %w", err)
	}
	return out, nil
}

// AdvanceAuditAnchor implements AuditChain. The sealer never looks behind
// the anchor again: its rows are about to lose their links, and none can
// still appear there, the checkpoint being older than any insert runs.
// The anchor moves in one statement; the links behind it go in batches afterwards, and a run that
// stops between them is finished by the next.
func (s *Postgres) AdvanceAuditAnchor(ctx context.Context, cutoff time.Time) (AuditChainState, error) {
	_, err := s.pool.Exec(ctx, `UPDATE audit_chain_state s SET anchor_seq = c.seq, anchor_id = c.max_id,
			low_id = GREATEST(s.low_id, c.max_id)
		FROM (SELECT seq, max_id FROM audit_chain_checkpoints WHERE created_at < $1 ORDER BY seq DESC LIMIT 1) c
		WHERE s.active AND c.seq > s.anchor_seq`, toDB(cutoff))
	if err != nil {
		return AuditChainState{}, fmt.Errorf("meta: advance audit anchor: %w", err)
	}
	st, err := s.AuditChainState(ctx)
	if err != nil || !st.Active || st.AnchorSeq == 0 {
		return st, err
	}
	for ctx.Err() == nil {
		tag, err := s.pool.Exec(ctx, `DELETE FROM audit_chain WHERE seq IN
			(SELECT seq FROM audit_chain WHERE seq <= $1 ORDER BY seq LIMIT $2)`, st.AnchorSeq, int64(auditChainDelete))
		if err != nil {
			return st, fmt.Errorf("meta: advance audit anchor: %w", err)
		}
		if tag.RowsAffected() < auditChainDelete {
			break
		}
	}
	if err := ctx.Err(); err != nil {
		return st, errors.Join(err, context.Cause(ctx))
	}
	if _, err := s.pool.Exec(ctx, `DELETE FROM audit_chain_checkpoints WHERE seq < $1`, st.AnchorSeq); err != nil {
		return st, fmt.Errorf("meta: advance audit anchor: %w", err)
	}
	return st, nil
}
