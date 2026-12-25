package meta

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

var _ WebhookOutbox = (*Postgres)(nil)

// SetWebhookSource implements WebhookOutbox.
func (s *Postgres) SetWebhookSource(src WebhookSource) { s.webhooks = src }

// queryRower is a pool or a transaction.
type queryRower interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// emit writes the deliveries e causes in tx, the transaction of the change
// e describes. It comes last in that transaction, after every lock the
// change takes. An error fails the change: an event is never lost to a
// failed write while its change commits.
func (s *Postgres) emit(ctx context.Context, tx pgx.Tx, e StoreEvent) error {
	if s.webhooks == nil || !s.webhooks.WantsEvent(e.Type) {
		return nil
	}
	for _, d := range s.webhooks.PlanEvent(ctx, e) {
		o, err := enqueueWebhook(ctx, tx, d)
		if err != nil {
			return err
		}
		s.webhooks.Enqueued(d, o)
	}
	return nil
}

// enqueueWebhook inserts d unless its webhook has MaxPending deliveries
// waiting. Concurrent writers do not see each other's rows, so the bound
// can be passed by as many deliveries as are being written at once.
func enqueueWebhook(ctx context.Context, q queryRower, d WebhookEnqueue) (EnqueueOutcome, error) {
	if err := d.validate(); err != nil {
		return "", err
	}
	var waiting int64
	var stored bool
	err := q.QueryRow(ctx, `WITH w AS (
			SELECT count(*) AS n FROM (SELECT 1 FROM webhook_deliveries WHERE webhook = $1 AND state = 'pending' LIMIT $5) p
		), ins AS (
			INSERT INTO webhook_deliveries (webhook, event_id, event, body)
			SELECT $1, $2, $3, $4 FROM w WHERE w.n < $5
			ON CONFLICT (webhook, event_id) DO NOTHING RETURNING id
		) SELECT w.n, EXISTS (SELECT 1 FROM ins) FROM w`,
		d.Webhook, d.EventID, d.Event, string(d.Body), int64(d.MaxPending)).Scan(&waiting, &stored)
	switch {
	case err != nil:
		return "", fmt.Errorf("meta: enqueue webhook delivery to %s: %w", d.Webhook, err)
	case stored:
		return EnqueueStored, nil
	case waiting >= int64(d.MaxPending):
		return EnqueueFull, nil
	}
	return EnqueueDuplicate, nil
}

// EnqueueWebhooks implements WebhookOutbox.
func (s *Postgres) EnqueueWebhooks(ctx context.Context, ds []WebhookEnqueue) ([]EnqueueOutcome, error) {
	var out []EnqueueOutcome
	err := s.inTxRetry(ctx, "enqueue webhook deliveries", func(tx pgx.Tx) error {
		out = make([]EnqueueOutcome, len(ds))
		for i, d := range ds {
			var err error
			if out[i], err = enqueueWebhook(ctx, tx, d); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// webhookColumns are the columns scanWebhookDelivery reads, after the body.
const webhookColumns = `id, webhook, event_id, event, state, attempts, next_attempt_at, lease_token, created_at,
	attempted_at, finished_at, status_code, error`

func scanWebhookDelivery(row pgx.Row) (WebhookDelivery, error) {
	var d WebhookDelivery
	var body string
	var attempted, finished pgtype.Timestamptz
	if err := row.Scan(&body, &d.ID, &d.Webhook, &d.EventID, &d.Event, &d.State, &d.Attempts, &d.NextAttemptAt, &d.lease,
		&d.CreatedAt, &attempted, &finished, &d.StatusCode, &d.Error); err != nil {
		return WebhookDelivery{}, err
	}
	if body != "" {
		d.Body = []byte(body)
	}
	d.Sending = d.lease != ""
	d.NextAttemptAt, d.CreatedAt = fromDB(d.NextAttemptAt), fromDB(d.CreatedAt)
	d.AttemptedAt, d.FinishedAt = fromNullDB(attempted), fromNullDB(finished)
	return d, nil
}

// ClaimWebhookDeliveries implements WebhookOutbox. SKIP LOCKED lets
// replicas claim at the same time and get different rows.
func (s *Postgres) ClaimWebhookDeliveries(ctx context.Context, webhook string, limit, maxAttempts int, lease time.Duration) ([]WebhookDelivery, error) {
	if limit < 1 || maxAttempts < 1 || lease <= 0 {
		return nil, invalid("claim webhook deliveries: limit %d, %d attempts and lease %s must be positive", limit, maxAttempts, lease)
	}
	if !storable(webhook) {
		return []WebhookDelivery{}, nil
	}
	fail := func(err error) error { return fmt.Errorf("meta: claim webhook deliveries of %s: %w", webhook, err) }
	if _, err := s.pool.Exec(ctx, `UPDATE webhook_deliveries SET state = 'dead', finished_at = clock_timestamp(), lease_token = '',
			error = 'the replica sending the last attempt stopped before it finished'
		WHERE webhook = $1 AND state = 'pending' AND next_attempt_at <= clock_timestamp() AND attempts >= $2`,
		webhook, maxAttempts); err != nil {
		return nil, fail(err)
	}
	rows, err := s.pool.Query(ctx, `UPDATE webhook_deliveries SET attempts = attempts + 1, lease_token = $4,
			attempted_at = clock_timestamp(), next_attempt_at = clock_timestamp() + $3 * interval '1 microsecond'
		WHERE id IN (SELECT id FROM webhook_deliveries
			WHERE webhook = $1 AND state = 'pending' AND next_attempt_at <= clock_timestamp()
			ORDER BY next_attempt_at, id LIMIT $2 FOR UPDATE SKIP LOCKED)
		RETURNING body, `+webhookColumns, webhook, int64(limit), durationMicros(lease), rand.Text())
	if err != nil {
		return nil, fail(err)
	}
	out, err := collect(rows, scanWebhookDelivery)
	if err != nil {
		return nil, fail(err)
	}
	return out, nil
}

// FinishWebhookDelivery implements WebhookOutbox.
func (s *Postgres) FinishWebhookDelivery(ctx context.Context, d WebhookDelivery, r WebhookResult) (bool, error) {
	state := WebhookDelivered
	switch {
	case r.Error != "" && r.Dead:
		state = WebhookDead
	case r.Error != "":
		state = WebhookPending
	}
	tag, err := s.pool.Exec(ctx, `UPDATE webhook_deliveries SET state = $3, status_code = $4, error = $5, lease_token = '',
			finished_at = CASE WHEN $3 = 'pending' THEN NULL ELSE clock_timestamp() END,
			next_attempt_at = CASE WHEN $3 = 'pending' THEN clock_timestamp() + $6 * interval '1 microsecond' ELSE next_attempt_at END
		WHERE id = $1 AND lease_token = $2 AND state = 'pending'`,
		d.ID, d.lease, state, r.StatusCode, webhookErrorText(r.Error), durationMicros(max(r.Retry, 0)))
	if err != nil {
		return false, fmt.Errorf("meta: finish webhook delivery %d: %w", d.ID, err)
	}
	return tag.RowsAffected() == 1, nil
}

// webhookErrorText makes an error storable and bounded.
func webhookErrorText(s string) string {
	s = strings.ReplaceAll(strings.ToValidUTF8(s, "?"), "\x00", "?")
	if len(s) > MaxWebhookError {
		s = strings.ToValidUTF8(s[:MaxWebhookError], "")
	}
	return s
}

// ReleaseWebhookDelivery implements WebhookOutbox.
func (s *Postgres) ReleaseWebhookDelivery(ctx context.Context, d WebhookDelivery) error {
	if _, err := s.pool.Exec(ctx, `UPDATE webhook_deliveries SET attempts = GREATEST(attempts - 1, 0), lease_token = '',
			next_attempt_at = clock_timestamp()
		WHERE id = $1 AND lease_token = $2 AND state = 'pending'`, d.ID, d.lease); err != nil {
		return fmt.Errorf("meta: release webhook delivery %d: %w", d.ID, err)
	}
	return nil
}

// RedeliverWebhook implements WebhookOutbox.
func (s *Postgres) RedeliverWebhook(ctx context.Context, id int64) (WebhookDelivery, error) {
	d, err := scanWebhookDelivery(s.pool.QueryRow(ctx, `UPDATE webhook_deliveries SET state = 'pending', attempts = 0,
			finished_at = NULL, next_attempt_at = clock_timestamp()
		WHERE id = $1 AND state <> 'pending' RETURNING body, `+webhookColumns, id))
	if errors.Is(err, pgx.ErrNoRows) {
		if _, err := s.GetWebhookDelivery(ctx, id); err != nil {
			return WebhookDelivery{}, err
		}
		return WebhookDelivery{}, fmt.Errorf("meta: webhook delivery %d is pending: %w", id, ErrConflict)
	}
	if err != nil {
		return WebhookDelivery{}, fmt.Errorf("meta: redeliver webhook delivery %d: %w", id, err)
	}
	return d, nil
}

// GetWebhookDelivery implements WebhookOutbox.
func (s *Postgres) GetWebhookDelivery(ctx context.Context, id int64) (WebhookDelivery, error) {
	d, err := scanWebhookDelivery(s.pool.QueryRow(ctx, `SELECT body, `+webhookColumns+` FROM webhook_deliveries WHERE id = $1`, id))
	if err != nil {
		return WebhookDelivery{}, wrapRead(err, "webhook delivery %d", id)
	}
	return d, nil
}

// ListWebhookDeliveries implements WebhookOutbox.
func (s *Postgres) ListWebhookDeliveries(ctx context.Context, f WebhookFilter) ([]WebhookDelivery, error) {
	if !storable(f.Webhook) || !storable(f.State) || !storable(f.Event) {
		return []WebhookDelivery{}, nil
	}
	limit := f.Limit
	if limit <= 0 || limit > MaxWebhookPage {
		limit = MaxWebhookPage
	}
	order := "id DESC"
	if f.Oldest {
		order = "id"
	}
	rows, err := s.pool.Query(ctx, `SELECT '', `+webhookColumns+` FROM webhook_deliveries
		WHERE ($1 = '' OR webhook = $1) AND ($2 = '' OR state = $2) AND ($3 = '' OR event = $3) AND ($4 = 0 OR id < $4) AND id > $6
		ORDER BY `+order+` LIMIT $5`, f.Webhook, f.State, f.Event, f.BeforeID, int64(limit), f.AfterID)
	if err != nil {
		return nil, fmt.Errorf("meta: list webhook deliveries: %w", err)
	}
	out, err := collect(rows, scanWebhookDelivery)
	if err != nil {
		return nil, fmt.Errorf("meta: list webhook deliveries: %w", err)
	}
	return out, nil
}

// WebhookStats implements WebhookOutbox. The two partial indexes hold what
// it counts, so delivered rows cost nothing.
func (s *Postgres) WebhookStats(ctx context.Context, webhooks []string) (map[string]WebhookStats, error) {
	rows, err := s.pool.Query(ctx, `SELECT w.name, p.n, p.oldest, d.n
		FROM unnest($1::text[]) AS w(name)
		CROSS JOIN LATERAL (SELECT count(*) AS n, min(created_at) AS oldest FROM webhook_deliveries
			WHERE webhook = w.name AND state = 'pending') p
		CROSS JOIN LATERAL (SELECT count(*) AS n FROM webhook_deliveries WHERE webhook = w.name AND state = 'dead') d`,
		storableOnly(webhooks))
	if err != nil {
		return nil, fmt.Errorf("meta: webhook stats: %w", err)
	}
	defer rows.Close()
	out := map[string]WebhookStats{}
	for rows.Next() {
		var name string
		var st WebhookStats
		var oldest pgtype.Timestamptz
		if err := rows.Scan(&name, &st.Pending, &oldest, &st.Dead); err != nil {
			return nil, fmt.Errorf("meta: webhook stats: %w", err)
		}
		st.OldestPending = fromNullDB(oldest)
		out[name] = st
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("meta: webhook stats: %w", err)
	}
	return out, nil
}

// PruneWebhookDeliveries implements WebhookOutbox. A pending delivery that
// has been due for the whole retention belongs to a webhook no replica
// has any more.
func (s *Postgres) PruneWebhookDeliveries(ctx context.Context, retention time.Duration, limit int) (int64, error) {
	if retention <= 0 || limit < 1 {
		return 0, invalid("prune webhook deliveries: retention %s and limit %d must be positive", retention, limit)
	}
	tag, err := s.pool.Exec(ctx, `DELETE FROM webhook_deliveries WHERE id IN (
			SELECT id FROM webhook_deliveries
			WHERE finished_at < clock_timestamp() - $1 * interval '1 microsecond'
				OR (state = 'pending' AND next_attempt_at < clock_timestamp() - $1 * interval '1 microsecond')
			LIMIT $2 FOR UPDATE SKIP LOCKED)`, durationMicros(retention), int64(limit))
	if err != nil {
		return 0, fmt.Errorf("meta: prune webhook deliveries: %w", err)
	}
	return tag.RowsAffected(), nil
}

// emitFindings writes the event of the findings a scan reported for the
// first time: those the scan_findings trigger dated at, the scan's time. A
// first scan reports all of its findings so.
//
// The index has no column for what only a secret has (ADR 0140), so the
// event's findings take it from the result being stored.
func (s *Postgres) emitFindings(ctx context.Context, tx pgx.Tx, r ScanResult, at time.Time) error {
	if s.webhooks == nil || !s.webhooks.WantsEvent(EventFinding) {
		return nil
	}
	sbomID, scanner := r.SBOMID, r.Scanner
	fail := func(err error) error {
		return fmt.Errorf("meta: new findings of sbom %d by %s: %w", sbomID, scanner, err)
	}
	e := StoreEvent{Type: EventFinding, Scanner: scanner, SeverityNew: map[string]int{}, Actor: AuditPrincipalSystem}
	rows, err := tx.Query(ctx, `SELECT severity, count(*) FROM scan_findings
		WHERE sbom_id = $1 AND scanner = $2 AND detected_at = $3 GROUP BY severity`, sbomID, scanner, at)
	if err != nil {
		return fail(err)
	}
	type count struct {
		sev int16
		n   int
	}
	counts, err := collect(rows, func(row pgx.Row) (count, error) {
		var c count
		err := row.Scan(&c.sev, &c.n)
		return c, err
	})
	if err != nil {
		return fail(err)
	}
	if len(counts) == 0 {
		return nil
	}
	for _, c := range counts {
		if c.sev >= 0 && int(c.sev) < len(Severities) {
			e.SeverityNew[Severities[c.sev]] = c.n
		}
	}
	rows, err = tx.Query(ctx, `SELECT advisory, aliases, severity, package, version, purl, fixed_versions FROM scan_findings
		WHERE sbom_id = $1 AND scanner = $2 AND detected_at = $3 ORDER BY severity DESC, ordinal LIMIT $4`,
		sbomID, scanner, at, MaxEventFindings)
	if err != nil {
		return fail(err)
	}
	if e.Findings, err = collect(rows, func(row pgx.Row) (ScanFinding, error) {
		var f ScanFinding
		var sev int16
		if err := row.Scan(&f.ID, &f.Aliases, &sev, &f.Package, &f.Version, &f.PURL, &f.FixedVersions); err != nil {
			return f, err
		}
		if sev >= 0 && int(sev) < len(Severities) {
			f.Severity = Severities[sev]
		}
		return f, nil
	}); err != nil {
		return fail(err)
	}
	if r.Driver == ScanDriverSecrets {
		type key struct{ id, file string }
		secrets := make(map[key]ScanFinding, len(r.Findings))
		for _, f := range r.Findings {
			if _, ok := secrets[key{f.ID, f.Package}]; !ok {
				secrets[key{f.ID, f.Package}] = f
			}
		}
		for i := range e.Findings {
			f := &e.Findings[i]
			src := secrets[key{f.ID, f.Package}]
			f.Kind, f.Layer, f.Line, f.Excerpt = src.Kind, src.Layer, src.Line, src.Excerpt
		}
	}
	var digest []byte
	if err := tx.QueryRow(ctx, `SELECT ecosystem, name, version, artifact_digest FROM sboms WHERE id = $1`, sbomID).
		Scan(&e.Ecosystem, &e.Name, &e.Version, &digest); err != nil {
		return fail(err)
	}
	if e.ArtifactHash, err = digestFromDB(digest); err != nil {
		return fail(err)
	}
	// Who holds the bytes the SBOM describes, as findingHolders has it, but
	// over every repository: the transaction is not told which exist.
	q := `SELECT repo COLLATE "C" AS repo FROM hosted_files WHERE name = $2 AND version = $3 AND digest = $4 AND $1 <> 'oci'
		UNION SELECT repo COLLATE "C" FROM oci_manifests WHERE name = $2 AND digest = $4 AND $1 = 'oci'
		UNION SELECT repo COLLATE "C" FROM artifacts WHERE ecosystem = $1 AND name = $2 AND version = $3 AND digest = $4
		ORDER BY repo LIMIT $5`
	rows, err = tx.Query(ctx, q, e.Ecosystem, e.Name, e.Version, digest, maxEventRepos)
	if err != nil {
		return fail(err)
	}
	if e.Repos, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		return fail(err)
	}
	return s.emit(ctx, tx, e)
}
