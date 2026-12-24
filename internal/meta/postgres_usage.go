package meta

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

// sqlStateQuota is the SQLSTATE of a write over a quota (migration
// 0020_usage). Since migration 0039_quota_net_change it is raised at the
// commit, by the deferred check usage_quota_check, on the transaction's
// net change.
const sqlStateQuota = "SQ001"

// sqlStateNamespaceQuota is the SQLSTATE of a write over a namespace's
// quota (migration 0029_namespace_quotas), raised at the commit by
// usage_namespace_quota_check.
const sqlStateNamespaceQuota = "SQ002"

// sqlStateUnmeasured is the SQLSTATE of a write that adds bytes under a
// limit while its repository, or its namespace, holds blob links without
// a size (migration 0039_quota_net_change).
const sqlStateUnmeasured = "SQ003"

// setQuotas makes the usage triggers refuse, for the rest of tx, a
// statement that takes one of limits' repositories over its limit. Limits
// that are not positive are left out; with none left it does nothing.
// Bundle import passes every target of a batched transaction at once.
func setQuotas(ctx context.Context, tx pgx.Tx, limits map[string]int64) error {
	set := map[string]int64{}
	for repo, maxBytes := range limits {
		if maxBytes > 0 {
			set[repo] = maxBytes
		}
	}
	if len(set) == 0 {
		return nil
	}
	b, err := json.Marshal(set)
	if err != nil {
		return fmt.Errorf("meta: quota setting: %w", err)
	}
	if _, err := tx.Exec(ctx, `SELECT set_config('stowhouse.quota', $1, true)`, string(b)); err != nil {
		return fmt.Errorf("meta: quota setting: %w", err)
	}
	return nil
}

// setQuota is setQuotas for one repository.
func setQuota(ctx context.Context, tx pgx.Tx, repo string, maxBytes int64) error {
	if maxBytes <= 0 {
		return nil
	}
	return setQuotas(ctx, tx, map[string]int64{repo: maxBytes})
}

// setNamespaceQuotas makes the namespace usage triggers (migration
// 0029_namespace_quotas) refuse, for the rest of tx, a statement that takes
// one of repo's namespaces over its limit in limits. Limits that are not
// positive, and one for the empty namespace, are left out; with none left
// it does nothing.
func setNamespaceQuotas(ctx context.Context, tx pgx.Tx, repo string, limits map[string]int64) error {
	return setAllNamespaceQuotas(ctx, tx, map[string]map[string]int64{repo: limits})
}

// setAllNamespaceQuotas is setNamespaceQuotas for the limits of several
// repositories, by repository.
func setAllNamespaceQuotas(ctx context.Context, tx pgx.Tx, repos map[string]map[string]int64) error {
	all := map[string]map[string]int64{}
	for repo, limits := range repos {
		set := map[string]int64{}
		for ns, maxBytes := range limits {
			if ns != "" && maxBytes > 0 {
				set[ns] = maxBytes
			}
		}
		if len(set) > 0 {
			all[repo] = set
		}
	}
	if len(all) == 0 {
		return nil
	}
	b, err := json.Marshal(all)
	if err != nil {
		return fmt.Errorf("meta: namespace quota setting: %w", err)
	}
	if _, err := tx.Exec(ctx, `SELECT set_config('stowhouse.namespace_quota', $1, true)`, string(b)); err != nil {
		return fmt.Errorf("meta: namespace quota setting: %w", err)
	}
	return nil
}

// asQuotaError returns err as a *QuotaError when it carries the usage
// checks' SQ001, SQ002 or SQ003, and err otherwise.
func asQuotaError(err error) error {
	var pe *pgconn.PgError
	if !errors.As(err, &pe) {
		return err
	}
	if pe.Code == sqlStateUnmeasured {
		// "<limit>" for the repository, "<limit> <namespace>" for one of
		// its namespaces.
		lim, ns, _ := strings.Cut(pe.Detail, " ")
		qe := &QuotaError{Repo: pe.Hint, Namespace: ns, Unmeasured: true}
		if _, scanErr := fmt.Sscanf(lim, "%d", &qe.Max); scanErr != nil || qe.Repo == "" {
			return fmt.Errorf("meta: %w: %s (%s)", ErrQuotaExceeded, pe.Message, pe.Detail)
		}
		return qe
	}
	if pe.Code == sqlStateNamespaceQuota {
		qe := &QuotaError{Repo: pe.Hint}
		// The namespace is last: it is the one field that is not a number.
		f := strings.SplitN(pe.Detail, " ", 4)
		if len(f) == 4 {
			qe.Namespace = f[3]
			_, scanErr := fmt.Sscanf(strings.Join(f[:3], " "), "%d %d %d", &qe.Used, &qe.Adding, &qe.Max)
			if scanErr == nil && qe.Repo != "" && qe.Namespace != "" {
				return qe
			}
		}
		return fmt.Errorf("meta: %w: %s (%s)", ErrQuotaExceeded, pe.Message, pe.Detail)
	}
	if pe.Code != sqlStateQuota {
		return err
	}
	qe := &QuotaError{Repo: pe.Hint}
	if _, scanErr := fmt.Sscanf(pe.Detail, "%d %d %d", &qe.Used, &qe.Adding, &qe.Max); scanErr != nil || qe.Repo == "" {
		return fmt.Errorf("meta: %w: %s (%s)", ErrQuotaExceeded, pe.Message, pe.Detail)
	}
	return qe
}

// lockUsage locks the usage rows of repos, creating missing ones, in name
// order: a transaction that writes to several repositories (a promotion
// that moves) takes them before any write, so two such transactions cannot
// deadlock on usage.
func lockUsage(ctx context.Context, tx pgx.Tx, repos ...string) error {
	sorted := slices.Compact(slices.Sorted(slices.Values(repos)))
	_, err := tx.Exec(ctx, `INSERT INTO repo_usage AS u (repo) SELECT r FROM unnest($1::text[]) AS r ORDER BY r COLLATE "C"
		ON CONFLICT (repo) DO UPDATE SET repo = u.repo`, sorted)
	if err != nil {
		return fmt.Errorf("meta: locking usage of %v: %w", sorted, err)
	}
	return nil
}

func scanUsage(row pgx.Row) (RepoUsage, error) {
	var u RepoUsage
	var at pgtype.Timestamptz
	if err := row.Scan(&u.Repo, &u.Bytes, &u.Files, &at); err != nil {
		return u, err
	}
	u.ReconciledAt = timeOrZero(at)
	return u, nil
}

// GetUsage implements Usage.
func (s *Postgres) GetUsage(ctx context.Context, repo string) (RepoUsage, error) {
	if !storable(repo) {
		return RepoUsage{Repo: repo}, nil
	}
	u, err := scanUsage(s.pool.QueryRow(ctx, `SELECT repo, bytes, files, reconciled_at FROM repo_usage WHERE repo = $1`, repo))
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return RepoUsage{Repo: repo}, nil
	case err != nil:
		return RepoUsage{}, fmt.Errorf("meta: usage of %s: %w", repo, err)
	}
	return u, nil
}

// ListUsage implements Usage.
func (s *Postgres) ListUsage(ctx context.Context) ([]RepoUsage, error) {
	rows, err := s.pool.Query(ctx, `SELECT repo, bytes, files, reconciled_at FROM repo_usage ORDER BY repo`)
	if err != nil {
		return nil, fmt.Errorf("meta: list usage: %w", err)
	}
	out, err := collect(rows, scanUsage)
	if err != nil {
		return nil, fmt.Errorf("meta: list usage: %w", err)
	}
	return out, nil
}

// usageRecompute sums a repository's counted rows.
const usageRecompute = `SELECT coalesce(sum(b), 0)::bigint, coalesce(sum(f), 0)::bigint FROM (
	SELECT sum(size) AS b, count(*) AS f FROM hosted_files WHERE repo = $1::text
	UNION ALL SELECT sum(size), count(*) FROM artifacts WHERE repo = $1
	UNION ALL SELECT sum(size), count(*) FROM oci_manifests WHERE repo = $1
	UNION ALL SELECT sum(coalesce(size, 0)), count(*) FROM oci_blob_links WHERE repo = $1) x`

// namespaceUsageRecompute fills a repository's namespace counters from
// its counted hosted rows.
const namespaceUsageRecompute = `INSERT INTO repo_namespace_usage (repo, namespace, bytes, files)
	SELECT $1::text, ns, sum(b)::bigint, sum(f)::bigint FROM (
		SELECT usage_namespace(name, false) COLLATE "C" AS ns, size AS b, 1 AS f FROM hosted_files WHERE repo = $1::text
		UNION ALL SELECT usage_namespace(name, true) COLLATE "C", size, 1 FROM oci_manifests WHERE repo = $1::text
		UNION ALL SELECT usage_namespace(name, true) COLLATE "C", coalesce(size, 0), 1 FROM oci_blob_links WHERE repo = $1::text) x
	WHERE ns <> '' GROUP BY ns`

// ListNamespaceUsage implements Usage. Namespaces whose
// content was all deleted keep a row of zeros until the next reconcile;
// they are left out.
func (s *Postgres) ListNamespaceUsage(ctx context.Context, repo string) ([]NamespaceUsage, error) {
	if !storable(repo) {
		return nil, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT repo, namespace, bytes, files FROM repo_namespace_usage
		WHERE repo = $1 AND (bytes <> 0 OR files <> 0) ORDER BY namespace`, repo)
	if err != nil {
		return nil, fmt.Errorf("meta: namespace usage of %s: %w", repo, err)
	}
	out, err := collect(rows, func(row pgx.Row) (NamespaceUsage, error) {
		var u NamespaceUsage
		err := row.Scan(&u.Repo, &u.Namespace, &u.Bytes, &u.Files)
		return u, err
	})
	if err != nil {
		return nil, fmt.Errorf("meta: namespace usage of %s: %w", repo, err)
	}
	return out, nil
}

// GetNamespaceUsage implements Usage: one row by its primary key.
func (s *Postgres) GetNamespaceUsage(ctx context.Context, repo, namespace string) (NamespaceUsage, error) {
	u := NamespaceUsage{Repo: repo, Namespace: namespace}
	if namespace == "" || !storable(repo) || !storable(namespace) {
		return u, nil
	}
	err := s.pool.QueryRow(ctx, `SELECT bytes, files FROM repo_namespace_usage WHERE repo = $1 AND namespace = $2`,
		repo, namespace).Scan(&u.Bytes, &u.Files)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return NamespaceUsage{}, fmt.Errorf("meta: usage of namespace %s of %s: %w", namespace, repo, err)
	}
	return u, nil
}

// ReconcileUsage implements Usage. The usage row is locked first (created
// when missing): a writer that upserted it before has committed by the time
// the lock is granted, so the recompute, a later statement, sees its rows;
// one that comes after waits for this transaction, then adds its own
// difference to the corrected row (ADR 0044, section 5).
func (s *Postgres) ReconcileUsage(ctx context.Context, repo string, now time.Time) (before, after RepoUsage, err error) {
	if repo == "" || !storable(repo) {
		return RepoUsage{}, RepoUsage{}, invalid("usage: repository %q is not a valid name", repo)
	}
	what := "reconcile usage of " + repo
	err = s.inTx(ctx, what, func(tx pgx.Tx) error {
		if err := lockUsage(ctx, tx, repo); err != nil {
			return err
		}
		b, err := scanUsage(tx.QueryRow(ctx, `SELECT repo, bytes, files, reconciled_at FROM repo_usage WHERE repo = $1`, repo))
		if err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		before = b
		after = RepoUsage{Repo: repo, ReconciledAt: toDB(now)}
		if err := tx.QueryRow(ctx, usageRecompute, repo).Scan(&after.Bytes, &after.Files); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if _, err := tx.Exec(ctx, `UPDATE repo_usage SET bytes = $2, files = $3, reconciled_at = $4 WHERE repo = $1`,
			repo, after.Bytes, after.Files, after.ReconciledAt); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		// The namespace counters are recomputed under the same lock: a
		// namespace row is only written by a transaction that holds the
		// repository's usage row.
		if _, err := tx.Exec(ctx, `DELETE FROM repo_namespace_usage WHERE repo = $1`, repo); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if _, err := tx.Exec(ctx, namespaceUsageRecompute, repo); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		return nil
	})
	if err != nil {
		return RepoUsage{}, RepoUsage{}, err
	}
	return before, after, nil
}

// UnsizedBlobLinks implements Usage.
func (s *Postgres) UnsizedBlobLinks(ctx context.Context, after UnsizedBlobLink, limit int) ([]UnsizedBlobLink, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := s.pool.Query(ctx, `SELECT repo, name, digest FROM oci_blob_links
		WHERE size IS NULL AND (repo, name, digest) > ($1, $2, $3) ORDER BY repo, name, digest LIMIT $4`,
		after.Repo, after.Name, after.Digest[:], limit)
	if err != nil {
		return nil, fmt.Errorf("meta: unsized blob links: %w", err)
	}
	out, err := collect(rows, func(row pgx.Row) (UnsizedBlobLink, error) {
		var l UnsizedBlobLink
		var d []byte
		if err := row.Scan(&l.Repo, &l.Name, &d); err != nil {
			return l, err
		}
		var err error
		l.Digest, err = digestFromDB(d)
		return l, err
	})
	if err != nil {
		return nil, fmt.Errorf("meta: unsized blob links: %w", err)
	}
	return out, nil
}

// SetBlobLinkSize implements Usage. The update fires the usage trigger,
// which adds the size to the repository.
func (s *Postgres) SetBlobLinkSize(ctx context.Context, l UnsizedBlobLink, size int64) error {
	if size < 0 {
		return invalid("oci blob link %s %q %s: negative size %d", l.Repo, l.Name, l.Digest, size)
	}
	if !storable(l.Repo) || !storable(l.Name) || l.Digest.IsZero() {
		return nil
	}
	if _, err := s.pool.Exec(ctx, `UPDATE oci_blob_links SET size = $4 WHERE repo = $1 AND name = $2 AND digest = $3 AND size IS NULL`,
		l.Repo, l.Name, l.Digest[:], size); err != nil {
		return fmt.Errorf("meta: size of oci blob link %s %q %s: %w", l.Repo, l.Name, l.Digest, err)
	}
	return nil
}
