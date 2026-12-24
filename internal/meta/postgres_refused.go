package meta

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

// ListRefused implements AuditLog. The range of IDs bounds what is read by
// the primary key, or by the index on the time when Since leaves less; no
// index knows the refusals, which would cost a write for each. Only the
// grouping keys and counts are carried through the aggregation: the reasons
// are read for the versions of the page.
func (s *Postgres) ListRefused(ctx context.Context, f RefusedFilter) (RefusedVersions, error) {
	return s.listRefused(ctx, f, MaxRefusedScan)
}

func (s *Postgres) listRefused(ctx context.Context, f RefusedFilter, scan int64) (RefusedVersions, error) {
	out := RefusedVersions{Versions: []RefusedVersion{}, Top: f.Top}
	if !storable(f.Repo) || !storable(f.Name) || !storable(f.Rule) || !storable(f.ExceptRule) {
		return out, nil
	}
	if out.Top == 0 {
		top, err := s.LastAuditID(ctx)
		if err != nil {
			return RefusedVersions{}, err
		}
		out.Top = top
	}
	floor := max(0, out.Top-scan)
	if floor > 0 {
		var from time.Time
		err := s.pool.QueryRow(ctx, `SELECT occurred_at FROM audit_log WHERE id > $1 ORDER BY id LIMIT 1`, floor).Scan(&from)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return RefusedVersions{}, fmt.Errorf("meta: list refused versions: %w", err)
		}
		if err == nil && fromDB(from).After(f.Since) {
			out.ReadFrom = fromDB(from)
		}
	}
	sql, args := refusedSQL(f, floor, out.Top)
	rows, err := s.pool.Query(ctx, sql, args...)
	if err != nil {
		return RefusedVersions{}, fmt.Errorf("meta: list refused versions: %w", err)
	}
	out.Versions, err = pgx.AppendRows(out.Versions, rows, func(row pgx.CollectableRow) (RefusedVersion, error) {
		var v RefusedVersion
		var first, last time.Time
		e, c := &v.Last, &v.Coordinates
		err := row.Scan(&e.ID, &last, &v.Repo, &c.Ecosystem, &c.Name, &c.Version, &e.Decision, &e.Rule, &e.Reason, &e.DryRun,
			&v.Rules, &v.Asked, &v.Listed, &v.Unrecorded, &first)
		slices.Sort(v.Rules)
		e.Time, v.First = fromDB(last), fromDB(first)
		e.Repo, e.Action, e.Coordinates = v.Repo, ActionDecision, v.Coordinates
		return v, err
	})
	if err != nil {
		return RefusedVersions{}, fmt.Errorf("meta: list refused versions: %w", err)
	}
	return out, nil
}

// refusedSQL is the query of ListRefused over the events after floor, up to
// top. The range is also a condition of the join, so that no plan for it reads
// the whole log.
func refusedSQL(f RefusedFilter, floor, top int64) (sql string, args []any) {
	arg := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(len(args))
	}
	low, high := arg(floor), arg(top)
	where := `id > ` + low + ` AND id <= ` + high + ` AND action = '` + ActionDecision + `' AND decision IN ('deny', 'hold')`
	if !f.Since.IsZero() {
		where += ` AND occurred_at >= ` + arg(toDB(f.Since))
	}
	for _, c := range []struct{ col, v string }{{"repo", f.Repo}, {"name", f.Name}, {"rule", f.Rule}} {
		if c.v != "" {
			where += ` AND ` + c.col + ` = ` + arg(c.v)
		}
	}
	if f.ExceptRule != "" {
		where += ` AND rule <> ` + arg(f.ExceptRule)
	}
	having := `true`
	if !f.Listings {
		having = `count(*) FILTER (WHERE NOT listed) > 0`
	}
	if f.Before != 0 {
		having += ` AND max(id) < ` + arg(f.Before)
	}
	limit := f.Limit
	if limit <= 0 {
		limit = DefaultAuditLimit
	}
	return `SELECT a.id, a.occurred_at, a.repo, a.ecosystem, a.name, a.version, a.decision, a.rule, a.reason, a.dry_run,
			g.rules, g.asked, g.listed, g.unrecorded, g.first
		FROM (
			SELECT max(id) AS last, min(occurred_at) AS first, array_agg(DISTINCT rule) AS rules,
				count(*) FILTER (WHERE NOT listed) AS asked, count(*) FILTER (WHERE listed) AS listed,
				count(*) FILTER (WHERE listed IS NULL) AS unrecorded
			FROM audit_log WHERE ` + where + `
			GROUP BY repo, ecosystem, name, version HAVING ` + having + `
			ORDER BY max(id) DESC LIMIT ` + arg(int64(limit)) + `
		) g JOIN audit_log a ON a.id = g.last AND a.id > ` + low + ` AND a.id <= ` + high + ` ORDER BY a.id DESC`, args
}
