package meta

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// RuntimeGeneration implements RuntimeRepositories.
func (s *Postgres) RuntimeGeneration(ctx context.Context) (int64, error) {
	var gen int64
	if err := s.pool.QueryRow(ctx, `SELECT generation FROM runtime_repository_generation`).Scan(&gen); err != nil {
		return 0, fmt.Errorf("meta: runtime repository generation: %w", err)
	}
	return gen, nil
}

// runtimeTable names one kind of runtime object's tables, and how errors
// name the kind.
type runtimeTable struct {
	kind    string // ChangeKindRepository or ChangeKindRule
	what    string
	objects string
	changes string
}

var (
	repoTable = runtimeTable{ChangeKindRepository, "runtime repository", "runtime_repositories", "runtime_repository_changes"}
	ruleTable = runtimeTable{ChangeKindRule, "runtime rule", "runtime_rules", "runtime_rule_changes"}
)

func runtimeTableOf(kind string) runtimeTable {
	if kind == ChangeKindRule {
		return ruleTable
	}
	return repoTable
}

const (
	runtimeRepoColumns   = `name, spec, version, rule_refs, created_by, created_at, updated_by, updated_at, replicated`
	runtimeRuleColumns   = `name, spec, version, created_by, created_at, updated_by, updated_at, replicated`
	runtimeChangeColumns = `id, name, action, spec, restored_from, actor, at`
)

func scanRuntimeRepo(row pgx.Row) (RuntimeRepository, error) {
	var r RuntimeRepository
	var created, updated time.Time
	if err := row.Scan(&r.Name, &r.Spec, &r.Version, &r.RuleRefs, &r.CreatedBy, &created, &r.UpdatedBy, &updated, &r.Replicated); err != nil {
		return RuntimeRepository{}, err
	}
	if r.RuleRefs == nil {
		r.RuleRefs = []string{}
	}
	r.CreatedAt, r.UpdatedAt = fromDB(created), fromDB(updated)
	return r, nil
}

func scanRuntimeRule(row pgx.Row) (RuntimeRule, error) {
	var r RuntimeRule
	var created, updated time.Time
	if err := row.Scan(&r.Name, &r.Spec, &r.Version, &r.CreatedBy, &created, &r.UpdatedBy, &updated, &r.Replicated); err != nil {
		return RuntimeRule{}, err
	}
	r.CreatedAt, r.UpdatedAt = fromDB(created), fromDB(updated)
	return r, nil
}

// scanRuntimeChange scans runtimeChangeColumns of a change of kind.
func scanRuntimeChange(row pgx.Row, kind string) (RuntimeChange, error) {
	c := RuntimeChange{Kind: kind}
	var restored *int64
	var at time.Time
	if err := row.Scan(&c.ID, &c.Name, &c.Action, &c.Spec, &restored, &c.Actor, &at); err != nil {
		return RuntimeChange{}, err
	}
	if restored != nil {
		c.RestoredFrom = *restored
	}
	c.Time = fromDB(at)
	return c, nil
}

// collect appends every row's scan to out (never nil), closing rows.
func collect[T any](rows pgx.Rows, scan func(pgx.Row) (T, error)) ([]T, error) {
	defer rows.Close()
	out := []T{}
	for rows.Next() {
		v, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// listAtGeneration reads the generation in table and the rows q selects in
// one repeatable-read transaction, so the generation returned is exactly the
// one the rows belong to; what names the read in errors. table and q are
// constants.
func listAtGeneration[T any](ctx context.Context, s *Postgres, what, table, q string, scan func(pgx.Row) (T, error), args ...any) (_ []T, _ int64, err error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, 0, fmt.Errorf("meta: %s: %w", what, err)
	}
	defer func() { err = errors.Join(err, rollback(tx)) }()
	var gen int64
	if err := tx.QueryRow(ctx, `SELECT generation FROM `+table).Scan(&gen); err != nil {
		return nil, 0, fmt.Errorf("meta: %s: generation: %w", what, err)
	}
	rows, err := tx.Query(ctx, q, args...)
	if err != nil {
		return nil, 0, fmt.Errorf("meta: %s: %w", what, err)
	}
	out, err := collect(rows, scan)
	if err != nil {
		return nil, 0, fmt.Errorf("meta: %s: %w", what, err)
	}
	return out, gen, nil
}

// runtimeSnapshot reads the generation, and the repositories and the rules
// as asked, in one repeatable-read transaction, so the generation is
// exactly the one the rows belong to; what names the read in errors.
func (s *Postgres) runtimeSnapshot(ctx context.Context, what string, repos, rules bool) (_ RuntimeState, err error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return RuntimeState{}, fmt.Errorf("meta: %s: %w", what, err)
	}
	defer func() { err = errors.Join(err, rollback(tx)) }()
	var st RuntimeState
	if err := tx.QueryRow(ctx, `SELECT generation FROM runtime_repository_generation`).Scan(&st.Generation); err != nil {
		return RuntimeState{}, fmt.Errorf("meta: %s: generation: %w", what, err)
	}
	if repos {
		rows, err := tx.Query(ctx, `SELECT `+runtimeRepoColumns+` FROM runtime_repositories ORDER BY name`)
		if err == nil {
			st.Repositories, err = collect(rows, scanRuntimeRepo)
		}
		if err != nil {
			return RuntimeState{}, fmt.Errorf("meta: %s: repositories: %w", what, err)
		}
	}
	if rules {
		rows, err := tx.Query(ctx, `SELECT `+runtimeRuleColumns+` FROM runtime_rules ORDER BY name`)
		if err == nil {
			st.Rules, err = collect(rows, scanRuntimeRule)
		}
		if err != nil {
			return RuntimeState{}, fmt.Errorf("meta: %s: rules: %w", what, err)
		}
	}
	return st, nil
}

// ListRuntimeRepositories implements RuntimeRepositories. The generation
// and the rows are read in one repeatable-read transaction, so the
// generation returned is exactly the one the rows belong to.
func (s *Postgres) ListRuntimeRepositories(ctx context.Context) ([]RuntimeRepository, int64, error) {
	st, err := s.runtimeSnapshot(ctx, "list runtime repositories", true, false)
	return st.Repositories, st.Generation, err
}

// ListRuntimeRules implements RuntimeRules, as ListRuntimeRepositories.
func (s *Postgres) ListRuntimeRules(ctx context.Context) ([]RuntimeRule, int64, error) {
	st, err := s.runtimeSnapshot(ctx, "list runtime rules", false, true)
	return st.Rules, st.Generation, err
}

// RuntimeSnapshot implements RuntimeRepositories.
func (s *Postgres) RuntimeSnapshot(ctx context.Context) (RuntimeState, error) {
	return s.runtimeSnapshot(ctx, "runtime snapshot", true, true)
}

// GetRuntimeRepository implements RuntimeRepositories.
func (s *Postgres) GetRuntimeRepository(ctx context.Context, name string) (RuntimeRepository, error) {
	if !storable(name) {
		return RuntimeRepository{}, fmt.Errorf("meta: runtime repository %q: %w", name, ErrNotFound)
	}
	r, err := scanRuntimeRepo(s.pool.QueryRow(ctx,
		`SELECT `+runtimeRepoColumns+` FROM runtime_repositories WHERE name = $1`, name))
	if err != nil {
		return RuntimeRepository{}, wrapRead(err, "runtime repository %q", name)
	}
	return r, nil
}

// runtimeWrite runs fn in a transaction that also bumps the generation and
// appends the change record (of t's kind) fn returns the spec of. The
// generation row is updated first, so concurrent writers of both kinds
// queue on its lock and each sees the others' committed rows; the checks
// between repositories and the rules they name run in fn, after it. fn
// gets the new generation, which a create or update stores as the object's
// version: the generation only grows, so a version never repeats for a
// name, even across a delete and a recreate. A restoredFrom other than
// zero records the change as ChangeRestore of that change.
func (s *Postgres) runtimeWrite(ctx context.Context, t runtimeTable, action, name, actor string, at time.Time, restoredFrom int64,
	fn func(tx pgx.Tx, gen int64) (spec []byte, err error),
) (err error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("meta: %s %s %q: %w", t.what, action, name, err)
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, rollback(tx))
		}
	}()
	var gen int64
	if err := tx.QueryRow(ctx, `UPDATE runtime_repository_generation SET generation = generation + 1
		RETURNING generation`).Scan(&gen); err != nil {
		return fmt.Errorf("meta: %s %s %q: generation: %w", t.what, action, name, err)
	}
	spec, err := fn(tx, gen)
	if err != nil {
		return err
	}
	var restored any
	if restoredFrom != 0 {
		restored = restoredFrom
	}
	if _, err := tx.Exec(ctx, `INSERT INTO `+t.changes+` (name, action, spec, actor, at, restored_from)
		VALUES ($1, $2, $3, $4, $5, $6)`, name, historyAction(action, restoredFrom), spec, actor, toDB(at), restored); err != nil {
		return fmt.Errorf("meta: %s %s %q: history: %w", t.what, action, name, err)
	}
	if err := s.emitConfig(ctx, tx, t, action, name, actor, gen, restoredFrom); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("meta: %s %s %q: %w", t.what, action, name, err)
	}
	return nil
}

// versionMismatch returns the error for an update or delete that matched no
// row: ErrNotFound when the object is missing, ErrConflict when it is at
// another version.
func versionMismatch(ctx context.Context, tx pgx.Tx, t runtimeTable, action, name string, version int64) error {
	var current int64
	err := tx.QueryRow(ctx, `SELECT version FROM `+t.objects+` WHERE name = $1`, name).Scan(&current)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return fmt.Errorf("meta: %s %s %q: %w", t.what, action, name, ErrNotFound)
	case err != nil:
		return fmt.Errorf("meta: %s %s %q: %w", t.what, action, name, err)
	}
	return fmt.Errorf("meta: %s %s %q: version is %d, not %d: %w", t.what, action, name, current, version, ErrConflict)
}

// checkRuleRefs returns a *MissingRulesError (wrapping ErrConflict) when a
// rule in refs is not a runtime rule as of tx, which holds the generation
// lock.
func checkRuleRefs(ctx context.Context, tx pgx.Tx, action, repo string, refs []string) error {
	if len(refs) == 0 {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT u.r FROM unnest($1::text[]) WITH ORDINALITY AS u(r, i)
		WHERE NOT EXISTS (SELECT 1 FROM runtime_rules WHERE name = u.r) ORDER BY u.i`, refs)
	if err != nil {
		return fmt.Errorf("meta: runtime repository %s %q: rule references: %w", action, repo, err)
	}
	missing, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("meta: runtime repository %s %q: rule references: %w", action, repo, err)
	}
	if len(missing) > 0 {
		return fmt.Errorf("meta: runtime repository %s %q: %w", action, repo, &MissingRulesError{Repository: repo, Rules: missing})
	}
	return nil
}

// checkMemberRefs returns a *MissingMembersError (wrapping ErrConflict)
// when a repository in refs is not a runtime repository as of tx, which
// holds the generation lock (so no member can be deleted meanwhile).
func checkMemberRefs(ctx context.Context, tx pgx.Tx, action, repo string, refs []string) error {
	if len(refs) == 0 {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT u.r FROM unnest($1::text[]) WITH ORDINALITY AS u(r, i)
		WHERE NOT EXISTS (SELECT 1 FROM runtime_repositories WHERE name = u.r) ORDER BY u.i`, refs)
	if err != nil {
		return fmt.Errorf("meta: runtime repository %s %q: member references: %w", action, repo, err)
	}
	missing, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("meta: runtime repository %s %q: member references: %w", action, repo, err)
	}
	if len(missing) > 0 {
		return fmt.Errorf("meta: runtime repository %s %q: %w", action, repo, &MissingMembersError{Repository: repo, Members: missing})
	}
	return nil
}

// ruleRefs returns refs as stored: a text[] that is never NULL.
func ruleRefs(refs []string) []string {
	if refs == nil {
		return []string{}
	}
	return refs
}

// CreateRuntimeRepository implements RuntimeRepositories.
func (s *Postgres) CreateRuntimeRepository(ctx context.Context, w RuntimeRepositoryWrite) (RuntimeRepository, error) {
	if err := w.validate(ChangeCreate); err != nil {
		return RuntimeRepository{}, err
	}
	var out RuntimeRepository
	err := s.runtimeWrite(ctx, repoTable, ChangeCreate, w.Name, w.Actor, w.Time, w.RestoredFrom, func(tx pgx.Tx, gen int64) ([]byte, error) {
		r, err := scanRuntimeRepo(tx.QueryRow(ctx, `INSERT INTO runtime_repositories
			(name, spec, version, rule_refs, created_by, created_at, updated_by, updated_at, replicated)
			VALUES ($1, $2, $5, $6, $3, $4, $3, $4, $7)
			ON CONFLICT (name) DO NOTHING
			RETURNING `+runtimeRepoColumns, w.Name, w.Spec, w.Actor, toDB(w.Time), gen, ruleRefs(w.RuleRefs), w.Replicated))
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return nil, fmt.Errorf("meta: runtime repository create %q: already exists: %w", w.Name, ErrConflict)
		case err != nil:
			return nil, fmt.Errorf("meta: runtime repository create %q: %w", w.Name, err)
		}
		if err := checkRuleRefs(ctx, tx, ChangeCreate, w.Name, w.RuleRefs); err != nil {
			return nil, err
		}
		if err := checkMemberRefs(ctx, tx, ChangeCreate, w.Name, w.MemberRefs); err != nil {
			return nil, err
		}
		out = r
		return w.Spec, nil
	})
	if err != nil {
		return RuntimeRepository{}, err
	}
	return out, nil
}

// UpdateRuntimeRepository implements RuntimeRepositories.
func (s *Postgres) UpdateRuntimeRepository(ctx context.Context, w RuntimeRepositoryWrite) (RuntimeRepository, error) {
	if err := w.validate(ChangeUpdate); err != nil {
		return RuntimeRepository{}, err
	}
	var out RuntimeRepository
	err := s.runtimeWrite(ctx, repoTable, ChangeUpdate, w.Name, w.Actor, w.Time, w.RestoredFrom, func(tx pgx.Tx, gen int64) ([]byte, error) {
		r, err := scanRuntimeRepo(tx.QueryRow(ctx, `UPDATE runtime_repositories
			SET spec = $2, version = $6, rule_refs = $7, updated_by = $3, updated_at = $4, replicated = $8
			WHERE name = $1 AND version = $5
			RETURNING `+runtimeRepoColumns, w.Name, w.Spec, w.Actor, toDB(w.Time), w.Version, gen, ruleRefs(w.RuleRefs), w.Replicated))
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return nil, versionMismatch(ctx, tx, repoTable, ChangeUpdate, w.Name, w.Version)
		case err != nil:
			return nil, fmt.Errorf("meta: runtime repository update %q: %w", w.Name, err)
		}
		if err := checkRuleRefs(ctx, tx, ChangeUpdate, w.Name, w.RuleRefs); err != nil {
			return nil, err
		}
		if err := checkMemberRefs(ctx, tx, ChangeUpdate, w.Name, w.MemberRefs); err != nil {
			return nil, err
		}
		if err := checkGroupsAccept(ctx, tx, w.Name, w.Spec); err != nil {
			return nil, err
		}
		out = r
		return w.Spec, nil
	})
	if err != nil {
		return RuntimeRepository{}, err
	}
	return out, nil
}

// DeleteRuntimeRepository implements RuntimeRepositories.
func (s *Postgres) DeleteRuntimeRepository(ctx context.Context, w RuntimeRepositoryWrite) error {
	if err := w.validate(ChangeDelete); err != nil {
		return err
	}
	return s.runtimeWrite(ctx, repoTable, ChangeDelete, w.Name, w.Actor, w.Time, 0, func(tx pgx.Tx, _ int64) ([]byte, error) {
		var spec []byte
		err := tx.QueryRow(ctx, `DELETE FROM runtime_repositories WHERE name = $1 AND version = $2 RETURNING spec`,
			w.Name, w.Version).Scan(&spec)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return nil, versionMismatch(ctx, tx, repoTable, ChangeDelete, w.Name, w.Version)
		case err != nil:
			return nil, fmt.Errorf("meta: runtime repository delete %q: %w", w.Name, err)
		}
		if err := checkGroupRefs(ctx, tx, w.Name); err != nil {
			return nil, err
		}
		return spec, nil
	})
}

// groupRef is a runtime group naming a repository as a member.
type groupRef struct {
	Name string
	Spec []byte
}

// groupsNaming returns the runtime groups that name repo as a member as
// of tx, which holds the generation lock (so no group can be stored
// meanwhile), by name. It matches what GroupMembers reads.
func groupsNaming(ctx context.Context, tx pgx.Tx, action, repo string) ([]groupRef, error) {
	rows, err := tx.Query(ctx, `SELECT name, spec FROM runtime_repositories
		WHERE jsonb_typeof(spec->'group'->'members') = 'array' AND spec->'group'->'members' ? $1
		ORDER BY name COLLATE "C"`, repo)
	if err != nil {
		return nil, fmt.Errorf("meta: runtime repository %s %q: group references: %w", action, repo, err)
	}
	groups, err := pgx.CollectRows(rows, pgx.RowToStructByPos[groupRef])
	if err != nil {
		return nil, fmt.Errorf("meta: runtime repository %s %q: group references: %w", action, repo, err)
	}
	return groups, nil
}

// checkGroupRefs returns a *RepositoryInUseError when a runtime group
// names repo as a member as of tx.
func checkGroupRefs(ctx context.Context, tx pgx.Tx, repo string) error {
	groups, err := groupsNaming(ctx, tx, ChangeDelete, repo)
	if err != nil {
		return err
	}
	if len(groups) > 0 {
		names := make([]string, len(groups))
		for i, g := range groups {
			names[i] = g.Name
		}
		return fmt.Errorf("meta: runtime repository delete %q: %w", repo, &RepositoryInUseError{Repository: repo, Groups: names})
	}
	return nil
}

// checkGroupsAccept returns a *MemberMismatchError when a runtime group
// naming repo as a member as of tx does not accept spec (GroupAccepts).
func checkGroupsAccept(ctx context.Context, tx pgx.Tx, repo string, spec []byte) error {
	groups, err := groupsNaming(ctx, tx, ChangeUpdate, repo)
	if err != nil {
		return err
	}
	var refused []string
	for _, g := range groups {
		if !GroupAccepts(g.Spec, repo, spec) {
			refused = append(refused, g.Name)
		}
	}
	if len(refused) > 0 {
		return fmt.Errorf("meta: runtime repository update %q: %w", repo, &MemberMismatchError{Repository: repo, Groups: refused})
	}
	return nil
}

// ListRuntimeRepositoryChanges implements RuntimeRepositories.
func (s *Postgres) ListRuntimeRepositoryChanges(ctx context.Context, name string, limit int) ([]RuntimeRepositoryChange, error) {
	return s.listRuntimeChanges(ctx, repoTable, name, limit)
}

// ListRuntimeRuleChanges implements RuntimeRules.
func (s *Postgres) ListRuntimeRuleChanges(ctx context.Context, name string, limit int) ([]RuntimeChange, error) {
	return s.listRuntimeChanges(ctx, ruleTable, name, limit)
}

// listRuntimeChanges returns up to limit changes of the object of t's kind
// named name, newest first.
func (s *Postgres) listRuntimeChanges(ctx context.Context, t runtimeTable, name string, limit int) ([]RuntimeChange, error) {
	if !storable(name) {
		return []RuntimeChange{}, nil
	}
	if limit <= 0 {
		limit = DefaultChangeLimit
	}
	rows, err := s.pool.Query(ctx, `SELECT `+runtimeChangeColumns+` FROM `+t.changes+`
		WHERE name = $1 ORDER BY id DESC LIMIT $2`, name, int64(limit))
	if err == nil {
		var out []RuntimeChange
		out, err = collect(rows, func(r pgx.Row) (RuntimeChange, error) { return scanRuntimeChange(r, t.kind) })
		if err == nil {
			return out, nil
		}
	}
	return nil, fmt.Errorf("meta: %s changes %q: %w", t.what, name, err)
}

// GetRuntimeChange implements RuntimeRepositories. Changes are only ever
// appended, so the two reads need no shared snapshot.
func (s *Postgres) GetRuntimeChange(ctx context.Context, kind string, id int64) (change, previous RuntimeChange, err error) {
	if !validChangeKind(kind) {
		return RuntimeChange{}, RuntimeChange{}, invalid("runtime change: unknown kind %q", kind)
	}
	t := runtimeTableOf(kind)
	change, err = scanRuntimeChange(s.pool.QueryRow(ctx,
		`SELECT `+runtimeChangeColumns+` FROM `+t.changes+` WHERE id = $1`, id), kind)
	if err != nil {
		return RuntimeChange{}, RuntimeChange{}, wrapRead(err, "%s change %d", t.what, id)
	}
	previous, err = scanRuntimeChange(s.pool.QueryRow(ctx, `SELECT `+runtimeChangeColumns+` FROM `+t.changes+`
		WHERE name = $1 AND id < $2 ORDER BY id DESC LIMIT 1`, change.Name, id), kind)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return change, RuntimeChange{}, nil
	case err != nil:
		return RuntimeChange{}, RuntimeChange{}, fmt.Errorf("meta: %s change %d: previous: %w", t.what, id, err)
	}
	return change, previous, nil
}

// ListRuntimeChanges implements RuntimeRepositories: one UNION ALL of both
// change tables, keyset-paged on (at, kind, id). kind compares in the C
// collation, the byte order the in-memory store uses.
func (s *Postgres) ListRuntimeChanges(ctx context.Context, f RuntimeChangeFilter) ([]RuntimeChange, error) {
	if f.Kind != "" && !validChangeKind(f.Kind) {
		return nil, invalid("runtime changes: unknown kind %q", f.Kind)
	}
	if !storable(f.Before.Kind) {
		return nil, invalid("runtime changes: cursor kind %q is not valid UTF-8 or contains NUL", f.Before.Kind)
	}
	limit := f.Limit
	if limit <= 0 {
		limit = DefaultChangeLimit
	}
	rows, err := s.pool.Query(ctx, `SELECT kind, `+runtimeChangeColumns+` FROM (
			SELECT 'repository'::text COLLATE "C" AS kind, `+runtimeChangeColumns+` FROM runtime_repository_changes
			UNION ALL
			SELECT 'rule'::text COLLATE "C", `+runtimeChangeColumns+` FROM runtime_rule_changes
		) c
		WHERE ($1::text = '' OR kind = $1::text)
			AND ($2::timestamptz IS NULL OR (at, kind, id) < ($2, $3::text COLLATE "C", $4::bigint))
		ORDER BY at DESC, kind DESC, id DESC
		LIMIT $5`, f.Kind, nullTime(f.Before.Time), f.Before.Kind, f.Before.ID, int64(limit))
	if err == nil {
		var out []RuntimeChange
		out, err = collect(rows, func(r pgx.Row) (RuntimeChange, error) {
			var kind string
			var c RuntimeChange
			var restored *int64
			var at time.Time
			if err := r.Scan(&kind, &c.ID, &c.Name, &c.Action, &c.Spec, &restored, &c.Actor, &at); err != nil {
				return RuntimeChange{}, err
			}
			c.Kind, c.Time = kind, fromDB(at)
			if restored != nil {
				c.RestoredFrom = *restored
			}
			return c, nil
		})
		if err == nil {
			return out, nil
		}
	}
	return nil, fmt.Errorf("meta: runtime changes: %w", err)
}
