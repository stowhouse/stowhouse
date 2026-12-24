package meta

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/stowhouse/stowhouse/internal/config"
)

// SchemaState sums up a SchemaStatus.
type SchemaState string

// The schema states.
const (
	// SchemaUpToDate: this build would start without migrating.
	SchemaUpToDate SchemaState = "up_to_date"
	// SchemaPending: this build would apply migrations at its start.
	SchemaPending SchemaState = "pending"
	// SchemaIncompatible: there are Problems.
	SchemaIncompatible SchemaState = "incompatible"
)

// BlocksWrites is whether a pending migration keeps writers of existing
// tables waiting.
type BlocksWrites string

// The answers, worst first.
const (
	// BlocksWritesYes: for a time that grows with the data.
	BlocksWritesYes BlocksWrites = "yes"
	// BlocksWritesUnknown: it has a statement the check does not know.
	BlocksWritesUnknown BlocksWrites = "unknown"
	// BlocksWritesRows: only writes of the keys it inserts itself.
	BlocksWritesRows BlocksWrites = "rows"
	// BlocksWritesBriefly: it locks tables but only changes the catalog.
	BlocksWritesBriefly BlocksWrites = "briefly"
	// BlocksWritesNo: it takes no lock that writes wait for.
	BlocksWritesNo BlocksWrites = "no"
)

// The kinds of SchemaProblem.
const (
	// ProblemNewerDatabase: the server refuses to start (ErrSchemaTooNew).
	ProblemNewerDatabase = "newer_database"
	// ProblemGap: a version below the highest is not recorded.
	ProblemGap = "gap"
	// ProblemNameMismatch: a version is recorded under another name.
	ProblemNameMismatch = "name_mismatch"
	// ProblemWillFail: a pending migration creates what exists already.
	ProblemWillFail = "will_fail"
	// ProblemInvalidIndex: a pending migration would keep an invalid index.
	ProblemInvalidIndex = "invalid_index"
)

// SchemaProblem is a reason not to start this build on the database.
type SchemaProblem struct {
	Kind    string `json:"kind"`
	Message string `json:"message"`
}

// AppliedMigration is a row of schema_migrations.
type AppliedMigration struct {
	Version   int       `json:"version"`
	Name      string    `json:"name"`
	AppliedAt time.Time `json:"applied_at"`
}

// TableSize is how large a table is.
type TableSize struct {
	// Rows is the planner's estimate, nil for a table never analyzed.
	Rows *int64 `json:"estimated_rows"`
	// Bytes is the size with indexes and TOAST.
	Bytes int64 `json:"bytes"`
}

// TableRead is an existing table a migration reads through.
type TableRead struct {
	Table string `json:"table"`
	TableSize
}

// PendingMigration is a migration this build would apply at its start.
type PendingMigration struct {
	Version      int          `json:"version"`
	Name         string       `json:"name"`
	BlocksWrites BlocksWrites `json:"blocks_writes"`
	// LockTimeout is how long it waits for a lock before it gives up and
	// the start fails; empty when it waits for ever.
	LockTimeout string             `json:"lock_timeout,omitempty"`
	Locks       []TableLock        `json:"locks"`
	Reads       []TableRead        `json:"reads"`
	Unknown     []UnknownStatement `json:"unknown"`
}

// SchemaStatus compares the migrations a database records with those of
// this build.
type SchemaStatus struct {
	State  SchemaState `json:"state"`
	Schema string      `json:"schema"`
	// DatabaseVersion is the highest version recorded, 0 for a database
	// never migrated; BuildVersion the highest this build has.
	DatabaseVersion int                `json:"database_version"`
	BuildVersion    int                `json:"build_version"`
	Problems        []SchemaProblem    `json:"problems"`
	Pending         []PendingMigration `json:"pending"`
	Applied         []AppliedMigration `json:"applied"`
}

// Limits of the one transaction ReadSchemaStatus, and ReadJobRecords, runs. It waits for a lock
// only when a migration, or a maintenance command of the operator's, holds
// a table exclusively.
const (
	statusStatementTimeout = 10 * time.Second
	statusLockTimeout      = 2 * time.Second
)

// ReadSchemaStatus reports what this build would do to the schema of the
// database cfg names if it started now. Unlike Open it changes nothing: it
// runs in one read-only transaction, creates neither the schema nor
// schema_migrations, and does not take the migration lock, so it can run
// beside serving replicas of any release. The error never holds the
// connection string.
func ReadSchemaStatus(ctx context.Context, cfg config.Metadata) (*SchemaStatus, error) {
	if cfg.Type != config.MetadataPostgres {
		return nil, fmt.Errorf("meta: unknown store type %q", cfg.Type)
	}
	dsn, err := postgresDSN(cfg.Postgres)
	if err != nil {
		return nil, err
	}
	ms, err := loadMigrations(postgresMigrationFS, postgresMigrationDir)
	if err != nil {
		return nil, err
	}
	st, err := readSchemaStatus(ctx, dsn, *cfg.Postgres, ms)
	if err != nil {
		return nil, fmt.Errorf("%w (connection string from %s)", err, cfg.Postgres.DSNEnv)
	}
	return st, nil
}

func readSchemaStatus(ctx context.Context, dsn string, cfg config.PostgresMetadata, ms []migration) (st *SchemaStatus, err error) {
	err = withReadOnlyTx(ctx, dsn, cfg, func(tx pgx.Tx, schema string) error {
		st, err = schemaStatus(ctx, tx, schema, ms)
		return err
	})
	if err != nil {
		return nil, err
	}
	return st, nil
}

// withReadOnlyTx runs fn in one read-only transaction on a connection of
// its own to a database that may be at any schema version, with the limits
// above.
func withReadOnlyTx(ctx context.Context, dsn string, cfg config.PostgresMetadata, fn func(tx pgx.Tx, schema string) error) error {
	schema := cfg.Schema
	if schema == "" {
		schema = "public"
	}
	pc, err := postgresPoolConfig(dsn, cfg, schema)
	if err != nil {
		return fmt.Errorf("meta: %w", err)
	}
	conn, err := pgx.ConnectConfig(ctx, pc.ConnConfig)
	if err != nil {
		return fmt.Errorf("meta: connect: %w", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), unlockTimeout)
		defer cancel()
		_ = conn.Close(ctx) // Ends the transaction, which has nothing to commit.
	}()
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return fmt.Errorf("meta: begin: %w", err)
	}
	if _, err := tx.Exec(ctx, fmt.Sprintf(`SET LOCAL statement_timeout = %d; SET LOCAL lock_timeout = %d`,
		statusStatementTimeout.Milliseconds(), statusLockTimeout.Milliseconds())); err != nil {
		return fmt.Errorf("meta: set timeouts: %w", err)
	}
	err = fn(tx, schema)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && (pgErr.Code == "55P03" || pgErr.Code == "57014") {
		return fmt.Errorf("%w: a table is locked exclusively, perhaps by a migration that is running, or the database is overloaded; try again", err)
	}
	return err
}

func schemaStatus(ctx context.Context, tx pgx.Tx, schema string, ms []migration) (*SchemaStatus, error) {
	relations, err := schemaRelations(ctx, tx, schema)
	if err != nil {
		return nil, err
	}
	st := &SchemaStatus{Schema: schema, BuildVersion: len(ms), Problems: []SchemaProblem{}, Pending: []PendingMigration{}, Applied: []AppliedMigration{}}
	if _, ok := relations["schema_migrations"]; ok {
		rows, err := tx.Query(ctx, `SELECT version, name, applied_at FROM schema_migrations ORDER BY version`)
		if err != nil {
			return nil, fmt.Errorf("meta: read schema_migrations: %w", err)
		}
		if st.Applied, err = pgx.AppendRows(st.Applied, rows, func(row pgx.CollectableRow) (m AppliedMigration, err error) {
			err = row.Scan(&m.Version, &m.Name, &m.AppliedAt)
			m.AppliedAt = fromDB(m.AppliedAt)
			return m, err
		}); err != nil {
			return nil, fmt.Errorf("meta: read schema_migrations: %w", err)
		}
	}
	for _, m := range st.Applied {
		st.DatabaseVersion = max(st.DatabaseVersion, m.Version)
	}
	st.compareApplied(ms)

	// migrateOne applies what follows the highest version recorded.
	state := newSchemaState(relations)
	for _, m := range ms[min(st.DatabaseVersion, len(ms)):] {
		plan := state.classify(m.sql)
		p := PendingMigration{Version: m.version, Name: m.name, LockTimeout: plan.lockTimeout, Locks: []TableLock{}, Reads: []TableRead{}, Unknown: plan.unknown}
		for _, l := range plan.locks {
			if _, ok := relations[l.Table]; !ok {
				p.Unknown = append(p.Unknown, missingTable(l.Table))
				continue
			}
			p.Locks = append(p.Locks, l)
		}
		for _, t := range plan.reads {
			if _, ok := relations[t]; !ok {
				p.Unknown = append(p.Unknown, missingTable(t))
				continue
			}
			p.Reads = append(p.Reads, TableRead{Table: t})
		}
		if p.Unknown == nil {
			p.Unknown = []UnknownStatement{}
		}
		p.BlocksWrites = blocksWrites(p.Locks, len(p.Unknown) > 0)
		st.Pending = append(st.Pending, p)
		for _, problem := range plan.problems {
			problem.Message = m.name + ": " + problem.Message
			st.Problems = append(st.Problems, problem)
		}
	}
	if err := st.fillSizes(ctx, tx, relations); err != nil {
		return nil, err
	}
	switch {
	case len(st.Problems) > 0:
		st.State = SchemaIncompatible
	case len(st.Pending) > 0:
		st.State = SchemaPending
	default:
		st.State = SchemaUpToDate
	}
	return st, nil
}

// compareApplied finds what is wrong with the recorded migrations. Of
// these the server itself checks only for a newer database.
func (st *SchemaStatus) compareApplied(ms []migration) {
	problem := func(kind, format string, a ...any) {
		st.Problems = append(st.Problems, SchemaProblem{Kind: kind, Message: fmt.Sprintf(format, a...)})
	}
	if st.DatabaseVersion > len(ms) {
		problem(ProblemNewerDatabase, "%v: database is at version %d, this build knows %d. This build refuses to start on it", ErrSchemaTooNew, st.DatabaseVersion, len(ms))
	}
	recorded := map[int]bool{}
	for _, m := range st.Applied {
		recorded[m.Version] = true
		switch {
		case m.Version < 1:
			problem(ProblemNameMismatch, "version %d is recorded (%q), and versions start at 1", m.Version, m.Name)
		case m.Version > len(ms): // Reported above.
		case m.Name != ms[m.Version-1].name:
			problem(ProblemNameMismatch, "version %d is recorded as %q and is %q in this build, so the schema is not the one this build expects. The server does not check this and would start", m.Version, m.Name, ms[m.Version-1].name)
		}
	}
	for v := 1; v < min(st.DatabaseVersion, len(ms)+1); v++ {
		if !recorded[v] {
			problem(ProblemGap, "%s is not recorded, and later versions are. The server applies only what follows the highest version recorded, so it would start and never run it", ms[v-1].name)
		}
	}
}

func missingTable(name string) UnknownStatement {
	return UnknownStatement{Statement: name, Why: "the migration uses it as a table, and the database has none of that name"}
}

// blocksWrites judges a migration by its locks.
func blocksWrites(locks []TableLock, unknown bool) BlocksWrites {
	has := func(f func(TableLock) bool) bool { return slices.ContainsFunc(locks, f) }
	switch {
	case has(func(l TableLock) bool { return l.Long && l.Blocks != LockBlocksInsertedKeys }):
		return BlocksWritesYes
	case unknown:
		return BlocksWritesUnknown
	case has(func(l TableLock) bool { return l.Blocks == LockBlocksInsertedKeys }):
		return BlocksWritesRows
	case len(locks) > 0:
		return BlocksWritesBriefly
	}
	return BlocksWritesNo
}

// schemaRelations lists the relations of schema from the catalog, which
// needs no privilege on them and waits for no lock.
func schemaRelations(ctx context.Context, tx pgx.Tx, schema string) (map[string]schemaRelation, error) {
	rows, err := tx.Query(ctx, `SELECT c.relname::text, c.relkind::text, c.reltuples::bigint, COALESCE(t.relname::text, ''), COALESCE(i.indisvalid, true)
		FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
			LEFT JOIN pg_index i ON i.indexrelid = c.oid LEFT JOIN pg_class t ON t.oid = i.indrelid
		WHERE n.nspname = $1`, schema)
	if err != nil {
		return nil, fmt.Errorf("meta: list the relations of %s: %w", schema, err)
	}
	relations := map[string]schemaRelation{}
	var name string
	var r schemaRelation
	if _, err := pgx.ForEachRow(rows, []any{&name, &r.kind, &r.rows, &r.table, &r.valid}, func() error {
		relations[name] = r
		return nil
	}); err != nil {
		return nil, fmt.Errorf("meta: list the relations of %s: %w", schema, err)
	}
	return relations, nil
}

// fillSizes sets the size of every table the pending migrations use.
func (st *SchemaStatus) fillSizes(ctx context.Context, tx pgx.Tx, relations map[string]schemaRelation) error {
	sizes := map[string]*TableSize{}
	var names []string
	each := func(f func(string, *TableSize)) {
		for i := range st.Pending {
			for j := range st.Pending[i].Locks {
				f(st.Pending[i].Locks[j].Table, &st.Pending[i].Locks[j].TableSize)
			}
			for j := range st.Pending[i].Reads {
				f(st.Pending[i].Reads[j].Table, &st.Pending[i].Reads[j].TableSize)
			}
		}
	}
	each(func(table string, _ *TableSize) {
		if sizes[table] == nil {
			sizes[table] = &TableSize{}
			names = append(names, table)
		}
	})
	if len(names) == 0 {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT c.relname::text, COALESCE(pg_total_relation_size(c.oid), 0)
		FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = $1 AND c.relname = ANY($2::text[])`, st.Schema, names)
	if err != nil {
		return fmt.Errorf("meta: read table sizes: %w", err)
	}
	var name string
	var bytes int64
	if _, err := pgx.ForEachRow(rows, []any{&name, &bytes}, func() error {
		sizes[name].Bytes = bytes
		if n := relations[name].rows; n >= 0 {
			sizes[name].Rows = &n
		}
		return nil
	}); err != nil {
		return fmt.Errorf("meta: read table sizes: %w", err)
	}
	each(func(table string, size *TableSize) { *size = *sizes[table] })
	return nil
}
