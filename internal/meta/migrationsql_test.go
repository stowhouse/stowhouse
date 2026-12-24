package meta

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

// planText is a plan on one line per finding, for comparisons.
func planText(p migrationPlan) string {
	out := []string{string(blocksWrites(p.locks, len(p.unknown) > 0))}
	for _, l := range p.locks {
		held := "brief"
		if l.Long {
			held = "long"
		}
		out = append(out, fmt.Sprintf("%s: %s %s", l.Table, l.Lock, held))
	}
	if len(p.reads) > 0 {
		out = append(out, "reads "+strings.Join(p.reads, " "))
	}
	if len(p.unknown) > 0 {
		out = append(out, fmt.Sprintf("%d unknown", len(p.unknown)))
	}
	return strings.Join(out, "; ")
}

func TestClassifyMigration(t *testing.T) {
	for _, tt := range []struct{ name, sql, want string }{
		{"new table", `CREATE TABLE n (id int); CREATE INDEX n_id ON n (id); INSERT INTO n VALUES (1); ALTER TABLE n ADD CHECK (id > 0)`, "no"},
		{"foreign key of a new table", `CREATE TABLE n (id int REFERENCES old (id) ON DELETE CASCADE)`, "briefly; old: SHARE ROW EXCLUSIVE brief"},
		{"create table as", `CREATE TABLE n AS SELECT * FROM old`, "unknown; 1 unknown"},
		{"create table like", `CREATE TABLE n (LIKE old)`, "unknown; 1 unknown"},
		{"create table inherits", `CREATE TABLE n (id int) INHERITS (old)`, "unknown; 1 unknown"},
		{"index", `CREATE UNIQUE INDEX i ON old USING gin (a)`, "yes; old: SHARE long"},
		{"index concurrently", `CREATE INDEX CONCURRENTLY i ON old (a)`, "unknown; 1 unknown"},
		{"index of a qualified table", `CREATE INDEX i ON public.old (a)`, "unknown; 1 unknown"},
		{"quoted table", `CREATE INDEX i ON "Old Table" (a)`, "yes; Old Table: SHARE long"},
		{"index of a new table filled from an old one", `CREATE TABLE n (id int REFERENCES old2); INSERT INTO n SELECT id FROM old; CREATE INDEX i ON n (id)`,
			"yes; old2: SHARE ROW EXCLUSIVE long; reads old"},

		{"nullable column", `ALTER TABLE old ADD COLUMN a text COLLATE "C"`, "briefly; old: ACCESS EXCLUSIVE brief"},
		{"column with a constant default", `ALTER TABLE old ADD a text[] NOT NULL DEFAULT '{}'::text[]`, "briefly; old: ACCESS EXCLUSIVE brief"},
		{"column with a negative default", `ALTER TABLE old ADD a double precision DEFAULT -1.5`, "briefly; old: ACCESS EXCLUSIVE brief"},
		{"column with a stable default", `ALTER TABLE old ADD a timestamp(3) with time zone DEFAULT now() NOT NULL`, "briefly; old: ACCESS EXCLUSIVE brief"},
		{"column with a volatile default", `ALTER TABLE old ADD a uuid DEFAULT gen_random_uuid()`, "yes; old: ACCESS EXCLUSIVE long"},
		{"column with an unknown default", `ALTER TABLE old ADD a text DEFAULT f()`, "unknown; old: ACCESS EXCLUSIVE brief; 1 unknown"},
		{"column of an unknown type", `ALTER TABLE old ADD a my_domain`, "unknown; old: ACCESS EXCLUSIVE brief; 1 unknown"},
		{"serial column", `ALTER TABLE old ADD a bigserial`, "yes; old: ACCESS EXCLUSIVE long"},
		{"generated column", `ALTER TABLE old ADD a int GENERATED ALWAYS AS (b + 1) STORED`, "yes; old: ACCESS EXCLUSIVE long"},
		{"column with a check", `ALTER TABLE old ADD a int CHECK (a > 0)`, "yes; old: ACCESS EXCLUSIVE long"},
		{"unique column", `ALTER TABLE old ADD a int UNIQUE`, "yes; old: ACCESS EXCLUSIVE long"},
		{"column with a foreign key", `ALTER TABLE old ADD a int REFERENCES old2 (id)`, "briefly; old: ACCESS EXCLUSIVE brief; old2: SHARE ROW EXCLUSIVE brief"},
		{"column with a foreign key and a default", `ALTER TABLE old ADD a int DEFAULT 1 REFERENCES old2 (id)`, "yes; old: ACCESS EXCLUSIVE long; old2: SHARE ROW EXCLUSIVE long"},

		{"check", `ALTER TABLE old ADD CONSTRAINT c CHECK (a IN ('x', 'y'))`, "yes; old: ACCESS EXCLUSIVE long"},
		{"check not valid", `ALTER TABLE old ADD CONSTRAINT c CHECK (a > 0) NOT VALID`, "briefly; old: ACCESS EXCLUSIVE brief"},
		{"validate", `ALTER TABLE old VALIDATE CONSTRAINT c`, "no; reads old"},
		{"foreign key", `ALTER TABLE old ADD FOREIGN KEY (a) REFERENCES old2 (id)`, "yes; old: SHARE ROW EXCLUSIVE long; old2: SHARE ROW EXCLUSIVE long"},
		{"foreign key not valid", `ALTER TABLE old ADD FOREIGN KEY (a) REFERENCES old2 NOT VALID`, "briefly; old: SHARE ROW EXCLUSIVE brief; old2: SHARE ROW EXCLUSIVE brief"},
		{"primary key", `ALTER TABLE old ADD PRIMARY KEY (a)`, "yes; old: ACCESS EXCLUSIVE long"},
		{"exclusion constraint", `ALTER TABLE old ADD EXCLUDE USING gist (a WITH &&)`, "unknown; 1 unknown"},
		{"set not null", `ALTER TABLE old ALTER COLUMN a SET NOT NULL`, "yes; old: ACCESS EXCLUSIVE long"},
		{"type", `ALTER TABLE old ALTER a TYPE bigint`, "yes; old: ACCESS EXCLUSIVE long"},
		{"drops", `ALTER TABLE old DROP CONSTRAINT c, DROP COLUMN b, ALTER c DROP NOT NULL`, "briefly; old: ACCESS EXCLUSIVE brief"},
		{"drop cascade", `ALTER TABLE old DROP COLUMN b CASCADE`, "unknown; old: ACCESS EXCLUSIVE brief; 1 unknown"},
		{"rename", `ALTER TABLE old RENAME TO older`, "unknown; 1 unknown"},
		{"one known action of two", `ALTER TABLE old ADD COLUMN a int, SET TABLESPACE t`, "unknown; old: ACCESS EXCLUSIVE brief; 1 unknown"},

		{"a brief lock before long work", `ALTER TABLE old ADD COLUMN a int; CREATE INDEX i ON old2 (a)`, "yes; old: ACCESS EXCLUSIVE long; old2: SHARE long"},
		{"a brief lock after long work", `CREATE INDEX i ON old2 (a); ALTER TABLE old ADD COLUMN a int`, "yes; old2: SHARE long; old: ACCESS EXCLUSIVE brief"},
		{"trigger", `CREATE CONSTRAINT TRIGGER t AFTER INSERT OR UPDATE OF a ON old DEFERRABLE FOR EACH ROW EXECUTE FUNCTION f()`, "briefly; old: SHARE ROW EXCLUSIVE brief"},
		{"function", `CREATE OR REPLACE FUNCTION f() RETURNS trigger LANGUAGE plpgsql AS $x$ BEGIN DELETE FROM old; END $x$; ALTER FUNCTION f() STABLE`, "no"},

		{"update", `UPDATE old SET a = 1 WHERE b IS DISTINCT FROM a`, "yes; old: ROW EXCLUSIVE long"},
		{"delete using", `DELETE FROM old USING old2 WHERE old.id = old2.id`, "yes; old: ROW EXCLUSIVE long; reads old2"},
		{"insert values", `INSERT INTO old (a) VALUES (now())`, "rows; old: ROW EXCLUSIVE brief"},
		{"insert select", `INSERT INTO old (a) SELECT max(x.a) FROM (SELECT a FROM old2 JOIN old3 USING (id)) x, old4 ON CONFLICT (a) DO NOTHING`,
			"rows; old: ROW EXCLUSIVE long; reads old2 old3 old4"},
		{"upsert select", `INSERT INTO old (a) SELECT a FROM old2 ON CONFLICT (a) DO UPDATE SET a = EXCLUDED.a`, "yes; old: ROW EXCLUSIVE long; reads old2"},
		{"insert calling a function", `INSERT INTO old (a) SELECT f(a) FROM old2`, "unknown; old: ROW EXCLUSIVE long; reads old2; 1 unknown"},
		{"extract", `INSERT INTO old (a) SELECT extract(epoch FROM at) FROM old2`, "rows; old: ROW EXCLUSIVE long; reads old2"},
		{"select for update", `INSERT INTO old (a) SELECT a FROM old2 FOR UPDATE`, "unknown; old: ROW EXCLUSIVE long; reads old2; 1 unknown"},
		{"with", `WITH d AS (DELETE FROM old RETURNING *) INSERT INTO old2 SELECT * FROM d`, "unknown; 1 unknown"},

		{"drop table", `DROP TABLE IF EXISTS old, old2`, "briefly; old: ACCESS EXCLUSIVE brief; old2: ACCESS EXCLUSIVE brief"},
		{"drop a table and create it again", `DROP TABLE old; CREATE TABLE old (a int); CREATE INDEX i ON old (a)`, "briefly; old: ACCESS EXCLUSIVE brief"},
		{"drop index", `DROP INDEX some_index`, "unknown; 1 unknown"},
		{"drop trigger", `DROP TRIGGER t ON old`, "briefly; old: ACCESS EXCLUSIVE brief"},
		{"truncate", `TRUNCATE old`, "briefly; old: ACCESS EXCLUSIVE brief"},

		{"do", `DO $$ BEGIN NULL; END $$`, "unknown; 1 unknown"},
		{"select", `SELECT setval('s', 1)`, "unknown; 1 unknown"},
		{"lock", `LOCK TABLE old`, "unknown; 1 unknown"},
		{"vacuum full", `VACUUM FULL old`, "unknown; 1 unknown"},
		{"search path", `SET LOCAL search_path = other`, "unknown; 1 unknown"},
		{"comments and literals", "-- CREATE INDEX i ON old (a);\n/* DROP /* TABLE */ old; */ INSERT INTO old VALUES ('; DROP TABLE x', E'\\'; DROP TABLE y')", "rows; old: ROW EXCLUSIVE brief"},
		{"unterminated", `CREATE TABLE n (id int); INSERT INTO n VALUES ('x`, "unknown; 1 unknown"},
		{"empty", " ;; -- nothing", "no"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := planText(newSchemaState(nil).classify(tt.sql)); got != tt.want {
				t.Errorf("%s\n got %s\nwant %s", tt.sql, got, tt.want)
			}
		})
	}
	p := newSchemaState(nil).classify(`SET LOCAL lock_timeout = '5s'; ALTER TABLE old ADD COLUMN a int`)
	if p.lockTimeout != "5s" || len(p.unknown) != 0 {
		t.Errorf("lock_timeout: %+v", p)
	}
}

// TestClassifyReleasedMigrations compares the classifier with a reading of
// migrations that can no longer change (testdata/released_migrations.sha256)
// and with what docs/operations.md says of them. It covers released ones
// only: a new migration needs no entry anywhere.
func TestClassifyReleasedMigrations(t *testing.T) {
	want := map[string]string{
		"0001_init.sql":            "no",
		"0002_audit_principal.sql": "briefly; audit_log: ACCESS EXCLUSIVE brief",
		"0005_browse_indexes.sql":  "yes; artifacts: SHARE long; audit_log: SHARE long",
		// The DO block builds an index on a table of the same migration.
		"0012_search.sql":                     "unknown; 1 unknown",
		"0017_retention_facts_index.sql":      "yes; hosted_versions: SHARE long",
		"0023_function_search_path.sql":       "no",
		"0026_version_first_seen.sql":         "no",
		"0027_oci_name_claims.sql":            "rows; hosted_names: ROW EXCLUSIVE long; reads oci_manifests oci_blob_links oci_uploads",
		"0028_oci_uploads_repo_name.sql":      "yes; oci_uploads: SHARE long",
		"0031_drop_scan_generation.sql":       "yes; scan_state: ROW EXCLUSIVE long; scan_generation: ACCESS EXCLUSIVE brief; reads scan_generation",
		"0032_sbom_encoding.sql":              "yes; sboms: ACCESS EXCLUSIVE long",
		"0034_path_dates.sql":                 "no; reads artifacts",
		"0035_hosted_indexes.sql":             "no",
		"0036_scan_findings.sql":              "yes; scan_results: SHARE ROW EXCLUSIVE long; scan_state: ACCESS EXCLUSIVE long; audit_log: SHARE long; reads scan_results; 1 unknown",
		"0037_hosted_revisions.sql":           "yes; hosted_files: SHARE ROW EXCLUSIVE long; reads hosted_files audit_log promotions",
		"0038_replication_promotions.sql":     "briefly; promotions: SHARE ROW EXCLUSIVE brief; replication_refusals: ACCESS EXCLUSIVE brief; replication_state: ACCESS EXCLUSIVE brief",
		"0040_replication_prune_schedule.sql": "yes; repository_changes: SHARE long",
		"0042_audit_owner.sql":                "briefly; audit_log: ACCESS EXCLUSIVE brief",
	}
	for _, m := range embeddedMigrations(t) {
		w, ok := want[m.name]
		if !ok {
			continue
		}
		delete(want, m.name)
		if got := planText(newSchemaState(nil).classify(m.sql)); got != w {
			t.Errorf("%s\n got %s\nwant %s", m.name, got, w)
		}
	}
	if len(want) > 0 {
		t.Errorf("released migrations not found: %v", want)
	}
}

// TestClassifierSeesEveryLock applies every migration to a database and
// compares the locks its transaction holds before commit with what the
// classifier says: a lock that writes wait for, on a table that was there
// before, is either reported, at least as strong, or covered by an unknown
// statement.
func TestClassifierSeesEveryLock(t *testing.T) {
	ctx := context.Background()
	dsn := testDSN(t)
	schema := newTestSchema(t, dsn)
	conn := connectSchema(t, dsn, schema)
	if _, err := conn.Exec(ctx, `CREATE SCHEMA `+pgx.Identifier{schema}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	modes := map[string]string{"ShareLock": lockModeShare, "ShareRowExclusiveLock": lockModeShareRowExclusive, "AccessExclusiveLock": lockModeAccessExclusive}
	// Each blocks all that the ones before it block.
	strength := []string{lockModeShare, lockModeShareRowExclusive, lockModeAccessExclusive}
	seen := 0
	for _, m := range embeddedMigrations(t) {
		tx, err := conn.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		before, err := schemaRelations(ctx, tx, schema)
		if err != nil {
			t.Fatal(err)
		}
		plan := newSchemaState(before).classify(m.sql)
		if len(plan.problems) > 0 {
			t.Errorf("%s: problems %v on the schema before it", m.name, plan.problems)
		}
		if _, err := tx.Exec(ctx, m.sql); err != nil {
			t.Fatalf("%s: %v", m.name, err)
		}
		rows, err := tx.Query(ctx, `SELECT c.relname::text, l.mode FROM pg_locks l JOIN pg_class c ON c.oid = l.relation JOIN pg_namespace n ON n.oid = c.relnamespace
			WHERE l.pid = pg_backend_pid() AND n.nspname = $1 AND c.relkind IN ('r', 'p', 'S')`, schema)
		if err != nil {
			t.Fatal(err)
		}
		var table, mode string
		if _, err := pgx.ForEachRow(rows, []any{&table, &mode}, func() error {
			want, blocks := modes[mode]
			if _, existed := before[table]; !blocks || !existed {
				return nil
			}
			seen++
			if !slices.ContainsFunc(plan.locks, func(l TableLock) bool {
				return l.Table == table && slices.Index(strength, l.Lock) >= slices.Index(strength, want)
			}) && len(plan.unknown) == 0 {
				t.Errorf("%s holds %s on %s, which the classifier does not report: %s", m.name, want, table, planText(plan))
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if seen < 50 {
		t.Errorf("compared %d locks; the migrations take more", seen)
	}
}
