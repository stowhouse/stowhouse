package meta

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// Every function the migrations create must run with its own search_path
// (the store's schema), not its caller's: a trigger fires for any session
// that writes the table, and a session that names the table with its
// schema need not have that schema on its search_path. Migration 0023 pins
// the functions of the earlier migrations; later ones set it in their
// CREATE FUNCTION.

var (
	sqlCommentRE = regexp.MustCompile(`--[^\n]*`)
	// A CREATE up to the start of its dollar-quoted body: the arguments
	// and the attributes, where SET search_path belongs.
	createRoutineRE = regexp.MustCompile(`(?is)\bCREATE\s+(?:OR\s+REPLACE\s+)?(?:FUNCTION|PROCEDURE)\s+([\w."]+)\s*\((.*?)\bAS\s+\$`)
	anyCreateRE     = regexp.MustCompile(`(?is)\bCREATE\s+(?:OR\s+REPLACE\s+)?(?:FUNCTION|PROCEDURE)\b`)
	alterRoutineRE  = regexp.MustCompile(`(?is)\bALTER\s+(?:FUNCTION|PROCEDURE|ROUTINE)\s+([\w."]+)\s*(?:\([^)]*\))?\s+(SET\s+search_path\b|RESET\s+(?:search_path|ALL)\b)`)
	dropRoutineRE   = regexp.MustCompile(`(?is)\bDROP\s+(?:FUNCTION|PROCEDURE|ROUTINE)\s+(?:IF\s+EXISTS\s+)?([\w."]+)`)
	setSearchPathRE = regexp.MustCompile(`(?i)\bSET\s+search_path\b`)
)

// routineName is name without a schema or quotes, in lower case.
func routineName(name string) string {
	if i := strings.LastIndex(name, "."); i >= 0 {
		name = name[i+1:]
	}
	return strings.ToLower(strings.Trim(name, `"`))
}

// routineEvent is one statement that changes whether a routine has its own
// search_path.
type routineEvent struct {
	at      int
	name    string
	created bool
	pinned  bool // whether the routine has its own search_path afterwards
	dropped bool
}

// functionsWithoutSearchPath replays ms in order and returns each routine
// that, after the last migration, exists without its own search_path,
// mapped to the migration that left it so. A routine is known by its name:
// the migrations overload none. It fails on a CREATE whose body is not
// dollar-quoted, which it could not delimit.
func functionsWithoutSearchPath(ms []migration) (map[string]string, error) {
	state := map[string]string{} // name -> migration that left it unpinned, "" when pinned
	for _, m := range ms {
		sql := sqlCommentRE.ReplaceAllString(m.sql, "")
		var evs []routineEvent
		creates := createRoutineRE.FindAllStringSubmatchIndex(sql, -1)
		if n := len(anyCreateRE.FindAllStringIndex(sql, -1)); n != len(creates) {
			return nil, fmt.Errorf("%s: %d CREATE FUNCTION or PROCEDURE statements, %d with a dollar-quoted body", m.name, n, len(creates))
		}
		for _, c := range creates {
			header := sql[c[4]:c[5]]
			if anyCreateRE.MatchString(header) {
				return nil, fmt.Errorf("%s: CREATE of %s has no dollar-quoted body", m.name, sql[c[2]:c[3]])
			}
			evs = append(evs, routineEvent{at: c[0], name: routineName(sql[c[2]:c[3]]), created: true, pinned: setSearchPathRE.MatchString(header)})
		}
		for _, a := range alterRoutineRE.FindAllStringSubmatchIndex(sql, -1) {
			evs = append(evs, routineEvent{at: a[0], name: routineName(sql[a[2]:a[3]]),
				pinned: strings.EqualFold(sql[a[4]:a[4]+3], "SET")})
		}
		for _, d := range dropRoutineRE.FindAllStringSubmatchIndex(sql, -1) {
			evs = append(evs, routineEvent{at: d[0], name: routineName(sql[d[2]:d[3]]), dropped: true})
		}
		sort.Slice(evs, func(i, j int) bool { return evs[i].at < evs[j].at })
		for _, e := range evs {
			switch {
			case e.dropped:
				delete(state, e.name)
			case e.pinned:
				state[e.name] = ""
			case e.created:
				state[e.name] = m.name
			default:
				if _, ok := state[e.name]; ok {
					state[e.name] = m.name
				}
			}
		}
	}
	out := map[string]string{}
	for name, where := range state {
		if where != "" {
			out[name] = where
		}
	}
	return out, nil
}

// TestMigrationFunctionsSetSearchPath fails when a migration creates a
// function or procedure that no later migration gives its own search_path.
func TestMigrationFunctionsSetSearchPath(t *testing.T) {
	ms := embeddedMigrations(t)
	bad, err := functionsWithoutSearchPath(ms)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range slices.Sorted(maps.Keys(bad)) {
		t.Errorf("function %s (from %s) has no search_path of its own: add SET search_path FROM CURRENT to its CREATE FUNCTION", name, bad[name])
	}
	// The parser sees the functions it must: a regexp that matched
	// nothing would pass vacuously.
	var all []string
	for _, m := range ms {
		for _, c := range createRoutineRE.FindAllStringSubmatch(sqlCommentRE.ReplaceAllString(m.sql, ""), -1) {
			all = append(all, routineName(c[1]))
		}
	}
	for _, want := range []string{"gc_guard_check", "scan_results_deleted", "usage_add", "usage_track"} {
		if !slices.Contains(all, want) {
			t.Errorf("the migrations create %v; want %s among them", all, want)
		}
	}
}

func TestFunctionsWithoutSearchPath(t *testing.T) {
	mig := func(sql ...string) []migration {
		var ms []migration
		for i, s := range sql {
			ms = append(ms, migration{version: i + 1, name: fmt.Sprintf("%04d_t.sql", i+1), sql: s})
		}
		return ms
	}
	const plain = "CREATE FUNCTION f(a text) RETURNS void LANGUAGE plpgsql AS $$ BEGIN END $$;\n"
	const pinned = "CREATE OR REPLACE FUNCTION f(a text) RETURNS void\nLANGUAGE plpgsql SET search_path FROM CURRENT AS $$ BEGIN END $$;\n"
	for _, tc := range []struct {
		name string
		ms   []migration
		want map[string]string
	}{
		{"none", mig("CREATE TABLE t (a int);"), map[string]string{}},
		{"unpinned", mig(plain), map[string]string{"f": "0001_t.sql"}},
		{"pinned in create", mig(pinned), map[string]string{}},
		{"pinned by a later alter", mig(plain, "ALTER FUNCTION f(text) SET search_path FROM CURRENT;"), map[string]string{}},
		{"pinned by a qualified alter", mig(plain, `ALTER FUNCTION "s".f(text) SET search_path = s;`), map[string]string{}},
		{"alter in the same migration", mig(plain + "ALTER ROUTINE f SET search_path FROM CURRENT;"), map[string]string{}},
		{"alter before create", mig("ALTER FUNCTION f(text) SET search_path FROM CURRENT;\n" + plain), map[string]string{"f": "0001_t.sql"}},
		{"replaced without the setting", mig(pinned, "CREATE OR REPLACE FUNCTION f(a text) RETURNS void LANGUAGE sql AS $b$ SELECT 1 $b$;"), map[string]string{"f": "0002_t.sql"}},
		{"reset", mig(pinned, "ALTER FUNCTION f(text) RESET search_path;"), map[string]string{"f": "0002_t.sql"}},
		{"reset all", mig(pinned, "ALTER FUNCTION f(text) RESET ALL;"), map[string]string{"f": "0002_t.sql"}},
		{"reset of an unknown function", mig("ALTER FUNCTION g() RESET ALL;"), map[string]string{}},
		{"dropped", mig(plain, "DROP FUNCTION IF EXISTS f(text);"), map[string]string{}},
		{"procedure", mig("CREATE PROCEDURE p() LANGUAGE sql AS $$ SELECT 1 $$;"), map[string]string{"p": "0001_t.sql"}},
		{"commented out", mig("-- CREATE FUNCTION f() AS $$ $$;\nCREATE TABLE t (a int);"), map[string]string{}},
		{"setting in the body", mig("CREATE FUNCTION f() RETURNS void LANGUAGE plpgsql AS $$ BEGIN EXECUTE 'SET search_path TO x'; END $$;"), map[string]string{"f": "0001_t.sql"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := functionsWithoutSearchPath(tc.ms)
			if err != nil {
				t.Fatal(err)
			}
			if !maps.Equal(got, tc.want) {
				t.Fatalf("functionsWithoutSearchPath = %v, want %v", got, tc.want)
			}
		})
	}
	for name, sql := range map[string]string{
		"quoted body":           "CREATE FUNCTION f() RETURNS int LANGUAGE sql AS 'SELECT 1';",
		"quoted body before $$": "CREATE FUNCTION f() RETURNS int LANGUAGE sql AS 'SELECT 1';\n" + plain,
		"sql-standard body":     "CREATE FUNCTION f() RETURNS int LANGUAGE sql RETURN 1;",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := functionsWithoutSearchPath(mig(sql)); err == nil {
				t.Fatal("want an error for a body that is not dollar-quoted")
			}
		})
	}
}

// TestPostgresFunctionsIgnoreCallerSearchPath writes the store's tables
// with schema-qualified names from a session whose search_path is
// pg_catalog alone, firing every trigger function: the guard, usage and
// quota, and the scan generation. Each must find its tables and functions
// in the store's schema and have its effect.
func TestPostgresFunctionsIgnoreCallerSearchPath(t *testing.T) {
	ctx := context.Background()
	dsn := testDSN(t)
	schema := newTestSchema(t, dsn)
	pg := openTestPostgres(t, dsn, schema)
	s := autoPin(pg)
	q := pgx.Identifier{schema}.Sanitize()

	// Every function in the schema carries its own search_path.
	rows, err := pg.pool.Query(ctx, `SELECT p.proname, coalesce(p.proconfig, '{}')
		FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
		WHERE n.nspname = $1 ORDER BY 1`, schema)
	if err != nil {
		t.Fatal(err)
	}
	procs := map[string][]string{}
	for rows.Next() {
		var name string
		var cfg []string
		if err := rows.Scan(&name, &cfg); err != nil {
			t.Fatal(err)
		}
		procs[name] = cfg
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"gc_guard_check", "scan_results_deleted", "usage_add", "usage_track"} {
		if _, ok := procs[want]; !ok {
			t.Errorf("function %s not in schema %s (have %v)", want, schema, slices.Sorted(maps.Keys(procs)))
		}
	}
	for name, cfg := range procs {
		pinned := slices.ContainsFunc(cfg, func(c string) bool {
			v, ok := strings.CutPrefix(c, "search_path=")
			return ok && strings.Trim(v, `"`) == schema
		})
		if !pinned {
			t.Errorf("function %s has proconfig %v, want search_path=%s", name, cfg, schema)
		}
	}

	cc, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cc.RuntimeParams["search_path"] = "pg_catalog"
	conn, err := pgx.ConnectConfig(ctx, cc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	exec := func(sql string, args ...any) error {
		_, err := conn.Exec(ctx, strings.ReplaceAll(sql, "$S", q), args...)
		return err
	}
	mustExec := func(sql string, args ...any) {
		t.Helper()
		if err := exec(sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	// The session really does not see the schema.
	var pe *pgconn.PgError
	if err := exec(`SELECT 1 FROM gc_state`); !errors.As(err, &pe) || pe.Code != "42P01" {
		t.Fatalf("unqualified read from search_path pg_catalog: %v, want SQLSTATE 42P01", err)
	}

	// Usage (usage_track, usage_add) and the guard (gc_guard_check, off):
	// an insert, an update and a delete of each counted table.
	d := gcDigest(t, "raw")
	mustExec(`INSERT INTO $S.artifacts (repo, ecosystem, name, version, filename, digest, size, upstream_url, created_at)
		VALUES ('pypi', 'pypi', 'raw', '1', 'raw.whl', $1, 7, 'https://example.org/raw.whl', now())`, d[:])
	wantUsage(t, s, "pypi", 7, 1)
	mustExec(`UPDATE $S.artifacts SET size = 9 WHERE filename = 'raw.whl'`)
	wantUsage(t, s, "pypi", 9, 1)
	mustExec(`DELETE FROM $S.artifacts WHERE filename = 'raw.whl'`)
	wantUsage(t, s, "pypi", 0, 0)

	if err := usagePublish(s, "npm", "p", "1.0.0", "0123456789", 0, false); err != nil {
		t.Fatal(err)
	}
	mustExec(`UPDATE $S.hosted_files SET size = size + 1 WHERE repo = 'npm'`)
	wantUsage(t, s, "npm", 11, 1)
	mustExec(`DELETE FROM $S.hosted_files WHERE repo = 'npm'`)
	wantUsage(t, s, "npm", 0, 0)

	if err := usageLink(s, "oci", "app", "layer", 0); err != nil {
		t.Fatal(err)
	}
	m := ociManifest("app", `{"manifest":1}`)
	if _, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: m, Refs: []OCIRef{{Kind: OCIRefBlob, Digest: blob.Sum([]byte("layer"))}},
		Tag: "v1", Actor: "ci", Time: t0}); err != nil {
		t.Fatal(err)
	}
	wantUsage(t, s, "oci", 5+m.Size, 2)
	mustExec(`UPDATE $S.oci_blob_links SET size = size + 1 WHERE repo = 'oci'`)
	wantUsage(t, s, "oci", 6+m.Size, 2)
	mustExec(`UPDATE $S.oci_manifests SET size = size + 1 WHERE repo = 'oci'`)
	wantUsage(t, s, "oci", 7+m.Size, 2)

	// The quota (usage_add reading stowhouse.quota) refuses with SQ001.
	err = pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT set_config('stowhouse.quota', '{"oci": 1}', true)`); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE `+q+`.oci_blob_links SET size = size + 1 WHERE repo = 'oci'`)
		return err
	})
	if !errors.As(err, &pe) || pe.Code != "SQ001" {
		t.Fatalf("an update over the quota: %v, want SQLSTATE SQ001", err)
	}
	wantUsage(t, s, "oci", 7+m.Size, 2)

	// The guard, enforcing: an unguarded reference is refused with SG001,
	// a guarded one is let through.
	mustExec(`UPDATE $S.gc_state SET enforce = true`)
	e := gcDigest(t, "unguarded")
	wantSG001(t, "unguarded insert", exec(`INSERT INTO $S.artifacts (repo, ecosystem, name, version, filename, digest, size, upstream_url, created_at)
		VALUES ('pypi', 'pypi', 'raw', '2', 'raw2.whl', $1, 1, 'https://example.org/raw2.whl', now())`, e[:]))
	err = pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT set_config('stowhouse.gc_guard', $1, true)`, e.Hex()); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO `+q+`.artifacts (repo, ecosystem, name, version, filename, digest, size, upstream_url, created_at)
			VALUES ('pypi', 'pypi', 'raw', '2', 'raw2.whl', $1, 1, 'https://example.org/raw2.whl', now())`, e[:])
		return err
	})
	if err != nil {
		t.Fatalf("guarded insert: %v", err)
	}
	wantUsage(t, s, "pypi", 1, 1)
	mustExec(`UPDATE $S.gc_state SET enforce = false`)

	// The scan generation (scan_results_deleted) moves when a result goes.
	sb := putTestSBOM(t, s, "npm:search-path@1.0.0", "search-path", "doc-search-path")
	if _, err := s.PutScanResult(ctx, testScanResult(sb.ID, "trivy", t0, testFindings)); err != nil {
		t.Fatal(err)
	}
	before, err := s.ScanGeneration(ctx)
	if err != nil {
		t.Fatal(err)
	}
	mustExec(`DELETE FROM $S.scan_results WHERE sbom_id = $1`, sb.ID)
	if after, err := s.ScanGeneration(ctx); err != nil || after != before+1 {
		t.Fatalf("scan generation after a delete = %d, %v; want %d", after, err, before+1)
	}
}
