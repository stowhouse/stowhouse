package meta

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// fakeUsage is a Usage whose GetUsage answers bytes, or err.
type fakeUsage struct {
	Usage
	bytes int64
	err   error
}

func (f fakeUsage) GetUsage(_ context.Context, repo string) (RepoUsage, error) {
	return RepoUsage{Repo: repo, Bytes: f.bytes}, f.err
}

func TestCheckQuota(t *testing.T) {
	ctx := context.Background()
	boom := errors.New("boom")
	for _, tc := range []struct {
		name               string
		used, max, adding  int64
		err                error
		wantQuota, wantErr bool
	}{
		{name: "no quota", used: 100, max: 0, adding: 1},
		{name: "negative quota is none", used: 100, max: -1, adding: 1},
		{name: "room left", used: 5, max: 10, adding: 5},
		{name: "unknown size with room", used: 9, max: 10, adding: UnknownSize},
		{name: "any negative adding is unknown", used: 9, max: 10, adding: -5},
		{name: "full refuses an unknown size", used: 10, max: 10, adding: UnknownSize, wantQuota: true},
		{name: "over refuses an unknown size", used: 11, max: 10, adding: UnknownSize, wantQuota: true},
		{name: "adding over refuses", used: 5, max: 10, adding: 6, wantQuota: true},
		{name: "adding anything when full refuses", used: 10, max: 10, adding: 1, wantQuota: true},
		// As the trigger: what adds nothing (a redeploy, a re-mount of a
		// linked blob) is never refused, even over the quota.
		{name: "adding nothing when full passes", used: 10, max: 10},
		{name: "adding nothing when over passes", used: 11, max: 10},
		{name: "adding nothing is not read", max: 10, err: boom},
		{name: "read failure", max: 10, adding: 1, err: boom, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckQuota(ctx, fakeUsage{bytes: tc.used, err: tc.err}, "r", tc.max, tc.adding)
			var qe *QuotaError
			switch {
			case tc.wantQuota:
				if !errors.As(err, &qe) || qe.Repo != "r" || qe.Used != tc.used || qe.Max != tc.max || qe.Adding != max(tc.adding, 0) {
					t.Fatalf("err = %v, want a QuotaError", err)
				}
			case tc.wantErr:
				if !errors.Is(err, boom) || errors.As(err, &qe) {
					t.Fatalf("err = %v, want the read failure", err)
				}
			case err != nil:
				t.Fatalf("err = %v, want nil", err)
			}
		})
	}
}

func TestQuotaErrorMessage(t *testing.T) {
	err := error(&QuotaError{Repo: "npm-internal", Used: 100, Adding: 7, Max: 100})
	want := "repository npm-internal is over its storage quota (quota.max_bytes): 100 bytes used of 100; this publish adds 7 bytes"
	if err.Error() != want {
		t.Errorf("Error() = %q, want %q", err.Error(), want)
	}
	if !errors.Is(fmt.Errorf("wrapped: %w", err), ErrQuotaExceeded) {
		t.Error("a QuotaError does not match ErrQuotaExceeded")
	}
	if errors.Is(err, ErrConflict) {
		t.Error("a QuotaError matches ErrConflict, which callers answer as a conflict")
	}
}

func TestNamespaceQuotaErrorMessage(t *testing.T) {
	err := error(&QuotaError{Repo: "npm-internal", Namespace: "@acme", Used: 100, Adding: 7, Max: 100})
	want := "namespace @acme of repository npm-internal is over its storage quota (quota.namespaces): 100 bytes used of 100; this publish adds 7 bytes"
	if err.Error() != want {
		t.Errorf("Error() = %q, want %q", err.Error(), want)
	}
	if !errors.Is(fmt.Errorf("wrapped: %w", err), ErrQuotaExceeded) {
		t.Error("a namespace QuotaError does not match ErrQuotaExceeded")
	}
}

func TestNamespaces(t *testing.T) {
	for _, tc := range []struct{ name, hosted, oci string }{
		{"@acme/pkg", "@acme", "@acme"},
		{"lodash", "", "lodash"},
		{"team/app", "team", "team"},
		{"team/tools/cli", "team", "team"},
		{"dir/sub/file:with-colon.bin", "dir", "dir"},
		{"com.example.lib:core", "com.example.lib", "com.example.lib:core"},
		{"readme.txt", "", "readme.txt"},
		{"", "", ""},
	} {
		if got := HostedNamespace(tc.name); got != tc.hosted {
			t.Errorf("HostedNamespace(%q) = %q, want %q", tc.name, got, tc.hosted)
		}
		if got := OCINamespace(tc.name); got != tc.oci {
			t.Errorf("OCINamespace(%q) = %q, want %q", tc.name, got, tc.oci)
		}
	}
	limits := map[string]int64{"@acme": 5, "": 9}
	if got := NamespaceLimit(limits, "@acme"); got != 5 {
		t.Errorf("NamespaceLimit(@acme) = %d", got)
	}
	if got := NamespaceLimit(limits, ""); got != 0 {
		t.Errorf("NamespaceLimit of no namespace = %d, want none", got)
	}
	if got := NamespaceLimit(nil, "@other"); got != 0 {
		t.Errorf("NamespaceLimit(nil) = %d", got)
	}
}

// TestPostgresUsageNamespaceFunction: the migration's usage_namespace is
// HostedNamespace and OCINamespace.
func TestPostgresUsageNamespaceFunction(t *testing.T) {
	ctx := context.Background()
	pg := newTestPostgres(t)
	for _, name := range []string{"@acme/pkg", "lodash", "team/app", "team/tools/cli", "dir/sub/file:with-colon.bin",
		"com.example.lib:core", "readme.txt"} {
		var hosted, oci string
		if err := pg.pool.QueryRow(ctx, `SELECT usage_namespace($1, false), usage_namespace($1, true)`, name).Scan(&hosted, &oci); err != nil {
			t.Fatal(err)
		}
		if hosted != HostedNamespace(name) || oci != OCINamespace(name) {
			t.Errorf("usage_namespace(%q) = %q, %q; want %q, %q", name, hosted, oci, HostedNamespace(name), OCINamespace(name))
		}
	}
}

func TestAsNamespaceQuotaError(t *testing.T) {
	ours := fmt.Errorf("meta: x: %w", &pgconn.PgError{Code: sqlStateNamespaceQuota, Message: "m", Detail: "10 6 15 @acme", Hint: "r"})
	var qe *QuotaError
	if got := asQuotaError(ours); !errors.As(got, &qe) || *qe != (QuotaError{Repo: "r", Namespace: "@acme", Used: 10, Adding: 6, Max: 15}) {
		t.Errorf("asQuotaError(SQ002) = %v", got)
	}
	for _, pe := range []*pgconn.PgError{
		{Code: sqlStateNamespaceQuota, Message: "m", Detail: "nonsense", Hint: "r"},
		{Code: sqlStateNamespaceQuota, Message: "m", Detail: "1 2 3", Hint: "r"},
		{Code: sqlStateNamespaceQuota, Message: "m", Detail: "1 2 x @acme", Hint: "r"},
		{Code: sqlStateNamespaceQuota, Message: "m", Detail: "1 2 3 @acme"},
	} {
		got := asQuotaError(pe)
		if !errors.Is(got, ErrQuotaExceeded) || errors.As(got, &qe) {
			t.Errorf("asQuotaError(%+v) = %v, want a plain ErrQuotaExceeded", pe, got)
		}
	}
}

func TestAsQuotaError(t *testing.T) {
	plain := errors.New("plain")
	if got := asQuotaError(plain); got != plain { //nolint:errorlint // Identity: plain must come back unchanged.
		t.Errorf("asQuotaError(plain) = %v", got)
	}
	other := fmt.Errorf("meta: x: %w", &pgconn.PgError{Code: "23505"})
	if got := asQuotaError(other); got != other { //nolint:errorlint // Identity: other must come back unchanged.
		t.Errorf("asQuotaError(unique violation) = %v", got)
	}
	ours := fmt.Errorf("meta: x: %w", &pgconn.PgError{Code: sqlStateQuota, Message: "stowhouse: repository r is over its storage quota",
		Detail: "10 6 15", Hint: "r"})
	var qe *QuotaError
	if got := asQuotaError(ours); !errors.As(got, &qe) || *qe != (QuotaError{Repo: "r", Used: 10, Adding: 6, Max: 15}) {
		t.Errorf("asQuotaError(SQ001) = %v", got)
	}
	// A malformed detail (an older or tampered function) still says
	// quota, without numbers.
	for _, pe := range []*pgconn.PgError{
		{Code: sqlStateQuota, Message: "m", Detail: "nonsense", Hint: "r"},
		{Code: sqlStateQuota, Message: "m", Detail: "1 2 3"},
	} {
		got := asQuotaError(pe)
		if !errors.Is(got, ErrQuotaExceeded) || errors.As(got, &qe) {
			t.Errorf("asQuotaError(%+v) = %v, want a plain ErrQuotaExceeded", pe, got)
		}
	}
}

// pgExec runs sql on s's schema.
func pgExec(t *testing.T, s *Postgres, sql string) {
	t.Helper()
	if _, err := s.pool.Exec(context.Background(), sql); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

// TestPostgresUsageTriggerStatements covers what the conformance suite's
// store methods never do: a statement touching several repositories, an
// update moving rows between repositories, and a write that bypasses the
// triggers (drift), which reconcile corrects.
func TestPostgresUsageTriggerStatements(t *testing.T) {
	ctx := context.Background()
	pg := newTestPostgres(t)
	s := autoPin(pg)
	for _, repo := range []string{"a", "b", "c"} {
		if err := usagePublish(s, repo, "p"+repo, "1.0.0", "0123456789", 0, false); err != nil {
			t.Fatal(err)
		}
	}
	// One statement, three repositories.
	pgExec(t, pg, `UPDATE hosted_files SET size = size + 1`)
	wantUsage(t, s, "a", 11, 1)
	wantUsage(t, s, "c", 11, 1)
	// Moving a row moves its bytes.
	pgExec(t, pg, `UPDATE hosted_files SET repo = 'b' WHERE repo = 'a'`)
	wantUsage(t, s, "a", 0, 0)
	wantUsage(t, s, "b", 22, 2)
	pgExec(t, pg, `DELETE FROM hosted_files WHERE repo IN ('b', 'c')`)
	wantUsage(t, s, "b", 0, 0)
	wantUsage(t, s, "c", 0, 0)

	// Drift: rows written with the triggers off, and a corrupted counter.
	pgExec(t, pg, `ALTER TABLE artifacts DISABLE TRIGGER artifacts_usage_ins`)
	if err := s.PutArtifact(ctx, usageArtifact(t, "proxy", "1.0.0", "abcdef")); err != nil {
		t.Fatal(err)
	}
	pgExec(t, pg, `ALTER TABLE artifacts ENABLE TRIGGER artifacts_usage_ins`)
	pgExec(t, pg, `UPDATE repo_usage SET bytes = 999 WHERE repo = 'b'`)
	wantUsage(t, s, "proxy", 0, 0)
	before, after, err := s.ReconcileUsage(ctx, "proxy", t0)
	if err != nil || before.Bytes != 0 || after.Bytes != 6 || after.Files != 1 {
		t.Fatalf("ReconcileUsage(proxy) = %+v, %+v, %v", before, after, err)
	}
	before, after, err = s.ReconcileUsage(ctx, "b", t0)
	if err != nil || before.Bytes != 999 || after.Bytes != 0 {
		t.Fatalf("ReconcileUsage(b) = %+v, %+v, %v", before, after, err)
	}
	// The corrected row keeps counting.
	if err := s.PutArtifact(ctx, usageArtifact(t, "proxy", "2.0.0", "ab")); err != nil {
		t.Fatal(err)
	}
	wantUsage(t, s, "proxy", 8, 2)
}

// TestPostgresUsageUnsizedLinks measures links without a size, as the
// reconcile job does for links written before the usage migration (0020).
func TestPostgresUsageUnsizedLinks(t *testing.T) {
	ctx := context.Background()
	pg := newTestPostgres(t)
	s := autoPin(pg)
	for _, c := range []string{"one", "three", "two"} {
		if err := usageLink(s, "oci", c, c, 0); err != nil {
			t.Fatal(err)
		}
	}
	wantUsage(t, s, "oci", 11, 3)
	pgExec(t, pg, `UPDATE oci_blob_links SET size = NULL`)
	wantUsage(t, s, "oci", 0, 3)
	first, err := s.UnsizedBlobLinks(ctx, UnsizedBlobLink{}, 2)
	if err != nil || len(first) != 2 || first[0].Name != "one" || first[1].Name != "three" {
		t.Fatalf("UnsizedBlobLinks page 1 = %+v, %v", first, err)
	}
	rest, err := s.UnsizedBlobLinks(ctx, first[1], 2)
	if err != nil || len(rest) != 1 || rest[0].Name != "two" || rest[0].Digest != blob.Sum([]byte("two")) {
		t.Fatalf("UnsizedBlobLinks page 2 = %+v, %v", rest, err)
	}
	if l, err := s.GetOCIBlobLink(ctx, "oci", "two", rest[0].Digest); err != nil || l.Size != 0 {
		t.Fatalf("an unmeasured link reads %+v, %v; want size 0", l, err)
	}
	for _, l := range append(first, rest...) {
		if err := s.SetBlobLinkSize(ctx, l, int64(len(l.Name))); err != nil {
			t.Fatal(err)
		}
	}
	wantUsage(t, s, "oci", 11, 3)
	if left, err := s.UnsizedBlobLinks(ctx, UnsizedBlobLink{}, 0); err != nil || len(left) != 0 {
		t.Fatalf("UnsizedBlobLinks after measuring = %+v, %v", left, err)
	}
	// Unstorable names are no link.
	if err := s.SetBlobLinkSize(ctx, UnsizedBlobLink{Repo: "bad\x00", Name: "x", Digest: blob.Sum([]byte("x"))}, 1); err != nil {
		t.Fatal(err)
	}
}

// TestPostgresUsageReconcileUnderLoad reconciles while writers publish and
// delete: the final usage equals a recompute, so the row lock ordered the
// reconcile with every writer.
func TestPostgresUsageReconcileUnderLoad(t *testing.T) {
	ctx := context.Background()
	pg := newTestPostgres(t)
	s := autoPin(pg)
	var wg sync.WaitGroup
	for i := range 6 {
		wg.Go(func() {
			for j := range 10 {
				v := fmt.Sprintf("%d.%d.0", i, j)
				if err := usagePublish(s, "load", "p", v, strings.Repeat("y", j+1), 0, false); err != nil {
					t.Errorf("publish %s: %v", v, err)
					return
				}
				if j%3 == 0 {
					if _, err := s.DeleteHostedVersion(ctx, "load", "p", v); err != nil {
						t.Errorf("delete %s: %v", v, err)
					}
				}
			}
		})
	}
	wg.Go(func() {
		for range 20 {
			if _, _, err := s.ReconcileUsage(ctx, "load", t0); err != nil {
				t.Errorf("reconcile: %v", err)
				return
			}
		}
	})
	wg.Wait()
	_, after, err := s.ReconcileUsage(ctx, "load", t0)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.GetUsage(ctx, "load")
	if err != nil || got.Bytes != after.Bytes || got.Files != after.Files {
		t.Fatalf("usage %+v, recompute %+v, %v", got, after, err)
	}
	var want, files int64
	for range 6 {
		for j := range 10 {
			if j%3 != 0 {
				want += int64(j + 1)
				files++
			}
		}
	}
	if after.Bytes != want || after.Files != files {
		t.Fatalf("usage after load = %+v, want %d bytes in %d files", after, want, files)
	}
}

// TestPostgresUsageMigrationBackfill rolls the usage migration (0020) back on a store
// holding content of every counted kind, applies it again, and checks the
// backfill counted what was there.
func TestPostgresUsageMigrationBackfill(t *testing.T) {
	ctx := context.Background()
	pg := newTestPostgres(t)
	s := autoPin(pg)
	if err := usagePublish(s, "npm", "p", "1.0.0", "12345", 0, false); err != nil {
		t.Fatal(err)
	}
	if err := s.PutArtifact(ctx, usageArtifact(t, "proxy", "1.0.0", "abc")); err != nil {
		t.Fatal(err)
	}
	if err := usageLink(s, "oci", "app", "layer", 0); err != nil {
		t.Fatal(err)
	}
	m := ociManifest("app", `{"m":1}`)
	if _, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: m, Actor: "ci", Time: t0}); err != nil {
		t.Fatal(err)
	}
	ms, err := loadMigrations(postgresMigrationFS, postgresMigrationDir)
	if err != nil {
		t.Fatal(err)
	}
	n := -1
	for i, mg := range ms {
		if strings.HasSuffix(mg.name, "_usage.sql") {
			n = i
		}
	}
	if n < 0 {
		t.Fatal("no usage migration")
	}
	pgExec(t, pg, `DROP TABLE repo_usage;
		DROP TRIGGER hosted_files_usage_ins ON hosted_files; DROP TRIGGER hosted_files_usage_upd ON hosted_files; DROP TRIGGER hosted_files_usage_del ON hosted_files;
		DROP TRIGGER artifacts_usage_ins ON artifacts; DROP TRIGGER artifacts_usage_upd ON artifacts; DROP TRIGGER artifacts_usage_del ON artifacts;
		DROP TRIGGER oci_manifests_usage_ins ON oci_manifests; DROP TRIGGER oci_manifests_usage_upd ON oci_manifests; DROP TRIGGER oci_manifests_usage_del ON oci_manifests;
		DROP TRIGGER oci_blob_links_usage_ins ON oci_blob_links; DROP TRIGGER oci_blob_links_usage_upd ON oci_blob_links; DROP TRIGGER oci_blob_links_usage_del ON oci_blob_links;
		DROP FUNCTION usage_track(); DROP FUNCTION usage_add(text, bigint, bigint);
		ALTER TABLE oci_blob_links DROP COLUMN size;
		DELETE FROM schema_migrations WHERE version >= `+fmt.Sprint(ms[n].version))
	// The migrator applies what follows the highest recorded version, so
	// the rows of the migrations after the usage one go too (their objects
	// stay): only the usage migration is applied again, whatever number
	// of migrations follow it. Their rows are then put back.
	if err := migrate(ctx, pg.pool.Pool, pg.schema, ms[:n+1]); err != nil {
		t.Fatal(err)
	}
	for _, later := range ms[n+1:] {
		if _, err := pg.pool.Exec(ctx, `INSERT INTO schema_migrations (version, name) VALUES ($1, $2)`, later.version, later.name); err != nil {
			t.Fatal(err)
		}
	}
	if rows, v := schemaVersion(t, pg); rows != len(ms) || v != len(ms) {
		t.Fatalf("schema_migrations after the backfill: %d rows, max %d; want %d", rows, v, len(ms))
	}
	wantUsage(t, s, "npm", 5, 1)
	wantUsage(t, s, "proxy", 3, 1)
	// The link predates sizes: counted, with no bytes until measured.
	wantUsage(t, s, "oci", m.Size, 2)
	links, err := s.UnsizedBlobLinks(ctx, UnsizedBlobLink{}, 0)
	if err != nil || len(links) != 1 || links[0].Digest != blob.Sum([]byte("layer")) {
		t.Fatalf("UnsizedBlobLinks after the backfill = %+v, %v", links, err)
	}
}

func TestSetQuotasSkipsNonPositive(t *testing.T) {
	// No transaction is needed when there is nothing to set.
	if err := setQuotas(context.Background(), nil, map[string]int64{"a": 0, "b": -1}); err != nil {
		t.Fatal(err)
	}
	if err := setQuota(context.Background(), nil, "a", 0); err != nil {
		t.Fatal(err)
	}
}

func TestPostgresUsageSetQuotasSeveral(t *testing.T) {
	ctx := context.Background()
	pg := newTestPostgres(t)
	err := pg.inTx(ctx, "test", func(tx pgx.Tx) error {
		if err := setQuotas(ctx, tx, map[string]int64{"x": 5, "y": 0, "z": 7}); err != nil {
			return err
		}
		var v string
		if err := tx.QueryRow(ctx, `SELECT current_setting('stowhouse.quota')`).Scan(&v); err != nil {
			return err
		}
		if v != `{"x":5,"z":7}` {
			return fmt.Errorf("stowhouse.quota = %s", v)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestPostgresUsagePromotionMoveVersusDelete holds a delete of a version
// between its version row and its files while a move of that version
// starts: the move must wait on the version row without holding usage rows,
// or the delete's file trigger and the move deadlock (40P01). The delete
// commits and the move then finds its source gone.
func TestPostgresUsagePromotionMoveVersusDelete(t *testing.T) {
	ctx := context.Background()
	pg := newTestPostgres(t)
	s := autoPin(pg)
	src := publishForPromotion(t, s, "staging", "lib", "1.0.0", "ci", t0, "lib/-/lib-1.0.0.tgz", "0123456789")
	p := promotion(s, "staging", "prod", "lib", "1.0.0", src)
	p.Move = true

	tx, err := pg.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `DELETE FROM hosted_versions WHERE repo = 'staging' AND name = 'lib' AND version = '1.0.0'`); err != nil {
		t.Fatal(err)
	}
	moved := make(chan error, 1)
	go func() {
		_, err := s.PromoteHosted(ctx, p)
		moved <- err
	}()
	// Wait until the move blocks on the version row the delete holds.
	deadline := time.Now().Add(10 * time.Second)
	for {
		var waiting int
		if err := pg.pool.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity
			WHERE wait_event_type = 'Lock' AND query LIKE '%hosted_versions%FOR UPDATE%'`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the move never waited on the version row")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM hosted_files WHERE repo = 'staging' AND name = 'lib' AND version = '1.0.0'`); err != nil {
		t.Fatalf("the delete's files (and usage) after the move started: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	err = <-moved
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "40P01" {
		t.Fatalf("the move deadlocked: %v", err)
	}
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("move after the delete = %v, want ErrNotFound", err)
	}
	wantUsage(t, s, "staging", 0, 0)
	wantUsage(t, s, "prod", 0, 0)
}

// TestPostgresNamespaceUsageTriggerStatements covers what the conformance
// suite's store methods never do: a statement touching several namespaces
// and repositories, an update moving rows between namespaces, a limit
// enforced on a raw statement, and drift, which reconcile corrects.
func TestPostgresNamespaceUsageTriggerStatements(t *testing.T) {
	ctx := context.Background()
	pg := newTestPostgres(t)
	s := autoPin(pg)
	for _, p := range [][2]string{{"a", "@x/p"}, {"a", "@y/p"}, {"a", "plain"}, {"b", "@x/p"}} {
		if err := nsPublish(s, p[0], p[1], "1.0.0", "0123456789", 0, nil, false); err != nil {
			t.Fatal(err)
		}
	}
	// One statement, two repositories, three namespaces and a file in none.
	pgExec(t, pg, `UPDATE hosted_files SET size = size + 1`)
	wantUsage(t, s, "a", 33, 3)
	wantNamespaceUsage(t, s, "a", NamespaceUsage{Namespace: "@x", Bytes: 11, Files: 1}, NamespaceUsage{Namespace: "@y", Bytes: 11, Files: 1})
	wantNamespaceUsage(t, s, "b", NamespaceUsage{Namespace: "@x", Bytes: 11, Files: 1})
	// Renaming a row into another namespace moves its bytes; the emptied
	// namespace is no longer listed.
	pgExec(t, pg, `UPDATE hosted_files SET name = '@x/q' WHERE repo = 'a' AND name = '@y/p'`)
	wantNamespaceUsage(t, s, "a", NamespaceUsage{Namespace: "@x", Bytes: 22, Files: 2})
	// Moving rows between repositories moves them between their namespaces.
	pgExec(t, pg, `UPDATE hosted_files SET repo = 'b', path = 'moved/' || path WHERE repo = 'a' AND name LIKE '@x/%'`)
	wantNamespaceUsage(t, s, "a")
	wantNamespaceUsage(t, s, "b", NamespaceUsage{Namespace: "@x", Bytes: 33, Files: 3})
	wantUsage(t, s, "b", 33, 3)

	// The limit binds any statement of a transaction that sets it, and
	// only the namespaces it names.
	err := pg.inTx(ctx, "raw", func(tx pgx.Tx) error {
		if err := setNamespaceQuotas(ctx, tx, "b", map[string]int64{"@x": 33, "@zero": 0, "": 1}); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE hosted_files SET size = size + 1 WHERE repo = 'a'`); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE hosted_files SET size = size + 1 WHERE repo = 'b' AND name = '@x/q'`)
		return err
	})
	wantNamespaceQuotaError(t, err, "b", "@x", 33, 1, 33)
	wantUsage(t, s, "a", 11, 1)
	wantNamespaceUsage(t, s, "b", NamespaceUsage{Namespace: "@x", Bytes: 33, Files: 3})

	// Drift: a corrupted counter and a stale row are corrected by the
	// repository's reconcile.
	pgExec(t, pg, `UPDATE repo_namespace_usage SET bytes = 999 WHERE repo = 'b' AND namespace = '@x';
		INSERT INTO repo_namespace_usage (repo, namespace, bytes, files) VALUES ('b', '@ghost', 5, 1)`)
	if _, _, err := s.ReconcileUsage(ctx, "b", t0); err != nil {
		t.Fatal(err)
	}
	wantNamespaceUsage(t, s, "b", NamespaceUsage{Namespace: "@x", Bytes: 33, Files: 3})
	pgExec(t, pg, `DELETE FROM hosted_files WHERE repo = 'b'`)
	wantNamespaceUsage(t, s, "b")
	wantUsage(t, s, "b", 0, 0)
}

// TestPostgresNamespaceUsageLockOrder: one update that renames a file into
// another namespace of repository a (no change to a's total) and grows a
// file of repository b takes a's usage row before b's, as every statement
// over both does. Taking b's first, and a's only for the namespace
// counters, let two such statements over different files deadlock.
func TestPostgresNamespaceUsageLockOrder(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	pg := newTestPostgres(t)
	s := autoPin(pg)
	for _, p := range [][2]string{{"a", "@x/p"}, {"b", "@x/p"}} {
		if err := nsPublish(s, p[0], p[1], "1.0.0", "0123456789", 0, nil, false); err != nil {
			t.Fatal(err)
		}
	}
	holder, err := pg.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(context.WithoutCancel(ctx)) }()
	if _, err := holder.Exec(ctx, `SELECT 1 FROM repo_usage WHERE repo = 'a' FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	writer, err := pg.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writer.Rollback(context.WithoutCancel(ctx)) }()
	var pid int
	if err := writer.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := writer.Exec(ctx, `UPDATE hosted_files SET
			name = CASE WHEN repo = 'a' THEN '@y/p' ELSE name END,
			size = CASE WHEN repo = 'b' THEN size + 1 ELSE size END`)
		done <- err
	}()
	// The update waits for a's row, which holder has.
	for waiting := false; !waiting; {
		select {
		case err := <-done:
			t.Fatalf("the update did not wait for repository a's usage row: %v", err)
		case <-time.After(10 * time.Millisecond):
		}
		if err := pg.pool.QueryRow(ctx, `SELECT coalesce(wait_event_type = 'Lock', false) FROM pg_stat_activity WHERE pid = $1`, pid).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
	}
	// It has not taken b's row yet: another transaction can.
	if _, err := pg.pool.Exec(ctx, `SELECT 1 FROM repo_usage WHERE repo = 'b' FOR UPDATE NOWAIT`); err != nil {
		t.Errorf("the update holds repository b's usage row while it waits for a's: %v", err)
	}
	if err := holder.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := writer.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	wantUsage(t, s, "a", 10, 1)
	wantUsage(t, s, "b", 11, 1)
	wantNamespaceUsage(t, s, "a", NamespaceUsage{Namespace: "@y", Bytes: 10, Files: 1})
	wantNamespaceUsage(t, s, "b", NamespaceUsage{Namespace: "@x", Bytes: 11, Files: 1})
}

// TestPostgresNamespaceUsageMigrationBackfill applies the namespace
// migration over content that exists: every namespace is counted from the
// rows, and writes after it keep counting.
func TestPostgresNamespaceUsageMigrationBackfill(t *testing.T) {
	ctx := context.Background()
	pg := newTestPostgres(t)
	s := autoPin(pg)
	for _, name := range []string{"@acme/a", "@acme/b", "plain"} {
		if err := nsPublish(s, "npm", name, "1.0.0", "12345", 0, nil, false); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.PutArtifact(ctx, usageArtifact(t, "proxy", "1.0.0", "abc")); err != nil {
		t.Fatal(err)
	}
	if err := usageLink(s, "oci", "team/app", "layer", 0); err != nil {
		t.Fatal(err)
	}
	m := ociManifest("solo", `{"m":1}`)
	if _, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: m, Actor: "ci", Time: t0}); err != nil {
		t.Fatal(err)
	}
	ms, err := loadMigrations(postgresMigrationFS, postgresMigrationDir)
	if err != nil {
		t.Fatal(err)
	}
	n := -1
	for i, mg := range ms {
		if strings.HasSuffix(mg.name, "_namespace_quotas.sql") {
			n = i
		}
	}
	if n < 0 {
		t.Fatal("no namespace quota migration")
	}
	var drops strings.Builder
	for _, table := range []string{"hosted_files", "oci_manifests", "oci_blob_links"} {
		for _, op := range []string{"ins", "upd", "del"} {
			fmt.Fprintf(&drops, "DROP TRIGGER %s_usagens_%s ON %s; ", table, op, table)
		}
	}
	pgExec(t, pg, `DROP TABLE repo_namespace_usage; `+drops.String()+`
		DROP FUNCTION usage_namespace_track(); DROP FUNCTION usage_namespace_add(text, text, bigint, bigint);
		DROP FUNCTION usage_namespace(text, boolean);
		DELETE FROM schema_migrations WHERE version >= `+fmt.Sprint(ms[n].version))
	// As in TestPostgresUsageMigrationBackfill: only this migration is
	// applied again, and the rows of the later ones are put back.
	if err := migrate(ctx, pg.pool.Pool, pg.schema, ms[:n+1]); err != nil {
		t.Fatal(err)
	}
	for _, later := range ms[n+1:] {
		if _, err := pg.pool.Exec(ctx, `INSERT INTO schema_migrations (version, name) VALUES ($1, $2)`, later.version, later.name); err != nil {
			t.Fatal(err)
		}
	}
	wantNamespaceUsage(t, s, "npm", NamespaceUsage{Namespace: "@acme", Bytes: 10, Files: 2})
	wantNamespaceUsage(t, s, "proxy")
	wantNamespaceUsage(t, s, "oci", NamespaceUsage{Namespace: "solo", Bytes: m.Size, Files: 1},
		NamespaceUsage{Namespace: "team", Bytes: 5, Files: 1})
	// The triggers the migration created count what follows.
	if err := nsPublish(s, "npm", "@acme/c", "1.0.0", "123", 0, map[string]int64{"@acme": 13}, false); err != nil {
		t.Fatal(err)
	}
	wantNamespaceQuotaError(t, nsPublish(s, "npm", "@acme/d", "1.0.0", "x", 0, map[string]int64{"@acme": 13}, false), "npm", "@acme", 13, 1, 13)
}
