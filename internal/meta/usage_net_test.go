package meta

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestUnmeasuredQuotaErrorMessage(t *testing.T) {
	for want, qe := range map[string]*QuotaError{
		"repository oci holds OCI blob links whose size is not measured yet, so its storage quota (quota.max_bytes) cannot be checked: " +
			"writes that add bytes are refused until the usage reconcile has measured them": {Repo: "oci", Max: 10, Unmeasured: true},
		"namespace team of repository oci holds OCI blob links whose size is not measured yet, so its storage quota (quota.namespaces) cannot be checked: " +
			"writes that add bytes are refused until the usage reconcile has measured them": {Repo: "oci", Namespace: "team", Max: 10, Unmeasured: true},
	} {
		if got := qe.Error(); got != want {
			t.Errorf("Error() = %q, want %q", got, want)
		}
		if !errors.Is(qe, ErrQuotaExceeded) {
			t.Error("an unmeasured refusal does not match ErrQuotaExceeded")
		}
	}
}

func TestAsUnmeasuredQuotaError(t *testing.T) {
	var qe *QuotaError
	got := asQuotaError(fmt.Errorf("meta: x: %w", &pgconn.PgError{Code: sqlStateUnmeasured, Message: "m", Detail: "15", Hint: "r"}))
	if !errors.As(got, &qe) || *qe != (QuotaError{Repo: "r", Max: 15, Unmeasured: true}) {
		t.Errorf("asQuotaError(SQ003) = %v", got)
	}
	got = asQuotaError(fmt.Errorf("meta: x: %w", &pgconn.PgError{Code: sqlStateUnmeasured, Message: "m", Detail: "15 team", Hint: "r"}))
	if !errors.As(got, &qe) || *qe != (QuotaError{Repo: "r", Namespace: "team", Max: 15, Unmeasured: true}) {
		t.Errorf("asQuotaError(SQ003 of a namespace) = %v", got)
	}
	for _, pe := range []*pgconn.PgError{
		{Code: sqlStateUnmeasured, Message: "m", Detail: "nonsense", Hint: "r"},
		{Code: sqlStateUnmeasured, Message: "m", Detail: "15"},
	} {
		got := asQuotaError(pe)
		if !errors.Is(got, ErrQuotaExceeded) || errors.As(got, &qe) {
			t.Errorf("asQuotaError(%+v) = %v, want a plain ErrQuotaExceeded", pe, got)
		}
	}
}

type fakeNamespaceUsage struct {
	Usage
	bytes int64
	err   error
}

func (f fakeNamespaceUsage) GetNamespaceUsage(_ context.Context, repo, ns string) (NamespaceUsage, error) {
	return NamespaceUsage{Repo: repo, Namespace: ns, Bytes: f.bytes}, f.err
}

func TestCheckNamespaceQuota(t *testing.T) {
	ctx := context.Background()
	boom := errors.New("boom")
	for _, tc := range []struct {
		name               string
		ns                 string
		used, max, adding  int64
		err                error
		wantQuota, wantErr bool
	}{
		{name: "no limit", ns: "@a", used: 100, adding: 1},
		{name: "no namespace", used: 100, max: 10, adding: 1},
		{name: "room left", ns: "@a", used: 5, max: 10, adding: 5},
		{name: "unknown size with room", ns: "@a", used: 9, max: 10, adding: UnknownSize},
		{name: "full refuses an unknown size", ns: "@a", used: 10, max: 10, adding: UnknownSize, wantQuota: true},
		{name: "adding over refuses", ns: "@a", used: 5, max: 10, adding: 6, wantQuota: true},
		{name: "adding nothing when over passes", ns: "@a", used: 11, max: 10},
		{name: "adding nothing is not read", ns: "@a", max: 10, err: boom},
		{name: "read failure", ns: "@a", max: 10, adding: 1, err: boom, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckNamespaceQuota(ctx, fakeNamespaceUsage{bytes: tc.used, err: tc.err}, "r", tc.ns, tc.max, tc.adding)
			var qe *QuotaError
			switch {
			case tc.wantQuota:
				if !errors.As(err, &qe) || *qe != (QuotaError{Repo: "r", Namespace: tc.ns, Used: tc.used, Max: tc.max, Adding: max(tc.adding, 0)}) {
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

// TestPostgresQuotaCheckedAtCommit drives the usage functions as a
// replica of any release does, with the two settings and plain
// statements: the limits are judged once, at the commit, on what the
// transaction added net of what it freed, and a savepoint that is rolled
// back takes its bytes with it.
func TestPostgresQuotaCheckedAtCommit(t *testing.T) {
	ctx := context.Background()
	pg := newTestPostgres(t)
	s := autoPin(pg)
	for _, name := range []string{"@acme/a", "@acme/b"} {
		if err := nsPublish(s, "npm", name, "1.0.0", "12345", 0, nil, false); err != nil {
			t.Fatal(err)
		}
	}
	resize := func(tx interface {
		Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	}, name string, size int) {
		t.Helper()
		if _, err := tx.Exec(ctx, `UPDATE hosted_files SET size = $2 WHERE repo = 'npm' AND name = $1`, name, size); err != nil {
			t.Fatalf("resizing %s to %d: %v", name, size, err)
		}
	}
	for _, tc := range []struct {
		name    string
		setting string
		limits  string
		low     string
		code    string
		detail  string
	}{
		{"repository", "stowhouse.quota", `{"npm": 10}`, `{"npm": 1}`, sqlStateQuota, "10 1 10"},
		{"namespace", "stowhouse.namespace_quota", `{"npm": {"@acme": 10}}`, `{"npm": {"@acme": 1}}`, sqlStateNamespaceQuota, "10 1 10 @acme"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			begin := func() interface {
				Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
				Commit(ctx context.Context) error
				Rollback(ctx context.Context) error
			} {
				t.Helper()
				tx, err := pg.pool.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = tx.Rollback(ctx) })
				if _, err := tx.Exec(ctx, `SELECT set_config($1, $2, true)`, tc.setting, tc.limits); err != nil {
					t.Fatal(err)
				}
				return tx
			}
			// From 5+5 to 9+5, then to 9+1: over the limit on the way, at it in the
			// end.
			tx := begin()
			resize(tx, "@acme/a", 9)
			resize(tx, "@acme/b", 1)
			if err := tx.Commit(ctx); err != nil {
				t.Fatalf("a transaction that ends at the limit: %v", err)
			}
			// What a rolled back savepoint added is not counted against the
			// transaction, and what remains is: from 9+1 to 9+2.
			tx = begin()
			if _, err := tx.Exec(ctx, `SAVEPOINT sp`); err != nil {
				t.Fatal(err)
			}
			resize(tx, "@acme/a", 50)
			if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT sp`); err != nil {
				t.Fatal(err)
			}
			resize(tx, "@acme/b", 2)
			err := tx.Commit(ctx)
			var pe *pgconn.PgError
			if !errors.As(err, &pe) || pe.Code != tc.code || pe.Detail != tc.detail || pe.Hint != "npm" {
				t.Fatalf("commit over the limit = %v (%+v), want %s with detail %q", err, pe, tc.code, tc.detail)
			}
			wantUsage(t, s, "npm", 10, 2)
			wantNamespaceUsage(t, s, "npm", NamespaceUsage{Namespace: "@acme", Bytes: 10, Files: 2})
			// A transaction that only frees is never refused, also under
			// a limit below the usage, and neither is one that sets no
			// limit, whatever it adds.
			tx = begin()
			if _, err := tx.Exec(ctx, `SELECT set_config($1, $2, true)`, tc.setting, tc.low); err != nil {
				t.Fatal(err)
			}
			resize(tx, "@acme/a", 5)
			if err := tx.Commit(ctx); err != nil {
				t.Fatalf("a transaction that frees bytes: %v", err)
			}
			pgExec(t, pg, `UPDATE hosted_files SET size = 5 WHERE repo = 'npm'`)
			wantUsage(t, s, "npm", 10, 2)
		})
	}
}
