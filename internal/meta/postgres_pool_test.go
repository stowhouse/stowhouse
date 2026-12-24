package meta

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/stowhouse/stowhouse/internal/config"
)

func TestPostgresPoolConfig(t *testing.T) {
	t.Setenv("PGTARGETSESSIONATTRS", "")
	const dsn = "postgres://u:secret@db.example:5432/d" //nolint:gosec // A fake password, to check errors never show it.

	pc, err := postgresPoolConfig(dsn, config.PostgresMetadata{MaxConns: 5000, MinConns: 9000, ConnMaxLifetime: config.Duration(time.Minute)}, "s1")
	if err != nil {
		t.Fatal(err)
	}
	if pc.MaxConns != config.MaxPostgresConns || pc.MinConns != config.MaxPostgresConns || pc.MaxConnLifetime != time.Minute {
		t.Errorf("pool sizes = %d/%d/%v", pc.MaxConns, pc.MinConns, pc.MaxConnLifetime)
	}
	if pc.HealthCheckPeriod != poolHealthCheckPeriod {
		t.Errorf("HealthCheckPeriod = %v, want %v", pc.HealthCheckPeriod, poolHealthCheckPeriod)
	}
	cc := pc.ConnConfig
	if cc.ValidateConnect == nil {
		t.Error("target_session_attrs did not default to read-write")
	}
	if cc.ConnectTimeout != defaultConnectTimeout || cc.DialFunc == nil {
		t.Errorf("ConnectTimeout = %v, DialFunc set %v", cc.ConnectTimeout, cc.DialFunc != nil)
	}
	if got := cc.RuntimeParams; got["search_path"] != `"s1"` || got["timezone"] != "UTC" || got["application_name"] != "stowhouse/dev/hz1/ret1/gc-guard" {
		t.Errorf("runtime params = %v", got)
	}

	// The connection string's own choices win.
	pc, err = postgresPoolConfig(dsn+"?target_session_attrs=any&connect_timeout=3&application_name=mine", config.PostgresMetadata{}, "public")
	if err != nil {
		t.Fatal(err)
	}
	if pc.ConnConfig.ValidateConnect != nil {
		t.Error("target_session_attrs=any was overridden")
	}
	if pc.ConnConfig.ConnectTimeout != 3*time.Second {
		t.Errorf("ConnectTimeout = %v, want the connection string's 3s", pc.ConnConfig.ConnectTimeout)
	}
	if pc.ConnConfig.RuntimeParams["application_name"] != "mine/hz1/ret1/gc-guard" {
		t.Errorf("application_name = %q", pc.ConnConfig.RuntimeParams["application_name"])
	}

	// A password containing the text does not count.
	for _, d := range []string{
		"postgres://u:target_session_attrs@db.example/d",
		"postgres://u@db.example/d?application_name=target_session_attrs",
		"host=db.example password='x target_session_attrs=any'",
		"host=db.example password=target_session_attrs",
	} {
		if pc, err = postgresPoolConfig(d, config.PostgresMetadata{}, "public"); err != nil || pc.ConnConfig.ValidateConnect == nil {
			t.Errorf("%q: read-write default lost (err %v)", d, err)
		}
	}
	// A multi-host URL keeps its own choice, and gets the default without
	// one.
	for _, c := range []struct {
		attrs       string
		wantDefault bool
	}{{"any", false}, {"read-write", false}, {"prefer-standby", false}, {"read-only", false}, {"", true}} {
		d := "postgres://u@h1.example:5432,h2.example:5432/d"
		if c.attrs != "" {
			d += "?target_session_attrs=" + c.attrs
		}
		pc, err = postgresPoolConfig(d, config.PostgresMetadata{}, "public")
		if err != nil {
			t.Fatalf("%q: %v", d, err)
		}
		// pgx itself sets ValidateConnect for every value but any, so the
		// default is visible only through setsTargetSessionAttrs.
		if got := setsTargetSessionAttrs(d); got == c.wantDefault {
			t.Errorf("%q: setsTargetSessionAttrs = %v", d, got)
		}
		if c.attrs == "any" && pc.ConnConfig.ValidateConnect != nil {
			t.Errorf("%q: target_session_attrs=any overridden with read-write", d)
		}
		if c.wantDefault && pc.ConnConfig.ValidateConnect == nil {
			t.Errorf("%q: no read-write default", d)
		}
	}
	if pc, err = postgresPoolConfig("host=db.example target_session_attrs = any", config.PostgresMetadata{}, "public"); err != nil || pc.ConnConfig.ValidateConnect != nil {
		t.Errorf("keyword target_session_attrs=any overridden (err %v)", err)
	}

	t.Setenv("PGTARGETSESSIONATTRS", "any")
	if pc, err = postgresPoolConfig(dsn, config.PostgresMetadata{}, "public"); err != nil || pc.ConnConfig.ValidateConnect != nil {
		t.Errorf("PGTARGETSESSIONATTRS=any: ValidateConnect set %v, err %v", pc != nil && pc.ConnConfig.ValidateConnect != nil, err)
	}

	_, err = postgresPoolConfig("postgres://u:secret@db.example:notaport/d", config.PostgresMetadata{}, "public")
	if !errors.Is(err, ErrInvalidDSN) || strings.Contains(err.Error(), "secret") {
		t.Errorf("bad DSN error = %v", err)
	}
}

func TestIsReadOnlySQL(t *testing.T) {
	for sql, want := range map[string]bool{
		`SELECT 1`:                                   true,
		"\n\t  select x FROM t":                      true,
		"SELECT\nx":                                  true,
		`SELECT(1)`:                                  true,
		`SELECT 1;`:                                  true,
		`SELECT x FROM t WHERE y FOR UPDATE`:         false,
		"SELECT x FROM t\nFOR\nUPDATE":               false,
		"SELECT x FROM t FOR\tUPDATE":                false,
		"SELECT x FROM t for  no\nkey   update":      false,
		`SELECT x FROM t FOR SHARE`:                  false,
		`SELECT x FROM t FOR NO KEY UPDATE`:          false,
		"SELECT x FROM t FOR KEY\tSHARE":             false,
		`SELECT x FROM t FOR UPDATE SKIP LOCKED`:     false,
		`SELECT nextval('s')`:                        false,
		`SELECT setval('s', 1)`:                      false,
		`SELECT pg_advisory_lock(1)`:                 false,
		`SELECT pg_try_advisory_xact_lock(1)`:        false,
		`SELECT * INTO t2 FROM t`:                    false,
		`SELECT 1; DELETE FROM t`:                    false,
		`SELECT 'FOR UPDATE' FROM t`:                 true,
		`SELECT 'it''s; FOR UPDATE' FROM t`:          true,
		`SELECT E'a\' FOR UPDATE' FROM t`:            true,
		`SELECT E'a\\' FROM t FOR UPDATE`:            false,
		`SELECT 'a\' FROM t FOR UPDATE`:              false,
		`SELECT "into" FROM t`:                       true,
		`SELECT "nextval"('s')`:                      false,
		`SELECT pg_catalog."nextval"('s')`:           false,
		`SELECT pg_catalog.nextval('s')`:             false,
		`SELECT "it's" FROM t FOR UPDATE`:            false,
		`SELECT "it's", nextval('s') FROM t`:         false,
		`SELECT pg_notify('c', 'p')`:                 false,
		`SELECT set_config('a.b', 'c', false)`:       false,
		`SELECT lo_create(0)`:                        false,
		`SELECT lo_import('/etc/passwd')`:            false,
		`SELECT lo_unlink(1)`:                        false,
		`SELECT lowrite(0, 'x')`:                     false,
		`SELECT loread(0, 1)`:                        false,
		`SELECT 'nextval(' FROM t`:                   true,
		`SELECT "lo" FROM t`:                         true,
		`SELECT x FROM t -- FOR UPDATE`:              true,
		`SELECT x /* nextval( */ FROM t`:             true,
		`SELECT $$ FOR UPDATE $$, $1 FROM t`:         true,
		`SELECT $q$ ; $q$ FROM t`:                    true,
		`SELECT x FROM t /* unterminated FOR UPDATE`: true,
		`SELECT $$ unterminated`:                     true,
		`SELECT 'unterminated`:                       true,
		`SELECT $1 FROM t FOR UPDATE`:                false,
		`SELECTED`:                                   false,
		`INSERT INTO t VALUES (1)`:                   false,
		`WITH t AS (UPDATE x SET y = 1) SELECT 1`:    false,
		`DELETE FROM t RETURNING x`:                  false,
		`/* SELECT */ DELETE FROM t`:                 false,
		``:                                           false,
	} {
		if got := isReadOnlySQL(sql); got != want {
			t.Errorf("isReadOnlySQL(%q) = %v, want %v", sql, got, want)
		}
	}
}

// TestStoreReadsClassified checks every statement literal the Postgres
// store sends through its pool with QueryRow or Query is classified as the
// tests expect: those starting with SELECT as retryable reads (unless they
// lock rows), every other one as not. A new store query that the
// classifier gets wrong fails here, not in a failover.
func TestStoreReadsClassified(t *testing.T) {
	files, err := filepath.Glob("postgres*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	seen := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) < 2 {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || (sel.Sel.Name != "QueryRow" && sel.Sel.Name != "Query") {
				return true
			}
			recv, ok := sel.X.(*ast.SelectorExpr)
			if !ok || recv.Sel.Name != "pool" {
				return true
			}
			sql, ok := literalSQL(call.Args[1])
			if !ok {
				return true
			}
			seen++
			isSelect := strings.HasPrefix(strings.ToUpper(strings.TrimSpace(sql)), "SELECT")
			if want := isSelect && !sqlRowLock.MatchString(sql); isReadOnlySQL(sql) != want {
				t.Errorf("%s: isReadOnlySQL = %v, want %v for %q", fset.Position(call.Pos()), !want, want, sql)
			}
			return true
		})
	}
	if seen < 20 {
		t.Fatalf("found only %d pool queries; the scan is broken", seen)
	}
}

// literalSQL returns the text of a string literal, or a concatenation of
// literals and other expressions (each standing for a column list, as
// "x"), and whether e was one.
func literalSQL(e ast.Expr) (string, bool) {
	switch e := e.(type) {
	case *ast.BasicLit:
		if e.Kind != token.STRING {
			return "", false
		}
		s, err := strconv.Unquote(e.Value)
		return s, err == nil
	case *ast.BinaryExpr:
		l, lok := literalSQL(e.X)
		r, rok := literalSQL(e.Y)
		if !lok && !rok {
			return "", false
		}
		if !lok {
			l = "x"
		}
		if !rok {
			r = "x"
		}
		return l + r, true
	}
	return "", false
}

// safeToRetry is an error pgconn.SafeToRetry accepts.
type safeToRetry struct{}

func (safeToRetry) Error() string     { return "not sent" }
func (safeToRetry) SafeToRetry() bool { return true }

func TestRetryableRead(t *testing.T) {
	ctx := context.Background()
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	for _, c := range []struct {
		name string
		ctx  context.Context
		err  error
		want bool
	}{
		{"nil", ctx, nil, false},
		{"no rows", ctx, fmt.Errorf("w: %w", pgx.ErrNoRows), false},
		{"canceled ctx", canceled, io.EOF, false},
		{"canceled error", ctx, context.Canceled, false},
		{"deadline", ctx, context.DeadlineExceeded, false},
		{"admin shutdown", ctx, &pgconn.PgError{Code: "57P01"}, true},
		{"crash shutdown", ctx, &pgconn.PgError{Code: "57P02"}, true},
		{"cannot connect now", ctx, &pgconn.PgError{Code: "57P03"}, true},
		{"connection failure", ctx, &pgconn.PgError{Code: "08006"}, true},
		{"unique violation", ctx, &pgconn.PgError{Code: "23505"}, false},
		{"statement timeout", ctx, &pgconn.PgError{Code: "57014"}, false},
		{"eof", ctx, io.EOF, true},
		{"unexpected eof", ctx, fmt.Errorf("read: %w", io.ErrUnexpectedEOF), true},
		{"net", ctx, &net.OpError{Op: "read", Err: errors.New("reset")}, true},
		{"closed", ctx, net.ErrClosed, true},
		{"conn closed", ctx, pgconn.ErrConnClosed, true},
		{"connect", ctx, &pgconn.ConnectError{}, true},
		{"safe to retry", ctx, safeToRetry{}, true},
		{"decode", ctx, errors.New("cannot scan text into int"), false},
	} {
		if got := retryableRead(c.ctx, c.err); got != c.want {
			t.Errorf("%s: retryableRead(%v) = %v, want %v", c.name, c.err, got, c.want)
		}
	}
}

// TestPoolRetriesReads checks a read whose connection fails is answered
// from a second attempt, for each way a connection fails, through both
// QueryRow and Query.
func TestPoolRetriesReads(t *testing.T) {
	for _, fault := range []struct {
		name  string
		reply pgReply
	}{
		{"fatal admin shutdown", pgReply{code: "57P01", fatal: true}},
		{"dropped connection", pgReply{drop: true}},
	} {
		t.Run(fault.name, func(t *testing.T) {
			f := newFakePG(t)
			f.answer = func(q string, n int) (pgReply, bool) {
				if !strings.HasPrefix(q, "SELECT n") {
					return pgReply{}, false
				}
				if n == 1 {
					return fault.reply, true
				}
				return int8Reply("41", "42"), true
			}
			p := f.pool()
			var retries int
			p.onRetry = func() { retries++ }
			defer func() {
				if retries != 2 {
					t.Errorf("retry hook called %d times, want 2 (one per read)", retries)
				}
			}()
			ctx := context.Background()

			var n int64
			if err := p.QueryRow(ctx, `SELECT n FROM one`).Scan(&n); err != nil || n != 41 {
				t.Fatalf("QueryRow = %d, %v", n, err)
			}
			if got := f.count("SELECT n FROM one"); got != 2 {
				t.Errorf("QueryRow sent %d times, want 2", got)
			}

			rows, err := p.Query(ctx, `SELECT n FROM many`)
			if err != nil {
				t.Fatal(err)
			}
			got, err := pgx.CollectRows(rows, pgx.RowTo[int64])
			if err != nil || len(got) != 2 || got[1] != 42 {
				t.Fatalf("Query = %v, %v", got, err)
			}
			if got := f.count("SELECT n FROM many"); got != 2 {
				t.Errorf("Query sent %d times, want 2", got)
			}
		})
	}
}

// TestPoolRetriesOnce checks a read that fails twice reports the second
// failure instead of trying forever.
func TestPoolRetriesOnce(t *testing.T) {
	f := newFakePG(t)
	f.answer = func(q string, _ int) (pgReply, bool) {
		if strings.HasPrefix(q, "SELECT n") {
			return pgReply{code: "57P01", fatal: true}, true
		}
		return pgReply{}, false
	}
	p := f.pool()
	ctx := context.Background()
	var n int64
	err := p.QueryRow(ctx, `SELECT n FROM one`).Scan(&n)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "57P01" {
		t.Fatalf("QueryRow error = %v, want the 57P01", err)
	}
	if got := f.count("SELECT n FROM one"); got != 2 {
		t.Errorf("QueryRow sent %d times, want 2", got)
	}
	rows, err := p.Query(ctx, `SELECT n FROM many`)
	if err == nil {
		_, err = pgx.CollectRows(rows, pgx.RowTo[int64])
	}
	if !errors.As(err, &pgErr) {
		t.Fatalf("Query error = %v, want the 57P01", err)
	}
	if got := f.count("SELECT n FROM many"); got != 2 {
		t.Errorf("Query sent %d times, want 2", got)
	}
}

// TestPoolNeverRetriesWrites checks a write, or a read that failed on the
// query rather than the connection, is sent once.
func TestPoolNeverRetriesWrites(t *testing.T) {
	f := newFakePG(t)
	f.answer = func(q string, _ int) (pgReply, bool) {
		switch {
		case strings.HasPrefix(q, "INSERT"):
			return pgReply{drop: true}, true
		case strings.HasPrefix(q, "SELECT bad"):
			return pgReply{code: "42P01"}, true
		case strings.HasPrefix(q, "SELECT none"):
			return int8Reply(), true
		}
		return pgReply{}, false
	}
	p := f.pool()
	ctx := context.Background()
	var n int64
	if err := p.QueryRow(ctx, `INSERT INTO t VALUES (1) RETURNING n`).Scan(&n); err == nil {
		t.Fatal("INSERT through a dropped connection succeeded")
	}
	if _, err := p.Query(ctx, `INSERT INTO t VALUES (2) RETURNING n`); err == nil {
		t.Fatal("INSERT Query through a dropped connection succeeded")
	}
	if got := f.count("INSERT"); got != 2 {
		t.Errorf("INSERTs sent %d times, want 2 (once each)", got)
	}
	if err := p.QueryRow(ctx, `SELECT bad FROM missing`).Scan(&n); err == nil {
		t.Fatal("bad query succeeded")
	}
	rows, err := p.Query(ctx, `SELECT bad FROM missing2`)
	if err == nil {
		rows.Close()
		t.Fatal("bad Query succeeded")
	}
	if got := f.count("SELECT bad"); got != 2 {
		t.Errorf("bad queries sent %d times, want 2 (once each)", got)
	}
	if err := p.QueryRow(ctx, `SELECT none`).Scan(&n); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("empty read = %v, want ErrNoRows", err)
	}
	if got := f.count("SELECT none"); got != 1 {
		t.Errorf("empty read sent %d times, want 1", got)
	}
}

// TestPoolSurvivesFailover checks that after every connection is cut (a
// failover or a restart), the store's reads keep answering: a pooled
// connection that died is replaced by the retry.
func TestPoolSurvivesFailover(t *testing.T) {
	f := newFakePG(t)
	f.answer = func(q string, _ int) (pgReply, bool) {
		switch {
		case strings.HasPrefix(q, "SELECT generation"):
			return int8Reply("7"), true
		case strings.HasPrefix(q, "SELECT tag, version"):
			return pgReply{cols: []string{"tag", "version"}, oids: []uint32{oidText, oidText}, rows: [][]string{{"latest", "1.0.0"}}, tag: "SELECT 1"}, true
		}
		return pgReply{}, false
	}
	s := f.store()
	ctx := context.Background()
	for range 3 {
		if gen, err := s.RuntimeGeneration(ctx); err != nil || gen != 7 {
			t.Fatalf("RuntimeGeneration = %d, %v", gen, err)
		}
		tags, err := s.GetHostedDistTags(ctx, "npm", "pkg")
		if err != nil || tags["latest"] != "1.0.0" {
			t.Fatalf("GetHostedDistTags = %v, %v", tags, err)
		}
		f.cut()
	}
}

// TestPoolRetryPingsAfterEveryConnectionCut checks a read is answered when
// every pooled connection died at once (pg_terminate_backend on all
// sessions, a restart) while all of them were used too recently for pgx's
// own idle ping: the retry must not draw another dead connection. Found
// while writing the HA exit test's pg_terminate_backend phase: without the
// ping, reads failed until the dead connections were used up, two per
// request.
func TestPoolRetryPingsAfterEveryConnectionCut(t *testing.T) {
	f := newFakePG(t)
	f.answer = func(q string, _ int) (pgReply, bool) {
		if strings.HasPrefix(q, "SELECT n") {
			return int8Reply("41"), true
		}
		return pgReply{}, false
	}
	p := f.pool() // MaxConns 4
	ctx := context.Background()
	// fill fills the pool with four idle connections, just used.
	fill := func() {
		t.Helper()
		var held []*pgxpool.Conn
		for range 4 {
			c, err := p.Acquire(ctx)
			if err != nil {
				t.Fatal(err)
			}
			held = append(held, c)
		}
		for _, c := range held {
			c.Release()
		}
	}

	fill()
	f.cut()
	for i := range 4 {
		var n int64
		if err := p.QueryRow(ctx, `SELECT n FROM one`).Scan(&n); err != nil || n != 41 {
			t.Fatalf("QueryRow %d after the cut = %d, %v", i, n, err)
		}
	}

	fill()
	f.cut()
	for i := range 4 {
		rows, err := p.Query(ctx, `SELECT n FROM many`)
		if err != nil {
			t.Fatalf("Query %d after the cut: %v", i, err)
		}
		got, err := pgx.CollectRows(rows, pgx.RowTo[int64])
		if err != nil || len(got) != 1 || got[0] != 41 {
			t.Fatalf("Query %d after the cut = %v, %v", i, got, err)
		}
	}
}

// TestShouldPing checks the pool pings a connection idle for over a
// second, as pgx does by default, and every connection a retry draws.
func TestShouldPing(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		ctx  context.Context
		idle time.Duration
		want bool
	}{
		{ctx, 0, false},
		{ctx, time.Second, false},
		{ctx, 2 * time.Second, true},
		{retryContext(ctx), 0, true},
	} {
		if got := shouldPing(c.ctx, pgxpool.ShouldPingParams{IdleDuration: c.idle}); got != c.want {
			t.Errorf("shouldPing(retry=%v, idle %v) = %v, want %v", c.ctx != ctx, c.idle, got, c.want)
		}
	}
}

// TestPingFailsWhenDatabaseGone checks the readiness ping fails, within
// the readiness check's budget, once the database stops answering.
func TestPingFailsWhenDatabaseGone(t *testing.T) {
	f := newFakePG(t)
	s := f.store()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := s.Ping(ctx); err != nil {
		t.Fatalf("Ping = %v", err)
	}
	f.stop()
	start := time.Now()
	if err := s.Ping(ctx); err == nil {
		t.Fatal("Ping succeeded with the database gone")
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("Ping took %v to fail", d)
	}
}

// TestTargetSessionAttrsReadWrite checks the default refuses a read-only
// server (a standby), and the connection string can opt out.
func TestTargetSessionAttrsReadWrite(t *testing.T) {
	f := newFakePG(t)
	f.readOnly = true
	ctx := context.Background()
	if err := f.pool().Ping(ctx); err == nil {
		t.Fatal("connected to a read-only server by default")
	}
	if err := f.pool("target_session_attrs=any").Ping(ctx); err != nil {
		t.Fatalf("target_session_attrs=any: %v", err)
	}
}

// TestPoolRetriesFirstNext checks a read whose connection fails after
// Query returned, before the first row (as a statement already prepared on
// a dead connection does), is retried from Next; and one that fails after
// a row was handed out is not.
func TestPoolRetriesFirstNext(t *testing.T) {
	f := newFakePG(t)
	f.answer = func(q string, n int) (pgReply, bool) {
		header := pgReply{cols: []string{"n"}, oids: []uint32{oidInt8}, code: "57P01", fatal: true}
		switch {
		case strings.HasPrefix(q, "SELECT n FROM before"):
			if n == 1 {
				return header, true
			}
			return int8Reply("1", "2"), true
		case strings.HasPrefix(q, "SELECT n FROM after"):
			header.rows = [][]string{{"1"}}
			return header, true
		}
		return pgReply{}, false
	}
	p := f.pool()
	ctx := context.Background()

	rows, err := p.Query(ctx, `SELECT n FROM before`)
	if err != nil {
		t.Fatal(err)
	}
	got, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil || len(got) != 2 {
		t.Fatalf("rows = %v, %v", got, err)
	}
	if n := f.count("SELECT n FROM before"); n != 2 {
		t.Errorf("sent %d times, want 2", n)
	}

	rows, err = p.Query(ctx, `SELECT n FROM after`)
	if err != nil {
		t.Fatal(err)
	}
	got, err = pgx.CollectRows(rows, pgx.RowTo[int64])
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "57P01" {
		t.Fatalf("failure after a row = %v, %v; want the 57P01", got, err)
	}
	if n := f.count("SELECT n FROM after"); n != 1 {
		t.Errorf("failure after a row: sent %d times, want 1", n)
	}
}

func TestPostgresTryLockOnFake(t *testing.T) {
	f := newFakePG(t)
	s := f.store()
	unlock, ok, err := s.TryLock(context.Background(), "job")
	if !ok || err != nil {
		t.Fatalf("TryLock = %v, %v", ok, err)
	}
	unlock()
	unlock()
	if n := f.count("SELECT pg_advisory_unlock("); n != 1 {
		t.Errorf("unlock sent %d times, want 1", n)
	}
}

// TestPostgresLocksDoNotTakeQueryConnections holds as many distinct locks
// as the pool has connections, then queries: the locks must not have taken
// the connections the query needs.
func TestPostgresLocksDoNotTakeQueryConnections(t *testing.T) {
	f := newFakePG(t)
	s := f.store()
	n := int(s.pool.Config().MaxConns)
	for i := range n {
		unlock, ok, err := s.TryLock(context.Background(), fmt.Sprintf("job-%d", i))
		if !ok || err != nil {
			t.Fatalf("TryLock %d = %v, %v", i, ok, err)
		}
		defer unlock()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.Ping(ctx); err != nil {
		t.Fatalf("Ping with %d locks held: %v", n, err)
	}
}

func TestSetsTargetSessionAttrs(t *testing.T) {
	t.Setenv("PGTARGETSESSIONATTRS", "")
	for dsn, want := range map[string]bool{
		"postgres://h/d?target_session_attrs=any":                                           true,
		"postgresql://h/d?sslmode=require&target_session_attrs=":                            true,
		"postgres://u:target_session_attrs@h/d":                                             false,
		"postgres://h/d?x=target_session_attrs":                                             false,
		"postgres://%zz":                                                                    false,
		"postgres://h1:5432,h2:5432/db?target_session_attrs=any":                            true,
		"postgres://h1:5432,h2:5432/db?target_session_attrs=read-write":                     true,
		"postgres://h1:5432,h2:5432/db?sslmode=require&target_session_attrs=prefer-standby": true,
		"postgresql://h1,h2/db?target_session_attrs=read-only#frag":                         true,
		"postgres://h1:5432,h2:5432/db":                                                     false,
		"postgres://h1:5432,h2:5432/db?sslmode=require":                                     false,
		"postgres://h1,h2/db?bad=%zz&target_session_attrs=any":                              true,
		"target_session_attrs=any":                                                          true,
		"host=h  target_session_attrs =  'read-write'":                                      true,
		"host=h password='a\\' target_session_attrs=x' db=d":                                false,
		"host=h password=a\\ target_session_attrs=x":                                        false,
		"host=h password='unterminated":                                                     false,
		"host=h junk":                                                                       false,
		"=x target_session_attrs=any":                                                       false,
		"":                                                                                  false,
	} {
		if got := setsTargetSessionAttrs(dsn); got != want {
			t.Errorf("setsTargetSessionAttrs(%q) = %v, want %v", dsn, got, want)
		}
	}
	t.Setenv("PGTARGETSESSIONATTRS", "read-write")
	if !setsTargetSessionAttrs("host=h") {
		t.Error("PGTARGETSESSIONATTRS ignored")
	}
}

func TestKeywordPairs(t *testing.T) {
	got := keywordPairs(" host = h\tpassword='a b\\'c' empty='' x=y\\ z ")
	want := [][2]string{{"host", "h"}, {"password", "a b'c"}, {"empty", ""}, {"x", "y z"}}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("keywordPairs = %q, want %q", got, want)
	}
}
