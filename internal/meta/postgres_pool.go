package meta

import (
	"context"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"regexp"
	"runtime/debug"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/stowhouse/stowhouse/internal/config"
)

// Connection resilience defaults (ADR 0028). They apply whatever the
// connection string says, except where it sets the same thing itself.
const (
	// poolHealthCheckPeriod is how often the pool checks its idle
	// connections and replaces dead ones (pgx's default is a minute). After
	// a failover every idle connection points at the old primary; finding
	// them within seconds keeps the first requests after it from each
	// paying for a dead connection.
	poolHealthCheckPeriod = 15 * time.Second
	// defaultConnectTimeout bounds one connection attempt when the
	// connection string sets no connect_timeout, so a primary that stopped
	// answering (a node that died without closing its sockets) costs a
	// bounded wait instead of the kernel's SYN retries.
	defaultConnectTimeout = 10 * time.Second
	// tcpKeepAliveIdle, tcpKeepAliveInterval and tcpKeepAliveCount detect
	// a peer that vanished without closing the connection within about 30
	// seconds of silence, instead of the Go default's 2.5 minutes.
	tcpKeepAliveIdle     = 15 * time.Second
	tcpKeepAliveInterval = 5 * time.Second
	tcpKeepAliveCount    = 3
)

// postgresPoolConfig turns dsn and cfg into the pool configuration
// OpenPostgres connects with. Besides cfg's pool sizes and the session
// parameters, it sets the failover defaults of ADR 0028:
//
//   - target_session_attrs=read-write unless the connection string (or
//     PGTARGETSESSIONATTRS) chooses otherwise, so a multi-host connection
//     string reaches the primary, and a connection that lands on a standby
//     is refused rather than failing every write;
//   - a connect timeout, TCP keepalives and a faster idle health check, so
//     dead connections are found in seconds.
//
// The returned error never contains dsn.
func postgresPoolConfig(dsn string, cfg config.PostgresMetadata, schema string) (*pgxpool.Config, error) {
	pc, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		// pgx's message quotes the connection string with only the
		// password masked, and a wrapped url.Error quotes it in full.
		return nil, ErrInvalidDSN
	}
	if cfg.MaxConns > 0 {
		pc.MaxConns = int32(min(cfg.MaxConns, config.MaxPostgresConns)) //nolint:gosec // Bounded above.
	}
	if cfg.MinConns > 0 {
		pc.MinConns = int32(min(cfg.MinConns, int(pc.MaxConns))) //nolint:gosec // Bounded by MaxConns.
	}
	if cfg.ConnMaxLifetime > 0 {
		pc.MaxConnLifetime = cfg.ConnMaxLifetime.Std()
	}
	pc.HealthCheckPeriod = poolHealthCheckPeriod
	pc.ShouldPing = shouldPing

	cc := pc.ConnConfig
	if cc.ValidateConnect == nil && !setsTargetSessionAttrs(dsn) {
		cc.ValidateConnect = pgconn.ValidateConnectTargetSessionAttrsReadWrite
	}
	if cc.ConnectTimeout == 0 {
		cc.ConnectTimeout = defaultConnectTimeout
	}
	d := &net.Dialer{
		Timeout: cc.ConnectTimeout,
		KeepAliveConfig: net.KeepAliveConfig{
			Enable:   true,
			Idle:     tcpKeepAliveIdle,
			Interval: tcpKeepAliveInterval,
			Count:    tcpKeepAliveCount,
		},
	}
	cc.DialFunc = d.DialContext

	params := cc.RuntimeParams
	// Unqualified table names resolve to schema, and only to schema;
	// pg_catalog is always searched first regardless.
	params["search_path"] = pgx.Identifier{schema}.Sanitize()
	// The store converts every time to UTC itself; a UTC session keeps any
	// server-side text conversion consistent with it.
	params["timezone"] = "UTC"
	params["application_name"] = guardedApplicationName(params["application_name"], blobStoreTag(schema, cfg.BlobStore))
	return pc, nil
}

// gcGuardTag ends the application_name of every session of a binary that
// runs ADR 0038's blob guard. A delete run refuses while a stowhouse
// session without it is connected (P-9): an older binary, which neither
// pins nor guards.
const gcGuardTag = "/gc-guard"

// retentionGuardTag precedes gcGuardTag in the application_name of every
// session of a binary that keeps what retention reads current
// (oci_tags.updated_at, ADR 0040). A retention delete run refuses while a
// stowhouse session without it is connected: a replica of a release that
// has the GC guard but moves tags without bumping updated_at. GC's own
// check still sees the gcGuardTag suffix.
const retentionGuardTag = "/ret1"

// horizonGuardTag precedes retentionGuardTag in the application_name of
// every session of a binary whose change feed checks the re-seed horizon
// and whose pruner waits for the others (ADR 0045 section 4). The
// tombstone pruner removes nothing while a stowhouse session without it
// is connected: a replica of a release that would serve a cursor below
// the horizon. Retention's and GC's checks still see their suffixes.
const horizonGuardTag = "/hz1"

// sessionTag ends the application_name of every session of this binary.
const sessionTag = horizonGuardTag + retentionGuardTag + gcGuardTag

// maxApplicationName is the longest application_name Postgres keeps
// (NAMEDATALEN - 1); a longer one is truncated server side, which would
// cut off the tag.
const maxApplicationName = 63

// guardedApplicationName is the application_name the store connects with:
// "stowhouse/<version><store>/hz1/ret1/gc-guard" by default, or the
// connection string's own name with the tags appended, shortened so they
// survive. store is a blobStoreTag.
func guardedApplicationName(name, store string) string {
	tag := store + sessionTag
	if name == "" {
		name = "stowhouse/" + binaryVersion()
	}
	if len(name) > maxApplicationName-len(tag) {
		name = name[:maxApplicationName-len(tag)]
	}
	return name + tag
}

// binaryVersion is the main module's version from the build info, or
// "dev" for a build without one.
func binaryVersion() string {
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return "dev"
}

// setsTargetSessionAttrs reports whether the connection string or the
// environment chooses target_session_attrs itself. pgx leaves
// ValidateConnect nil for "any", so the choice cannot be read back from
// the parsed configuration.
func setsTargetSessionAttrs(dsn string) bool {
	if os.Getenv("PGTARGETSESSIONATTRS") != "" {
		return true
	}
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		// Not url.Parse: it refuses the multi-host form
		// (postgres://h1:5432,h2:5432/db), the usual one for HA.
		_, query, _ := strings.Cut(dsn, "?")
		query, _, _ = strings.Cut(query, "#")
		// ParseQuery returns what it could parse alongside any error.
		q, _ := url.ParseQuery(query)
		return q.Has("target_session_attrs")
	}
	for _, kv := range keywordPairs(dsn) {
		if kv[0] == "target_session_attrs" {
			return true
		}
	}
	return false
}

// keywordPairs splits a keyword/value connection string ("host=h
// password='a b' dbname=d") into its key and value pairs, following
// libpq's rules: spaces around '=' are allowed, a value may be quoted
// with single quotes, and a backslash escapes the next character. It
// stops at the first malformed pair; pgx has already refused such a
// string.
func keywordPairs(s string) [][2]string {
	var out [][2]string
	i := 0
	skip := func() {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r') {
			i++
		}
	}
	for {
		skip()
		if i >= len(s) {
			return out
		}
		start := i
		for i < len(s) && s[i] != '=' && s[i] != ' ' && s[i] != '\t' {
			i++
		}
		key := s[start:i]
		skip()
		if i >= len(s) || s[i] != '=' || key == "" {
			return out
		}
		i++
		skip()
		var v strings.Builder
		quoted := i < len(s) && s[i] == '\''
		if quoted {
			i++
		}
		for i < len(s) {
			c := s[i]
			if c == '\\' && i+1 < len(s) {
				v.WriteByte(s[i+1])
				i += 2
				continue
			}
			if (quoted && c == '\'') || (!quoted && (c == ' ' || c == '\t' || c == '\n' || c == '\r')) {
				break
			}
			v.WriteByte(c)
			i++
		}
		if quoted {
			if i >= len(s) {
				return out
			}
			i++
		}
		out = append(out, [2]string{key, v.String()})
	}
}

// RetryObserver is implemented by stores that send a read again after its
// connection failed (Postgres): SetRetryHook sets a function called once per
// retry (stowhouse_metadata_retries_total). Call it once, before the store
// is used.
type RetryObserver interface {
	SetRetryHook(f func())
}

// SetRetryHook implements RetryObserver.
func (s *Postgres) SetRetryHook(f func()) { s.pool.onRetry = f }

// retryKey marks the context of a read's second attempt; see shouldPing.
type retryKey struct{}

// retryContext is ctx for a read's second attempt: every connection the
// pool hands it is pinged first.
func retryContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, retryKey{}, true)
}

// shouldPing is the pool's ShouldPing: pgx's default (ping a connection
// idle for more than a second), and always for a read's second attempt.
// When the database cut every connection (a restart, a failover,
// pg_terminate_backend), every idle connection is dead, and one used
// recently enough to skip the ping would fail the retry just as it failed
// the first attempt. The ping finds it dead, the pool drops it and tries
// the next, then dials a new one.
func shouldPing(ctx context.Context, p pgxpool.ShouldPingParams) bool {
	return p.IdleDuration > time.Second || ctx.Value(retryKey{}) != nil
}

// pgPool is the store's connection pool. Every method is pgxpool.Pool's,
// except that QueryRow and Query retry a read once on a live connection
// (pinged first, see shouldPing) when the first attempt failed because its
// connection did (ADR 0028).
//
// A read is a statement that starts with SELECT and takes no row locks
// (see isReadOnlySQL). Repeating it cannot change anything, so a request
// that happened to get a connection the database had already dropped (a
// failover, a restart, a proxy's idle timeout) is answered instead of
// failing. Writes are never retried: whether a write whose connection
// failed was committed is unknown, and the caller decides.
//
// A read is retried only until its first row arrives. A failure while
// reading later rows reaches the caller through pgx.Rows.Err, as before:
// rows already handed out cannot be taken back.
type pgPool struct {
	*pgxpool.Pool
	// onRetry, when set, is called once per read sent again
	// (RetryObserver); set before the pool is used.
	onRetry func()
}

// retried reports one read sent again.
func (p *pgPool) retried() {
	if p.onRetry != nil {
		p.onRetry()
	}
}

// QueryRow is pgxpool.Pool.QueryRow; for a read, Scan retries once.
func (p *pgPool) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	row := p.Pool.QueryRow(ctx, sql, args...)
	if !isReadOnlySQL(sql) {
		return row
	}
	return &retryRow{ctx: ctx, pool: p.Pool, owner: p, sql: sql, args: args, row: row}
}

// Query is pgxpool.Pool.Query; a read whose first attempt fails on its
// connection, whether Query itself or the first Next reports it, is sent
// once more. (With pgx's statement cache, a query already prepared on a
// connection reports a dead connection only from Next.)
func (p *pgPool) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	rows, err := p.Pool.Query(ctx, sql, args...)
	if !isReadOnlySQL(sql) {
		return rows, err
	}
	if err != nil {
		if !retryableRead(ctx, err) {
			return rows, err
		}
		p.retried()
		return p.Pool.Query(retryContext(ctx), sql, args...)
	}
	return &retryRows{Rows: rows, ctx: ctx, retry: func() (pgx.Rows, error) {
		p.retried()
		return p.Pool.Query(retryContext(ctx), sql, args...)
	}}, nil
}

// retryRows is the pgx.Rows of a read: if the first Next fails on the
// connection before any row, it sends the query again, once, and carries
// on with the new rows.
type retryRows struct {
	pgx.Rows
	ctx context.Context
	// retry sends the query again; nil once used or once a row arrived.
	retry func() (pgx.Rows, error)
}

func (r *retryRows) Next() bool {
	if r.Rows.Next() {
		r.retry = nil
		return true
	}
	retry := r.retry
	r.retry = nil
	if retry == nil || !retryableRead(r.ctx, r.Err()) {
		return false
	}
	r.Close()
	// pgxpool returns non-nil rows that carry any error.
	r.Rows, _ = retry()
	return r.Rows.Next()
}

// retryRow is the pgx.Row of a read: its Scan sends the query again, once,
// when the first attempt failed on its connection.
type retryRow struct {
	ctx   context.Context
	pool  *pgxpool.Pool
	owner *pgPool
	sql   string
	args  []any
	row   pgx.Row
}

func (r *retryRow) Scan(dest ...any) error {
	err := r.row.Scan(dest...)
	if retryableRead(r.ctx, err) {
		r.owner.retried()
		return r.pool.QueryRow(retryContext(r.ctx), r.sql, r.args...).Scan(dest...)
	}
	return err
}

// isReadOnlySQL reports whether sql is a read that is safe to send twice.
// It errs towards false: a statement it rejects is merely not retried. The
// statement, with string literals, quoted identifiers and comments blanked
// out (so their text cannot fool it), must be one SELECT that:
//
//   - takes no row lock (FOR UPDATE, FOR NO KEY UPDATE, FOR SHARE, FOR KEY
//     SHARE, however spaced);
//   - writes nothing (SELECT ... INTO creates a table);
//   - calls no function known to change state (nextval, setval, the
//     advisory lock functions);
//   - is not followed by another statement.
//
// Statements that change data (INSERT, UPDATE, DELETE, a WITH holding
// one) do not start with SELECT. A SELECT calling some other function with
// side effects would qualify; the store sends none through the pool.
func isReadOnlySQL(sql string) bool {
	code := strings.TrimSpace(blankSQLText(sql, true))
	code = strings.TrimSuffix(code, ";")
	// Function names are matched with quoted identifiers kept, so that
	// "nextval"(...) and pg_catalog."nextval"(...) are caught too.
	calls := blankSQLText(sql, false)
	return selectStart.MatchString(code) && !strings.Contains(code, ";") &&
		!sqlRowLock.MatchString(code) && !sqlInto.MatchString(code) && !sqlStateChange.MatchString(calls)
}

var (
	selectStart    = regexp.MustCompile(`(?i)^SELECT\b`)
	sqlRowLock     = regexp.MustCompile(`(?i)\bFOR\s+(NO\s+KEY\s+UPDATE|UPDATE|SHARE|KEY\s+SHARE)\b`)
	sqlInto        = regexp.MustCompile(`(?i)\bINTO\b`)
	sqlStateChange = regexp.MustCompile(`(?i)\b(NEXTVAL|SETVAL|PG_(TRY_)?ADVISORY_\w*|PG_NOTIFY|SET_CONFIG|LO_\w+|LOREAD|LOWRITE)\b`)
)

// blankSQLText returns sql with the contents of string literals ('...',
// E'...', $tag$...$tag$), comments (-- and /* */) and, when idents is set,
// quoted identifiers ("...") replaced by spaces, so that only the
// statement's own words are left to match. Quoted identifiers are always
// skipped as a unit, so a quote inside one starts no literal. An
// unterminated literal, identifier or comment blanks the rest.
func blankSQLText(sql string, idents bool) string {
	b := []byte(sql)
	blank := func(from, to int) {
		for i := from; i < to && i < len(b); i++ {
			b[i] = ' '
		}
	}
	for i := 0; i < len(b); {
		switch {
		case b[i] == '\'' || b[i] == '"':
			q := b[i]
			// Backslash escapes only in E'...' strings.
			escapes := q == '\'' && i > 0 && (b[i-1] == 'E' || b[i-1] == 'e')
			j := i + 1
			for j < len(b) {
				if b[j] == '\\' && escapes && j+1 < len(b) {
					j += 2
					continue
				}
				if b[j] == q {
					if j+1 < len(b) && b[j+1] == q {
						j += 2
						continue
					}
					break
				}
				j++
			}
			if q == '\'' || idents {
				blank(i, j+1)
			}
			i = j + 1
		case b[i] == '-' && i+1 < len(b) && b[i+1] == '-':
			j := strings.IndexByte(sql[i:], '\n')
			if j < 0 {
				j = len(b) - i
			}
			blank(i, i+j)
			i += j
		case b[i] == '/' && i+1 < len(b) && b[i+1] == '*':
			j := strings.Index(sql[i+2:], "*/")
			end := len(b)
			if j >= 0 {
				end = i + 2 + j + 2
			}
			blank(i, end)
			i = end
		case b[i] == '$':
			m := dollarTag.FindString(sql[i:])
			if m == "" {
				i++
				continue
			}
			j := strings.Index(sql[i+len(m):], m)
			end := len(b)
			if j >= 0 {
				end = i + len(m) + j + len(m)
			}
			blank(i, end)
			i = end
		default:
			i++
		}
	}
	return string(b)
}

// dollarTag matches the opening of a dollar-quoted string: $$ or $tag$.
var dollarTag = regexp.MustCompile(`^\$([A-Za-z_][A-Za-z_0-9]*)?\$`)

// retryableRead reports whether err, from a read sent on ctx, means the
// connection failed rather than the query: worth one more attempt on
// another connection. A canceled or expired ctx, no rows, an error the
// server reported about the query itself and a decoding error are not.
func retryableRead(ctx context.Context, err error) bool {
	if err == nil || ctx.Err() != nil || errors.Is(err, pgx.ErrNoRows) ||
		errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok {
		// Class 08 is connection exceptions; 57P01-57P03 are the server
		// shutting down or still starting (a failover in progress).
		switch pgErr.Code {
		case "57P01", "57P02", "57P03":
			return true
		}
		return strings.HasPrefix(pgErr.Code, "08")
	}
	var connectErr *pgconn.ConnectError
	var netErr net.Error
	return pgconn.SafeToRetry(err) || errors.As(err, &connectErr) || errors.As(err, &netErr) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, pgconn.ErrConnClosed) ||
		errors.Is(err, net.ErrClosed)
}
