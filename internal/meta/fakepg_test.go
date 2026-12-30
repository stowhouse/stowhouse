package meta

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/stowhouse/stowhouse/internal/config"
)

// fakePG is a scripted PostgreSQL server speaking enough of the wire
// protocol (startup without authentication, then simple queries) for pgx
// clients configured with default_query_exec_mode=simple_protocol. It
// injects the faults a real server cannot be made to produce on cue: a
// FATAL error and a dropped connection on a chosen query, every
// connection cut at once (a failover), and a read-only server (a standby).
type fakePG struct {
	t  *testing.T
	ln net.Listener

	mu       sync.Mutex
	conns    map[net.Conn]bool
	queries  []string
	readOnly bool
	// answer, when set, may reply to a query instead of the defaults;
	// it returns ok false to fall through to them.
	answer func(q string, n int) (r pgReply, ok bool)
	wg     sync.WaitGroup
}

// pgReply is the fake's answer to one query.
type pgReply struct {
	// cols and oids describe the result columns; rows hold their text
	// values. A reply without cols completes with tag and no result set.
	cols []string
	oids []uint32
	rows [][]string
	tag  string
	// code, when set, ends the reply with an error of that SQLSTATE
	// instead of completing (after any cols and rows); with fatal the
	// server then closes the connection.
	code  string
	fatal bool
	// drop closes the connection without answering.
	drop bool
}

// pgNull, as a value in pgReply.rows, is sent as SQL NULL.
const pgNull = "\x00NULL"

// PostgreSQL type OIDs the fake's replies use.
const (
	oidBool = 16
	oidInt8 = 20
	oidText = 25
)

func newFakePG(t *testing.T) *fakePG {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakePG{t: t, ln: ln, conns: map[net.Conn]bool{}}
	f.wg.Go(f.accept)
	t.Cleanup(f.stop)
	return f
}

// dsn is a connection string for the fake.
func (f *fakePG) dsn(extra ...string) string {
	q := append([]string{"sslmode=disable", "default_query_exec_mode=simple_protocol"}, extra...)
	return "postgres://stowhouse@" + f.ln.Addr().String() + "/stowhouse?" + strings.Join(q, "&")
}

// pool opens a pool on the fake, configured as OpenPostgres configures
// one (without migrating).
func (f *fakePG) pool(extra ...string) *pgPool {
	f.t.Helper()
	pc, err := postgresPoolConfig(f.dsn(extra...), config.PostgresMetadata{MaxConns: 4}, "public")
	if err != nil {
		f.t.Fatal(err)
	}
	p, err := pgxpool.NewWithConfig(context.Background(), pc)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(p.Close)
	return &pgPool{Pool: p}
}

// store is a Postgres store on the fake.
func (f *fakePG) store() *Postgres {
	return &Postgres{pool: f.pool(), locks: f.pool().Pool, schema: "public", lockCheck: 20 * time.Millisecond}
}

// stop closes the listener and every connection: the server is gone.
func (f *fakePG) stop() {
	_ = f.ln.Close()
	f.cut()
	f.wg.Wait()
}

// cut closes every open connection and keeps accepting new ones, as a
// failover or a restart does to a client's pool.
func (f *fakePG) cut() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for c := range f.conns {
		_ = c.Close()
	}
}

// count returns how many times a query starting with prefix was received.
func (f *fakePG) count(prefix string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, q := range f.queries {
		if strings.HasPrefix(q, prefix) {
			n++
		}
	}
	return n
}

func (f *fakePG) accept() {
	for {
		c, err := f.ln.Accept()
		if err != nil {
			return
		}
		f.mu.Lock()
		f.conns[c] = true
		f.mu.Unlock()
		f.wg.Go(func() {
			defer func() {
				_ = c.Close()
				f.mu.Lock()
				delete(f.conns, c)
				f.mu.Unlock()
			}()
			if err := f.serve(c); err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, errFakeDrop) &&
				!errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
				f.t.Logf("fake postgres: %v", err)
			}
		})
	}
}

var errFakeDrop = errors.New("connection dropped on purpose")

func (f *fakePG) serve(c net.Conn) error {
	b := pgproto3.NewBackend(c, c)
	msg, err := b.ReceiveStartupMessage()
	if err != nil {
		return err
	}
	switch msg.(type) {
	case *pgproto3.StartupMessage:
	case *pgproto3.CancelRequest:
		// pgx cancels a query whose connection it gave up on; there is
		// nothing to cancel.
		return nil
	default:
		return fmt.Errorf("unexpected startup message %T", msg)
	}
	b.Send(&pgproto3.AuthenticationOk{})
	for k, v := range map[string]string{"server_version": "17.0", "standard_conforming_strings": "on", "client_encoding": "UTF8"} {
		b.Send(&pgproto3.ParameterStatus{Name: k, Value: v})
	}
	b.Send(&pgproto3.BackendKeyData{ProcessID: 1, SecretKey: []byte{0, 0, 0, 1}})
	b.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
	if err := b.Flush(); err != nil {
		return err
	}
	status := byte('I')
	for {
		msg, err := b.Receive()
		if err != nil {
			return err
		}
		switch m := msg.(type) {
		case *pgproto3.Terminate:
			return nil
		case *pgproto3.Query:
			// pgx sends a batch as one query, its statements joined by
			// semicolons; as in a real server, an error ends it.
			for q := range strings.SplitSeq(strings.TrimSuffix(m.String, ";"), ";") {
				ok, err := f.reply(b, q, &status)
				if err != nil {
					return err
				}
				if !ok {
					break
				}
			}
			b.Send(&pgproto3.ReadyForQuery{TxStatus: status})
			if err := b.Flush(); err != nil {
				return err
			}
		default:
			return fmt.Errorf("unexpected message %T", msg)
		}
	}
}

// reply answers the statement q, and reports whether it succeeded; status is
// the connection's transaction status, which BEGIN, COMMIT, ROLLBACK and
// errors inside a transaction change as a real server's do.
func (f *fakePG) reply(b *pgproto3.Backend, q string, status *byte) (ok bool, err error) {
	f.mu.Lock()
	f.queries = append(f.queries, q)
	n := f.countLocked(q)
	answer, readOnly := f.answer, f.readOnly
	f.mu.Unlock()

	r, ok := pgReply{}, false
	if answer != nil {
		r, ok = answer(q, n)
	}
	if !ok {
		r = defaultReply(q, readOnly)
	}
	if r.drop {
		return false, errFakeDrop
	}
	if len(r.cols) > 0 {
		fields := make([]pgproto3.FieldDescription, len(r.cols))
		for i, name := range r.cols {
			fields[i] = pgproto3.FieldDescription{Name: []byte(name), DataTypeOID: r.oids[i], DataTypeSize: -1, TypeModifier: -1}
		}
		b.Send(&pgproto3.RowDescription{Fields: fields})
		for _, row := range r.rows {
			vals := make([][]byte, len(row))
			for i, v := range row {
				if v != pgNull {
					vals[i] = []byte(v)
				}
			}
			b.Send(&pgproto3.DataRow{Values: vals})
		}
	}
	switch {
	case r.code != "":
		severity := "ERROR"
		if r.fatal {
			severity = "FATAL"
		}
		b.Send(&pgproto3.ErrorResponse{Severity: severity, Code: r.code, Message: "injected " + r.code})
		if r.fatal {
			_ = b.Flush()
			return false, errFakeDrop
		}
	case len(r.cols) == 0 && r.tag == "":
		b.Send(&pgproto3.EmptyQueryResponse{})
	default:
		b.Send(&pgproto3.CommandComplete{CommandTag: []byte(r.tag)})
	}
	switch lq := strings.ToLower(strings.TrimSpace(q)); {
	case lq == "begin" || strings.HasPrefix(lq, "begin "):
		*status = 'T'
	case lq == "commit" || lq == "rollback":
		*status = 'I'
	case r.code != "" && *status == 'T':
		*status = 'E'
	}
	return r.code == "", nil
}

// countLocked returns how many times q itself has been received,
// including this time.
func (f *fakePG) countLocked(q string) int {
	n := 0
	for _, x := range f.queries {
		if x == q {
			n++
		}
	}
	return n
}

// defaultReply answers the queries pgx and the store send on their own:
// pings, the target_session_attrs check and advisory locks (granted).
func defaultReply(q string, readOnly bool) pgReply {
	switch {
	case strings.TrimSpace(q) == "" || strings.HasPrefix(q, "--"):
		return pgReply{}
	case q == "show transaction_read_only":
		v := "off"
		if readOnly {
			v = "on"
		}
		return pgReply{cols: []string{"transaction_read_only"}, oids: []uint32{oidText}, rows: [][]string{{v}}, tag: "SHOW"}
	case strings.EqualFold(q, "begin"), strings.HasPrefix(strings.ToLower(q), "begin "):
		return pgReply{tag: "BEGIN"}
	case strings.EqualFold(q, "commit"):
		return pgReply{tag: "COMMIT"}
	case strings.EqualFold(q, "rollback"):
		return pgReply{tag: "ROLLBACK"}
	case strings.HasPrefix(q, "SELECT pg_try_advisory_lock("):
		return pgReply{cols: []string{"pg_try_advisory_lock"}, oids: []uint32{oidBool}, rows: [][]string{{"t"}}, tag: "SELECT 1"}
	case strings.HasPrefix(q, "SELECT pg_advisory_lock("):
		return pgReply{cols: []string{"pg_advisory_lock"}, oids: []uint32{oidText}, rows: [][]string{{""}}, tag: "SELECT 1"}
	case strings.HasPrefix(q, "SET lock_timeout"):
		return pgReply{tag: "SET"}
	case q == "RESET lock_timeout":
		return pgReply{tag: "RESET"}
	case q == "SELECT true":
		return pgReply{cols: []string{"bool"}, oids: []uint32{oidBool}, rows: [][]string{{"t"}}, tag: "SELECT 1"}
	case strings.HasPrefix(q, "SELECT pg_advisory_unlock("):
		return pgReply{cols: []string{"pg_advisory_unlock"}, oids: []uint32{oidBool}, rows: [][]string{{"t"}}, tag: "SELECT 1"}
	default:
		return pgReply{code: "42601"}
	}
}

// int8Reply is a one-column int8 result with one row per value.
func int8Reply(vals ...string) pgReply {
	r := pgReply{cols: []string{"n"}, oids: []uint32{oidInt8}, tag: fmt.Sprintf("SELECT %d", len(vals))}
	for _, v := range vals {
		r.rows = append(r.rows, []string{v})
	}
	return r
}
