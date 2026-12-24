//go:build e2e

package e2e

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// auditLogConfig is a node with a hosted repository and two audit sinks.
// %[1]s and %[2]s are the sha256 of the publisher's and the admin's tokens,
// %[3]q and %[4]q the sinks' URLs; the last three are bootRepl's.
const auditLogConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 1s, base_url: "http://127.0.0.1:1"}
storage:
  blob: {type: fs, fs: {path: %[5]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %[7]s}
repositories:
  - {name: files, format: generic, type: hosted}
osv: {enabled: false}
ui: {enabled: true, local_users: {enabled: true}}
auth:
  tokens:
    - {name: publisher, sha256: %[1]s, repositories: [files], scopes: [read, write]}
    - {name: auditor, sha256: %[2]s, repositories: ["*"], scopes: [viewer]}
audit:
  output: %[6]q
  forward:
    - {name: http, url: %[3]q, allow_private_addresses: true}
    - {name: syslog, url: %[4]q, allow_private_addresses: true}
`

// auditSinks receives events over HTTP and syslog, by ID.
type auditSinks struct {
	down         atomic.Bool
	mu           sync.Mutex
	http, syslog map[int64]string
}

func (s *auditSinks) add(to map[int64]string, line []byte) {
	var e struct {
		ID                         int64
		Msg, Action, Name, Version string
	}
	if json.Unmarshal(line, &e) != nil || e.Msg != "audit" {
		e.Action = "bad line " + string(line)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	to[e.ID] = e.Action + " " + e.Name + " " + e.Version
}

// has reports whether both receivers have an event.
func (s *auditSinks) has(event string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	in := func(m map[int64]string) bool {
		for _, e := range m {
			if e == event {
				return true
			}
		}
		return false
	}
	return in(s.http) && in(s.syslog)
}

func (s *auditSinks) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if s.down.Load() {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	for sc := bufio.NewScanner(r.Body); sc.Scan(); {
		s.add(s.http, sc.Bytes())
	}
}

func (s *auditSinks) serveSyslog(c net.Conn) {
	defer c.Close()
	if s.down.Load() {
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetLinger(0)
		}
		return
	}
	for br := bufio.NewReader(c); ; {
		n, err := br.ReadString(' ')
		size, aerr := strconv.Atoi(strings.TrimSpace(n))
		if err != nil || aerr != nil {
			return
		}
		b := make([]byte, size)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		f := strings.SplitN(string(b), " ", 8)
		s.add(s.syslog, []byte(f[len(f)-1]))
	}
}

// TestAuditLog forwards, exports and prunes the audit log of a real node
// (ADR 0077).
func TestAuditLog(t *testing.T) {
	t.Parallel()
	dsn := os.Getenv(dsnEnv)
	if dsn == "" {
		t.Skipf("%s unset: the audit log's upkeep needs a real Postgres", dsnEnv)
	}
	sinks := &auditSinks{http: map[int64]string{}, syslog: map[int64]string{}}
	hs := httptest.NewServer(http.HandlerFunc(sinks.serveHTTP))
	t.Cleanup(hs.Close)
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go sinks.serveSyslog(c)
		}
	}()

	pub, pubDigest := newToken(t)
	aud, audDigest := newToken(t)
	n := bootRepl(t, auditLogConfig, pubDigest, audDigest, hs.URL+"/in", "syslog+tcp://"+l.Addr().String())
	put := func(name string) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPut, n.url+"/repository/files/rel/"+name, strings.NewReader("hello "+name))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+pub)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode/100 != 2 {
			t.Fatalf("PUT %s = %d\n%s", name, resp.StatusCode, n.logs.String())
		}
	}
	export := func(query string) [][]string {
		t.Helper()
		code, body, err := tokenGet(t, n.url+"/api/v1/audit?format=csv"+query, aud)
		if err != nil || code != http.StatusOK {
			t.Fatalf("export = %d %s %v", code, body, err)
		}
		rows, err := csv.NewReader(strings.NewReader(body)).ReadAll()
		if err != nil {
			t.Fatalf("export: %v\n%s", err, body)
		}
		return rows[1:]
	}
	// published returns the event of a publish as the sinks record it.
	published := func(name string) string {
		t.Helper()
		var event string
		eventually(t, "the row of "+name, n.node, func() bool {
			for _, row := range export("&action=hosted_publish&principal=publisher") {
				if strings.Contains(row[5]+" "+row[6]+" "+row[9], name) {
					event = row[3] + " " + row[5] + " " + row[6]
					return true
				}
			}
			return false
		})
		return event
	}

	// The sinks' positions are made in the first moments; what happens
	// from here on is forwarded.
	time.Sleep(2 * time.Second)
	put("one.txt")
	one := published("one.txt")
	eventually(t, "the first publish at both sinks", n.node, func() bool { return sinks.has(one) })

	sinks.down.Store(true)
	put("two.txt")
	if published("two.txt") == "" {
		t.Fatal("no event")
	}
	time.Sleep(time.Second)
	n.restart(t)
	sinks.down.Store(false)
	put("three.txt")
	published("three.txt")
	eventually(t, "every row at both sinks", n.node, func() bool {
		rows := export("&action=hosted_publish")
		sinks.mu.Lock()
		defer sinks.mu.Unlock()
		for _, row := range rows {
			id, _ := strconv.ParseInt(row[0], 10, 64)
			if want := row[3] + " " + row[5] + " " + row[6]; sinks.http[id] != want || sinks.syslog[id] != want {
				return false
			}
		}
		return len(rows) == 3
	})

	// Two months pass, but for the last publish.
	cfg, err := os.ReadFile(n.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	_, rest, _ := strings.Cut(string(cfg), "schema: ")
	schema, _, _ := strings.Cut(rest, "}")
	last := export("&action=hosted_publish")[0][0]
	conn, err := pgx.Connect(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(t.Context())
	if _, err := conn.Exec(t.Context(), "UPDATE "+pgx.Identifier{schema, "audit_log"}.Sanitize()+
		" SET occurred_at = occurred_at - interval '60 days' WHERE id < $1", last); err != nil {
		t.Fatal(err)
	}
	n.restart(t)
	if rows := export("&action=hosted_publish"); len(rows) != 3 {
		t.Errorf("%d publishes after a restart without audit.retention, want 3", len(rows))
	}
	if err := os.WriteFile(n.cfgPath, []byte(strings.Replace(string(cfg), "audit:\n", "audit:\n  retention: 30d\n", 1)), 0o600); err != nil { //nolint:gosec // Test path.
		t.Fatal(err)
	}
	n.restart(t)
	eventually(t, "the old events deleted", n.node, func() bool {
		rows := export("&action=hosted_publish")
		return len(rows) == 1 && rows[0][0] == last
	})
	eventually(t, "the deletion audited", n.node, func() bool {
		rows := export("&action=audit_prune")
		return len(rows) == 2 && strings.HasPrefix(rows[0][9], "finished: deleted ") && strings.HasPrefix(rows[1][9], "started: ") && rows[0][12] == "system"
	})
	lines, err := os.ReadFile(n.auditPath)
	if err != nil || strings.Count(string(lines), `"action":"hosted_publish"`) != 3 {
		t.Errorf("the audit file lost lines (%v):\n%s", err, lines)
	}
	eventually(t, "the deletion at both sinks", n.node, func() bool { return sinks.has("audit_prune retention ") })
	if s := n.logs.String(); strings.Contains(s, fmt.Sprint(hs.URL, "/in")) {
		t.Errorf("the log has a sink's URL:\n%s", s)
	}
}
