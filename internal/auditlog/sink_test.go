package auditlog

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

func sinkConfig(url string) config.AuditSink {
	return config.AuditSink{Name: "siem", URL: url, AllowPrivateAddresses: true, Timeout: config.Duration(5 * time.Second)}
}

func mustSender(t *testing.T, c config.AuditSink, env map[string]string) sender {
	t.Helper()
	s, err := newSender(c, func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	return s
}

var sinkTime = time.Date(2026, 12, 1, 10, 0, 0, 123456000, time.UTC)

func TestHTTPSink(t *testing.T) {
	var got *http.Request
	var body []byte
	status := http.StatusNoContent
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
		body, _ = io.ReadAll(r.Body)
		w.Header().Set("Location", "https://192.0.2.1/elsewhere")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, "s3cret answer")
	}))
	defer srv.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	c := sinkConfig(srv.URL + "/in?key=hidden")
	c.CAFile, c.AuthorizationEnv = ca, "SIEM_AUTH"
	s := mustSender(t, c, map[string]string{"SIEM_AUTH": "Splunk s3cret\n"})
	hostile := event(sinkTime, meta.ActionDecision, "evil", "1<\u2028>", "deny")
	hostile.ID, hostile.Reason = 5, "line\nbreak \x1b[31m"
	plain := event(sinkTime, meta.ActionServe, "a", "1", "")
	plain.ID = 6
	plain.AgentRun, plain.AgentName, plain.RunID = 9, "bot", "run-1"
	n, err := s.send(t.Context(), []meta.AuditEvent{hostile, plain})
	if n != 2 || err != nil {
		t.Fatalf("send = %d, %v", n, err)
	}
	if got.Method != http.MethodPost || got.Header.Get("Content-Type") != "application/x-ndjson" ||
		got.Header.Get("Authorization") != "Splunk s3cret" || got.Header.Get("User-Agent") != "stowhouse-audit" {
		t.Errorf("request %s %v", got.Method, got.Header)
	}
	lines := bytes.Split(bytes.TrimSuffix(body, []byte("\n")), []byte("\n"))
	if len(lines) != 2 {
		t.Fatalf("%d lines: %s", len(lines), body)
	}
	var e forwarded
	if err := json.Unmarshal(lines[0], &e); err != nil || e != toForwarded(hostile) {
		t.Errorf("line %s = %+v, %v", lines[0], e, err)
	}
	const want = `{"id":6,"time":"2026-12-01T10:00:00.123456Z","msg":"audit","action":"serve","repo":"npm","coords":"npm:a@1","ecosystem":"npm","name":"a","version":"1","decision":"","rule":"","reason":"","dry_run":false,"client_ip":"192.0.2.7","principal":"ci","owner":3,"agent_run":9,"agent_name":"bot","run_id":"run-1"}`
	if string(lines[1]) != want {
		t.Errorf("line\n%s\nwant\n%s", lines[1], want)
	}

	for _, code := range []int{302, 307, 400, 401, 413, 429, 500, 503} {
		status = code
		_, err := s.send(t.Context(), []meta.AuditEvent{plain})
		if err == nil || errors.Is(err, errTooLarge) != (code == 413) {
			t.Errorf("status %d: %v", code, err)
		}
		if err != nil && (strings.Contains(err.Error(), "s3cret") || strings.Contains(err.Error(), "hidden")) {
			t.Errorf("status %d: the error has a secret: %v", code, err)
		}
	}
	srv.Close()
	if _, err := s.send(t.Context(), []meta.AuditEvent{plain}); err == nil || strings.Contains(err.Error(), "hidden") {
		t.Errorf("unreachable: %v", err)
	}
}

func TestHTTPSinkBoundsABatch(t *testing.T) {
	size := 0
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		size = len(b)
	}))
	defer srv.Close()
	es := make([]meta.AuditEvent, 20)
	for i := range es {
		es[i] = event(sinkTime, meta.ActionServe, "a", "1", "")
		es[i].Reason = strings.Repeat("x", 100<<10)
	}
	n, err := mustSender(t, sinkConfig(srv.URL), nil).send(t.Context(), es)
	if err != nil || n != 11 || size > forwardBytes+101<<10 {
		t.Errorf("sent %d events in %d bytes, %v; want 11", n, size, err)
	}
}

func TestSinkSetupErrors(t *testing.T) {
	empty := filepath.Join(t.TempDir(), "empty.pem")
	if err := os.WriteFile(empty, []byte("nothing"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, tt := range map[string]struct {
		c    config.AuditSink
		env  string
		want string
	}{
		"unset credential":  {config.AuditSink{URL: "https://siem.example", AuthorizationEnv: "A"}, "", "unset or empty"},
		"broken credential": {config.AuditSink{URL: "https://siem.example", AuthorizationEnv: "A"}, "Bearer a\r\nX: s3cret", "not printable"},
		"missing CA":        {config.AuditSink{URL: "https://siem.example", CAFile: empty + "x"}, "", "ca_file"},
		"empty CA":          {config.AuditSink{URL: "syslog+tls://siem.example", CAFile: empty}, "", "no PEM certificate"},
	} {
		_, err := newSender(tt.c, func(string) string { return tt.env })
		if err == nil || !strings.Contains(err.Error(), tt.want) || strings.Contains(err.Error(), "s3cret") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestSinksRefuseInternalAddresses: without allow_private_addresses neither
// kind of sink connects to a loopback address.
func TestSinksRefuseInternalAddresses(t *testing.T) {
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	accepted := make(chan struct{}, 10)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			accepted <- struct{}{}
			_ = c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	for _, u := range []string{"http://127.0.0.1:" + port, "http://localhost:" + port, "syslog+tcp://127.0.0.1:" + port, "syslog+tls://localhost:" + port} {
		c := sinkConfig(u)
		c.AllowPrivateAddresses = false
		if _, err := mustSender(t, c, nil).send(t.Context(), []meta.AuditEvent{event(sinkTime, meta.ActionServe, "a", "1", "")}); !errors.Is(err, errBlocked) {
			t.Errorf("%s: %v", u, err)
		}
	}
	if len(accepted) != 0 {
		t.Errorf("%d connections were made", len(accepted))
	}
}

// readSyslog reads length-framed messages until the sender ends.
func readSyslog(t *testing.T, r io.Reader) []string {
	t.Helper()
	var out []string
	br := bufio.NewReader(r)
	for {
		n, err := br.ReadString(' ')
		if errors.Is(err, io.EOF) && n == "" {
			return out
		}
		if err != nil {
			t.Errorf("frame: %q, %v", n, err)
			return out
		}
		size, err := strconv.Atoi(strings.TrimSuffix(n, " "))
		if err != nil {
			t.Errorf("frame length %q", n)
			return out
		}
		b := make([]byte, size)
		if _, err := io.ReadFull(br, b); err != nil {
			t.Errorf("frame of %d bytes: %v", size, err)
			return out
		}
		out = append(out, string(b))
	}
}

func syslogReceiver(t *testing.T, serve func(net.Conn)) string {
	t.Helper()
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
			serve(c)
			_ = c.Close()
		}
	}()
	return "syslog+tcp://" + l.Addr().String()
}

func TestSyslogSink(t *testing.T) {
	got := make(chan []string, 1)
	s := mustSender(t, sinkConfig(syslogReceiver(t, func(c net.Conn) { got <- readSyslog(t, c) })), nil)
	hostile := event(sinkTime, meta.ActionDecision, "evil", "1\u202e", "deny")
	hostile.Reason = "x\n<110>1 - forged - - - -\r\x00\x7f\u0085\u2028\u202e😀\xff end"
	dry := event(sinkTime, "a b\u00e9"+strings.Repeat("c", 40), "a", "1", "hold")
	dry.DryRun = true
	n, err := s.send(t.Context(), []meta.AuditEvent{hostile, dry})
	if n != 2 || err != nil {
		t.Fatalf("send = %d, %v", n, err)
	}
	msgs := <-got
	if len(msgs) != 2 {
		t.Fatalf("got %d messages: %q", len(msgs), msgs)
	}
	for _, m := range msgs {
		if i := strings.IndexFunc(m, func(r rune) bool { return r < ' ' || r > '~' }); i >= 0 {
			t.Errorf("message has %q at %d: %s", m[i], i, m)
		}
	}
	f := strings.SplitN(msgs[0], " ", 8)
	if f[0] != "<108>1" || f[1] != "2026-12-01T10:00:00.123456Z" || f[3] != "stowhouse" || f[4] != "-" || f[5] != "decision" || f[6] != "-" {
		t.Errorf("header %q", f[:7])
	}
	var e forwarded
	if err := json.Unmarshal([]byte(f[7]), &e); err != nil || e.Version != "1\u202e" || e.Reason != strings.ToValidUTF8(hostile.Reason, "\ufffd") {
		t.Errorf("body %s = %+v, %v", f[7], e, err)
	}
	if f = strings.SplitN(msgs[1], " ", 8); f[0] != "<110>1" || f[5] != "ab"+strings.Repeat("c", 30) {
		t.Errorf("header %q", f[:7])
	}
}

func TestSyslogSinkCutsLongReasons(t *testing.T) {
	s, ok := mustSender(t, sinkConfig("syslog+tcp://siem.example"), nil).(*syslogSender)
	if !ok || s.addr != "siem.example:601" {
		t.Fatalf("sender %+v", s)
	}
	for _, r := range []string{"x", "é", "😀", "\n"} {
		e := event(sinkTime, meta.ActionDecision, "a", "1", "deny")
		e.Reason = strings.Repeat(r, 20000)
		m := string(s.message(e))
		var f forwarded
		if err := json.Unmarshal([]byte(strings.SplitN(m, " ", 8)[7]), &f); err != nil {
			t.Errorf("%q: %v", r, err)
		}
		if len(m) > syslogMax || len(m) < syslogMax/2 || !f.Truncated || strings.Trim(f.Reason, r) != "" {
			t.Errorf("%q: %d bytes, truncated %v", r, len(m), f.Truncated)
		}
	}
}

// TestSyslogSinkFailures: a receiver that breaks off is a failure, and one
// that stays silent is not.
func TestSyslogSinkFailures(t *testing.T) {
	es := []meta.AuditEvent{event(sinkTime, meta.ActionServe, "a", "1", "")}
	reset := syslogReceiver(t, func(c net.Conn) {
		time.Sleep(50 * time.Millisecond) // The bytes are there, unread.
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetLinger(0)
		}
	})
	if _, err := mustSender(t, sinkConfig(reset), nil).send(t.Context(), es); err == nil {
		t.Error("a reset connection is a success")
	}
	block := make(chan struct{})
	silent := syslogReceiver(t, func(c net.Conn) { _, _ = io.Copy(io.Discard, c); <-block })
	start := time.Now()
	if _, err := mustSender(t, sinkConfig(silent), nil).send(t.Context(), es); err != nil || time.Since(start) > 4*time.Second {
		t.Errorf("silent receiver: %v after %s", err, time.Since(start))
	}
	close(block)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := mustSender(t, sinkConfig(silent), nil).send(ctx, es); err == nil {
		t.Error("a stopped send is a success")
	}
	// TLS to a receiver whose certificate no authority signed.
	tlsSrv := httptest.NewTLSServer(http.NotFoundHandler())
	defer tlsSrv.Close()
	tlsSrv.Config.ErrorLog = nil
	if _, err := mustSender(t, sinkConfig("syslog+tls://"+tlsSrv.Listener.Addr().String()), nil).send(t.Context(), es); err == nil || !strings.Contains(err.Error(), "TLS") {
		t.Errorf("untrusted certificate: %v", err)
	}
}

func TestSyslogSinkTLS(t *testing.T) {
	srv := httptest.NewUnstartedServer(nil)
	srv.StartTLS() // For its certificate.
	cfg := srv.TLS.Clone()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	srv.Close()
	got := make(chan []string, 1)
	u := syslogReceiver(t, func(c net.Conn) {
		tc := tlsServer(c, cfg)
		got <- readSyslog(t, tc)
		_ = tc.Close()
	})
	c := sinkConfig(strings.Replace(u, "+tcp", "+tls", 1))
	c.CAFile = ca
	if _, err := mustSender(t, c, nil).send(t.Context(), []meta.AuditEvent{event(sinkTime, meta.ActionServe, "a", "1", "")}); err != nil {
		t.Fatal(err)
	}
	if m := <-got; len(m) != 1 || !strings.Contains(m[0], `"name":"a"`) {
		t.Errorf("got %q", m)
	}
}
