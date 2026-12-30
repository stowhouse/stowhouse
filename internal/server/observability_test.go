package server

import (
	"context"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// TestRequestIdentity checks the ID and the trace of a request as New wires
// them: in the response, a refused one's too, and in the access log.
func TestRequestIdentity(t *testing.T) {
	const trace = "4bf92f3577b34da6a3ce929d0e0e4736"
	w := newWorld(t)
	r := start(t, fakeOptions(w.config(t, "public"), newFakeStore()))
	r.waitReady(t)
	for path, status := range map[string]int{"/repository/npm/is-number": 200, "/repository/none/x": 404, "/version": 200} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, r.url+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Request-Id", "job-17")
		req.Header.Set("traceparent", "00-"+trace+"-00f067aa0ba902b7-01")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		// Read whole: a response that a closing client cuts off ends in a
		// panic, past the access log.
		_, err = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if got := resp.Header.Values("X-Request-Id"); resp.StatusCode != status || len(got) != 1 || got[0] != "job-17" {
			t.Errorf("%s: %d, X-Request-Id %q", path, resp.StatusCode, got)
		}
		line := r.logs.WaitLine(t, 10*time.Second, func(l map[string]any) bool { return l["msg"] == accessLogMessage && l["path"] == path })
		if line == nil || line["request_id"] != "job-17" || line["trace_id"] != trace {
			t.Errorf("%s: access line %v", path, line)
		}
	}
}

func getStatus(t *testing.T, url, host string) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	if host != "" {
		req.Host = host
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(b)
}

// TestProfiling checks that profiles are served on their own listener only,
// only when it is configured, only to loopback hosts, and stop with Serve.
func TestProfiling(t *testing.T) {
	cfg := newWorld(t).config(t, "public")
	off := start(t, fakeOptions(cfg, newFakeStore()))
	off.waitReady(t)
	if code, _ := getStatus(t, off.url+"/debug/pprof/", ""); code != http.StatusNotFound {
		t.Errorf("without profiling.listen the main listener answers %d", code)
	}
	if strings.Contains(off.logs.String(), "profiling") {
		t.Error("profiling started without being configured")
	}

	on := *cfg
	on.Profiling.Listen = "127.0.0.1:0"
	r := start(t, fakeOptions(&on, newFakeStore()))
	r.waitReady(t)
	line := r.logs.WaitLine(t, 10*time.Second, func(l map[string]any) bool { return strings.HasPrefix(l["msg"].(string), "profiling is on") })
	if line == nil {
		t.Fatal("the listener is not logged")
	}
	addr := line["addr"].(string)
	base := "http://" + addr + "/debug/pprof/"
	for _, c := range []struct {
		url, host string
		code      int
		body      string
	}{
		{base, "", 200, "goroutine"},
		{base + "goroutine?debug=1", "localhost:6060", 200, "goroutine profile"},
		{base + "heap", "[::1]", 200, ""},
		{base + "goroutine?debug=1", "evil.example:6060", 403, "loopback hosts only"},
		{base + "cmdline", "", 404, ""},
		{"http://" + addr + "/healthz", "", 404, ""},
		{r.url + "/debug/pprof/", "", 404, ""},
		{r.url + "/debug/pprof/goroutine?debug=1", "", 404, ""},
	} {
		if code, body := getStatus(t, c.url, c.host); code != c.code || !strings.Contains(body, c.body) {
			t.Errorf("%s (host %q) = %d %.80q, want %d %q", c.url, c.host, code, body, c.code, c.body)
		}
	}
	if err := r.stop(t); err != nil {
		t.Fatal(err)
	}
	if c, err := (&net.Dialer{Timeout: time.Second}).DialContext(t.Context(), "tcp", addr); err == nil {
		_ = c.Close()
		t.Error("the profiling listener outlives Serve")
	}
}

// TestProfilingListenFails checks that a node whose profiling listener
// cannot start, or is not on loopback, does not serve.
func TestProfilingListenFails(t *testing.T) {
	taken, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = taken.Close() }()
	for _, listen := range []string{taken.Addr().String(), "0.0.0.0:0"} { // Validate refuses the second.
		cfg := newWorld(t).config(t, "public")
		cfg.Profiling.Listen = listen
		srv, err := New(t.Context(), fakeOptions(cfg, newFakeStore()))
		if err != nil {
			t.Fatal(err)
		}
		ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		err = srv.Serve(ctx, ln)
		cancel()
		if err == nil || !strings.Contains(err.Error(), "profiling.listen") {
			t.Errorf("%s: Serve = %v", listen, err)
		}
	}
}

// TestDefaultServeMuxIsNotServed holds what keeps net/http/pprof, which
// registers itself on http.DefaultServeMux when imported, off every
// listener but its own: nothing uses that mux.
func TestDefaultServeMuxIsNotServed(t *testing.T) {
	uses := regexp.MustCompile(`http\.(DefaultServeMux|Handle|HandleFunc|ListenAndServe|ListenAndServeTLS|Serve|ServeTLS)\b`)
	files := 0
	for _, dir := range []string{"../../cmd", ".."} {
		if err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || strings.Contains(path, "testutil") {
				return err
			}
			files++
			b, err := os.ReadFile(path) //nolint:gosec // This repository's source.
			if err != nil {
				return err
			}
			for i, line := range strings.Split(string(b), "\n") {
				code, _, _ := strings.Cut(line, "//")
				if m := uses.FindString(code); m != "" {
					t.Errorf("%s:%d uses %s, which can serve http.DefaultServeMux, where the profiles are; use a mux and an http.Server of its own", path, i+1, m)
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	if files < 100 {
		t.Fatalf("looked at %d files only", files)
	}
}
