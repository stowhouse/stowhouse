package upstream

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/requestid"
)

const testParent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"

func tracedContext(t *testing.T) context.Context {
	t.Helper()
	tr, ok := requestid.ParseTraceparent(testParent)
	if !ok {
		t.Fatal("bad traceparent")
	}
	return requestid.NewContext(t.Context(), requestid.Identity{RequestID: "req-1", Trace: tr})
}

// TestForwardTraceparent checks who learns the trace: nobody by default,
// and with forward_traceparent the upstream's own origin and not the token
// realm or the target of a redirect elsewhere.
func TestForwardTraceparent(t *testing.T) {
	for _, on := range []bool{false, true} {
		seen := map[string][]string{}
		note := func(where string, r *http.Request) {
			seen[where] = append(seen[where], r.Header.Get("Traceparent"))
			for _, h := range []string{"Tracestate", "Baggage", "X-Request-Id"} {
				if r.Header.Get(h) != "" {
					t.Errorf("%s was sent %s", where, h)
				}
			}
		}
		cdn := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			note("cdn", r)
			_, _ = w.Write([]byte("bytes"))
		}))
		defer cdn.Close()
		f := newFixture(t, func(u *config.Upstream) { u.ForwardTraceparent = on })
		f.handle(func(w http.ResponseWriter, r *http.Request) {
			note("upstream", r)
			_, _ = w.Write([]byte("doc"))
		})
		resp, _, err := f.client.send(tracedContext(t), http.MethodGet, KindMetadata, f.srv.URL+"/doc", nil, sentAuth{})
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		want := ""
		if on {
			want = testParent
		}
		if got := seen["upstream"]; len(got) != 1 || got[0] != want {
			t.Errorf("forward %v: the upstream got %q, want %q", on, got, want)
		}

		// checkRedirect, as net/http calls it with the headers copied.
		prev := httptest.NewRequestWithContext(t.Context(), http.MethodGet, f.srv.URL+"/away", nil)
		next := httptest.NewRequestWithContext(context.WithValue(t.Context(), kindKey{}, KindArtifact), http.MethodGet, "https://cdn.example/file", nil)
		next.Header.Set("Traceparent", testParent)
		f.client.cfg.ArtifactHosts = []string{"cdn.example"}
		if err := f.client.checkRedirect(next, []*http.Request{prev}); err != nil {
			t.Fatal(err)
		}
		if next.Header.Get("Traceparent") != "" {
			t.Error("a redirect to another origin carries the traceparent")
		}

		// A URL elsewhere from the start.
		f.client.http = cdn.Client()
		resp, _, err = f.client.send(tracedContext(t), http.MethodGet, KindArtifact, cdn.URL+"/file", nil, sentAuth{})
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if got := seen["cdn"]; len(got) != 1 || got[0] != "" {
			t.Errorf("forward %v: the artifact host got %q", on, got)
		}
	}
}

// TestRequestLog checks that a request is logged at debug level only, and
// without its path, query or error.
func TestRequestLog(t *testing.T) {
	f := newFixture(t, nil)
	f.handle(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
	var logs bytes.Buffer
	do := func(level slog.Level, url string) string {
		logs.Reset()
		f.client.log = slog.New(requestid.Handler(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: level})))
		if resp, _, err := f.client.send(tracedContext(t), http.MethodGet, KindMetadata, url, nil, sentAuth{}); err == nil {
			_ = resp.Body.Close()
		}
		return logs.String()
	}
	if got := do(slog.LevelInfo, f.srv.URL+"/x"); got != "" {
		t.Errorf("logged at info: %s", got)
	}
	got := do(slog.LevelDebug, f.srv.URL+"/s3cret?sig=s3cret")
	if !strings.Contains(got, `"status":418`) || !strings.Contains(got, `"request_id":"req-1"`) || strings.Contains(got, "s3cret") {
		t.Errorf("logged %s", got)
	}
	url := f.srv.URL
	f.srv.Close()
	if got := do(slog.LevelDebug, url+"/s3cret?sig=s3cret"); !strings.Contains(got, `"status":0`) || strings.Contains(got, "s3cret") {
		t.Errorf("a failure is logged as %s", got)
	}
}
