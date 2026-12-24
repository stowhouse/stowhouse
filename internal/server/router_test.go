package server

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/admin"
)

func textRoute(body string) *repoRoute {
	return &repoRoute{source: admin.SourceRuntime, handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, body)
	})}
}

func serve(h http.Handler, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, path, nil))
	return rec
}

// TestRouterSwapInFlight replaces a repository's handler while a request
// is inside the old one: the request finishes on the old handler, and
// requests arriving after the swap reach the new one. Removing the
// repository likewise lets its in-flight request finish.
func TestRouterSwapInFlight(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	old := &repoRoute{source: admin.SourceRuntime, handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(entered)
		<-release
		_, _ = io.WriteString(w, "old")
	})}
	rt := newRouter(map[string]*repoRoute{"npm2": old, "file": textRoute("file")})

	var wg sync.WaitGroup
	var inFlight *httptest.ResponseRecorder
	wg.Go(func() { inFlight = serve(rt, "/repository/npm2/left-pad") })
	<-entered

	rt.swap(map[string]*repoRoute{"npm2": textRoute("new"), "file": textRoute("file")})
	if rec := serve(rt, "/repository/npm2/left-pad"); rec.Body.String() != "new" {
		t.Errorf("request after the swap got %q, want the new handler", rec.Body.String())
	}
	rt.swap(map[string]*repoRoute{"file": textRoute("file")})
	if rec := serve(rt, "/repository/npm2/left-pad"); rec.Code != http.StatusNotFound {
		t.Errorf("request after removal = %d, want 404", rec.Code)
	}
	close(release)
	wg.Wait()
	if inFlight.Code != http.StatusOK || inFlight.Body.String() != "old" {
		t.Errorf("in-flight request = %d %q, want 200 from the old handler", inFlight.Code, inFlight.Body.String())
	}
}

// TestRouterConcurrentSwaps races requests against swaps under -race:
// every request is answered by one complete map, never a mix.
func TestRouterConcurrentSwaps(t *testing.T) {
	a, b := textRoute("a"), textRoute("b")
	rt := newRouter(map[string]*repoRoute{"x": a})
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			if i%2 == 0 {
				rt.swap(map[string]*repoRoute{"x": b})
			} else {
				rt.swap(map[string]*repoRoute{"x": a})
			}
		}
	})
	deadline := time.Now().Add(100 * time.Millisecond)
	for time.Now().Before(deadline) {
		if body := serve(rt, "/repository/x/p").Body.String(); body != "a" && body != "b" {
			t.Fatalf("body %q", body)
		}
	}
	close(stop)
	wg.Wait()
}

func TestRouterPaths(t *testing.T) {
	rt := newRouter(map[string]*repoRoute{"npm": textRoute("npm")})
	for _, tc := range []struct {
		path, want string
		code       int
	}{
		{"/repository/npm/", "npm", 200},
		{"/repository/npm/express", "npm", 200},
		{"/repository/npmx/express", "", 404},
		{"/repository//express", "", 404},
		{"/repository/", "", 404},
		{"/elsewhere", "", 404},
	} {
		rec := serve(rt, tc.path)
		if rec.Code != tc.code || (tc.want != "" && rec.Body.String() != tc.want) {
			t.Errorf("GET %s = %d %q, want %d %q", tc.path, rec.Code, rec.Body.String(), tc.code, tc.want)
		}
	}
	// Without the trailing slash, the repository root redirects, keeping
	// the query, as http.ServeMux does for a subtree.
	rec := serve(rt, "/repository/npm?x=1")
	if rec.Code != http.StatusTemporaryRedirect || rec.Header().Get("Location") != "/repository/npm/?x=1" {
		t.Errorf("GET /repository/npm = %d Location %q", rec.Code, rec.Header().Get("Location"))
	}
	if rec := serve(rt, "/repository/nope"); rec.Code != http.StatusNotFound {
		t.Errorf("GET /repository/nope = %d, want 404", rec.Code)
	}
	if !strings.HasPrefix(serve(rt, "/repository/x").Body.String(), "404") {
		t.Error("unknown repository body is not the standard 404")
	}
}

// TestRouterPathCleaning sends unclean and encoded paths to a whole
// server, for a file and a runtime repository, and compares each answer
// with what a plain http.ServeMux gives when the repository is mounted on
// its own pattern, as every repository was before the router: the same
// redirect to the clean path, the same 404 for a name that is not one,
// and the repository's handler for the rest.
func TestRouterPathCleaning(t *testing.T) {
	w := newWorld(t)
	cfg := w.configWith(t, "public", "auth: {anonymous_read: true}\n"+runtimeBlock(true))
	o := fakeOptions(cfg, newFakeStore())
	o.AuditOutput, o.Logger = io.Discard, slog.New(slog.DiscardHandler)
	srv, err := New(t.Context(), o)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.Admin().Create(t.Context(), "alice", w.npm2()); err != nil {
		t.Fatal(err)
	}
	const reached = "reached the repository"
	for _, repo := range []string{"npm", "npm2"} {
		ref := http.NewServeMux()
		ref.Handle("/repository/"+repo+"/", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, reached)
		}))
		outcome := func(h http.Handler, method, target string) string {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), method, target, nil))
			switch body := rec.Body.String(); {
			case rec.Code >= 300 && rec.Code < 400:
				return fmt.Sprintf("%d to %s", rec.Code, rec.Header().Get("Location"))
			case rec.Code == http.StatusNotFound && body == "404 page not found\n":
				return "no repository"
			case h == ref && body != reached:
				return fmt.Sprintf("reference %d %q", rec.Code, body)
			}
			return reached
		}
		for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPost} {
			for _, path := range []string{
				"/repository/R/is-number",
				"/repository/R/../../x",
				"/repository/R/a/../is-number",
				"/repository/R/./is-number",
				"/repository/R//is-number",
				"/repository//R/is-number",
				"/repository/R/%2e%2e/%2e%2e/x",
				"/repository/R/%2E%2E/R/is-number",
				"/repository/%2e%2e/R/is-number",
				"/repository/R%2fis-number",
				"/repository/R%2Fis-number/x",
				"/repository/%6EQ/is-number", // an escaped "n"
				"/repository/R?x=1",
			} {
				target := strings.NewReplacer("R", repo, "Q", repo[1:]).Replace(path)
				got, want := outcome(srv.Handler(), method, target), outcome(ref, method, target)
				if got != want {
					t.Errorf("%s %s: %s, want %s (as http.ServeMux)", method, target, got, want)
				}
			}
		}
	}
}
