package server

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/npmlogin"
)

// The access log (server.access_log) is one operational log line per HTTP
// request, written after the response, for "who fetched what and how did
// it go" questions the audit log (policy decisions and serves only) cannot
// answer: 401s, 404s, metadata reads, slow responses.
//
// Invariants:
//   - It never records a credential. The Authorization header is not read,
//     and the path is logged without its query string, where a client could
//     put a secret in a URL that reaches the server (user info never does:
//     clients turn it into an Authorization header), and without what npm
//     logout and npm's password login put in the path
//     (npmlogin.RedactPath).
//   - Every field is bounded: method, path and user agent are truncated, so
//     a hostile client cannot make one line arbitrarily long.
//   - The request ID and trace ID are not among the fields below: the
//     logger adds them to every line about a request (requestid.Handler).
//   - The repository and principal are known only inside the per-repository
//     handler chain (the principal after authentication), so the outermost
//     wrapper puts an accessEntry in the request context and the
//     repository wrappers fill it in. Handlers are synchronous, so the
//     entry is written and read on the request's goroutine.

const (
	// Limits on logged request fields, in bytes.
	maxLoggedMethod    = 16
	maxLoggedPath      = 1024
	maxLoggedUserAgent = 256
	// accessLogMessage is the msg of every access log line.
	accessLogMessage = "http request"
)

// accessEntry is what the repository handler chain learns about a request.
type accessEntry struct {
	repo      string
	principal string
}

type accessKey struct{}

// accessLog returns next wrapped to log each request when it completes or
// its handler panics.
// Probe requests (/healthz, /readyz) are skipped unless probes is set.
func accessLog(log *slog.Logger, trusted []netip.Prefix, probes bool, now func() time.Time, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !probes && (r.URL.Path == "/healthz" || r.URL.Path == "/readyz") {
			next.ServeHTTP(w, r)
			return
		}
		start := now()
		e := &accessEntry{}
		aw := &accessWriter{ResponseWriter: w}
		// The run of an agent is known also where the repositories' handlers
		// do not get to, such as a request that is refused.
		ctx := audit.TrackRun(context.WithValue(r.Context(), accessKey{}, e))
		aborted := true
		// Deferred, so that a handler that panics is logged too: that is how
		// one cuts off a response it cannot finish (http.ErrAbortHandler).
		// The panic goes on to net/http, which closes the connection.
		defer func() {
			status := aw.status
			if status == 0 && !aborted {
				status = http.StatusOK
			}
			principal, run := audit.NotedRun(ctx)
			if e.principal != "" {
				principal = e.principal
			}
			attrs := append([]slog.Attr{
				slog.String("method", truncate(r.Method, maxLoggedMethod)),
				slog.String("repo", e.repo),
				slog.String("path", truncate(npmlogin.RedactPath(r.URL.Path), maxLoggedPath)),
				slog.Int("status", status),
				slog.Int64("bytes", aw.bytes),
				slog.Int64("duration_ms", now().Sub(start).Milliseconds()),
				slog.String("principal", principal),
				slog.String("client_ip", audit.ClientIP(r, trusted)),
				slog.String("user_agent", truncate(r.UserAgent(), maxLoggedUserAgent)),
			}, run.Attrs()...)
			if aborted {
				attrs = append(attrs, slog.Bool("aborted", true))
			}
			log.LogAttrs(r.Context(), slog.LevelInfo, accessLogMessage, attrs...)
		}()
		next.ServeHTTP(aw, r.WithContext(ctx))
		aborted = false
	})
}

// noteRepo records repo in the request's access entry. It wraps a
// repository's handler outside authentication, so refused requests carry
// their repository too.
func noteRepo(repo string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if e, ok := r.Context().Value(accessKey{}).(*accessEntry); ok {
			e.repo = repo
		}
		next.ServeHTTP(w, r)
	})
}

// notePrincipal records the authenticated principal in the request's
// access entry. It wraps a repository's handler inside authentication.
func notePrincipal(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if e, ok := r.Context().Value(accessKey{}).(*accessEntry); ok {
			e.principal = auth.Principal(r.Context())
		}
		next.ServeHTTP(w, r)
	})
}

// truncate returns s cut to at most n bytes, dropping a rune the cut
// splits.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}

// accessWriter records the status and the number of body bytes written.
// It keeps Flush, ReadFrom (sendfile) and Unwrap reachable, like the
// metrics wrapper it sits outside of.
type accessWriter struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (w *accessWriter) WriteHeader(code int) {
	if w.status == 0 && code >= 200 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *accessWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(p)
	w.bytes += int64(n)
	return n, err
}

// ReadFrom keeps the underlying writer's io.ReaderFrom reachable.
func (w *accessWriter) ReadFrom(r io.Reader) (int64, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	var n int64
	var err error
	if rf, ok := w.ResponseWriter.(io.ReaderFrom); ok {
		n, err = rf.ReadFrom(r)
	} else {
		n, err = io.Copy(w.ResponseWriter, r)
	}
	w.bytes += n
	return n, err
}

// Flush implements http.Flusher when the underlying writer does.
func (w *accessWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		if w.status == 0 {
			w.status = http.StatusOK
		}
		f.Flush()
	}
}

// Unwrap returns the underlying writer, for http.ResponseController.
func (w *accessWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
