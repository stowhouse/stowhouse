package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/pprof" //nolint:gosec // G108: it also registers on http.DefaultServeMux, which nothing here serves (TestDefaultServeMuxIsNotServed).

	"github.com/stowhouse/stowhouse/internal/config"
)

// startProfiling serves the profiles on profiling.listen, if set, until
// the function it returns is called.
func (s *Server) startProfiling(ctx context.Context) (stop func(), err error) {
	if s.cfg.Profiling.Listen == "" {
		return func() {}, nil
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", s.cfg.Profiling.Listen)
	if err != nil {
		return nil, fmt.Errorf("profiling.listen: %w", err)
	}
	// Validate refuses any other address; this is the address that was
	// bound.
	if a, ok := ln.Addr().(*net.TCPAddr); !ok || !a.IP.IsLoopback() {
		_ = ln.Close()
		return nil, fmt.Errorf("profiling.listen: %s is not a loopback address", ln.Addr())
	}
	// No write timeout: a CPU profile or trace takes as long as it is asked to.
	srv := &http.Server{Handler: profilingHandler(), ReadHeaderTimeout: ReadHeaderTimeout, IdleTimeout: IdleTimeout,
		ErrorLog: slog.NewLogLogger(s.log.Handler(), slog.LevelWarn)}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
			s.log.LogAttrs(ctx, slog.LevelError, "profiling: listener failed", slog.String("error", err.Error()))
		}
	}()
	s.log.LogAttrs(ctx, slog.LevelWarn, "profiling is on: anyone on this machine can read profiles of the server", slog.String("addr", ln.Addr().String()))
	return func() {
		_ = srv.Close()
		<-done
	}, nil
}

// profilingHandler is net/http/pprof without its cmdline endpoint, for
// requests to a loopback host only: a web page in a browser on the machine
// can reach the listener under a name of its own that resolves to loopback.
func profilingHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /debug/pprof/", pprof.Index)
	mux.HandleFunc("GET /debug/pprof/cmdline", http.NotFound)
	mux.HandleFunc("GET /debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("GET /debug/pprof/trace", pprof.Trace)
	mux.HandleFunc("GET /debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("POST /debug/pprof/symbol", pprof.Symbol)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		} else if len(host) > 1 && host[0] == '[' && host[len(host)-1] == ']' {
			host = host[1 : len(host)-1]
		}
		if !config.IsLoopbackHost(host) {
			http.Error(w, "profiles are served to loopback hosts only", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
}
