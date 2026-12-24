package config

import (
	"log/slog"
	"strings"
	"testing"
)

func TestLogLevel(t *testing.T) {
	if got := mustParse(t, minimal).Log.SlogLevel(); got != slog.LevelInfo {
		t.Errorf("the default level is %v", got)
	}
	for in, want := range map[string]slog.Level{"debug": slog.LevelDebug, "info": slog.LevelInfo, "warn": slog.LevelWarn, "error": slog.LevelError} {
		if got := mustParse(t, minimal+"\nlog: {level: "+in+"}\n").Log.SlogLevel(); got != want {
			t.Errorf("%s = %v", in, got)
		}
	}
	for _, in := range []string{`""`, "INFO", "trace"} {
		if _, err := Parse(strings.NewReader(minimal + "\nlog: {level: " + in + "}\n")); err == nil || !strings.Contains(err.Error(), "log.level") {
			t.Errorf("level %s: %v", in, err)
		}
	}
}

func TestProfilingListen(t *testing.T) {
	if got := mustParse(t, minimal).Profiling.Listen; got != "" {
		t.Errorf("profiling is on by default: %q", got)
	}
	for in, ok := range map[string]bool{
		"127.0.0.1:6060": true, "127.9.9.9:0": true, "[::1]:6060": true, "[::ffff:127.0.0.1]:6060": true,
		":6060": false, "0.0.0.0:6060": false, "[::]:6060": false, "10.0.0.1:6060": false, "[::ffff:10.0.0.1]:6060": false,
		"localhost:6060": false, "example.com:6060": false, "127.0.0.1": false, "127.0.0.1:": false, "127.0.0.1:http": false, "127.0.0.1:70000": false,
	} {
		_, err := Parse(strings.NewReader(minimal + "\nprofiling: {listen: \"" + in + "\"}\n"))
		if (err == nil) != ok || (err != nil && !strings.Contains(err.Error(), "profiling.listen")) {
			t.Errorf("%s: %v", in, err)
		}
	}
}

func TestRuntimeRepositoryForwardTraceparent(t *testing.T) {
	cfg := mustParse(t, minimal)
	r := Repository{Name: "rt", Format: FormatNPM, Type: TypeProxy, Upstream: cfg.Repositories[0].Upstream}
	if _, err := cfg.MergeRuntimeRepository(r); err != nil {
		t.Fatal(err)
	}
	r.Upstream.ForwardTraceparent = true
	if _, err := cfg.MergeRuntimeRepository(r); err == nil || !strings.Contains(err.Error(), "upstream.forward_traceparent") {
		t.Errorf("a runtime repository may set it: %v", err)
	}
}
