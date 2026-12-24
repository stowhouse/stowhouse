package config

import (
	"slices"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

func TestGCDefaults(t *testing.T) {
	got := mustParse(t, minimal).GC
	want := GC{
		Enabled:           false,
		Mode:              GCModeDryRun,
		Interval:          Duration(24 * time.Hour),
		MinAge:            Duration(24 * time.Hour),
		SweepDelay:        Duration(168 * time.Hour),
		PinTTL:            Duration(24 * time.Hour),
		DeleteFence:       Duration(time.Hour),
		FenceMargin:       Duration(10 * time.Minute),
		Batch:             500,
		MaxDeleteFraction: 0.25,
		MaxDeleteBytes:    0,
		MaxWindowFraction: 0.40,
		BrakeWindow:       Duration(168 * time.Hour),
		History:           Duration(720 * time.Hour),

		EnforceDrainTimeout: Duration(2 * time.Minute),
		Scrub:               Scrub{Enabled: false, Interval: Duration(720 * time.Hour), BytesPerSecond: 10 << 20},
	}
	if got != want {
		t.Errorf("gc = %+v\nwant %+v", got, want)
	}
	// An empty block keeps every default.
	if got := mustParse(t, minimal+"gc: {}\n").GC; got != want {
		t.Errorf("gc: {} = %+v\nwant %+v", got, want)
	}
}

func TestGCOverrides(t *testing.T) {
	got := mustParse(t, minimal+`
gc:
  enabled: true
  mode: delete
  interval: 6h
  min_age: 2d
  sweep_delay: 14d
  pin_ttl: 12h
  delete_fence: 30m
  fence_margin: 5m
  batch: 100
  max_delete_fraction: 0.1
  max_delete_bytes: 1073741824
  max_window_fraction: 0.2
  brake_window: 3d
  history: 60d
  enforce_drain_timeout: 5m
  scrub: {enabled: true, interval: 7d, bytes_per_second: 52428800}
`).GC
	want := GC{
		Enabled:           true,
		Mode:              GCModeDelete,
		Interval:          Duration(6 * time.Hour),
		MinAge:            Duration(48 * time.Hour),
		SweepDelay:        Duration(14 * 24 * time.Hour),
		PinTTL:            Duration(12 * time.Hour),
		DeleteFence:       Duration(30 * time.Minute),
		FenceMargin:       Duration(5 * time.Minute),
		Batch:             100,
		MaxDeleteFraction: 0.1,
		MaxDeleteBytes:    1 << 30,
		MaxWindowFraction: 0.2,
		BrakeWindow:       Duration(72 * time.Hour),
		History:           Duration(60 * 24 * time.Hour),

		EnforceDrainTimeout: Duration(5 * time.Minute),
		Scrub:               Scrub{Enabled: true, Interval: Duration(7 * 24 * time.Hour), BytesPerSecond: 50 << 20},
	}
	if got != want {
		t.Errorf("gc = %+v\nwant %+v", got, want)
	}
}

func TestValidateGC(t *testing.T) {
	gc := func(body string) string { return minimal + "gc:\n" + body }
	tests := []struct {
		name string
		yaml string
		want []string
	}{
		// Valid boundaries.
		{"mode dry-run", gc("  mode: dry-run\n"), nil},
		{"mode delete", gc("  mode: delete\n"), nil},
		{"validated when disabled", gc("  enabled: false\n  batch: 0\n"), []string{"gc.batch"}},
		{"interval floor", gc("  interval: 1m\n"), nil},
		{"min_age floor", gc("  min_age: 1h\n  sweep_delay: 1h\n"), nil},
		{"sweep_delay equals min_age", gc("  min_age: 48h\n  sweep_delay: 2d\n"), nil},
		{"pin_ttl floor", gc("  pin_ttl: 1h\n"), nil},
		{"delete_fence floor", gc("  delete_fence: 2m\n  fence_margin: 1m\n"), nil},
		{"fence_margin half", gc("  fence_margin: 30m\n"), nil},
		{"fence_margin tiny", gc("  fence_margin: 1ns\n"), nil},
		{"batch min", gc("  batch: 1\n"), nil},
		{"batch max", gc("  batch: 10000\n"), nil},
		{"fractions one", gc("  max_delete_fraction: 1\n  max_window_fraction: 1\n"), nil},
		{"fractions equal", gc("  max_delete_fraction: 0.3\n  max_window_fraction: 0.3\n"), nil},
		{"fractions tiny", gc("  max_delete_fraction: 0.0001\n  max_window_fraction: 0.0001\n"), nil},
		{"max_delete_bytes set", gc("  max_delete_bytes: 1\n"), nil},
		{"brake_window tiny", gc("  brake_window: 1s\n  history: 1h\n"), nil},
		{"history equals brake_window", gc("  brake_window: 720h\n  history: 30d\n"), nil},
		{"history equals delete_fence", gc("  brake_window: 1m\n  delete_fence: 1h\n  history: 1h\n"), nil},
		{"scrub floors", gc("  scrub: {interval: 1h, bytes_per_second: 1048576}\n"), nil},

		// One case per error message.
		{"scrub interval below floor", gc("  scrub: {interval: 59m}\n"), []string{"gc.scrub.interval"}},
		{"scrub rate below floor", gc("  scrub: {bytes_per_second: 1048575}\n"), []string{"gc.scrub.bytes_per_second"}},
		{"scrub without a limit", gc("  scrub: {enabled: true, bytes_per_second: 0}\n"), []string{"gc.scrub.bytes_per_second"}},
		{"mode empty", gc("  mode: \"\"\n"), []string{"gc.mode"}},
		{"mode unknown", gc("  mode: sweep\n"), []string{"gc.mode"}},
		{"interval zero", gc("  interval: 0s\n"), []string{"gc.interval"}},
		{"interval below floor", gc("  interval: 59s\n"), []string{"gc.interval"}},
		{"min_age below floor", gc("  min_age: 59m\n"), []string{"gc.min_age"}},
		{"sweep_delay below min_age", gc("  min_age: 48h\n  sweep_delay: 47h\n"), []string{"gc.sweep_delay"}},
		{"sweep_delay not compared to bad min_age", gc("  min_age: 0s\n  sweep_delay: 0s\n"), []string{"gc.min_age"}},
		{"pin_ttl below floor", gc("  pin_ttl: 59m\n"), []string{"gc.pin_ttl"}},
		{"delete_fence below floor", gc("  delete_fence: 1m\n  fence_margin: 30s\n"), []string{"gc.delete_fence"}},
		{"fence_margin zero", gc("  fence_margin: 0s\n"), []string{"gc.fence_margin"}},
		{"fence_margin negative", gc("  fence_margin: -1s\n"), []string{"gc.fence_margin"}},
		{"fence_margin over half", gc("  fence_margin: 30m1s\n"), []string{"gc.fence_margin"}},
		{"fence_margin not compared to bad delete_fence", gc("  delete_fence: 0s\n"), []string{"gc.delete_fence"}},
		{"batch zero", gc("  batch: 0\n"), []string{"gc.batch"}},
		{"batch over max", gc("  batch: 10001\n"), []string{"gc.batch"}},
		{"max_delete_fraction zero", gc("  max_delete_fraction: 0\n"), []string{"gc.max_delete_fraction"}},
		{"max_delete_fraction over one", gc("  max_delete_fraction: 1.01\n  max_window_fraction: 1\n"), []string{"gc.max_delete_fraction"}},
		{"max_delete_fraction nan", gc("  max_delete_fraction: .nan\n"), []string{"gc.max_delete_fraction"}},
		{"max_delete_bytes negative", gc("  max_delete_bytes: -1\n"), []string{"gc.max_delete_bytes"}},
		{"max_window_fraction zero", gc("  max_window_fraction: 0\n"), []string{"gc.max_window_fraction"}},
		{"max_window_fraction over one", gc("  max_window_fraction: 2\n"), []string{"gc.max_window_fraction"}},
		{"max_window_fraction below max_delete_fraction", gc("  max_delete_fraction: 0.5\n  max_window_fraction: 0.4\n"), []string{"gc.max_window_fraction"}},
		{"brake_window zero", gc("  brake_window: 0s\n"), []string{"gc.brake_window"}},
		{"history zero", gc("  history: 0s\n"), []string{"gc.history"}},
		{"enforce_drain_timeout zero", gc("  enforce_drain_timeout: 0s\n"), []string{"gc.enforce_drain_timeout"}},
		{"history below brake_window", gc("  history: 167h\n"), []string{"gc.history"}},
		{"history below delete_fence", gc("  brake_window: 1m\n  delete_fence: 2h\n  fence_margin: 10m\n  history: 1h\n"), []string{"gc.history"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(tt.yaml))
			if got := fieldPaths(err); !slices.Equal(got, tt.want) {
				t.Fatalf("paths = %q, want %q\nerror: %v", got, tt.want, err)
			}
		})
	}
}

func TestValidateGCMessages(t *testing.T) {
	tests := []struct {
		body string
		want string
	}{
		{"  mode: sweep\n", `config: gc.mode: must be dry-run or delete, got "sweep"`},
		{"  interval: 30s\n", "config: gc.interval: must be at least 1m0s, got 30s"},
		{"  sweep_delay: 1h\n", "config: gc.sweep_delay: must be at least min_age (24h0m0s), got 1h0m0s"},
		{"  fence_margin: 0s\n", "config: gc.fence_margin: must be positive"},
		{"  fence_margin: 31m\n", "config: gc.fence_margin: must be at most half of delete_fence (30m0s), got 31m0s"},
		{"  batch: 0\n", "config: gc.batch: must be from 1 to 10000, got 0"},
		{"  max_delete_fraction: 0\n", "config: gc.max_delete_fraction: must be greater than 0 and at most 1, got 0"},
		{"  max_delete_bytes: -5\n", "config: gc.max_delete_bytes: must not be negative; 0 means no byte limit"},
		{"  max_window_fraction: 0.2\n", "config: gc.max_window_fraction: must be at least max_delete_fraction (0.25), got 0.2"},
		{"  brake_window: 0s\n", "config: gc.brake_window: must be positive"},
		{"  history: -1s\n", "config: gc.history: must be positive"},
		{"  history: 100h\n", "config: gc.history: must be at least brake_window (168h0m0s), got 100h0m0s"},
		{"  brake_window: 1m\n  delete_fence: 2h\n  history: 1h\n", "config: gc.history: must be at least delete_fence (2h0m0s), got 1h0m0s"},
	}
	for _, tt := range tests {
		_, err := Parse(strings.NewReader(minimal + "gc:\n" + tt.body))
		if err == nil || err.Error() != tt.want {
			t.Errorf("gc %q: err = %v\nwant %s", tt.body, err, tt.want)
		}
	}
}

func TestGCUnknownKey(t *testing.T) {
	_, err := Parse(strings.NewReader(minimal + "gc:\n  max_age: 1h\n"))
	if err == nil || !strings.Contains(err.Error(), "field max_age not found") {
		t.Errorf("unknown field: err = %v", err)
	}
	_, err = Parse(strings.NewReader(minimal + "gc:\n  min_age: 1\n"))
	if err == nil || !strings.Contains(err.Error(), "invalid duration") {
		t.Errorf("bad duration: err = %v", err)
	}
}

func TestGCYAMLRoundTrip(t *testing.T) {
	in := mustParse(t, minimal+"gc:\n  enabled: true\n  mode: delete\n  max_delete_bytes: 42\n").GC
	data, err := yaml.Marshal(in)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	var indented strings.Builder
	for line := range strings.Lines(string(data)) {
		indented.WriteString("  " + line)
	}
	if out := mustParse(t, minimal+"gc:\n"+indented.String()).GC; out != in {
		t.Errorf("round trip = %+v\nwant %+v\nyaml:\n%s", out, in, data)
	}
}
