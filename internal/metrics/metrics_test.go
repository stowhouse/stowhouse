package metrics

import (
	"bytes"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func scrape(t *testing.T, r *Registry) (string, *exposition) {
	t.Helper()
	var b bytes.Buffer
	r.WriteTo(&b)
	e, err := parseExposition(b.String())
	if err != nil {
		t.Fatalf("parse exposition: %v\n%s", err, b.String())
	}
	return b.String(), e
}

func TestExpositionGolden(t *testing.T) {
	r := NewRegistry()
	c := r.NewCounterVec("test_requests_total", "Requests.\nSecond line with \\ backslash.", "repo", "code")
	c.With("npm", "2xx").Add(3)
	c.With("npm", "2xx").Inc()
	c.With("a b", "5xx").Add(0.5)
	c.With("npm", "4xx").Add(-1) // ignored, but the series exists
	g := r.NewGaugeVec("test_temperature", "Temp.")
	g.With().Set(-2.5)
	h := r.NewHistogramVec("test_latency_seconds", "Latency.", []float64{0.1, 1, math.Inf(1)}, "repo")
	h.With("npm").Observe(0.05)
	h.With("npm").Observe(0.1) // le is inclusive
	h.With("npm").Observe(5)
	h.With("npm").Observe(math.NaN()) // ignored
	r.NewGaugeFunc("test_func", "Func.", func() float64 { return math.Inf(1) })

	got, _ := scrape(t, r)
	want := `# HELP stowhouse_metrics_series_overflow_total Updates folded into a family's overflow series because it reached its series limit.
# TYPE stowhouse_metrics_series_overflow_total counter
stowhouse_metrics_series_overflow_total{metric="test_latency_seconds"} 0
stowhouse_metrics_series_overflow_total{metric="test_requests_total"} 0
stowhouse_metrics_series_overflow_total{metric="test_temperature"} 0
# HELP test_func Func.
# TYPE test_func gauge
test_func +Inf
# HELP test_latency_seconds Latency.
# TYPE test_latency_seconds histogram
test_latency_seconds_bucket{repo="npm",le="0.1"} 2
test_latency_seconds_bucket{repo="npm",le="1"} 2
test_latency_seconds_bucket{repo="npm",le="+Inf"} 3
test_latency_seconds_sum{repo="npm"} 5.15
test_latency_seconds_count{repo="npm"} 3
# HELP test_requests_total Requests.\nSecond line with \\ backslash.
# TYPE test_requests_total counter
test_requests_total{repo="a b",code="5xx"} 0.5
test_requests_total{repo="npm",code="2xx"} 4
test_requests_total{repo="npm",code="4xx"} 0
# HELP test_temperature Temp.
# TYPE test_temperature gauge
test_temperature -2.5
`
	if got != want {
		t.Errorf("exposition mismatch\n got:\n%s\nwant:\n%s", got, want)
	}
}

func TestLabelEscapingRoundTrip(t *testing.T) {
	tests := []struct{ in, want string }{
		{`plain`, `plain`},
		{`back\slash`, `back\slash`},
		{`quo"te`, `quo"te`},
		{"new\nline", "new\nline"},
		{`\"\n`, `\"\n`},
		{"", ""},
		{"bad\xffutf8", "bad�utf8"},
		{"é ünïcode", "é ünïcode"},
	}
	for _, tt := range tests {
		r := NewRegistry()
		r.NewCounterVec("x_total", "x", "v").With(tt.in).Inc()
		_, e := scrape(t, r)
		if v, ok := e.value("x_total", map[string]string{"v": tt.want}); !ok || v != 1 {
			t.Errorf("label %q: series with value %q not found", tt.in, tt.want)
		}
	}
}

func TestInvalidUTF8VariantsShareOneSeries(t *testing.T) {
	r := NewRegistry()
	c := r.NewCounterVec("x_total", "x", "v")
	c.With("a\xff").Inc()
	c.With("a\xfe").Inc() // sanitises to the same value
	_, e := scrape(t, r)
	if v, _ := e.value("x_total", map[string]string{"v": "a�"}); v != 2 {
		t.Errorf("value = %v, want 2", v)
	}
}

func TestOverflow(t *testing.T) {
	r := NewRegistry()
	c := r.NewCounterVecOpts("x_total", "x", Opts{MaxSeries: 2}, "pkg", "ver")
	c.With("a", "1").Inc()
	c.With("b", "1").Inc()
	c.With("c", "1").Inc()
	c.With("d", "1").Add(2)
	c.With("a", "1").Inc() // existing series still update
	_, e := scrape(t, r)
	ov := map[string]string{"pkg": OverflowValue, "ver": OverflowValue}
	if v, _ := e.value("x_total", ov); v != 3 {
		t.Errorf("overflow series = %v, want 3", v)
	}
	if v, _ := e.value("x_total", map[string]string{"pkg": "a", "ver": "1"}); v != 2 {
		t.Errorf("series a = %v, want 2", v)
	}
	if _, ok := e.value("x_total", map[string]string{"pkg": "c", "ver": "1"}); ok {
		t.Error("series c exists beyond the limit")
	}
	if v, _ := e.value(overflowMetric, map[string]string{"metric": "x_total"}); v != 2 {
		t.Errorf("overflow counter = %v, want 2 (one per new series folded)", v)
	}
}

func TestRegistrationPanics(t *testing.T) {
	tests := []struct {
		name string
		f    func(r *Registry)
	}{
		{"bad metric name", func(r *Registry) { r.NewCounterVec("1x", "h") }},
		{"empty metric name", func(r *Registry) { r.NewCounterVec("", "h") }},
		{"bad label name", func(r *Registry) { r.NewCounterVec("x", "h", "a-b") }},
		{"reserved label", func(r *Registry) { r.NewCounterVec("x", "h", "__a") }},
		{"label with colon", func(r *Registry) { r.NewCounterVec("x", "h", "a:b") }},
		{"duplicate label", func(r *Registry) { r.NewCounterVec("x", "h", "a", "a") }},
		{"le on histogram", func(r *Registry) { r.NewHistogramVec("x", "h", []float64{1}, "le") }},
		{"duplicate family", func(r *Registry) { r.NewGaugeVec("x", "h"); r.NewCounterVec("x", "h") }},
		{"histogram suffix collision", func(r *Registry) { r.NewGaugeVec("x_count", "h"); r.NewHistogramVec("x", "h", []float64{1}) }},
		{"collision with histogram", func(r *Registry) { r.NewHistogramVec("x", "h", []float64{1}); r.NewGaugeVec("x_sum", "h") }},
		{"unsorted buckets", func(r *Registry) { r.NewHistogramVec("x", "h", []float64{2, 1}) }},
		{"duplicate bucket", func(r *Registry) { r.NewHistogramVec("x", "h", []float64{1, 1}) }},
		{"NaN bucket", func(r *Registry) { r.NewHistogramVec("x", "h", []float64{math.NaN()}) }},
		{"wrong label count", func(r *Registry) { r.NewCounterVec("x", "h", "a").With() }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Error("did not panic")
				}
			}()
			tt.f(NewRegistry())
		})
	}
}

func TestConcurrentUpdatesAndScrapes(t *testing.T) {
	r := NewRegistry()
	c := r.NewCounterVec("x_total", "x", "w")
	g := r.NewGaugeVec("g", "g", "w")
	h := r.NewHistogramVec("h_seconds", "h", []float64{0.5}, "w")
	const workers, n = 8, 1000
	var wg sync.WaitGroup
	for w := range workers {
		wg.Go(func() {
			label := string(rune('a' + w%2))
			for range n {
				c.With(label).Inc()
				c.With(label).Add(0.5)
				g.With(label).Add(1)
				h.With(label).Observe(0.25)
			}
		})
	}
	stop := make(chan struct{})
	var scrapes sync.WaitGroup
	scrapes.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
				var b bytes.Buffer
				r.WriteTo(&b)
				if _, err := parseExposition(b.String()); err != nil {
					t.Errorf("mid-update scrape invalid: %v", err)
					return
				}
			}
		}
	})
	wg.Wait()
	close(stop)
	scrapes.Wait()
	_, e := scrape(t, r)
	for _, l := range []string{"a", "b"} {
		lbl := map[string]string{"w": l}
		if v, _ := e.value("x_total", lbl); v != workers/2*n*1.5 {
			t.Errorf("counter %s = %v", l, v)
		}
		if v, _ := e.value("g", lbl); v != workers/2*n {
			t.Errorf("gauge %s = %v", l, v)
		}
		if v, _ := e.value("h_seconds_count", lbl); v != workers/2*n {
			t.Errorf("histogram count %s = %v", l, v)
		}
		if v, _ := e.value("h_seconds_sum", lbl); v != workers/2*n*0.25 {
			t.Errorf("histogram sum %s = %v", l, v)
		}
	}
}

func TestHandler(t *testing.T) {
	r := NewRegistry()
	r.NewCounterVec("x_total", "x").With().Inc()
	srv := httptest.NewServer(r.Handler())
	defer srv.Close()

	for _, m := range []string{http.MethodGet, http.MethodHead} {
		req, _ := http.NewRequestWithContext(t.Context(), m, srv.URL, http.NoBody)
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != ContentType {
			t.Errorf("%s: status %d, content type %q", m, resp.StatusCode, resp.Header.Get("Content-Type"))
		}
		if m == http.MethodGet {
			if _, err := parseExposition(string(body)); err != nil || !strings.Contains(string(body), "x_total 1\n") {
				t.Errorf("GET body invalid (%v):\n%s", err, body)
			}
		} else if len(body) != 0 {
			t.Errorf("HEAD body = %q", body)
		}
	}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL, http.NoBody)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != "GET, HEAD" {
		t.Errorf("POST: status %d, Allow %q", resp.StatusCode, resp.Header.Get("Allow"))
	}
}

func TestRegisterRuntime(t *testing.T) {
	r := NewRegistry()
	RegisterRuntime(r, "1.2.3")
	_, e := scrape(t, r)
	if v, ok := e.value("go_goroutines", map[string]string{}); !ok || v < 1 {
		t.Errorf("go_goroutines = %v, %v", v, ok)
	}
	if v, ok := e.value("go_memstats_heap_alloc_bytes", map[string]string{}); !ok || v <= 0 {
		t.Errorf("heap alloc = %v, %v", v, ok)
	}
	if v, ok := e.value("process_start_time_seconds", map[string]string{}); !ok || v < 1e9 {
		t.Errorf("start time = %v, %v", v, ok)
	}
	if _, ok := e.value("go_gc_cycles_total", map[string]string{}); !ok {
		t.Error("go_gc_cycles_total missing")
	}
	found := false
	for _, s := range e.families["stowhouse_build_info"].samples {
		if s.labels["version"] == "1.2.3" && s.labels["goversion"] != "" && s.value == 1 {
			found = true
		}
	}
	if !found {
		t.Errorf("stowhouse_build_info missing: %+v", e.families["stowhouse_build_info"])
	}
	if e.families["go_gc_cycles_total"].typ != "counter" {
		t.Error("go_gc_cycles_total is not a counter")
	}
}
