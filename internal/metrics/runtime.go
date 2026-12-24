package metrics

import (
	"runtime"
	rtmetrics "runtime/metrics"
	"time"
)

// processStart approximates the process start time: package initialisation
// runs before main. It is set once and never written again.
var processStart = time.Now()

// runtimeSamples are the runtime/metrics series RegisterRuntime reads, in
// the order of the gauges it sets. runtime/metrics is read without stopping
// the world, unlike runtime.ReadMemStats.
var runtimeSamples = []struct{ name, metric, help string }{
	{"/sched/goroutines:goroutines", "go_goroutines", "Number of goroutines that currently exist."},
	{"/memory/classes/heap/objects:bytes", "go_memstats_heap_alloc_bytes", "Bytes of allocated heap objects, live or not yet swept."},
	{"/memory/classes/total:bytes", "go_memstats_sys_bytes", "Bytes of memory mapped by the Go runtime."},
	{"/gc/heap/goal:bytes", "go_gc_heap_goal_bytes", "Heap size target for the end of the GC cycle."},
}

const gcCyclesSample = "/gc/cycles/total:gc-cycles"

// RegisterRuntime registers Go runtime and process metrics: go_goroutines,
// heap and memory gauges, go_gc_cycles_total, process_start_time_seconds,
// go_info{version} and stowhouse_build_info{version,goversion}. version is
// the stowhouse build version. Values are sampled once per scrape.
func RegisterRuntime(r *Registry, version string) {
	samples := make([]rtmetrics.Sample, len(runtimeSamples)+1)
	gauges := make([]*Gauge, len(runtimeSamples))
	for i, s := range runtimeSamples {
		samples[i].Name = s.name
		gauges[i] = r.NewGaugeVec(s.metric, s.help).With()
	}
	samples[len(runtimeSamples)].Name = gcCyclesSample
	gc := r.NewCounterVec("go_gc_cycles_total", "Completed GC cycles.").With()

	r.OnScrape(func() {
		rtmetrics.Read(samples)
		for i, g := range gauges {
			if v, ok := sampleValue(samples[i]); ok {
				g.Set(v)
			}
		}
		if v, ok := sampleValue(samples[len(runtimeSamples)]); ok {
			gc.set(v)
		}
	})

	start := float64(processStart.UnixNano()) / 1e9
	r.NewGaugeFunc("process_start_time_seconds", "Start time of the process since the Unix epoch, in seconds.",
		func() float64 { return start })
	r.NewGaugeVec("go_info", "Go version the binary was built with.", "version").With(runtime.Version()).Set(1)
	r.NewGaugeVec("stowhouse_build_info", "Always 1; labels carry the stowhouse build version and Go version.",
		"version", "goversion").With(version, runtime.Version()).Set(1)
}

// sampleValue returns a sample's value as a float, or false when this Go
// version does not provide the metric.
func sampleValue(s rtmetrics.Sample) (float64, bool) {
	switch s.Value.Kind() {
	case rtmetrics.KindUint64:
		return float64(s.Value.Uint64()), true
	case rtmetrics.KindFloat64:
		return s.Value.Float64(), true
	default:
		return 0, false
	}
}
