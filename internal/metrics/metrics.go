// Package metrics exposes stowhouse's Prometheus metrics in the text
// exposition format 0.0.4, written by hand rather than through
// client_golang (ADR 0006: standard library first; the format is small and
// stable, and the client library would pull in a large dependency tree for
// counters, gauges and histograms).
//
// A Registry owns metric families. Each family has a fixed list of label
// names given at registration; its series are created on first use with
// With and live for the life of the process, except gauge series removed
// with GaugeVec.Delete. Updating a series is lock-free
// (atomics) once it exists, and finding an existing series takes only a read
// lock, so instrumentation is cheap on request paths.
//
// Label cardinality must stay bounded: every series is kept in memory and
// emitted on every scrape. Stowhouse's own families only use labels whose
// values come from configuration or from small fixed sets: repo, rule,
// verdict, kind, result, state, ecosystem, outcome, code_class, method,
// dry_run, from, to, type, format, check. Package names, versions, client addresses and URLs are
// never label values. As a second line of defence each family holds at most
// MaxSeries series (DefaultMaxSeries unless set at registration); further
// label combinations are folded into one series whose every label value is
// OverflowValue, and stowhouse_metrics_series_overflow_total{metric} counts
// the folded updates, so a cardinality bug shows up as a metric rather than
// as unbounded memory growth.
//
// Registration errors (an invalid or duplicate name, bad buckets) are
// programming errors made at startup, so the New* methods panic on them.
package metrics

import (
	"bytes"
	"fmt"
	"math"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"
)

// ContentType is the Content-Type of the text exposition format 0.0.4.
const ContentType = "text/plain; version=0.0.4; charset=utf-8"

// DefaultMaxSeries is the per-family series limit used when a registration
// does not set one.
const DefaultMaxSeries = 2000

// OverflowValue is every label value of a family's overflow series.
const OverflowValue = "__overflow__"

// overflowMetric counts updates folded into overflow series.
const overflowMetric = "stowhouse_metrics_series_overflow_total"

// Registry holds metric families and writes them in the exposition format.
// It is safe for concurrent use. The zero value is not usable; call
// NewRegistry.
type Registry struct {
	mu       sync.Mutex
	families map[string]collector
	names    map[string]bool // every name a family emits, for collisions
	hooks    []func()

	scrape   sync.Mutex // serialises hooks and writes
	overflow *CounterVec
}

// collector is one family.
type collector interface {
	desc() *desc
	write(b *bytes.Buffer)
}

// desc is what every family has.
type desc struct {
	name   string
	help   string
	typ    string
	labels []string
}

// NewRegistry returns an empty registry holding only the overflow counter.
func NewRegistry() *Registry {
	r := &Registry{families: map[string]collector{}, names: map[string]bool{}}
	r.overflow = r.NewCounterVec(overflowMetric,
		"Updates folded into a family's overflow series because it reached its series limit.", "metric")
	return r
}

// Opts are optional registration settings.
type Opts struct {
	// MaxSeries caps the family's series. Zero means DefaultMaxSeries.
	MaxSeries int
}

// validName reports whether s matches [a-zA-Z_:][a-zA-Z0-9_:]* (colons only
// when colon is true, for metric names).
func validName(s string, colon bool) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == '_':
		case c == ':' && colon:
		case c >= '0' && c <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}

// register adds c, panicking on an invalid or colliding name.
func (r *Registry) register(c collector, suffixes ...string) {
	d := c.desc()
	if !validName(d.name, true) {
		panic(fmt.Sprintf("metrics: invalid metric name %q", d.name))
	}
	seen := map[string]bool{}
	for _, l := range d.labels {
		if !validName(l, false) || strings.HasPrefix(l, "__") {
			panic(fmt.Sprintf("metrics: %s: invalid label name %q", d.name, l))
		}
		if l == "le" && d.typ == "histogram" {
			panic(fmt.Sprintf("metrics: %s: label name \"le\" is reserved for histograms", d.name))
		}
		if seen[l] {
			panic(fmt.Sprintf("metrics: %s: duplicate label name %q", d.name, l))
		}
		seen[l] = true
	}
	d.help = strings.ToValidUTF8(d.help, "\uFFFD")
	emitted := []string{d.name}
	for _, s := range suffixes {
		emitted = append(emitted, d.name+s)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, n := range emitted {
		if r.names[n] {
			panic(fmt.Sprintf("metrics: %s collides with an already registered metric", n))
		}
	}
	for _, n := range emitted {
		r.names[n] = true
	}
	r.families[d.name] = c
}

// OnScrape registers f to run before every scrape, for collectors that
// sample state (such as the Go runtime) into gauges. Hooks run one scrape at
// a time.
func (r *Registry) OnScrape(f func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.hooks = append(r.hooks, f)
}

// WriteTo runs the scrape hooks and writes every family to b, families
// sorted by name and series sorted by label values, so output is stable.
func (r *Registry) WriteTo(b *bytes.Buffer) {
	r.scrape.Lock()
	defer r.scrape.Unlock()
	r.mu.Lock()
	hooks := slices.Clone(r.hooks)
	fams := make([]collector, 0, len(r.families))
	for _, c := range r.families {
		fams = append(fams, c)
	}
	r.mu.Unlock()
	for _, h := range hooks {
		h()
	}
	sort.Slice(fams, func(i, j int) bool { return fams[i].desc().name < fams[j].desc().name })
	for _, c := range fams {
		d := c.desc()
		b.WriteString("# HELP ")
		b.WriteString(d.name)
		b.WriteByte(' ')
		writeEscaped(b, d.help, false)
		b.WriteString("\n# TYPE ")
		b.WriteString(d.name)
		b.WriteByte(' ')
		b.WriteString(d.typ)
		b.WriteByte('\n')
		c.write(b)
	}
}

// Handler serves the registry on GET and HEAD.
func (r *Registry) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet && req.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var b bytes.Buffer
		r.WriteTo(&b)
		h := w.Header()
		h.Set("Content-Type", ContentType)
		h.Set("Content-Length", strconv.Itoa(b.Len()))
		h.Set("Cache-Control", "no-store")
		if req.Method == http.MethodHead {
			return
		}
		_, _ = w.Write(b.Bytes())
	})
}

// writeEscaped writes s escaped for a HELP line (backslash and newline) or,
// when quote is true, for a label value (also the double quote).
func writeEscaped(b *bytes.Buffer, s string, quote bool) {
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\':
			b.WriteString(`\\`)
		case c == '\n':
			b.WriteString(`\n`)
		case c == '"' && quote:
			b.WriteString(`\"`)
		default:
			b.WriteByte(c)
		}
	}
}

// formatFloat formats v as the exposition format expects.
func formatFloat(v float64) string {
	switch {
	case math.IsInf(v, 1):
		return "+Inf"
	case math.IsInf(v, -1):
		return "-Inf"
	case math.IsNaN(v):
		return "NaN"
	}
	return strconv.FormatFloat(v, 'g', -1, 64)
}

// writeSample writes one line: name{labels,extra="value"} v.
func writeSample(b *bytes.Buffer, name string, labels, values []string, extraName, extraValue string, v float64) {
	b.WriteString(name)
	if len(labels) > 0 || extraName != "" {
		b.WriteByte('{')
		for i, l := range labels {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(l)
			b.WriteString(`="`)
			writeEscaped(b, values[i], true)
			b.WriteByte('"')
		}
		if extraName != "" {
			if len(labels) > 0 {
				b.WriteByte(',')
			}
			b.WriteString(extraName)
			b.WriteString(`="`)
			b.WriteString(extraValue)
			b.WriteByte('"')
		}
		b.WriteByte('}')
	}
	b.WriteByte(' ')
	b.WriteString(formatFloat(v))
	b.WriteByte('\n')
}

// atomicFloat is a float64 updated with compare-and-swap.
type atomicFloat struct{ bits atomic.Uint64 }

func (f *atomicFloat) add(v float64) {
	for {
		old := f.bits.Load()
		if f.bits.CompareAndSwap(old, math.Float64bits(math.Float64frombits(old)+v)) {
			return
		}
	}
}

func (f *atomicFloat) set(v float64) { f.bits.Store(math.Float64bits(v)) }
func (f *atomicFloat) load() float64 { return math.Float64frombits(f.bits.Load()) }

// keySeparator joins the label values of a series into its key.
const keySeparator = "\xff"

// vec is the series map shared by every labelled family type.
//
// Invariants: every key in m is the 0xFF-joined label values of its entry,
// which are valid UTF-8 (so 0xFF, never a byte of valid UTF-8, cannot be
// part of a value); len(m) <= max+1, the extra one being the overflow
// series.
type vec[T any] struct {
	d        desc
	max      int
	newT     func() *T
	overflow *Counter // nil for the overflow counter family itself

	mu sync.RWMutex
	m  map[string]*entry[T]
}

type entry[T any] struct {
	values []string
	v      *T
}

func newVec[T any](name, help, typ string, labels []string, o []Opts, newT func() *T) *vec[T] {
	maxSeries := DefaultMaxSeries
	if len(o) > 0 && o[0].MaxSeries > 0 {
		maxSeries = o[0].MaxSeries
	}
	return &vec[T]{
		d:    desc{name: name, help: help, typ: typ, labels: slices.Clone(labels)},
		max:  maxSeries,
		newT: newT,
		m:    map[string]*entry[T]{},
	}
}

func (v *vec[T]) desc() *desc { return &v.d }

// with returns the series for values, creating it if needed. It panics when
// the number of values does not match the label names, a programming error.
func (v *vec[T]) with(values []string) *T {
	if len(values) != len(v.d.labels) {
		panic(fmt.Sprintf("metrics: %s takes %d label values, got %d", v.d.name, len(v.d.labels), len(values)))
	}
	for i, s := range values {
		if utf8.ValidString(s) {
			continue
		}
		clean := slices.Clone(values)
		for j := i; j < len(clean); j++ {
			clean[j] = strings.ToValidUTF8(clean[j], "\uFFFD")
		}
		return v.with(clean)
	}
	// The usual case, a series that exists, allocates nothing: the key is
	// built on the stack unless it is long, and values does not escape.
	var buf [128]byte
	key := buf[:0]
	for i, s := range values {
		if i > 0 {
			key = append(key, keySeparator...)
		}
		key = append(key, s...)
	}
	v.mu.RLock()
	e := v.m[string(key)]
	v.mu.RUnlock()
	if e != nil {
		return e.v
	}
	return v.create(slices.Clone(values))
}

// create returns the series for values, which are valid UTF-8 and become
// the entry's own, unless the family is full.
func (v *vec[T]) create(values []string) *T {
	key := strings.Join(values, keySeparator)
	v.mu.Lock()
	defer v.mu.Unlock()
	if e := v.m[key]; e != nil {
		return e.v
	}
	if len(v.m) >= v.max {
		if v.overflow != nil {
			v.overflow.Inc()
		}
		for i := range values {
			values[i] = OverflowValue
		}
		key = strings.Join(values, keySeparator)
		if e := v.m[key]; e != nil {
			return e.v
		}
	}
	e := &entry[T]{values: values, v: v.newT()}
	v.m[key] = e
	return e.v
}

// delete removes the series for values, if it exists.
func (v *vec[T]) delete(values []string) {
	key := strings.Join(values, keySeparator)
	v.mu.Lock()
	delete(v.m, key)
	v.mu.Unlock()
}

// snapshot returns the entries sorted by label values.
func (v *vec[T]) snapshot() []*entry[T] {
	v.mu.RLock()
	out := make([]*entry[T], 0, len(v.m))
	for _, e := range v.m {
		out = append(out, e)
	}
	v.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return slices.Compare(out[i].values, out[j].values) < 0 })
	return out
}

// Counter is a monotonically increasing value.
type Counter struct {
	n atomic.Uint64 // integer increments, the common case
	f atomicFloat   // fractional increments
}

// Inc adds 1.
func (c *Counter) Inc() { c.n.Add(1) }

// Add adds v. Negative, NaN and infinite values are ignored: a counter
// never decreases.
func (c *Counter) Add(v float64) {
	if v <= 0 || math.IsNaN(v) || math.IsInf(v, 0) {
		return
	}
	if v == math.Trunc(v) && v < 1<<53 {
		c.n.Add(uint64(v))
		return
	}
	c.f.add(v)
}

// set replaces the value, for counters mirrored from elsewhere (the Go
// runtime's GC count).
func (c *Counter) set(v float64) {
	c.n.Store(0)
	c.f.set(v)
}

// Value returns the current value.
func (c *Counter) Value() float64 { return float64(c.n.Load()) + c.f.load() }

// CounterVec is a counter family with fixed label names.
type CounterVec struct{ v *vec[Counter] }

// NewCounterVec registers a counter family. By convention its name ends in
// _total.
func (r *Registry) NewCounterVec(name, help string, labels ...string) *CounterVec {
	return r.NewCounterVecOpts(name, help, Opts{}, labels...)
}

// NewCounterVecOpts is NewCounterVec with options.
func (r *Registry) NewCounterVecOpts(name, help string, o Opts, labels ...string) *CounterVec {
	c := &CounterVec{v: newVec(name, help, "counter", labels, []Opts{o}, func() *Counter { return new(Counter) })}
	if r.overflow != nil {
		c.v.overflow = r.overflow.With(name)
	}
	r.register(c)
	return c
}

// With returns the series for the label values, given in registration
// order.
func (c *CounterVec) With(values ...string) *Counter { return c.v.with(values) }

// Delete removes the series for the label values. It is for the series
// stowhouse creates at zero for something that has gone away (a deleted
// repository), which would otherwise be exposed for the life of the
// process; a later With creates the series again from zero.
func (c *CounterVec) Delete(values ...string) { c.v.delete(values) }

func (c *CounterVec) desc() *desc { return c.v.desc() }

func (c *CounterVec) write(b *bytes.Buffer) {
	for _, e := range c.v.snapshot() {
		writeSample(b, c.v.d.name, c.v.d.labels, e.values, "", "", e.v.Value())
	}
}

// Gauge is a value that goes up and down.
type Gauge struct{ f atomicFloat }

// Set replaces the value.
func (g *Gauge) Set(v float64) { g.f.set(v) }

// Add adds v, which may be negative.
func (g *Gauge) Add(v float64) { g.f.add(v) }

// Value returns the current value.
func (g *Gauge) Value() float64 { return g.f.load() }

// GaugeVec is a gauge family with fixed label names.
type GaugeVec struct{ v *vec[Gauge] }

// NewGaugeVec registers a gauge family.
func (r *Registry) NewGaugeVec(name, help string, labels ...string) *GaugeVec {
	return r.NewGaugeVecOpts(name, help, Opts{}, labels...)
}

// NewGaugeVecOpts is NewGaugeVec with options.
func (r *Registry) NewGaugeVecOpts(name, help string, o Opts, labels ...string) *GaugeVec {
	g := &GaugeVec{v: newVec(name, help, "gauge", labels, []Opts{o}, func() *Gauge { return new(Gauge) })}
	g.v.overflow = r.overflow.With(name)
	r.register(g)
	return g
}

// With returns the series for the label values, given in registration
// order.
func (g *GaugeVec) With(values ...string) *Gauge { return g.v.with(values) }

// Delete removes the series for the label values, so it is no longer
// exposed; a later With creates it again from zero. It is for gauges
// describing something that has gone away, such as a removed runtime
// repository, whose last value would otherwise linger and alert.
func (g *GaugeVec) Delete(values ...string) { g.v.delete(values) }

func (g *GaugeVec) desc() *desc { return g.v.desc() }

func (g *GaugeVec) write(b *bytes.Buffer) {
	for _, e := range g.v.snapshot() {
		writeSample(b, g.v.d.name, g.v.d.labels, e.values, "", "", e.v.Value())
	}
}

// Histogram counts observations into cumulative buckets.
//
// Invariants: counts has one slot per upper bound plus one for +Inf, each
// holding the observations that fell in that bucket only; the exposition
// sums them into cumulative counts and derives _count from the same sum, so
// _count always equals the +Inf bucket.
type Histogram struct {
	upper  []float64
	counts []atomic.Uint64
	sum    atomicFloat
}

// Observe records v. NaN is ignored.
func (h *Histogram) Observe(v float64) {
	if math.IsNaN(v) {
		return
	}
	i := sort.SearchFloat64s(h.upper, v) // first bound >= v, or len for +Inf
	h.counts[i].Add(1)
	h.sum.add(v)
}

// HistogramVec is a histogram family with fixed label names and buckets.
type HistogramVec struct {
	v     *vec[Histogram]
	upper []float64
	les   []string
}

// NewHistogramVec registers a histogram family with the given bucket upper
// bounds, which must be finite and strictly increasing; the +Inf bucket is
// implicit (a trailing +Inf is accepted and dropped).
func (r *Registry) NewHistogramVec(name, help string, buckets []float64, labels ...string) *HistogramVec {
	return r.NewHistogramVecOpts(name, help, buckets, Opts{}, labels...)
}

// NewHistogramVecOpts is NewHistogramVec with options.
func (r *Registry) NewHistogramVecOpts(name, help string, buckets []float64, o Opts, labels ...string) *HistogramVec {
	upper := slices.Clone(buckets)
	if n := len(upper); n > 0 && math.IsInf(upper[n-1], 1) {
		upper = upper[:n-1]
	}
	for i, u := range upper {
		if math.IsNaN(u) || math.IsInf(u, 0) || (i > 0 && u <= upper[i-1]) {
			panic(fmt.Sprintf("metrics: %s: buckets must be finite and strictly increasing", name))
		}
	}
	les := make([]string, len(upper)+1)
	for i, u := range upper {
		les[i] = formatFloat(u)
	}
	les[len(upper)] = "+Inf"
	h := &HistogramVec{upper: upper, les: les}
	h.v = newVec(name, help, "histogram", labels, []Opts{o}, func() *Histogram {
		return &Histogram{upper: upper, counts: make([]atomic.Uint64, len(upper)+1)}
	})
	h.v.overflow = r.overflow.With(name)
	r.register(h, "_bucket", "_sum", "_count")
	return h
}

// With returns the series for the label values, given in registration
// order.
func (h *HistogramVec) With(values ...string) *Histogram { return h.v.with(values) }

func (h *HistogramVec) desc() *desc { return h.v.desc() }

func (h *HistogramVec) write(b *bytes.Buffer) {
	d := &h.v.d
	for _, e := range h.v.snapshot() {
		var cum uint64
		for i := range e.v.counts {
			cum += e.v.counts[i].Load()
			writeSample(b, d.name+"_bucket", d.labels, e.values, "le", h.les[i], float64(cum))
		}
		writeSample(b, d.name+"_sum", d.labels, e.values, "", "", e.v.sum.load())
		writeSample(b, d.name+"_count", d.labels, e.values, "", "", float64(cum))
	}
}

// funcFamily is an unlabelled family whose value is read at scrape time.
type funcFamily struct {
	d desc
	f func() float64
}

func (f *funcFamily) desc() *desc { return &f.d }

func (f *funcFamily) write(b *bytes.Buffer) {
	writeSample(b, f.d.name, nil, nil, "", "", f.f())
}

// NewGaugeFunc registers an unlabelled gauge whose value f returns at
// scrape time. f must be safe for concurrent use and fast.
func (r *Registry) NewGaugeFunc(name, help string, f func() float64) {
	r.register(&funcFamily{d: desc{name: name, help: help, typ: "gauge"}, f: f})
}

// durationBuckets are histogram bounds in seconds for network calls, from
// 5ms to 1m.
var durationBuckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60}

// fastBuckets are histogram bounds in seconds for in-process work that
// usually finishes in well under a millisecond, from 100µs to 2.5s.
var fastBuckets = []float64{0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 1, 2.5}
