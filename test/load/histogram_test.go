package load

import (
	"testing"
	"time"
)

func TestHistogramEmpty(t *testing.T) {
	var h Histogram
	if h.Count() != 0 || h.Max() != 0 || h.Quantile(0.99) != 0 {
		t.Fatalf("empty histogram: count %d max %v p99 %v", h.Count(), h.Max(), h.Quantile(0.99))
	}
}

func TestHistogramQuantiles(t *testing.T) {
	var h Histogram
	// 1..1000 ms.
	for i := 1; i <= 1000; i++ {
		h.Record(time.Duration(i) * time.Millisecond)
	}
	if h.Count() != 1000 || h.Max() != time.Second {
		t.Fatalf("count %d max %v", h.Count(), h.Max())
	}
	for _, c := range []struct {
		q    float64
		want time.Duration
	}{{0.5, 500 * time.Millisecond}, {0.99, 990 * time.Millisecond}, {0.001, time.Millisecond}} {
		got := h.Quantile(c.q)
		// An upper bound within one bucket (about 9%).
		if got < c.want || float64(got) > float64(c.want)*1.1 {
			t.Errorf("Quantile(%v) = %v, want %v to +10%%", c.q, got, c.want)
		}
	}
	if got := h.Quantile(1); got != time.Second {
		t.Errorf("Quantile(1) = %v, want the max", got)
	}
	// Out-of-range q is clamped.
	if got := h.Quantile(0); got != h.Quantile(0.001) {
		t.Errorf("Quantile(0) = %v", got)
	}
	if got := h.Quantile(2); got != time.Second {
		t.Errorf("Quantile(2) = %v", got)
	}
}

func TestHistogramExtremes(t *testing.T) {
	var h Histogram
	h.Record(0)
	h.Record(time.Microsecond)
	if got := h.Quantile(1); got != time.Microsecond {
		t.Errorf("tiny durations: Quantile(1) = %v, want the max", got)
	}
	h.Record(time.Hour)
	if got := h.Quantile(1); got != time.Hour {
		t.Errorf("Quantile(1) with an hour = %v", got)
	}
	if bucketOf(time.Hour) != histBuckets-1 || bucketOf(histFloor) != 0 || bucketOf(histFloor+1) != 1 {
		t.Errorf("buckets: hour %d, min %d, just over %d", bucketOf(time.Hour), bucketOf(histFloor), bucketOf(histFloor+1))
	}
	// Each bucket's upper bound covers the durations it holds.
	for _, d := range []time.Duration{51 * time.Microsecond, time.Millisecond, 7 * time.Second} {
		if i := bucketOf(d); upper(i) < d || (i > 0 && upper(i-1) >= d) {
			t.Errorf("%v in bucket %d, bounds (%v, %v]", d, i, upper(i-1), upper(i))
		}
	}
}

func TestHistogramMerge(t *testing.T) {
	var a, b Histogram
	a.Record(time.Millisecond)
	b.Record(time.Second)
	b.Record(time.Second)
	a.Merge(&b)
	if a.Count() != 3 || a.Max() != time.Second {
		t.Fatalf("merged: count %d max %v", a.Count(), a.Max())
	}
	if got := a.Quantile(0.3); got > 2*time.Millisecond {
		t.Errorf("merged Quantile(0.3) = %v", got)
	}
}
