package load

import (
	"math"
	"time"
)

// Histogram buckets: bucket 0 holds durations up to histFloor, bucket i
// (1..histBuckets-2) those up to histFloor * histGrowth^i, and the last
// bucket everything longer. With 8 buckets per doubling a quantile is
// within about 9% of the true value, from 50 µs to about 14 minutes.
const (
	histFloor     = 50 * time.Microsecond
	histPerDouble = 8
	histBuckets   = 24*histPerDouble + 2
)

var histGrowth = math.Pow(2, 1.0/histPerDouble)

// Histogram counts durations in logarithmic buckets. The zero value is
// empty and ready to use. It is not safe for concurrent use: Run keeps one
// per worker and merges them.
type Histogram struct {
	counts [histBuckets]int64
	n      int64
	max    time.Duration
}

// bucketOf returns the bucket d falls in.
func bucketOf(d time.Duration) int {
	if d <= histFloor {
		return 0
	}
	i := int(math.Ceil(math.Log(float64(d)/float64(histFloor)) / math.Log(histGrowth)))
	return min(max(i, 1), histBuckets-1)
}

// upper returns bucket i's upper bound.
func upper(i int) time.Duration {
	return time.Duration(float64(histFloor) * math.Pow(histGrowth, float64(i)))
}

// Record adds one duration.
func (h *Histogram) Record(d time.Duration) {
	h.counts[bucketOf(d)]++
	h.n++
	h.max = max(h.max, d)
}

// Merge adds every duration in x.
func (h *Histogram) Merge(x *Histogram) {
	for i, c := range x.counts {
		h.counts[i] += c
	}
	h.n += x.n
	h.max = max(h.max, x.max)
}

// Count is the number of durations recorded.
func (h *Histogram) Count() int64 { return h.n }

// Max is the longest duration recorded.
func (h *Histogram) Max() time.Duration { return h.max }

// Quantile returns an upper bound of the q-quantile (0 < q <= 1): the
// upper bound of the bucket holding it, never more than Max (and Max for
// the last, unbounded bucket). It is 0 for an empty histogram.
func (h *Histogram) Quantile(q float64) time.Duration {
	if h.n == 0 {
		return 0
	}
	rank := int64(math.Ceil(q * float64(h.n)))
	rank = min(max(rank, 1), h.n)
	var seen int64
	for i, c := range h.counts {
		seen += c
		if seen >= rank {
			if i == histBuckets-1 {
				return h.max
			}
			return min(upper(i), h.max)
		}
	}
	return h.max
}
