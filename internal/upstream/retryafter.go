package upstream

import (
	"net/http"
	"strconv"
	"strings"
	"time"
)

// maxRetryAfter caps how long an upstream's Retry-After keeps the circuit
// breaker open: a registry that asks for hours (or sends a date far
// ahead) still gets one probe request an hour.
const maxRetryAfter = time.Hour

// retryAfter reads the Retry-After header of a 429 or 503 response (RFC
// 9110 section 10.2.3): a number of seconds, or an HTTP date. It returns
// when the upstream asked to be asked again, capped at maxRetryAfter from
// now, and false for a missing, malformed or past value.
func retryAfter(h http.Header, now time.Time) (time.Time, bool) {
	v := strings.TrimSpace(h.Get("Retry-After"))
	if v == "" {
		return time.Time{}, false
	}
	var d time.Duration
	if secs, err := strconv.ParseInt(v, 10, 64); err == nil {
		if secs <= 0 {
			return time.Time{}, false
		}
		d = maxRetryAfter
		if secs < int64(maxRetryAfter/time.Second) {
			d = time.Duration(secs) * time.Second
		}
	} else {
		t, err := http.ParseTime(v)
		if err != nil || !t.After(now) {
			return time.Time{}, false
		}
		d = min(t.Sub(now), maxRetryAfter)
	}
	return now.Add(d), true
}
