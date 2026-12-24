package upstream

import (
	"context"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// TestArtifactUpstreamModified: a fetch reports the upstream's
// Last-Modified when it is a usable date, and a cache hit reports none
// (the index does not keep it).
func TestArtifactUpstreamModified(t *testing.T) {
	past := t0.Add(-72 * time.Hour).Truncate(time.Second)
	for name, tt := range map[string]struct {
		header string
		want   time.Time
	}{
		"a past date":   {past.Format(http.TimeFormat), past},
		"none":          {"", time.Time{}},
		"not a date":    {"yesterday", time.Time{}},
		"in the future": {t0.Add(time.Hour).Format(http.TimeFormat), time.Time{}},
		"the epoch":     {time.Unix(0, 0).UTC().Format(http.TimeFormat), time.Time{}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, nil)
			f.handle(func(w http.ResponseWriter, _ *http.Request) {
				if tt.header != "" {
					w.Header().Set("Last-Modified", tt.header)
				}
				_, _ = io.WriteString(w, "bytes")
			})
			a, err := f.client.Artifact(context.Background(), artReq(t))
			if err != nil {
				t.Fatal(err)
			}
			_ = a.Body.Close()
			if a.Result != CacheMiss || !a.UpstreamModified.Equal(tt.want) {
				t.Errorf("fetch: result %s, UpstreamModified %v; want a miss and %v", a.Result, a.UpstreamModified, tt.want)
			}
			a, err = f.client.Artifact(context.Background(), artReq(t))
			if err != nil {
				t.Fatal(err)
			}
			_ = a.Body.Close()
			if a.Result != CacheHit || !a.UpstreamModified.IsZero() {
				t.Errorf("cache hit: result %s, UpstreamModified %v; want a hit and none", a.Result, a.UpstreamModified)
			}
		})
	}
}

func TestClientPathDate(t *testing.T) {
	f := newFixture(t, nil)
	got, err := f.client.PathDate(context.Background(), "pool/x.deb", blob.Sum([]byte("x")), t0.Add(400*time.Millisecond))
	if err != nil || !got.Equal(t0.Truncate(time.Second)) {
		t.Errorf("PathDate = %v, %v", got, err)
	}
	if _, err := f.client.PathDate(context.Background(), "", blob.Sum([]byte("x")), t0); err == nil {
		t.Error("PathDate without a path: no error")
	}
}
