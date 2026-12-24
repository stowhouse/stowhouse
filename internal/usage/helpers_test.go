package usage

import (
	"bytes"
	"io"
	"log/slog"
	"sync"

	"github.com/stowhouse/stowhouse/internal/metrics"
)

func testLogger(w io.Writer) *slog.Logger {
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

func scrape(r *metrics.Registry) string {
	var b bytes.Buffer
	r.WriteTo(&b)
	return b.String()
}

// syncBuffer is a bytes.Buffer safe for a background writer.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
