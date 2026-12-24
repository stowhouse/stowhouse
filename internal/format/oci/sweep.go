package oci

import (
	"context"
	"log/slog"
	"time"

	"github.com/stowhouse/stowhouse/internal/jobs"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// SweepUploads deletes expired upload sessions from store every interval
// until ctx ends. Every replica runs it: the delete is idempotent, so no
// lock is needed, and an expired session is unknown to every request
// whether or not it has been swept. The chunks of a swept session stay in
// the blob store for blob garbage collection.
func SweepUploads(ctx context.Context, store meta.OCIWrites, interval time.Duration, log *slog.Logger, rec *jobs.Recorder) {
	if interval <= 0 {
		return
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		n, err := SweepUploadsOnce(ctx, store, rec)
		switch {
		case err != nil && ctx.Err() == nil:
			log.ErrorContext(ctx, "oci: sweeping expired uploads", "err", err)
		case n > 0:
			log.InfoContext(ctx, "oci: swept expired uploads", "removed", n)
		}
	}
}

// SweepUploadsOnce is one sweep; it returns how many sessions it deleted.
func SweepUploadsOnce(ctx context.Context, store meta.OCIWrites, rec *jobs.Recorder) (int, error) {
	start := time.Now()
	n, err := store.DeleteExpiredOCIUploads(ctx, start)
	rec.Done(ctx, jobs.UploadSweep, start, err)
	return n, err
}
