package jobs

import (
	"context"
	"log/slog"
	"time"
)

// RunCollector calls collect every interval until ctx is done: the Run of
// a garbage collector whose CollectOnce is collect. A failure is logged as
// a warning "<what> failed", unless ctx ended, and retried on the next
// tick; a collection that removed something is logged as "<what>" with
// the count.
func RunCollector(ctx context.Context, interval time.Duration, log *slog.Logger, what string,
	collect func(context.Context) (removed int64, ran bool, err error)) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		removed, _, err := collect(ctx)
		switch {
		case err != nil && ctx.Err() == nil:
			log.LogAttrs(ctx, slog.LevelWarn, what+" failed", slog.String("error", err.Error()))
		case removed > 0:
			log.LogAttrs(ctx, slog.LevelInfo, what, slog.Int64("removed", removed))
		}
	}
}
