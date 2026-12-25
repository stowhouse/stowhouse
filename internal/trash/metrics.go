package trash

import (
	"sync"

	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/metrics"
)

// trashMetrics are the trash metrics (ADR 0137). A nil *trashMetrics
// records nothing.
type trashMetrics struct {
	entries  *metrics.GaugeVec
	bytes    *metrics.GaugeVec
	movedN   *metrics.CounterVec
	restores *metrics.CounterVec
	purges   *metrics.CounterVec

	mu    sync.Mutex
	shown map[string]bool // Repositories with gauge series.
}

func newMetrics(r *metrics.Registry) *trashMetrics {
	m := &trashMetrics{
		entries: r.NewGaugeVec("stowhouse_trash_entries",
			"Deleted versions and files a repository holds in the trash, restorable until they expire or are purged.", "repo"),
		bytes: r.NewGaugeVec("stowhouse_trash_bytes",
			"Bytes of the files a repository holds in the trash. They count toward no quota and are kept from blob garbage collection.", "repo"),
		movedN: r.NewCounterVec("stowhouse_trash_moved_total",
			"Deletes that kept what they removed in the trash, by cause (admin, client or retention).", "cause"),
		restores: r.NewCounterVec("stowhouse_trash_restored_total", "Trash entries restored."),
		purges: r.NewCounterVec("stowhouse_trash_purged_total",
			"Trash entries deleted for good, by reason (expired, manual or emptied).", "reason"),
		shown: map[string]bool{},
	}
	for _, c := range meta.TrashCauses {
		m.movedN.With(c)
	}
	m.restores.With()
	for _, why := range []string{PurgeExpired, PurgeManual, PurgeEmptied} {
		m.purges.With(why)
	}
	return m
}

func (m *trashMetrics) moved(cause string) {
	if m != nil {
		m.movedN.With(cause).Inc()
	}
}

func (m *trashMetrics) restored() {
	if m != nil {
		m.restores.With().Inc()
	}
}

func (m *trashMetrics) purged(why string) {
	if m != nil {
		m.purges.With(why).Inc()
	}
}

// show sets the gauges to us and removes the series of repositories that
// hold nothing any more.
func (m *trashMetrics) show(us []meta.TrashUsage) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := make(map[string]bool, len(us))
	for _, u := range us {
		now[u.Repo] = true
		m.entries.With(u.Repo).Set(float64(u.Entries))
		m.bytes.With(u.Repo).Set(float64(u.Bytes))
	}
	for repo := range m.shown {
		if !now[repo] {
			m.entries.Delete(repo)
			m.bytes.Delete(repo)
		}
	}
	m.shown = now
}
