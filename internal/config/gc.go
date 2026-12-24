package config

import "time"

// GC modes (ADR 0038). A dry run marks candidates and reports what it would
// delete without deleting anything; delete mode sweeps them.
const (
	GCModeDryRun = "dry-run"
	GCModeDelete = "delete"
)

// MaxGCBatch is the largest gc.batch.
const MaxGCBatch = 10000

// GC configures online blob garbage collection (ADR 0038, section 5). The
// block is read from the file only and applied on restart. It is validated
// whether or not Enabled is set, because `stowhouse gc` run by hand uses the
// same values.
type GC struct {
	// Enabled runs GC on a schedule, every Interval, on whichever replica
	// holds the GC lock. Off by default; `stowhouse gc` and the admin API
	// run it on demand either way. YAML key enabled.
	Enabled bool `yaml:"enabled"`
	// Mode is GCModeDryRun or GCModeDelete: what a scheduled run does.
	// YAML key mode. Default GCModeDryRun.
	Mode string `yaml:"mode"`
	// Interval is the time between scheduled runs; at least 1m. YAML key
	// interval. Default 24h.
	Interval Duration `yaml:"interval"`
	// MinAge is how old a blob must be before it can be a candidate; at
	// least 1h. YAML key min_age. Default 24h.
	MinAge Duration `yaml:"min_age"`
	// SweepDelay is how long a candidate must stay continuously
	// unreferenced before a delete run removes it; at least MinAge. YAML
	// key sweep_delay. Default 168h.
	SweepDelay Duration `yaml:"sweep_delay"`
	// PinTTL is the lifetime of a pin a write takes on a blob it is about
	// to reference; at least 1h. YAML key pin_ttl. Default 24h.
	PinTTL Duration `yaml:"pin_ttl"`
	// DeleteFence is the lifetime of a `deleting` row, which fences a
	// digest from new references while it is being deleted; at least 2m.
	// YAML key delete_fence. Default 1h.
	DeleteFence Duration `yaml:"delete_fence"`
	// FenceMargin is the safety margin kept before a `deleting` row
	// expires; positive and at most half of DeleteFence. YAML key
	// fence_margin. Default 10m.
	FenceMargin Duration `yaml:"fence_margin"`
	// Batch is the number of candidates per sweep batch, from 1 to
	// MaxGCBatch. YAML key batch. Default 500.
	Batch int `yaml:"batch"`
	// MaxDeleteFraction is the per-run brake: a run that would delete more
	// than this fraction of the listed blobs stops unless forced. Greater
	// than 0 and at most 1. YAML key max_delete_fraction. Default 0.25.
	MaxDeleteFraction float64 `yaml:"max_delete_fraction"`
	// MaxDeleteBytes is the per-run brake on bytes deleted; not negative,
	// and 0 means unset. YAML key max_delete_bytes. Default 0.
	MaxDeleteBytes int64 `yaml:"max_delete_bytes"`
	// MaxWindowFraction is the cumulative brake: the fraction of the listed
	// blobs that the runs within BrakeWindow may delete together. Greater
	// than 0, at most 1 and at least MaxDeleteFraction. YAML key
	// max_window_fraction. Default 0.40.
	MaxWindowFraction float64 `yaml:"max_window_fraction"`
	// BrakeWindow is the window the cumulative brake sums over; positive.
	// YAML key brake_window. Default 168h.
	BrakeWindow Duration `yaml:"brake_window"`
	// History is how long gc_runs and gc_deleted rows are kept; at least
	// BrakeWindow and at least DeleteFence. YAML key history. Default 720h.
	History Duration `yaml:"history"`
	// EnforceDrainTimeout bounds how long the run that first switches on
	// blob reference enforcement waits for transactions that began before
	// the switch to end; a run that times out deletes nothing (the next
	// run proceeds). Positive. YAML key enforce_drain_timeout. Default 2m.
	EnforceDrainTimeout Duration `yaml:"enforce_drain_timeout"`
	// Scrub is the background integrity scrub. YAML key scrub.
	Scrub Scrub `yaml:"scrub"`
}

// MinScrubBytesPerSecond is the smallest gc.scrub.bytes_per_second: slower
// than this, one large object holds an object store connection open for
// longer than servers keep a slow one.
const MinScrubBytesPerSecond = 1 << 20

// Scrub configures the background blob integrity scrub (ADR 0080): one
// replica at a time reads every referenced blob back and compares its
// content with its digest. It reports; it changes no blob.
type Scrub struct {
	// Enabled runs the scrub on the replica that holds its lock. Off by
	// default: it reads the whole store once per Interval, which an object
	// store may charge for. `stowhouse gc check -verify` works either way.
	// YAML key enabled.
	Enabled bool `yaml:"enabled"`
	// Interval is the least time from the start of one cycle over all
	// blobs to the start of the next; at least 1h. A cycle that takes
	// longer is followed by the next at once. YAML key interval. Default
	// 720h.
	Interval Duration `yaml:"interval"`
	// BytesPerSecond is the most the scrub reads, on average; at least
	// MinScrubBytesPerSecond. YAML key bytes_per_second. Default 10485760
	// (10 MiB/s, 26 TB in 30 days).
	BytesPerSecond int64 `yaml:"bytes_per_second"`
}

const (
	defaultGCInterval          = 24 * time.Hour
	defaultGCMinAge            = 24 * time.Hour
	defaultGCSweepDelay        = 168 * time.Hour
	defaultGCPinTTL            = 24 * time.Hour
	defaultGCDeleteFence       = time.Hour
	defaultGCFenceMargin       = 10 * time.Minute
	defaultGCBatch             = 500
	defaultGCMaxDeleteFraction = 0.25
	defaultGCMaxWindowFraction = 0.40
	defaultGCBrakeWindow       = 168 * time.Hour
	defaultGCHistory           = 720 * time.Hour
	defaultGCEnforceDrain      = 2 * time.Minute
	defaultScrubInterval       = 720 * time.Hour
	defaultScrubBytesPerSecond = 10 << 20

	minGCInterval    = time.Minute
	minGCMinAge      = time.Hour
	minGCPinTTL      = time.Hour
	minGCDeleteFence = 2 * time.Minute
	minScrubInterval = time.Hour
)

func defaultGC() GC {
	return GC{
		Mode:              GCModeDryRun,
		Interval:          Duration(defaultGCInterval),
		MinAge:            Duration(defaultGCMinAge),
		SweepDelay:        Duration(defaultGCSweepDelay),
		PinTTL:            Duration(defaultGCPinTTL),
		DeleteFence:       Duration(defaultGCDeleteFence),
		FenceMargin:       Duration(defaultGCFenceMargin),
		Batch:             defaultGCBatch,
		MaxDeleteFraction: defaultGCMaxDeleteFraction,
		MaxWindowFraction: defaultGCMaxWindowFraction,
		BrakeWindow:       Duration(defaultGCBrakeWindow),
		History:           Duration(defaultGCHistory),

		EnforceDrainTimeout: Duration(defaultGCEnforceDrain),
		Scrub:               Scrub{Interval: Duration(defaultScrubInterval), BytesPerSecond: defaultScrubBytesPerSecond},
	}
}

// DefaultGC returns the gc block's defaults, as a configuration file
// without one gets them.
func DefaultGC() GC { return defaultGC() }
