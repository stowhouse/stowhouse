package config

import "time"

// gc validates the gc block. Each cross-field check runs only when the field
// it compares against is itself valid, so one mistake is reported once.
func (v *validator) gc(g *GC) {
	switch g.Mode {
	case GCModeDryRun, GCModeDelete:
	default:
		v.add("gc.mode", "must be %s or %s, got %q", GCModeDryRun, GCModeDelete, g.Mode)
	}
	v.gcAtLeast("gc.interval", g.Interval, minGCInterval)
	minAgeOK := v.gcAtLeast("gc.min_age", g.MinAge, minGCMinAge)
	if minAgeOK && g.SweepDelay < g.MinAge {
		v.add("gc.sweep_delay", "must be at least min_age (%s), got %s", g.MinAge, g.SweepDelay)
	}
	v.gcAtLeast("gc.pin_ttl", g.PinTTL, minGCPinTTL)
	fenceOK := v.gcAtLeast("gc.delete_fence", g.DeleteFence, minGCDeleteFence)
	switch {
	case g.FenceMargin <= 0:
		v.add("gc.fence_margin", "must be positive")
	case fenceOK && g.FenceMargin > g.DeleteFence/2:
		v.add("gc.fence_margin", "must be at most half of delete_fence (%s), got %s", g.DeleteFence/2, g.FenceMargin)
	}
	if g.Batch < 1 || g.Batch > MaxGCBatch {
		v.add("gc.batch", "must be from 1 to %d, got %d", MaxGCBatch, g.Batch)
	}
	deleteFracOK := v.gcFraction("gc.max_delete_fraction", g.MaxDeleteFraction)
	if g.MaxDeleteBytes < 0 {
		v.add("gc.max_delete_bytes", "must not be negative; 0 means no byte limit")
	}
	if v.gcFraction("gc.max_window_fraction", g.MaxWindowFraction) && deleteFracOK &&
		g.MaxWindowFraction < g.MaxDeleteFraction {
		v.add("gc.max_window_fraction", "must be at least max_delete_fraction (%v), got %v", g.MaxDeleteFraction, g.MaxWindowFraction)
	}
	windowOK := g.BrakeWindow > 0
	if !windowOK {
		v.add("gc.brake_window", "must be positive")
	}
	switch {
	case g.History <= 0:
		v.add("gc.history", "must be positive")
	case windowOK && g.History < g.BrakeWindow:
		v.add("gc.history", "must be at least brake_window (%s), got %s", g.BrakeWindow, g.History)
	case fenceOK && g.History < g.DeleteFence:
		v.add("gc.history", "must be at least delete_fence (%s), got %s", g.DeleteFence, g.History)
	}
	if g.EnforceDrainTimeout <= 0 {
		v.add("gc.enforce_drain_timeout", "must be positive")
	}
	v.gcAtLeast("gc.scrub.interval", g.Scrub.Interval, minScrubInterval)
	if g.Scrub.BytesPerSecond < MinScrubBytesPerSecond {
		v.add("gc.scrub.bytes_per_second", "must be at least %d, got %d", MinScrubBytesPerSecond, g.Scrub.BytesPerSecond)
	}
}

// gcAtLeast reports whether d is at least floor, adding an error at path if
// not.
func (v *validator) gcAtLeast(path string, d Duration, floor time.Duration) bool {
	if d.Std() < floor {
		v.add(path, "must be at least %s, got %s", floor, d)
		return false
	}
	return true
}

// gcFraction reports whether f is in (0, 1], adding an error at path if not.
// NaN fails both comparisons and is refused.
func (v *validator) gcFraction(path string, f float64) bool {
	if !(f > 0 && f <= 1) {
		v.add(path, "must be greater than 0 and at most 1, got %v", f)
		return false
	}
	return true
}
