package meta

import (
	"context"
	"testing"
	"time"
)

// testRetentionTrackingRestart checks SetAccessTracking: recording it on
// while on, or off, keeps the tracking start; turning it on after it was
// off moves the start to now, so the gap does not count as unused time.
func testRetentionTrackingRestart(t *testing.T, s Store) {
	ctx := context.Background()
	start, err := s.AccessTrackingSince(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, on := range []bool{true, false} {
		got, err := s.SetAccessTracking(ctx, on)
		if err != nil || !got.Equal(start) {
			t.Fatalf("SetAccessTracking(%t) = %v, %v; want the start %v kept", on, got, err, start)
		}
	}
	time.Sleep(10 * time.Millisecond)
	restarted, err := s.SetAccessTracking(ctx, true)
	if err != nil || !restarted.After(start) {
		t.Fatalf("turning tracking back on = %v, %v; want after %v", restarted, err, start)
	}
	if now, _ := s.AccessTrackingSince(ctx); !now.Equal(restarted) {
		t.Errorf("AccessTrackingSince = %v, want %v", now, restarted)
	}
	if again, _ := s.SetAccessTracking(ctx, true); !again.Equal(restarted) {
		t.Errorf("a second start moved the tracking start: %v", again)
	}
}
