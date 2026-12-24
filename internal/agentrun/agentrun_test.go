package agentrun

import (
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
)

func digest(i int) string { return strings.Repeat(string("0123456789"[i]), 64) }

// TestLifetime: the default and what is asked for are held to the ceilings
// and to what the parent has left.
func TestLifetime(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for _, tt := range []struct {
		name, in string
		tokenMax time.Duration
		parent   time.Duration // 0: never ends
		want     time.Duration // 0: refused
	}{
		{"default", "", 0, 0, time.Hour},
		{"asked", "90m", 0, 0, 90 * time.Minute},
		{"the longest", "24h", 0, 0, 24 * time.Hour},
		{"the shortest", "1m", 0, 0, time.Minute},
		{"too long", "25h", 0, 0, 0},
		{"too short", "59s", 0, 0, 0},
		{"negative", "-1h", 0, 0, 0},
		{"zero", "0", 0, 0, 0},
		{"nonsense", "soon", 0, 0, 0},
		{"default over the maximum of tokens", "", 30 * time.Minute, 0, 30 * time.Minute},
		{"asked over the maximum of tokens", "45m", 30 * time.Minute, 0, 0},
		{"default past the parent", "", 0, 10 * time.Minute, 10 * time.Minute},
		{"asked past the parent", "2h", 0, 10 * time.Minute, 10 * time.Minute},
		{"a parent that lasts", "2h", 0, 10 * time.Hour, 2 * time.Hour},
	} {
		c := &config.Config{}
		c.Auth.AgentRuns = config.AgentRuns{DefaultLifetime: config.Duration(time.Hour), MaxLifetime: config.Duration(24 * time.Hour)}
		c.Auth.MaxTokenLifetime = config.Duration(tt.tokenMax)
		var parent time.Time
		if tt.parent != 0 {
			parent = now.Add(tt.parent)
		}
		ends, err := New(Options{Config: c}).lifetime(tt.in, now, parent)
		if (err != nil) != (tt.want == 0) || err == nil && ends.Sub(now) != tt.want {
			t.Errorf("%s: %v, %v; want %v", tt.name, ends.Sub(now), err, tt.want)
		}
	}
}
