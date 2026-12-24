package retention

import (
	"slices"
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

func TestRaceComputedLatestShifts(t *testing.T) {
	// No "latest" dist-tag: npm computes it (2.0.0). An admin deletes
	// 2.0.0 between plan and apply, which makes 1.5.0, nominated by the
	// plan, what npm now resolves: the apply keeps it.
	e := newEnv(t, hostedRepo("staging", config.FormatNPM, &config.RepositoryRetention{KeepLast: 1,
		Protect: config.RetentionProtect{DistTags: &config.RetentionDistTags{Tags: []string{}}}}))
	e.publish("staging", "app", "2.0.0", 40*day)
	e.publish("staging", "app", "1.5.0", 30*day)
	e.publish("staging", "app", "1.0.0", 20*day)
	e.publish("staging", "app", "0.9.0", 10*day)
	rep := e.race(meta.RetentionKindVersion, "1.5.0", func() {
		if _, err := e.store.DeleteHostedVersion(t.Context(), "staging", "app", "2.0.0"); err != nil {
			t.Fatal(err)
		}
	})
	if got := e.versions("staging", "app"); !slices.Contains(got, "1.5.0") || slices.Contains(got, "1.0.0") {
		t.Fatalf("kept %v", got)
	}
	if got := keptReasons(t, e, rep); !slices.Equal(got, []string{"1.5.0 latest"}) {
		t.Errorf("kept = %v", got)
	}
}
