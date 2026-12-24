package retention

import (
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// armedNow runs a delete run and reports whether the staging block was
// armed for it.
func (e *env) armedNow(repo string) bool {
	e.t.Helper()
	return summary(e.t, e.mustRun(meta.RetentionModeDelete, false), repo).Armed
}

func TestArmingRemovedBlockRearms(t *testing.T) {
	e := npmStaging(t, &config.RepositoryRetention{KeepLast: 5})
	e.cfg.MaxDeleteFraction = 1
	e.build()
	block := e.repos[0].Retention
	e.mustRun(meta.RetentionModeDryRun, false)
	e.clk.Advance(e.cfg.ArmAfter.Std() + time.Minute)
	// The block is removed for a run, then added back unchanged: it must
	// be armed again from scratch.
	e.repos[0].Retention = nil
	e.mustRun(meta.RetentionModeDryRun, false)
	e.repos[0].Retention = block
	if e.armedNow("staging") {
		t.Fatal("a block removed and added back kept its old arming")
	}
	if got := len(e.versions("staging", "app")); got != 30 {
		t.Fatalf("an unarmed block deleted: %d left", got)
	}
}

func TestArmingHashCoversContext(t *testing.T) {
	for name, change := range map[string]func(e *env){
		"min_age": func(e *env) { e.cfg.MinAge = config.Duration(48 * time.Hour); e.build() },
		"immutable tags": func(e *env) {
			e.repos[0].OCI = &config.OCISettings{ImmutableTags: []string{"v*"}}
		},
		"type": func(e *env) { e.repos[0].Type = config.TypeProxy },
	} {
		t.Run(name, func(t *testing.T) {
			e := ociEnv(t, &config.RepositoryRetention{UnusedFor: 0, KeepLastTags: 1})
			r := e.r
			before := r.armHash(e.repos[0])
			change(e)
			if e.r.armHash(e.repos[0]) == before {
				t.Errorf("changing %s kept the arming hash", name)
			}
		})
	}
}
