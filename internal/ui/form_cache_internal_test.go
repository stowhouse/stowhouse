package ui

import (
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/config"
)

// TestRemoteFormKeepsCache checks an edit through the form, which has no
// field for them, keeps a runtime proxy's cache budget, eviction schedule
// and retention block, and that the stored blocks are not aliased.
func TestRemoteFormKeepsCache(t *testing.T) {
	base := &admin.Repository{Name: "npm"}
	base.Config = config.Repository{Name: "npm", Format: config.FormatNPM, Type: config.TypeProxy,
		Cache:     &config.RepositoryCache{MaxBytes: 500, EvictInterval: config.Duration(5 * time.Minute)},
		Retention: &config.RepositoryRetention{DryRun: true, Protect: config.RetentionProtect{Versions: []string{"1.*"}}}}
	got, errs := remoteForm{URL: "https://up.example"}.spec(nil, base)
	if len(errs) != 0 {
		t.Fatalf("errors: %v", errs)
	}
	if got.Cache == nil || got.Cache.MaxBytes != 500 || got.CacheEvictInterval() != 5*time.Minute {
		t.Fatalf("cache = %+v, want it kept", got.Cache)
	}
	if got.Cache == base.Config.Cache {
		t.Error("the edit aliases the stored cache block")
	}
	// So is its retention block, whose protections and dry_run eviction
	// honours.
	if got.Retention == nil || !got.Retention.DryRun || len(got.Retention.Protect.Versions) != 1 || got.Retention == base.Config.Retention {
		t.Fatalf("retention = %+v, want it kept and not aliased", got.Retention)
	}
	if fresh, _ := (remoteForm{Name: "x", Format: config.FormatNPM, URL: "https://up.example"}).spec(nil, nil); fresh.Cache != nil || fresh.Retention != nil {
		t.Errorf("a new repository got a cache or retention block: %+v %+v", fresh.Cache, fresh.Retention)
	}
}
