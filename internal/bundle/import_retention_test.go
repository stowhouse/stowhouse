package bundle

import (
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/retention"
)

// TestImportNotRetentionEligible (S3): content written by an import is
// as young as the import for retention: within min_age of it, keep_last
// does not nominate the source's older version nor older_than its file,
// though by their own times both are past min_age; and an imported tag
// keeps its source's time (BUNDLE-3).
func TestImportNotRetentionEligible(t *testing.T) {
	s := importableSource(t)
	b := fullExport(s)
	cfg := importConfig(t, nil, map[string]string{
		"npm-internal": "retention: {keep_last: 1, protect: {dist_tags: []}}",
		"files":        "retention: {older_than: 1d}",
	})
	cfg.Retention.MinAge, cfg.Access.Resolution = config.Duration(time.Hour), config.Duration(time.Minute)
	tg := newTarget(t, cfg)
	// Retention runs on the database's clock: the import was half an
	// hour ago, the source's content is older than min_age.
	imported := time.Now().Add(-30 * time.Minute).Truncate(time.Microsecond)
	opts := tg.opts(s.pub)
	opts.SkipPublishPolicy, opts.Now = true, func() time.Time { return imported }
	if _, err := tg.importBytes(b, opts); err != nil {
		t.Fatal(err)
	}
	r, err := retention.New(retention.Options{Config: cfg.Retention, Store: tg.store,
		Repositories: func() []config.Repository { return cfg.Repositories }})
	if err != nil {
		t.Fatal(err)
	}
	run, err := r.Do(t.Context(), retention.Request{Mode: meta.RetentionModeDryRun, Trigger: retention.TriggerCLI})
	if err != nil {
		t.Fatal(err)
	}
	for _, sum := range run.Summary.Repos {
		if (sum.Repo == "npm-internal" || sum.Repo == "files") && (sum.Delete != 0 || sum.Considered == 0) {
			t.Errorf("%s: %+v; want nothing imported an hour ago nominated", sum.Repo, sum)
		}
	}
	// An imported tag keeps its source's time (oci_tag v2), so retention
	// ranks it as the source does; its manifest is still marked imported.
	src, err := s.store.RetentionOCIImage(t.Context(), "images", "app")
	if err != nil || len(src.Tags) != 1 {
		t.Fatalf("source tags = %+v, %v", src.Tags, err)
	}
	img, err := tg.store.RetentionOCIImage(t.Context(), "images", "app")
	if err != nil || len(img.Tags) != 1 || !img.Tags[0].UpdatedAt.Equal(src.Tags[0].UpdatedAt) || img.Tags[0].UpdatedAt.Equal(imported) {
		t.Errorf("imported tags = %+v, %v; want the source's time %v", img.Tags, err, src.Tags[0].UpdatedAt)
	}
}
