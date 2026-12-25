package retention

import (
	"slices"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/trash"
)

// withTrash gives e a trash can over its repositories and clock and
// rebuilds its Retention.
func (e *env) withTrash(c config.Trash) {
	e.t.Helper()
	cfg := &config.Config{Trash: c}
	can, err := trash.New(trash.Options{Config: cfg, Store: e.store, Audit: e.rec, Now: e.clk.Now,
		Repository: func(name string) (config.Repository, bool) {
			i := slices.IndexFunc(e.repos, func(r config.Repository) bool { return r.Name == name })
			if i < 0 {
				return config.Repository{}, false
			}
			return e.repos[i], true
		}})
	if err != nil {
		e.t.Fatal(err)
	}
	e.trash = can
	e.build()
}

// TestRetentionDeletesGoToTrash: with the trash on, what a run deletes
// from a hosted repository is restorable, as the system's delete, and a
// restored version is not deleted again before retention.min_age has
// passed since the restore.
func TestRetentionDeletesGoToTrash(t *testing.T) {
	e := npmStaging(t, &config.RepositoryRetention{KeepLast: 5})
	e.withTrash(config.Trash{Enabled: true, Retention: config.Duration(7 * day)})
	rep := e.apply()
	if s := summary(t, rep, "staging"); s.Deleted != 25 {
		t.Fatalf("summary = %+v", s)
	}
	if got := e.versions("staging", "app"); len(got) != 5 {
		t.Fatalf("kept %v", got)
	}
	entries, err := e.store.ListTrash(t.Context(), meta.TrashFilter{Repo: "staging"})
	if err != nil || len(entries) != 25 {
		t.Fatalf("trash holds %d entries, %v; want the 25 versions deleted", len(entries), err)
	}
	for _, en := range entries {
		if en.Cause != meta.TrashCauseRetention || en.DeletedBy != meta.AuditPrincipalSystem || en.Kind != meta.TrashKindVersion ||
			en.Files != 1 || !en.ExpiresAt.Equal(en.DeletedAt.Add(7*day)) {
			t.Fatalf("entry = %+v", en)
		}
	}
	if ev := e.auditEvents(meta.ActionTrashMove); len(ev) != 25 || ev[0]["principal"] != meta.AuditPrincipalSystem || ev[0]["cause"] != meta.TrashCauseRetention {
		t.Errorf("%d trash_move events, first %v", len(ev), ev)
	}
	if ev := e.auditEvents(meta.ActionRetentionDelete); len(ev) != 25 {
		t.Errorf("%d retention_delete events: the trash must not replace them", len(ev))
	}

	// Somebody wants 1.0.03 back. The next run leaves it alone: it is
	// younger than retention.min_age again.
	i := slices.IndexFunc(entries, func(en meta.TrashEntry) bool { return en.Version == "1.0.03" })
	if _, err := e.trash.Restore(t.Context(), "alice", "staging", entries[i].ID); err != nil {
		t.Fatal(err)
	}
	e.apply()
	if got := e.versions("staging", "app"); !slices.Contains(got, "1.0.03") || len(got) != 6 {
		t.Fatalf("a run right after the restore kept %v", got)
	}
	// Once min_age has passed the rule applies to it as to any version.
	e.clk.Advance(e.cfg.MinAge.Std() + time.Hour)
	e.apply()
	if got := e.versions("staging", "app"); slices.Contains(got, "1.0.03") {
		t.Fatalf("the restored version is exempt from retention for good: %v", got)
	}
}

// TestRetentionTrashOff: without the trash, or with it off for the
// repository, a retention delete leaves nothing behind.
func TestRetentionTrashOff(t *testing.T) {
	off := false
	for name, c := range map[string]struct {
		global bool
		repo   *config.RepositoryTrash
	}{
		"off":                    {false, nil},
		"off for the repository": {true, &config.RepositoryTrash{Enabled: &off}},
	} {
		t.Run(name, func(t *testing.T) {
			e := npmStaging(t, &config.RepositoryRetention{KeepLast: 5})
			e.repos[0].Trash = c.repo
			e.withTrash(config.Trash{Enabled: c.global, Retention: config.Duration(7 * day)})
			if s := summary(t, e.apply(), "staging"); s.Deleted != 25 {
				t.Fatalf("summary = %+v", s)
			}
			if entries, err := e.store.ListTrash(t.Context(), meta.TrashFilter{}); err != nil || len(entries) != 0 {
				t.Errorf("trash holds %d entries, %v", len(entries), err)
			}
			if ev := e.auditEvents(meta.ActionTrashMove); len(ev) != 0 {
				t.Errorf("%d trash_move events", len(ev))
			}
		})
	}
}
