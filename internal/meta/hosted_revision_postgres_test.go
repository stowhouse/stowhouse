package meta

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/coord"
)

// TestPostgresHostedRevisionMigrationBackfill rolls the revision
// migration (0037) back on a store holding files, deletion and import
// audit events and promotions, applies it again, and checks each
// repository's marker is what its indexes were dated by before: the
// newest of its files, its deletions and imports in the audit log and
// the promotions into or out of it.
func TestPostgresHostedRevisionMigrationBackfill(t *testing.T) {
	ctx := context.Background()
	pg := newTestPostgres(t)
	s := autoPin(pg)
	put := func(repo, name string, at time.Time) []HostedFile {
		t.Helper()
		return publishForPromotion(t, s, repo, name, "1.0", "ci", at, name+"/1.0/f", repo+name)
	}
	put("files", "a", t0)
	put("files", "b", t0.Add(time.Hour))
	put("deleted", "a", t0)
	put("imported", "a", t0)
	put("quiet", "a", t0)
	src := put("source", "lib", t0)
	p := promotion(s, "source", "target", "lib", "1.0", src)
	p.Time = t0.Add(5 * time.Hour)
	if _, err := s.PromoteHosted(ctx, p); err != nil {
		t.Fatal(err)
	}
	for _, e := range []AuditEvent{
		{Time: t0.Add(2 * time.Hour), Repo: "deleted", Action: ActionHostedDelete},
		{Time: t0.Add(time.Hour), Repo: "deleted", Action: ActionHostedDelete},
		{Time: t0.Add(3 * time.Hour), Repo: "imported", Action: ActionImport},
		// Not a change to the files: a serve does not date an index.
		{Time: t0.Add(9 * time.Hour), Repo: "quiet", Action: ActionServe},
		// A repository holding no file any more.
		{Time: t0.Add(4 * time.Hour), Repo: "emptied", Action: ActionHostedDelete},
	} {
		e.Coordinates = coord.Coordinates{Ecosystem: "rpm", Name: "a", Version: "1.0"}
		if _, err := s.AppendAudit(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	ms, err := loadMigrations(postgresMigrationFS, postgresMigrationDir)
	if err != nil {
		t.Fatal(err)
	}
	n := -1
	for i, mg := range ms {
		if strings.HasSuffix(mg.name, "_hosted_revisions.sql") {
			n = i
		}
	}
	if n < 0 {
		t.Fatal("no revision migration")
	}
	pgExec(t, pg, `DROP TRIGGER hosted_files_revision_ins ON hosted_files; DROP TRIGGER hosted_files_revision_upd ON hosted_files;
		DROP TRIGGER hosted_files_revision_del ON hosted_files;
		DROP FUNCTION hosted_revision_track(); DROP FUNCTION hosted_revision_advance(text, timestamptz);
		DROP TABLE hosted_revisions;
		DELETE FROM schema_migrations WHERE version >= `+fmt.Sprint(ms[n].version))
	// As TestPostgresUsageMigrationBackfill: only this migration is
	// applied again, and the rows of the later ones are put back.
	if err := migrate(ctx, pg.pool.Pool, pg.schema, ms[:n+1]); err != nil {
		t.Fatal(err)
	}
	for _, later := range ms[n+1:] {
		if _, err := pg.pool.Exec(ctx, `INSERT INTO schema_migrations (version, name) VALUES ($1, $2)`, later.version, later.name); err != nil {
			t.Fatal(err)
		}
	}
	if rows, v := schemaVersion(t, pg); rows != len(ms) || v != len(ms) {
		t.Fatalf("schema_migrations after the backfill: %d rows, max %d; want %d", rows, v, len(ms))
	}
	for repo, want := range map[string]time.Time{
		"files":    t0.Add(time.Hour),
		"deleted":  t0.Add(2 * time.Hour),
		"imported": t0.Add(3 * time.Hour),
		"quiet":    t0,
		"emptied":  t0.Add(4 * time.Hour),
		"source":   t0.Add(5 * time.Hour),
		"target":   t0.Add(5 * time.Hour),
		"none":     {},
	} {
		got, err := s.HostedRevision(ctx, repo)
		if err != nil {
			t.Fatal(err)
		}
		if want = us(want); !got.Equal(want) && (!want.IsZero() || !got.IsZero()) {
			t.Errorf("revision of %s after the backfill = %v, want %v", repo, got, want)
		}
	}
	// The triggers are back: a write advances the marker to the clock.
	began := us(time.Now())
	put("files", "c", t0)
	if got, err := s.HostedRevision(ctx, "files"); err != nil || got.Before(began) {
		t.Errorf("revision after a write following the backfill = %v, %v; want one from %v on", got, err, began)
	}
}

// TestPostgresHostedRevisionCommitOrder has concurrent writers publish
// into one repository with times in no order, some long past and some
// ahead, and a reader sample the marker throughout: it never sees it go
// back, and at the end it is no earlier than the newest file.
func TestPostgresHostedRevisionCommitOrder(t *testing.T) {
	ctx := context.Background()
	pg := newTestPostgres(t)
	s := autoPin(pg)
	const writers, each = 8, 12
	ahead := us(time.Now().Add(time.Hour))
	done := make(chan struct{})
	var back error
	var rd sync.WaitGroup
	rd.Go(func() {
		var last time.Time
		for {
			select {
			case <-done:
				return
			default:
			}
			at, err := s.HostedRevision(ctx, "busy")
			if err != nil {
				back = err
				return
			}
			if at.Before(last) {
				back = fmt.Errorf("the revision went back: %v after %v", at, last)
				return
			}
			last = at
		}
	})
	var wg sync.WaitGroup
	errs := make(chan error, writers)
	for w := range writers {
		wg.Go(func() {
			for i := range each {
				at := t0.Add(-time.Duration(w*each+i) * time.Hour)
				if w == 0 && i == each/2 {
					at = ahead
				}
				name := fmt.Sprintf("p%d-%d", w, i)
				f := hostedFile(name+"/1.0/f", name)
				f.CreatedAt, f.CreatedBy = at, "importer"
				if _, err := s.PutHosted(ctx, HostedPublish{Repo: "busy", Name: name, Version: &HostedVersion{Version: "1.0"},
					Files: []HostedFile{f}, KeepFileTimes: true, Actor: "ci", Time: at}); err != nil {
					errs <- err
					return
				}
				if i%3 == 0 {
					if _, err := s.DeleteHostedFile(ctx, "busy", f.Path); err != nil {
						errs <- err
						return
					}
				}
			}
		})
	}
	wg.Wait()
	close(done)
	rd.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if back != nil {
		t.Fatal(back)
	}
	if got, err := s.HostedRevision(ctx, "busy"); err != nil || got.Before(ahead) {
		t.Errorf("revision = %v, %v; want no earlier than the newest file (%v)", got, err, ahead)
	}
}
