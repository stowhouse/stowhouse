package meta

import (
	"context"
	"strings"
	"testing"
	"time"
)

// TestPostgresGenericClaimMigrationBackfill applies migration 0046 to a
// store holding generic files without claims, as the previous release left
// them: each path is claimed for its file's writer and time, and only those.
func TestPostgresGenericClaimMigrationBackfill(t *testing.T) {
	ctx := context.Background()
	pg := newTestPostgres(t)
	s := autoPin(pg)
	put := func(repo, name string, v *HostedVersion, claim bool) {
		t.Helper()
		p := HostedPublish{Repo: repo, Name: name, Version: v, Actor: "ci", Time: t0, Claim: claim}
		f := hostedFile(name, repo+name)
		if v != nil {
			f.Version = v.Version
		}
		p.Files = []HostedFile{f}
		if _, err := s.PutHosted(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	put("files", "acme/a.tgz", nil, false)
	put("files", "b.tgz", nil, false)
	put("pypi", "pkg", &HostedVersion{Version: "1.0"}, false)
	if _, err := s.ImportHostedClaim(ctx, HostedClaim{Repo: "files", Name: "b.tgz", ClaimedAt: t0.Add(-time.Hour), ClaimedBy: "first"}); err != nil {
		t.Fatal(err)
	}
	ms, err := loadMigrations(postgresMigrationFS, postgresMigrationDir)
	if err != nil {
		t.Fatal(err)
	}
	n := -1
	for i, mg := range ms {
		if strings.HasSuffix(mg.name, "_generic_name_claims.sql") {
			n = i
		}
	}
	if n < 0 {
		t.Fatal("no generic name claims migration")
	}
	for _, mg := range ms[n:] {
		if _, err := pg.pool.Exec(ctx, `DELETE FROM schema_migrations WHERE version = $1`, mg.version); err != nil {
			t.Fatal(err)
		}
	}
	if err := migrate(ctx, pg.pool.Pool, pg.schema, ms[:n+1]); err != nil {
		t.Fatal(err)
	}
	for _, later := range ms[n+1:] {
		if _, err := pg.pool.Exec(ctx, `INSERT INTO schema_migrations (version, name) VALUES ($1, $2)`, later.version, later.name); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.ListHostedClaimsIn(ctx, []string{"files", "pypi"})
	if err != nil {
		t.Fatal(err)
	}
	var have []string
	for _, c := range got {
		have = append(have, c.Repo+"/"+c.Name+" by "+c.ClaimedBy)
	}
	if want := []string{"files/acme/a.tgz by ci", "files/b.tgz by first"}; !sameSet(have, want) {
		t.Fatalf("claims after the backfill = %q, want %q", have, want)
	}
	if _, err := s.DeleteHostedFile(ctx, "files", "acme/a.tgz"); err != nil {
		t.Fatal(err)
	}
	if c, err := s.GetHostedClaim(ctx, "files", "acme/a.tgz"); err != nil || !c.ClaimedAt.Equal(t0.Truncate(time.Microsecond)) {
		t.Errorf("claim of the deleted path = %+v, %v", c, err)
	}
}
