package meta

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

// TestPostgresOCIClaimMigrationBackfill removes the claims of a store
// holding oci content of every kind that holds a name, applies the claims
// migration (0027) and its index (0028) again, and checks each name is claimed for its oldest
// writer; the claim of a hosted package is untouched.
func TestPostgresOCIClaimMigrationBackfill(t *testing.T) {
	ctx := context.Background()
	pg := newTestPostgres(t)
	s := autoPin(pg)
	later := t0.Add(time.Hour)
	// "app": a link by ci at t0, then a manifest by other, later.
	ociLink(t, s, "oci", "app", "backfill layer")
	if _, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: ociManifest("app", "backfill manifest"), Actor: "other", Time: later}); err != nil {
		t.Fatal(err)
	}
	// "bare": a manifest only. "open": an upload session only.
	if _, err := s.PutOCIManifest(ctx, OCIManifestPut{Manifest: ociManifest("bare", "backfill index"), Actor: "other", Time: later}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateOCIUpload(ctx, OCIUpload{ID: "backfill-u1", Repo: "oci", Name: "open", CreatedBy: "pusher", CreatedAt: later,
		ExpiresAt: later.Add(time.Hour)}, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ImportHostedClaim(ctx, HostedClaim{Repo: "npm", Name: "pkg", ClaimedAt: t0, ClaimedBy: "dev"}); err != nil {
		t.Fatal(err)
	}
	ms, err := loadMigrations(postgresMigrationFS, postgresMigrationDir)
	if err != nil {
		t.Fatal(err)
	}
	n := -1
	for i, mg := range ms {
		if strings.HasSuffix(mg.name, "_oci_name_claims.sql") {
			n = i
		}
	}
	if n < 0 || n+1 >= len(ms) || !strings.HasSuffix(ms[n+1].name, "_oci_uploads_repo_name.sql") {
		t.Fatal("no oci name claims migration followed by its index migration")
	}
	// As the previous release left it: content, and no claim of it.
	pgExec(t, pg, `DELETE FROM hosted_names WHERE repo = 'oci'; DROP INDEX oci_uploads_repo_name;
		DELETE FROM schema_migrations WHERE version >= `+fmt.Sprint(ms[n].version))
	if ok, err := s.HasOCIName(ctx, "oci", "open"); err != nil || ok {
		t.Fatalf("before the backfill, a name with only a session = %v, %v", ok, err)
	}
	if err := migrate(ctx, pg.pool.Pool, pg.schema, ms[:n+2]); err != nil {
		t.Fatal(err)
	}
	for _, later := range ms[n+2:] {
		if _, err := pg.pool.Exec(ctx, `INSERT INTO schema_migrations (version, name) VALUES ($1, $2)`, later.version, later.name); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.ListHostedClaimsIn(ctx, []string{"oci", "npm"})
	if err != nil {
		t.Fatal(err)
	}
	var have []string
	for _, c := range got {
		have = append(have, fmt.Sprintf("%s/%s by %s at %s", c.Repo, c.Name, c.ClaimedBy, c.ClaimedAt.UTC().Format(time.RFC3339)))
	}
	at := func(x time.Time) string { return x.UTC().Format(time.RFC3339) }
	want := []string{
		"oci/app by ci at " + at(t0),
		"oci/bare by other at " + at(later),
		"oci/open by pusher at " + at(later),
		"npm/pkg by dev at " + at(t0),
	}
	if !sameSet(have, want) {
		t.Fatalf("claims after the backfill = %q, want %q", have, want)
	}
	// Deleted afterwards, a name pushed before the upgrade stays claimed.
	if _, err := s.DeleteOCIManifest(ctx, OCIManifestDelete{Repo: "oci", Name: "bare", Digest: ociManifest("bare", "backfill index").Digest}); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.HasOCIName(ctx, "oci", "bare"); err != nil || !ok {
		t.Fatalf("a deleted name after the backfill = %v, %v", ok, err)
	}
}
