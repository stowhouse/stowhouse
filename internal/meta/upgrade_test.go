package meta

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// The last migration of each of the previous minor releases (v0.8.0, v0.9.0
// and v0.10.0; ADR 0061 asks for two).
const (
	lastMigrationV08 = "0024_gc_pin_owner.sql"
	lastMigrationV09 = "0039_quota_net_change.sql"
	lastMigrationV10 = "0041_users.sql"
)

// TestReleasedMigrationsUnchanged pins the bytes of every migration a
// release has shipped. A database upgraded from that release has applied
// them under their numbers, so editing one only changes fresh installs and
// makes the two diverge: fix forward with a new migration. The record
// grows by one line per migration of each release (ADR 0061).
func TestReleasedMigrationsUnchanged(t *testing.T) {
	rec, err := os.ReadFile("testdata/released_migrations.sha256")
	if err != nil {
		t.Fatal(err)
	}
	ms, err := loadMigrations(postgresMigrationFS, postgresMigrationDir)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Fields(string(rec))
	if len(lines)%2 != 0 || len(lines)/2 > len(ms) {
		t.Fatalf("testdata/released_migrations.sha256 has %d fields for %d migrations", len(lines), len(ms))
	}
	for i := 0; i < len(lines); i += 2 {
		m := ms[i/2]
		sum := sha256.Sum256([]byte(m.sql))
		if lines[i+1] != m.name {
			t.Errorf("released migration %d is %s, want %s: a shipped migration cannot be renumbered or removed", i/2+1, m.name, lines[i+1])
		} else if got := hex.EncodeToString(sum[:]); got != lines[i] {
			t.Errorf("released migration %s changed (sha256 %s, released %s): a shipped migration cannot be edited, add a new one", m.name, got, lines[i])
		}
	}
}

// TestMigrateFromPreviousMinors builds the schema as v0.8.0, v0.9.0 and
// v0.10.0 left it, writes a row in each, and upgrades step by step to this build:
// the migrations apply cleanly on top of each release's schema, the rows
// survive, and the version table ends complete.
func TestMigrateFromPreviousMinors(t *testing.T) {
	ctx := context.Background()
	dsn := testDSN(t)
	s := openTestPostgres(t, dsn, newTestSchema(t, dsn))
	ms, err := loadMigrations(postgresMigrationFS, postgresMigrationDir)
	if err != nil {
		t.Fatal(err)
	}
	upTo := func(name string) []migration {
		for i, m := range ms {
			if m.name == name {
				return ms[:i+1]
			}
		}
		t.Fatalf("no migration %s", name)
		return nil
	}
	// Start from an empty schema, as a database that never saw this build.
	if _, err := s.pool.Exec(ctx, `DROP SCHEMA `+pgx.Identifier{s.schema}.Sanitize()+` CASCADE`); err != nil {
		t.Fatal(err)
	}
	audit := func(name string) string {
		return `INSERT INTO audit_log (occurred_at, repo, action, ecosystem, name, version, decision, rule, reason, dry_run, client_ip)
			VALUES (now(), 'npm', 'serve', 'npm', '` + name + `', '1.0.0', '', '', '', false, '10.0.0.1')`
	}
	for _, step := range []struct {
		release, last, row string
	}{
		{"v0.8", lastMigrationV08, "from-v08"},
		{"v0.9", lastMigrationV09, "from-v09"},
		{"v0.10", lastMigrationV10, "from-v10"},
	} {
		want := upTo(step.last)
		if err := migrate(ctx, s.pool.Pool, s.schema, want); err != nil {
			t.Fatalf("migrate to the %s schema: %v", step.release, err)
		}
		if rows, v := schemaVersion(t, s); rows != len(want) || v != len(want) {
			t.Fatalf("%s schema: %d rows, max %d; want %d", step.release, rows, v, len(want))
		}
		if _, err := s.pool.Exec(ctx, audit(step.row)); err != nil {
			t.Fatalf("a row of the %s schema: %v", step.release, err)
		}
		// A robot token as that release wrote it: no owner column.
		name := "token-" + step.row
		digest := sha256.Sum256([]byte(name))
		if _, err := s.pool.Exec(ctx, `INSERT INTO robot_tokens (name, sha256, repositories, scopes, paths, created_at, created_by)
			VALUES ($1, $2, '{*}', '{read,admin}', '{}', now(), 'automation')`, name, digest[:]); err != nil {
			t.Fatalf("a robot token of the %s schema: %v", step.release, err)
		}
	}
	// Users as v0.10.0 wrote them.
	if _, err := s.pool.Exec(ctx, `INSERT INTO users (kind, issuer, subject, role, created_at, last_sign_in_at)
		VALUES ('sso', 'https://idp', 'old-admin', 'admin', now(), now()), ('sso', 'https://idp', 'old-viewer', 'viewer', now(), now())`); err != nil {
		t.Fatal(err)
	}
	// A local user from long before, with a session.
	if _, err := s.pool.Exec(ctx, `INSERT INTO users (kind, username, password_hash, role, created_at)
		VALUES ('local', 'old-local', 'x', 'admin', now() - interval '3 years')`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(ctx, oldSessionInsert, hashOf("before the upgrade"), "old-local"); err != nil {
		t.Fatal(err)
	}
	storage := auditStorage(t, s)
	if err := migrate(ctx, s.pool.Pool, s.schema, ms); err != nil {
		t.Fatalf("migrate from v0.10 to this build: %v", err)
	}
	if got := auditStorage(t, s); got != storage {
		t.Errorf("the upgrade changed how audit_log is stored: %s, was %s; it may be huge", got, storage)
	}
	if rows, v := schemaVersion(t, s); rows != len(ms) || v != len(ms) {
		t.Fatalf("after the upgrade: %d rows, max %d; want %d", rows, v, len(ms))
	}
	got, err := s.ListAudit(ctx, AuditFilter{})
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, e := range got {
		names[e.Coordinates.Name] = true
	}
	if len(got) != 3 || !names["from-v08"] || !names["from-v09"] || !names["from-v10"] {
		t.Errorf("audit rows after the upgrade = %+v, want the v0.8, v0.9 and v0.10 rows", got)
	}
	for _, e := range got {
		if e.OwnerUserID != 0 {
			t.Errorf("an audit row of an older release has an owner: %+v", e)
		}
	}
	oldReplicaAudit(t, s)
	oldReplicaRoles(t, s)
	oldReplicaDeletedUser(t, s)
	oldReplicaArtifacts(t, s)
	oldReplicaRotation(t, s)
	oldReplicaRanges(t, s)
	oldReplicaMFA(t, s)
	oldReplicaSessions(t, s)

	// Migration 0041 (ADR 0062): the old releases' robot tokens read back
	// as service tokens, active, found by digest as the authenticator
	// loads them, and no user's revoke-all touches them.
	u, err := s.CreateLocalUser(ctx, User{Kind: UserLocal, Username: "ada", PasswordHash: "x", Role: UserRoleAdmin, CreatedAt: time.Now()})
	if err != nil {
		t.Fatalf("a user after the upgrade: %v", err)
	}
	if revoked, err := s.RevokeRobotTokensByOwner(ctx, u.ID, time.Now()); err != nil || len(revoked) != 0 {
		t.Errorf("revoke-all of a new user = %+v, %v; want no old token", revoked, err)
	}
	tokens, _, err := s.ListRobotTokens(ctx)
	if err != nil || len(tokens) != 3 {
		t.Fatalf("robot tokens after the upgrade = %+v, %v", tokens, err)
	}
	for _, tk := range tokens {
		byDigest, err := s.GetRobotTokenByDigest(ctx, tk.SHA256)
		if err != nil || tk.OwnerUserID != 0 || tk.Grants != nil || byDigest.OwnerUserID != 0 || !tk.Active(time.Now()) || byDigest.Name != tk.Name {
			t.Errorf("old token %s after the upgrade = %+v (by digest %+v, %v); want an active service token", tk.Name, tk, byDigest, err)
		}
	}
}

// oldReplicaRoles runs the statements v0.10.0 has for users, robot tokens
// and runtime repositories on the migrated schema (migration 0043), as a
// replica of it does during a rolling upgrade: its deletion of a repository
// removes the bindings, its sign-in stops the claim bindings, and it reads
// a token with grants as one with no repository and no scope.
func oldReplicaRoles(t *testing.T, s *Postgres) {
	t.Helper()
	ctx := context.Background()
	for subject, role := range map[string]string{"old-admin": UserRoleAdmin, "old-viewer": UserRoleViewer} {
		u, err := s.GetSSOUser(ctx, "https://idp", subject)
		if err != nil || u.Role != role || u.ClaimValues != nil || !u.ClaimsAsOf.IsZero() {
			t.Errorf("v0.10's user %s after the upgrade = %+v, %v", subject, u, err)
		}
	}
	rt := mkRuntimeRepo(t, s, "rt", 0)
	in := User{Issuer: "https://idp", Subject: "bob", Role: UserRoleNone, ClaimValues: []string{"team"}}
	bob, err := s.UpsertSSOUser(ctx, in, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	bind(t, s, ClaimSubject("https://idp", "team"), RepositoryAtRuntime, "rt", RepositoryPublisher)
	bind(t, s, UserSubject(bob.ID), RepositoryInFile, "npm", RepositoryReader)
	roles := func() map[string]RepositoryRole {
		_, b, err := s.GetUserRoles(ctx, bob.ID)
		if err != nil {
			t.Fatal(err)
		}
		return b.Resolve(fileNames("npm"))
	}
	if got := roles(); len(got) != 2 {
		t.Fatalf("roles = %v", got)
	}

	// v0.10's sign-in of the same person as a viewer.
	if _, err := s.pool.Exec(ctx, `INSERT INTO users
			(kind, issuer, subject, role, display_name, email, created_at, last_sign_in_at)
			VALUES ('sso', $1, $2, $3, $4, $5, $6, $6)
			ON CONFLICT (issuer, subject) WHERE kind = 'sso' DO UPDATE
				SET role = EXCLUDED.role, display_name = EXCLUDED.display_name, email = EXCLUDED.email,
					last_sign_in_at = EXCLUDED.last_sign_in_at
				WHERE users.disabled_at IS NULL`, "https://idp", "bob", "viewer", "", "", time.Now().Add(time.Minute)); err != nil {
		t.Fatalf("v0.10's sign-in on the migrated schema: %v", err)
	}
	if got := roles(); len(got) != 1 || got["npm"] != RepositoryReader {
		t.Errorf("roles after v0.10's sign-in = %v, want the user's own binding only", got)
	}
	if _, err := s.UpsertSSOUser(ctx, in, time.Now().Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}

	// v0.10's deletion of the repository, then the name again.
	countBindings(t, s, RepositoryAtRuntime, "rt", 1)
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var gen int64
	var spec []byte
	if err := tx.QueryRow(ctx, `UPDATE runtime_repository_generation SET generation = generation + 1
		RETURNING generation`).Scan(&gen); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRow(ctx, `DELETE FROM runtime_repositories WHERE name = $1 AND version = $2 RETURNING spec`, "rt", rt.Version).Scan(&spec); err != nil {
		t.Fatalf("v0.10's delete on the migrated schema: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	countBindings(t, s, RepositoryAtRuntime, "rt", 0)
	mkRuntimeRepo(t, s, "rt", 0)
	countBindings(t, s, RepositoryAtRuntime, "rt", 0)
	if got := roles(); len(got) != 1 || got["npm"] != RepositoryReader {
		t.Errorf("roles once the repository was created again = %v, want the file binding only", got)
	}

	// v0.10's read of a token with grants.
	if _, err := s.CreateRobotToken(ctx, RobotToken{Name: "grants", SHA256: hashOf("grants"), CreatedAt: time.Now(), CreatedBy: "bob",
		OwnerUserID: bob.ID, Grants: []RobotGrant{{Repositories: []string{"rt"}, Scopes: []string{"read", "write"}}}}); err != nil {
		t.Fatal(err)
	}
	var repos, scopes, paths []string
	if err := s.pool.QueryRow(ctx, `SELECT repositories, scopes, paths FROM robot_tokens WHERE name = 'grants'`).Scan(&repos, &scopes, &paths); err != nil ||
		repos == nil || scopes == nil || len(repos)+len(scopes) != 0 {
		t.Errorf("v0.10 reads a token with grants as %q %q, %v; want no repository and no scope", repos, scopes, err)
	}
	if _, err := s.pool.Exec(ctx, `DELETE FROM robot_tokens WHERE name = 'grants'`); err != nil {
		t.Fatal(err)
	}
}

// auditStorage describes how audit_log is stored: its file (a rewrite
// moves it to another), its indexes and its constraints (validating one
// scans the table).
func auditStorage(t *testing.T, s *Postgres) string {
	t.Helper()
	var out string
	if err := s.pool.QueryRow(context.Background(), `SELECT format('file %s, %s indexes, %s constraints', pg_relation_filenode(c.oid),
			(SELECT count(*) FROM pg_index WHERE indrelid = c.oid), (SELECT count(*) FROM pg_constraint WHERE conrelid = c.oid AND contype <> 'n'))
		FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.relname = 'audit_log' AND n.nspname = $1`, s.schema).Scan(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

// oldReplicaAudit runs the statements v0.10.0 writes and reads the audit
// log with, as a replica of it does during a rolling upgrade, on the
// migrated schema beside this build's own (migration 0042): both write,
// each reads the other's rows, and the old one's have no owner.
func oldReplicaAudit(t *testing.T, s *Postgres) {
	t.Helper()
	ctx := context.Background()
	oldColumns := []string{"occurred_at", "repo", "action", "ecosystem", "name", "version",
		"decision", "rule", "reason", "dry_run", "client_ip", "principal"}
	row := func(name string) []any {
		return []any{time.Now(), "npm", ActionServe, "npm", name, "1.0.0", "", "", "", false, "10.0.0.1", "ada-laptop"}
	}
	var after int64
	if err := s.pool.QueryRow(ctx, `INSERT INTO audit_log
		(occurred_at, repo, action, ecosystem, name, version, decision, rule, reason, dry_run, client_ip, principal)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) RETURNING id`, row("old-insert")...).Scan(&after); err != nil {
		t.Fatalf("v0.10's insert on the migrated schema: %v", err)
	}
	if _, err := s.pool.CopyFrom(ctx, pgx.Identifier{"audit_log"}, oldColumns, pgx.CopyFromRows([][]any{row("old-copy")})); err != nil {
		t.Fatalf("v0.10's batch on the migrated schema: %v", err)
	}
	e := AuditEvent{Time: time.Now(), Repo: "npm", Action: ActionServe, Coordinates: mustCoord(t, "npm:new@1.0.0"), Principal: "ada-laptop", OwnerUserID: 12345}
	if _, err := s.AppendAudit(ctx, e); err != nil { // No such user: the log is not tied to the users table.
		t.Fatalf("this build's insert: %v", err)
	}
	if err := s.AppendAuditBatch(ctx, []AuditEvent{e}); err != nil {
		t.Fatalf("this build's batch: %v", err)
	}
	got, err := s.ListAudit(ctx, AuditFilter{AfterID: after - 1})
	if err != nil || len(got) != 4 {
		t.Fatalf("this build reads %+v, %v; want 4 rows", got, err)
	}
	for i, want := range []int64{0, 0, 12345, 12345} {
		if got[i].OwnerUserID != want || got[i].Principal != "ada-laptop" {
			t.Errorf("row %d = %+v, want owner %d", i, got[i], want)
		}
	}
	rows, err := s.pool.Query(ctx, `SELECT id, occurred_at, repo, action, ecosystem, name, version, decision, rule, reason, dry_run, client_ip, principal
		FROM audit_log WHERE id >= $1 ORDER BY id LIMIT 100`, after)
	if err != nil {
		t.Fatalf("v0.10's read on the migrated schema: %v", err)
	}
	old, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (string, error) {
		var e AuditEvent
		c := &e.Coordinates
		err := r.Scan(&e.ID, &e.Time, &e.Repo, &e.Action, &c.Ecosystem, &c.Name, &c.Version, &e.Decision, &e.Rule, &e.Reason, &e.DryRun, &e.ClientIP, &e.Principal)
		return c.Name, err
	})
	if err != nil || strings.Join(old, " ") != "old-insert old-copy new new" {
		t.Errorf("v0.10 reads %v, %v", old, err)
	}
	var nulls int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE owner_user_id IS NULL AND id >= $1`, after).Scan(&nulls); err != nil || nulls != 2 {
		t.Errorf("%d rows without an owner are NULL, %v; want the old replica's 2", nulls, err)
	}
}

// oldReplicaDeletedUser: a replica of the previous release, which does not
// know deleted_at, cannot enable a deleted user or give them a role: the
// table refuses its statements.
func oldReplicaDeletedUser(t *testing.T, s *Postgres) {
	t.Helper()
	ctx := context.Background()
	u, err := s.CreateLocalUser(ctx, localUser("deleted", UserRoleViewer))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.DeleteUser(ctx, u.ID, time.Now(), AdminGuard{}); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`UPDATE users SET disabled_at = NULL WHERE id = $1`, `UPDATE users SET role = 'admin' WHERE id = $1`} {
		if _, err := s.pool.Exec(ctx, q, u.ID); err == nil || !strings.Contains(err.Error(), "users_deleted_shape") {
			t.Errorf("%s on a deleted user: %v, want the constraint's refusal", q, err)
		}
	}
}

// oldReplicaMFA: a replica of the previous release does not know the second
// factor (migration 0062). The session it makes for an enrolled user has no
// mfa, by which this release refuses it; its unlock and its deletion of the
// user work and leave the factor's rows, which nobody can sign in with.
func oldReplicaMFA(t *testing.T, s *Postgres) {
	t.Helper()
	ctx := context.Background()
	u, _ := enrolled(t, s, "mfa-old-replica")
	id := hashOf("old replica's session")
	if _, err := s.pool.Exec(ctx, `INSERT INTO sessions (id_hash, subject, name, email, role, csrf_token, created_at, last_seen, expires_at, user_id)
		VALUES ($1, 'local:mfa-old-replica', '', '', 'admin', 'c', now(), now(), now() + interval '1 hour', $2)`, id, u.ID); err != nil {
		t.Fatalf("the old release's session insert: %v", err)
	}
	if x, err := s.GetSession(ctx, id); err != nil || x.MFA != "" {
		t.Errorf("the old replica's session = %+v, %v; want one without a second factor", x, err)
	}
	if _, err := s.pool.Exec(ctx, `UPDATE users SET deleted_at = now(), disabled_at = now(), role = 'none', password_hash = '!' WHERE id = $1`, u.ID); err != nil {
		t.Errorf("the old release's deletion of an enrolled user: %v", err)
	}
}

// oldSessionInsert is how the releases before migration 0063 make a session,
// here of the local user $2.
const oldSessionInsert = `INSERT INTO sessions (id_hash, subject, name, email, role, csrf_token, created_at, last_seen, expires_at, user_id)
	SELECT $1, 'local:' || username, '', '', role, 'c', now(), now(), now() + interval '1 hour', id FROM users WHERE username = $2`

// oldReplicaSessions: the sessions of a replica of the previous release, from
// before the upgrade and after it, can be listed and ended by this one
// (migration 0063). A password from before the upgrade counts from it, and one
// of a user the old replica creates from their creation.
func oldReplicaSessions(t *testing.T, s *Postgres) {
	t.Helper()
	ctx := context.Background()
	old, err := s.GetLocalUser(ctx, "old-local")
	if err != nil {
		t.Fatal(err)
	}
	if !old.PasswordChangedAt.After(old.CreatedAt.AddDate(2, 0, 0)) {
		t.Errorf("the password of a user of 3 years counts from %v, want the upgrade", old.PasswordChangedAt)
	}
	if _, err := s.pool.Exec(ctx, oldSessionInsert, hashOf("after the upgrade"), "old-local"); err != nil {
		t.Fatalf("the old release's session insert: %v", err)
	}
	now := time.Now()
	xs, err := s.ListSessionsByUser(ctx, old.ID, now, now.Add(-time.Hour))
	if err != nil || len(xs) != 2 || xs[0].ID == xs[1].ID || xs[0].ID < 1 || xs[1].ID < 1 || xs[0].ClientIP != "" || xs[0].Browser != "" {
		t.Fatalf("the old release's sessions = %+v, %v; want 2 with a number each", xs, err)
	}
	if err := s.DeleteUserSession(ctx, old.ID, xs[0].ID); err != nil {
		t.Errorf("ending one: %v", err)
	}
	var created time.Time
	if err := s.pool.QueryRow(ctx, `INSERT INTO users (kind, username, password_hash, role, created_at)
		VALUES ('local', 'by-old-replica', 'x', 'viewer', now()) RETURNING created_at`).Scan(&created); err != nil {
		t.Fatal(err)
	}
	if u, err := s.GetLocalUser(ctx, "by-old-replica"); err != nil || !u.PasswordChangedAt.Equal(created) {
		t.Errorf("a user of the old replica = %+v, %v; want a password from %v", u, err, created)
	}
}
