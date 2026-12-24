package meta

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"testing"
	"time"
)

// rotation rotates name from the digest of secret from to that of to, at t0
// plus at, the old one ending overlap later.
func rotation(name, from, to string, at, overlap time.Duration) RobotTokenRotation {
	return RobotTokenRotation{Name: name, FromSHA256: hashOf(from), SHA256: hashOf(to), At: t0.Add(at), PreviousExpiresAt: t0.Add(at + overlap)}
}

func testRobotTokenRotation(t *testing.T, s Store) {
	ctx := context.Background()
	in := RobotToken{Name: "ci", SHA256: hashOf("one"), Repositories: []string{"npm"}, Scopes: []string{"read", "write"}, Paths: []string{"@acme/*"},
		CreatedAt: t0, CreatedBy: "alice", ExpiresAt: t0.Add(24 * time.Hour),
		// Ignored: only a rotation sets them.
		RotatedAt: t0, PreviousSHA256: hashOf("zero"), PreviousExpiresAt: t0.Add(time.Hour)}
	made, err := s.CreateRobotToken(ctx, in)
	if err != nil || !made.RotatedAt.IsZero() || made.PreviousSHA256 != "" || !made.PreviousExpiresAt.IsZero() || made.PreviousAccepted() {
		t.Fatalf("create = %+v, %v", made, err)
	}
	if err := s.TouchRobotToken(ctx, "ci", t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateRobotToken(ctx, RobotToken{Name: "other", SHA256: hashOf("other"), Repositories: []string{"*"}, Scopes: []string{"read"}, CreatedAt: t0, CreatedBy: "a"}); err != nil {
		t.Fatal(err)
	}

	r := rotation("ci", "one", "two", time.Hour, 2*time.Hour)
	r.ExpiresAt = t0.Add(48 * time.Hour)
	got, err := s.RotateRobotToken(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	want := made
	want.SHA256, want.PreviousSHA256, want.ExpiresAt = hashOf("two"), hashOf("one"), us(r.ExpiresAt)
	want.RotatedAt, want.PreviousExpiresAt, want.LastUsedAt = us(r.At), us(r.PreviousExpiresAt), us(t0.Add(time.Minute))
	if !reflect.DeepEqual(got, want) {
		t.Errorf("rotated = %+v\nwant %+v", got, want)
	}
	if read, err := s.GetRobotToken(ctx, "ci"); err != nil || !reflect.DeepEqual(read, got) {
		t.Errorf("read back = %+v, %v", read, err)
	}
	if g, _ := s.RobotTokenGeneration(ctx); g != 3 {
		t.Errorf("generation after two creates and a rotation = %d", g)
	}
	if ts, _, err := s.ListUnrevokedRobotTokens(ctx); err != nil || len(ts) != 2 || !reflect.DeepEqual(ts[0], got) {
		t.Errorf("list = %+v, %v", ts, err)
	}
	if _, err := s.GetRobotTokenByDigest(ctx, hashOf("one")); !errors.Is(err, ErrNotFound) {
		t.Errorf("by the replaced digest: %v", err)
	}

	bad := func(mod func(*RobotTokenRotation)) RobotTokenRotation {
		r := rotation("ci", "two", "three", 2*time.Hour, 0)
		mod(&r)
		return r
	}
	for name, tt := range map[string]struct {
		r    RobotTokenRotation
		want error
	}{
		"from the replaced digest": {bad(func(r *RobotTokenRotation) { r.FromSHA256 = hashOf("one") }), ErrConflict},
		"to another's digest":      {bad(func(r *RobotTokenRotation) { r.SHA256 = hashOf("other") }), ErrConflict},
		"missing":                  {bad(func(r *RobotTokenRotation) { r.Name = "nope" }), ErrNotFound},
		"unstorable name":          {bad(func(r *RobotTokenRotation) { r.Name = "\x00" }), ErrNotFound},
		"same digest":              {bad(func(r *RobotTokenRotation) { r.SHA256 = r.FromSHA256 }), ErrInvalid},
		"no digest":                {bad(func(r *RobotTokenRotation) { r.SHA256 = "" }), ErrInvalid},
		"no time":                  {bad(func(r *RobotTokenRotation) { r.At = time.Time{} }), ErrInvalid},
		"expired at once":          {bad(func(r *RobotTokenRotation) { r.ExpiresAt = r.At }), ErrInvalid},
		"old one ended before":     {bad(func(r *RobotTokenRotation) { r.PreviousExpiresAt = r.At.Add(-time.Second) }), ErrInvalid},
		"old one outlives": {bad(func(r *RobotTokenRotation) {
			r.ExpiresAt, r.PreviousExpiresAt = r.At.Add(time.Hour), r.At.Add(2*time.Hour)
		}), ErrInvalid},
	} {
		if _, err := s.RotateRobotToken(ctx, tt.r); !errors.Is(err, tt.want) {
			t.Errorf("%s: %v, want %v", name, err, tt.want)
		}
	}
	if g, _ := s.RobotTokenGeneration(ctx); g != 3 {
		t.Errorf("refused rotations moved the generation to %d", g)
	}

	// Again, ending at once, without an expiry: only the last replaced
	// digest is kept, and it is not accepted.
	got, err = s.RotateRobotToken(ctx, bad(func(*RobotTokenRotation) {}))
	if err != nil || got.SHA256 != hashOf("three") || got.PreviousSHA256 != hashOf("two") || got.PreviousAccepted() || !got.ExpiresAt.IsZero() {
		t.Errorf("second rotation = %+v, %v", got, err)
	}
	if _, err := s.RevokeRobotToken(ctx, "ci", t0.Add(3*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RotateRobotToken(ctx, rotation("ci", "three", "four", 4*time.Hour, 0)); !errors.Is(err, ErrConflict) {
		t.Errorf("rotating a revoked token: %v", err)
	}
}

func testRobotTokenRotationOwner(t *testing.T, s Store) {
	ctx := context.Background()
	bob := mustUser(t, s, localUser("bob", UserRoleAdmin))
	mustUser(t, s, localUser("root", UserRoleAdmin))
	grants := []RobotGrant{{Repositories: []string{"npm"}, Scopes: []string{"read"}}}
	if _, err := s.CreateRobotToken(ctx, RobotToken{Name: "b", SHA256: hashOf("one"), Grants: grants, CreatedAt: t0, CreatedBy: "bob", OwnerUserID: bob.ID}); err != nil {
		t.Fatal(err)
	}
	got, err := s.RotateRobotToken(ctx, rotation("b", "one", "two", 0, time.Hour))
	if err != nil || got.OwnerUserID != bob.ID || !reflect.DeepEqual(got.Grants, grants) || got.CreatedBy != "bob" {
		t.Fatalf("rotated = %+v, %v", got, err)
	}
	if _, err := s.DisableUser(ctx, bob.ID, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RotateRobotToken(ctx, rotation("b", "two", "three", time.Hour, 0)); !errors.Is(err, ErrOwnerDisabled) {
		t.Errorf("a disabled owner's: %v", err)
	}
}

// testRobotTokenRotationRace: of concurrent rotations from one digest one
// wins, whose digest the token then has, and a revoke is never undone.
func testRobotTokenRotationRace(t *testing.T, s Store) {
	ctx := context.Background()
	const n = 8
	for round := range 5 {
		name := fmt.Sprintf("ci-%d", round)
		if _, err := s.CreateRobotToken(ctx, RobotToken{Name: name, SHA256: hashOf(name), Repositories: []string{"*"}, Scopes: []string{"read"}, CreatedAt: t0, CreatedBy: "a"}); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		errs := make([]error, n)
		digest := func(i int) string { return hashOf(fmt.Sprintf("%s %d", name, i)) }
		for i := range n {
			wg.Go(func() {
				r := rotation(name, name, "", 0, time.Hour)
				r.SHA256 = digest(i)
				_, errs[i] = s.RotateRobotToken(ctx, r)
			})
		}
		wg.Go(func() {
			if _, err := s.RevokeRobotToken(ctx, name, t0.Add(time.Minute)); err != nil {
				t.Error(err)
			}
		})
		wg.Wait()
		tok, err := s.GetRobotToken(ctx, name)
		if err != nil || tok.RevokedAt.IsZero() {
			t.Fatalf("token = %+v, %v; want it revoked", tok, err)
		}
		won := 0
		for i, err := range errs {
			switch {
			case err == nil:
				won++
				if tok.SHA256 != digest(i) || tok.PreviousSHA256 != hashOf(name) {
					t.Errorf("the winner's digest is not the token's: %+v", tok)
				}
			case !errors.Is(err, ErrConflict):
				t.Errorf("a loser got %v", err)
			}
		}
		if won > 1 { // None when the revoke came first.
			t.Errorf("%d rotations won", won)
		}
	}
}

func TestRobotTokenLifetime(t *testing.T) {
	tok := RobotToken{CreatedAt: t0, ExpiresAt: t0.Add(48 * time.Hour)}
	never, rotated := tok, tok
	never.ExpiresAt = time.Time{}
	rotated.RotatedAt = t0.Add(24 * time.Hour)
	for _, tt := range []struct {
		tok   RobotToken
		limit time.Duration
		want  bool
	}{
		{tok, 0, false}, {never, 0, false}, {never, time.Hour, true},
		{tok, 48 * time.Hour, false}, {tok, 47 * time.Hour, true}, {rotated, 24 * time.Hour, false}, {rotated, 23 * time.Hour, true},
	} {
		if got := tt.tok.Outlives(tt.limit); got != tt.want {
			t.Errorf("%+v outlives %s = %t", tt.tok, tt.limit, got)
		}
	}
	rotated.PreviousSHA256, rotated.PreviousExpiresAt = "x", rotated.RotatedAt.Add(time.Hour)
	for after, want := range map[time.Duration]bool{0: true, 59 * time.Minute: true, time.Hour: false, 48 * time.Hour: false} {
		if got := rotated.Overlapping(rotated.RotatedAt.Add(after)); got != want {
			t.Errorf("overlapping after %s = %t", after, got)
		}
	}
	rotated.RevokedAt = rotated.RotatedAt
	if rotated.Overlapping(rotated.RotatedAt) {
		t.Error("a revoked token has two secrets")
	}
}

// oldReplicaRotation runs the statements v0.11.0 has for robot tokens on the
// migrated schema, as a replica of it does during a rolling upgrade beside
// one that rotates tokens (migration token_rotation). It learns of a
// rotation as of any change, reads the new digest and never the replaced
// one, its revoke ends both here, and its tokens can be rotated.
func oldReplicaRotation(t *testing.T, s *Postgres) {
	t.Helper()
	ctx := context.Background()
	digest := func(v string) []byte { sum := sha256.Sum256([]byte(v)); return sum[:] }
	generation := func() (n int64) {
		if err := s.pool.QueryRow(ctx, `SELECT generation FROM robot_token_generation`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	exec := func(what, q string, args ...any) {
		t.Helper()
		if _, err := s.pool.Exec(ctx, q, args...); err != nil {
			t.Fatalf("v0.11's %s on the migrated schema: %v", what, err)
		}
	}
	exec("create", `INSERT INTO robot_tokens
		(name, sha256, repositories, scopes, paths, expires_at, created_at, created_by, owner_user_id, grants)
		VALUES ($1, $2, '{npm}', '{read}', '{}', NULL, $3, 'old', NULL, NULL)`, "rotated", digest("one"), t0)
	before := generation()
	if _, err := s.RotateRobotToken(ctx, rotation("rotated", "one", "two", time.Hour, 24*time.Hour)); err != nil {
		t.Fatalf("rotating a token v0.11 made: %v", err)
	}
	if got := generation(); got != before+1 {
		t.Errorf("generation %d after a rotation from %d: v0.11 would not reload", got, before)
	}
	// v0.11's load of the tokens it accepts.
	var got []byte
	if err := s.pool.QueryRow(ctx, `SELECT sha256 FROM (SELECT id, name, sha256, repositories, scopes, paths, expires_at, created_at, created_by, revoked_at,
		last_used_at, owner_user_id, grants FROM robot_tokens WHERE revoked_at IS NULL ORDER BY name COLLATE "C") t WHERE name = 'rotated'`).Scan(&got); err != nil ||
		hex.EncodeToString(got) != hashOf("two") {
		t.Errorf("v0.11 accepts digest %x, %v; want the new secret's alone", got, err)
	}
	exec("last use", `UPDATE robot_tokens SET last_used_at = GREATEST(last_used_at, $2) WHERE name = $1`, "rotated", t0)
	exec("revoke", `UPDATE robot_tokens SET revoked_at = COALESCE(revoked_at, $2) WHERE name = $1`, "rotated", t0.Add(2*time.Hour))
	tok, err := s.GetRobotToken(ctx, "rotated")
	if err != nil || tok.Active(t0.Add(3*time.Hour)) || tok.Overlapping(t0.Add(3*time.Hour)) {
		t.Errorf("after v0.11's revoke: %+v, %v", tok, err)
	}
	exec("clean-up", `DELETE FROM robot_tokens WHERE name = 'rotated'`)
}
