package meta

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"testing"
	"time"
)

// testRobotTokenRanges: the address ranges of a token are read back by every
// read and stay through a rotation and a revoke; a token without any has nil.
func testRobotTokenRanges(t *testing.T, s Store) {
	ctx := context.Background()
	in := RobotToken{Name: "bound", SHA256: hashOf("one"), Repositories: []string{"npm"}, Scopes: []string{"read"},
		AllowedCIDRs: []string{"10.0.0.0/8", "2001:db8::/32"}, CreatedAt: t0, CreatedBy: "alice"}
	check := func(what string, got RobotToken, err error) {
		t.Helper()
		if err != nil || !slices.Equal(got.AllowedCIDRs, in.AllowedCIDRs) {
			t.Errorf("%s: ranges %q, %v; want %q", what, got.AllowedCIDRs, err, in.AllowedCIDRs)
		}
	}
	got, err := s.CreateRobotToken(ctx, in)
	check("create", got, err)
	got, err = s.RotateRobotToken(ctx, rotation("bound", "one", "two", time.Hour, time.Hour))
	check("rotate", got, err)
	got, err = s.GetRobotToken(ctx, "bound")
	check("get", got, err)
	got, err = s.GetRobotTokenByDigest(ctx, hashOf("two"))
	check("get by digest", got, err)
	list, _, err := s.ListUnrevokedRobotTokens(ctx)
	if len(list) != 1 {
		t.Fatalf("list = %+v, %v", list, err)
	}
	check("list", list[0], err)
	got, err = s.RevokeRobotToken(ctx, "bound", t0.Add(2*time.Hour))
	check("revoke", got, err)

	free := in
	free.Name, free.SHA256, free.AllowedCIDRs = "free", hashOf("free"), nil
	if got, err := s.CreateRobotToken(ctx, free); err != nil || got.AllowedCIDRs != nil {
		t.Errorf("without ranges: %q, %v; want nil", got.AllowedCIDRs, err)
	}
	for what, ranges := range map[string][]string{"no range": {}, "an empty range": {""}, "a NUL": {"a\x00"}} {
		bad := in
		bad.Name, bad.SHA256, bad.AllowedCIDRs = "bad", hashOf("bad"), ranges
		if _, err := s.CreateRobotToken(ctx, bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", what, err)
		}
	}
}

// oldReplicaRanges runs the statements v0.11.0 has for robot tokens on the
// migrated schema (migration token_source_ranges): it reads a token with
// ranges as one without, which is why they are set after the upgrade, and none
// of its writes loses them. Its own tokens have none.
func oldReplicaRanges(t *testing.T, s *Postgres) {
	t.Helper()
	ctx := context.Background()
	ranges := []string{"10.0.0.0/8"}
	if _, err := s.CreateRobotToken(ctx, RobotToken{Name: "bound", SHA256: hashOf("bound"), Repositories: []string{"npm"}, Scopes: []string{"read"},
		AllowedCIDRs: ranges, CreatedAt: t0, CreatedBy: "alice"}); err != nil {
		t.Fatal(err)
	}
	exec := func(what, q string, args ...any) {
		t.Helper()
		if _, err := s.pool.Exec(ctx, q, args...); err != nil {
			t.Fatalf("v0.11's %s on the migrated schema: %v", what, err)
		}
	}
	exec("last use", `UPDATE robot_tokens SET last_used_at = GREATEST(last_used_at, $2) WHERE name = $1`, "bound", t0)
	exec("revoke", `UPDATE robot_tokens SET revoked_at = COALESCE(revoked_at, $2) WHERE name = $1`, "bound", t0.Add(time.Hour))
	if got, err := s.GetRobotToken(ctx, "bound"); err != nil || !slices.Equal(got.AllowedCIDRs, ranges) || got.LastUsedAt.IsZero() || got.RevokedAt.IsZero() {
		t.Errorf("after v0.11's writes: %+v, %v", got, err)
	}
	digest := sha256.Sum256([]byte("old"))
	exec("create", `INSERT INTO robot_tokens
		(name, sha256, repositories, scopes, paths, expires_at, created_at, created_by, owner_user_id, grants)
		VALUES ('old', $1, '{npm}', '{read}', '{}', NULL, $2, 'old', NULL, NULL)`, digest[:], t0)
	if got, err := s.GetRobotToken(ctx, "old"); err != nil || got.AllowedCIDRs != nil {
		t.Errorf("a token v0.11 made: %+v, %v", got, err)
	}
	exec("clean-up", `DELETE FROM robot_tokens WHERE name IN ('bound', 'old')`)
}
