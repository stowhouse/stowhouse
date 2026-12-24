package meta

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

// TestGuardedApplicationNameCarriesRetentionTag checks every session of
// this binary carries retention's tag before GC's, so ADR 0038's gate
// still passes and retention's gate can tell a GC-only release apart,
// also when a long name is shortened.
func TestGuardedApplicationNameCarriesRetentionTag(t *testing.T) {
	for _, in := range []string{"", "mine", strings.Repeat("x", 80)} {
		got := guardedApplicationName(in, "")
		if !strings.HasSuffix(got, "/hz1/ret1/gc-guard") || !strings.HasSuffix(got, gcGuardTag) || len(got) > maxApplicationName {
			t.Errorf("guardedApplicationName(%q) = %q", in, got)
		}
	}
}

// TestRetentionRefusedWithPreRetentionSession checks the store half of
// retention's session gate on a real server: a session of a GC release
// (gc-guard, no retention tag) is reported, while GC's own gate still
// accepts it; a session of this release is reported by neither.
func TestRetentionRefusedWithPreRetentionSession(t *testing.T) {
	ctx := context.Background()
	dsn := testDSN(t)
	s := openTestPostgres(t, dsn, newTestSchema(t, dsn))
	var b [4]byte
	_, _ = rand.Read(b[:])
	gcRelease := "stowhouse/gc-" + hex.EncodeToString(b[:]) + gcGuardTag
	current := "stowhouse/new-" + hex.EncodeToString(b[:]) + sessionTag
	for _, app := range []string{gcRelease, current} {
		conn, err := pgx.Connect(ctx, withApplicationName(t, dsn, app))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close(context.Background()) })
	}
	pre, err := s.PreRetentionSessions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(pre, gcRelease) || slices.Contains(pre, current) {
		t.Errorf("pre-retention sessions = %q", pre)
	}
	untagged, err := s.UntaggedSessions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(untagged, gcRelease) || slices.Contains(untagged, current) {
		t.Errorf("GC's gate refuses a guarded session: %q", untagged)
	}
}

// TestPrunerGateSeesPreHorizonSessions checks the store half of the
// tombstone pruner's gate on a real server (ADR 0045 section 4): a
// session of a release with retention's tag and no horizon tag is
// reported, while retention's and GC's gates still accept it; a session
// of this release is reported by none.
func TestPrunerGateSeesPreHorizonSessions(t *testing.T) {
	ctx := context.Background()
	dsn := testDSN(t)
	s := openTestPostgres(t, dsn, newTestSchema(t, dsn))
	var b [4]byte
	_, _ = rand.Read(b[:])
	previous := "stowhouse/prev-" + hex.EncodeToString(b[:]) + retentionGuardTag + gcGuardTag
	current := "stowhouse/new-" + hex.EncodeToString(b[:]) + sessionTag
	for _, app := range []string{previous, current} {
		conn, err := pgx.Connect(ctx, withApplicationName(t, dsn, app))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close(context.Background()) })
	}
	old, err := s.PreHorizonSessions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(old, previous) || slices.Contains(old, current) {
		t.Errorf("pre-horizon sessions = %q", old)
	}
	pre, err := s.PreRetentionSessions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(pre, previous) || slices.Contains(pre, current) {
		t.Errorf("retention's gate refuses a session with its tag: %q", pre)
	}
}
