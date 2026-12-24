package auth

import (
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

const tokRotated = "stw_robot_token_rotated"

// rotate replaces the secret from of name with to, at the clock's time.
func (e *robotEnv) rotate(t *testing.T, name, from, to string, overlap time.Duration, expires time.Time) {
	t.Helper()
	now := e.clk.now()
	if _, err := e.store.RotateRobotToken(t.Context(), meta.RobotTokenRotation{Name: name, FromSHA256: Hash(from), SHA256: Hash(to),
		At: now, PreviousExpiresAt: now.Add(overlap), ExpiresAt: expires}); err != nil {
		t.Fatal(err)
	}
	if err := e.a.ApplyRobotTokens(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func (e *robotEnv) want(t *testing.T, what string, codes map[string]int) {
	t.Helper()
	for tok, want := range codes {
		if code, body := e.get(t, "Bearer "+tok); code != want || (code == 200 && body != "ci-bot") {
			t.Errorf("%s: %s = %d %q, want %d", what, tok, code, body, want)
		}
	}
}

func TestRotatedToken(t *testing.T) {
	e := newRobotEnv(t, false, robot("ci-bot", tokRobot, []string{"npm"}, []string{"read"}))
	e.rotate(t, "ci-bot", tokRobot, tokRotated, time.Hour, t0.Add(3*time.Hour))
	e.want(t, "in the overlap", map[string]int{tokRobot: 200, tokRotated: 200})
	// Neither has more than the token.
	for _, tok := range []string{tokRobot, tokRotated} {
		if rec := do(t, e.a.Middleware("pypi", principalEcho), "", "Bearer "+tok); rec.Code != 403 {
			t.Errorf("pypi with %s = %d", tok, rec.Code)
		}
	}
	// The end of the overlap needs no load: the store may be down.
	e.store.failGen.Store(true)
	e.clk.add(time.Hour - time.Nanosecond)
	e.want(t, "just before the end of the overlap", map[string]int{tokRobot: 200, tokRotated: 200})
	e.clk.add(time.Nanosecond)
	e.want(t, "at the end of the overlap", map[string]int{tokRobot: 401, tokRotated: 200})
	e.clk.add(2 * time.Hour)
	e.want(t, "at the token's expiry", map[string]int{tokRobot: 401, tokRotated: 401})
}

// TestRotatedTokenEndsAtOnce: a secret a rotation ended at once is never
// loaded, so a replica whose clock is behind refuses it too.
func TestRotatedTokenEndsAtOnce(t *testing.T) {
	e := newRobotEnv(t, false, robot("ci-bot", tokRobot, []string{"*"}, []string{"read"}))
	e.rotate(t, "ci-bot", tokRobot, tokRotated, 0, time.Time{})
	e.clk.add(-time.Hour)
	e.want(t, "no overlap", map[string]int{tokRobot: 401, tokRotated: 200})
}

// TestRotatedTokenRevoke: a revoke ends both secrets, by either digest and
// before any load, and by a load alone.
func TestRotatedTokenRevoke(t *testing.T) {
	for _, forget := range []string{tokRobot, tokRotated, ""} {
		e := newRobotEnv(t, false, robot("ci-bot", tokRobot, []string{"*"}, []string{"read"}))
		e.rotate(t, "ci-bot", tokRobot, tokRotated, time.Hour, time.Time{})
		if forget != "" {
			e.a.ForgetRobotToken(Hash(forget))
		} else {
			if _, err := e.store.RevokeRobotToken(t.Context(), "ci-bot", t0); err != nil {
				t.Fatal(err)
			}
			if err := e.a.ApplyRobotTokens(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		e.want(t, "revoked", map[string]int{tokRobot: 401, tokRotated: 401})
	}
}

// oldStore shows a replica of the previous release what it reads of a token:
// not that it was rotated.
type oldStore struct{ meta.RobotTokens }

func (s oldStore) ListUnrevokedRobotTokens(ctx context.Context) ([]meta.RobotToken, int64, error) {
	ts, gen, err := s.RobotTokens.ListUnrevokedRobotTokens(ctx)
	for i := range ts {
		ts[i].RotatedAt, ts[i].PreviousSHA256, ts[i].PreviousExpiresAt = time.Time{}, "", time.Time{}
	}
	return ts, gen, err
}

// TestRotatedTokenOldReplica: a replica of the previous release takes the
// new secret and refuses the replaced one from its next poll on, whatever
// the overlap: it fails closed, never open.
func TestRotatedTokenOldReplica(t *testing.T) {
	e := newRobotEnv(t, false, robot("ci-bot", tokRobot, []string{"*"}, []string{"read"}))
	old, err := New(Options{Config: testConfig(t, false, ""), RobotTokens: oldStore{e.store}, Now: e.clk.now, RobotPollInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	e.rotate(t, "ci-bot", tokRobot, tokRotated, 24*time.Hour, time.Time{})
	was := *e
	was.a = old
	was.want(t, "old replica before its poll", map[string]int{tokRobot: 200, tokRotated: 401})
	if err := old.ApplyRobotTokens(t.Context()); err != nil {
		t.Fatal(err)
	}
	was.want(t, "old replica after its poll", map[string]int{tokRobot: 401, tokRotated: 200})
	e.want(t, "new replica", map[string]int{tokRobot: 200, tokRotated: 200})
}

// TestMaxLifetimeReported: tokens given longer than the maximum keep
// working and are logged by name, once until the set of them changes.
func TestMaxLifetimeReported(t *testing.T) {
	short := robot("short", "stw_short", []string{"*"}, []string{"read"})
	short.ExpiresAt = t0.Add(24 * time.Hour)
	expired := robot("expired", "stw_expired", []string{"*"}, []string{"read"})
	expired.CreatedAt, expired.ExpiresAt = t0.Add(-90*24*time.Hour), t0
	e := newRobotEnv(t, false, robot("ci-bot", tokRobot, []string{"*"}, []string{"read"}), short, expired)
	cfg := testConfig(t, false, "")
	cfg.Auth.MaxTokenLifetime = config.Duration(30 * 24 * time.Hour)
	log := &syncLog{}
	a, err := New(Options{Config: cfg, RobotTokens: e.store, Now: e.clk.now, Logger: slog.New(slog.NewJSONHandler(log, nil)), RobotPollInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	e.a = a
	const msg = "live longer than auth.max_token_lifetime"
	warned := func(want int) {
		t.Helper()
		if n := strings.Count(log.String(), msg); n != want {
			t.Errorf("warned %d times, want %d: %s", n, want, log.String())
		}
	}
	if err := a.ApplyRobotTokens(t.Context()); err != nil {
		t.Fatal(err)
	}
	e.want(t, "over the maximum", map[string]int{tokRobot: 200})
	warned(1)
	if out := log.String(); !strings.Contains(out, `"tokens":["ci-bot"]`) || !strings.Contains(out, `"count":1`) {
		t.Errorf("log = %s", out)
	}
	e.create(t, robot("late", "stw_late", []string{"*"}, []string{"read"}))
	if err := a.ApplyRobotTokens(t.Context()); err != nil {
		t.Fatal(err)
	}
	warned(2)
	e.rotate(t, "ci-bot", tokRobot, tokRotated, 0, t0.Add(30*24*time.Hour))
	warned(3)
	if out := log.String(); !strings.Contains(out, `"tokens":["late"]`) {
		t.Errorf("a rotated token is still reported: %s", out)
	}
	e.rotate(t, "short", "stw_short", "stw_short2", 0, t0.Add(24*time.Hour))
	warned(3)
}

func BenchmarkRobotToken(b *testing.B) {
	st := testutil.NewStore()
	tok := robot("ci-bot", tokRobot, []string{"*"}, []string{"read"})
	if _, err := st.CreateRobotToken(b.Context(), tok); err != nil {
		b.Fatal(err)
	}
	if _, err := st.RotateRobotToken(b.Context(), meta.RobotTokenRotation{Name: "ci-bot", FromSHA256: Hash(tokRobot), SHA256: Hash(tokRotated),
		At: t0, PreviousExpiresAt: t0.Add(time.Hour)}); err != nil {
		b.Fatal(err)
	}
	cfg := &config.Config{}
	a, err := New(Options{Config: cfg, RobotTokens: st, Now: func() time.Time { return t0 }})
	if err != nil {
		b.Fatal(err)
	}
	if err := a.ApplyRobotTokens(b.Context()); err != nil {
		b.Fatal(err)
	}
	for name, secret := range map[string]string{"new": tokRotated, "replaced": tokRobot} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				if e := a.lookup(b.Context(), secret, "192.0.2.1"); e == nil {
					b.Fatal("refused")
				}
			}
		})
	}
}
