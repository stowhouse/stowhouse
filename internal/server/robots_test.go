package server

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/auth"
)

// waitAuth polls GET path on r with token until it answers want, failing
// after 50 poll intervals. It returns how long that took.
func (r *running) waitAuth(t *testing.T, path, token string, want int) time.Duration {
	t.Helper()
	const limit = 50 * runtimePoll
	start := time.Now()
	var code int
	for time.Since(start) < limit {
		if code, _ = r.get(t, path, bearer(token)...); code == want {
			return time.Since(start)
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("GET %s = %d after %s, want %d", path, code, limit, want)
	return 0
}

// TestRobotTokensAcrossReplicas runs two servers on one store, as two
// replicas on one database: a robot token created on one works there at
// once and on the other within the poll interval; revoked on the first,
// it is refused there at once and on the other within the poll interval.
func TestRobotTokensAcrossReplicas(t *testing.T) {
	w := newWorld(t)
	store := newFakeStore()
	cfg := w.configWith(t, "public", closedAuth()+runtimeBlock(true))
	a := start(t, fakeOptions(cfg, store))
	b := start(t, fakeOptions(cfg, store))
	a.waitReady(t)
	b.waitReady(t)
	ctx := t.Context()
	const path = "/repository/npm/is-number"

	ct, err := a.srv.Admin().CreateToken(ctx, "alice", admin.TokenSpec{Name: "ci-bot", Repositories: []string{"npm"}, Scopes: []string{"read"}})
	if err != nil {
		t.Fatal(err)
	}
	if code, body := a.get(t, path, bearer(ct.Secret)...); code != http.StatusOK {
		t.Fatalf("writer replica right after create: %d %.200s", code, body)
	}
	if code, _ := a.get(t, path+"/-/is-number-7.0.0.tgz", bearer(ct.Secret)...); code != http.StatusOK {
		t.Fatalf("tarball: %d", code)
	}
	if took := b.waitAuth(t, path, ct.Secret, http.StatusOK); took > 20*runtimePoll {
		t.Errorf("other replica took %s with a %s poll", took, runtimePoll)
	}
	// The token covers npm only.
	if code, _ := b.get(t, "/repository/pypi/simple/six/", bearer(ct.Secret)...); code != http.StatusForbidden {
		t.Errorf("pypi with an npm robot token: %d, want 403", code)
	}

	if _, err := a.srv.Admin().RevokeToken(ctx, "bob", "ci-bot"); err != nil {
		t.Fatal(err)
	}
	if code, _ := a.get(t, path, bearer(ct.Secret)...); code != http.StatusUnauthorized {
		t.Errorf("writer replica right after revoke: %d, want 401", code)
	}
	if took := b.waitAuth(t, path, ct.Secret, http.StatusUnauthorized); took > 20*runtimePoll {
		t.Errorf("other replica took %s to refuse with a %s poll", took, runtimePoll)
	}

	// The token's use was recorded (asynchronously), and the robot token
	// is the principal of what it was served.
	deadline := time.Now().Add(5 * time.Second)
	for {
		got, err := store.GetRobotToken(ctx, "ci-bot")
		if err != nil {
			t.Fatal(err)
		}
		if !got.LastUsedAt.IsZero() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("last use never recorded")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !strings.Contains(a.audit.String(), `"principal":"ci-bot"`) {
		t.Errorf("the audit log has no event served to the robot token: %s", a.audit.String())
	}
	for _, out := range []string{a.audit.String(), a.logs.String(), b.logs.String()} {
		if strings.Contains(out, ct.Secret) {
			t.Fatal("the secret reached a log")
		}
	}
	if !strings.Contains(a.audit.String(), `"action":"token_create"`) || !strings.Contains(a.audit.String(), `"action":"token_revoke"`) {
		t.Error("token create or revoke not in the audit log")
	}
}

// TestTokenRotationAcrossReplicas rotates a token on one replica: the other
// accepts the new secret within the poll interval and the replaced one until
// the overlap ends, and a revoke there ends both on each.
func TestTokenRotationAcrossReplicas(t *testing.T) {
	w := newWorld(t)
	store := newFakeStore()
	cfg := w.configWith(t, "public", closedAuth()+runtimeBlock(true))
	a := start(t, fakeOptions(cfg, store))
	b := start(t, fakeOptions(cfg, store))
	a.waitReady(t)
	b.waitReady(t)
	ctx := t.Context()
	const path = "/repository/npm/is-number"
	old, err := a.srv.Admin().CreateToken(ctx, "alice", admin.TokenSpec{Name: "ci-bot", Repositories: []string{"npm"}, Scopes: []string{"read"}})
	if err != nil {
		t.Fatal(err)
	}
	b.waitAuth(t, path, old.Secret, http.StatusOK)

	rotate := func(overlap time.Duration) string {
		t.Helper()
		ct, err := a.srv.Admin().RotateToken(ctx, "alice", "ci-bot", admin.TokenRotation{Overlap: &overlap})
		if err != nil {
			t.Fatal(err)
		}
		if code, body := a.get(t, path, bearer(ct.Secret)...); code != http.StatusOK {
			t.Fatalf("writer replica right after the rotation: %d %.200s", code, body)
		}
		// Not asked for before b knows it: every 401 counts towards the
		// limit on failures.
		time.Sleep(2 * runtimePoll)
		return ct.Secret
	}
	second := rotate(time.Hour)
	b.waitAuth(t, path, second, http.StatusOK)
	for _, r := range []*running{a, b} {
		if code, _ := r.get(t, path, bearer(old.Secret)...); code != http.StatusOK {
			t.Errorf("replaced secret in the overlap: %d", code)
		}
	}
	third := rotate(0)
	for _, s := range []string{old.Secret, second} {
		if code, _ := a.get(t, path, bearer(s)...); code != http.StatusUnauthorized {
			t.Errorf("writer replica right after an overlap of 0: %d, want 401", code)
		}
		b.waitAuth(t, path, s, http.StatusUnauthorized)
	}
	b.waitAuth(t, path, third, http.StatusOK)

	fourth := rotate(time.Hour)
	b.waitAuth(t, path, fourth, http.StatusOK)
	if _, err := b.srv.Admin().RevokeToken(ctx, "bob", "ci-bot"); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{third, fourth} {
		if code, _ := b.get(t, path, bearer(s)...); code != http.StatusUnauthorized {
			t.Errorf("revoking replica right after the revoke: %d, want 401", code)
		}
		a.waitAuth(t, path, s, http.StatusUnauthorized)
	}
	for _, out := range []string{a.audit.String(), a.logs.String(), b.audit.String(), b.logs.String()} {
		for _, s := range []string{old.Secret, second, third, fourth} {
			if strings.Contains(out, s) || strings.Contains(out, auth.Hash(s)) {
				t.Fatal("a secret or digest reached a log")
			}
		}
	}
	if !strings.Contains(a.audit.String(), `"action":"token_rotate"`) {
		t.Error("the rotation is not in the audit log")
	}
}
