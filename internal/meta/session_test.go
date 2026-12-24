package meta

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func hashOf(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func testLoginStates(t *testing.T, s Store) {
	ctx := context.Background()
	l := LoginState{StateHash: hashOf("state-1"), Nonce: "n1", Verifier: "v1", ReturnPath: "/ui/repositories?x=1",
		CreatedAt: t0, ExpiresAt: t0.Add(10 * time.Minute)}
	if err := s.PutLoginState(ctx, l); err != nil {
		t.Fatal(err)
	}
	if err := s.PutLoginState(ctx, l); !errors.Is(err, ErrConflict) {
		t.Fatalf("second put of one state: %v, want ErrConflict", err)
	}
	got, err := s.TakeLoginState(ctx, l.StateHash, t0.Add(time.Minute))
	want := l
	want.CreatedAt, want.ExpiresAt = us(l.CreatedAt), us(l.ExpiresAt)
	if err != nil || got != want {
		t.Fatalf("TakeLoginState = %+v, %v; want %+v", got, err, want)
	}
	// Single use.
	if _, err := s.TakeLoginState(ctx, l.StateHash, t0.Add(time.Minute)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second take: %v, want ErrNotFound", err)
	}
	if _, err := s.TakeLoginState(ctx, "not-a-hash", t0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("take of a malformed hash: %v, want ErrNotFound", err)
	}

	// An expired state is refused, and removed all the same.
	l.StateHash = hashOf("state-2")
	if err := s.PutLoginState(ctx, l); err != nil {
		t.Fatal(err)
	}
	if _, err := s.TakeLoginState(ctx, l.StateHash, l.ExpiresAt); !errors.Is(err, ErrNotFound) {
		t.Fatalf("take at expiry: %v, want ErrNotFound", err)
	}
	if _, err := s.TakeLoginState(ctx, l.StateHash, t0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("take after an expired take: %v, want ErrNotFound", err)
	}

	// Two replicas racing for one state: exactly one wins.
	l.StateHash = hashOf("state-race")
	if err := s.PutLoginState(ctx, l); err != nil {
		t.Fatal(err)
	}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			_, err := s.TakeLoginState(ctx, l.StateHash, t0)
			switch {
			case err == nil:
				wins.Add(1)
			case !errors.Is(err, ErrNotFound):
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("%d racing takes won, want 1", wins.Load())
	}
}

func testSessions(t *testing.T, s Store) {
	ctx := context.Background()
	x := Session{IDHash: hashOf("session-1"), Subject: "sub-1", Name: "Alice", Email: "alice@example.com",
		Role: "admin", CSRFToken: "csrf-1", CreatedAt: t0, LastSeen: t0, ExpiresAt: t0.Add(12 * time.Hour),
		ClientIP: "2001:db8::7", Browser: "Firefox on Linux"}
	if _, err := s.GetSession(ctx, x.IDHash); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing session: %v, want ErrNotFound", err)
	}
	if err := s.CreateSession(ctx, x); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateSession(ctx, x); !errors.Is(err, ErrConflict) {
		t.Fatalf("second create: %v, want ErrConflict", err)
	}
	want := x
	want.CreatedAt, want.LastSeen, want.ExpiresAt = us(x.CreatedAt), us(x.LastSeen), us(x.ExpiresAt)
	got, err := s.GetSession(ctx, x.IDHash)
	want.ID = got.ID // The store's.
	if err != nil || got.ID < 1 || got != want || got.CreatedAt.Location() != time.UTC {
		t.Fatalf("GetSession = %+v, %v; want %+v", got, err, want)
	}
	if _, err := s.GetSession(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("malformed hash: %v, want ErrNotFound", err)
	}

	// Touch moves LastSeen forward only.
	later := t0.Add(5 * time.Minute)
	if err := s.TouchSession(ctx, x.IDHash, later); err != nil {
		t.Fatal(err)
	}
	if err := s.TouchSession(ctx, x.IDHash, t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetSession(ctx, x.IDHash); err != nil || !got.LastSeen.Equal(us(later)) {
		t.Fatalf("after touches LastSeen = %v, %v; want %v", got.LastSeen, err, us(later))
	}
	if err := s.TouchSession(ctx, hashOf("missing"), later); !errors.Is(err, ErrNotFound) {
		t.Fatalf("touch of a missing session: %v, want ErrNotFound", err)
	}

	if err := s.DeleteSession(ctx, x.IDHash); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetSession(ctx, x.IDHash); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted session: %v, want ErrNotFound", err)
	}
	if err := s.DeleteSession(ctx, x.IDHash); err != nil {
		t.Fatalf("second delete: %v", err)
	}
}

// testUserSessions: a user's sessions are listed without what the cookie or a
// form needs, and ended one by one or all but one, and nobody else's are.
func testUserSessions(t *testing.T, s Store) {
	ctx := context.Background()
	u, other := mustUser(t, s, localUser("sess", UserRoleViewer)), mustUser(t, s, localUser("sess-other", UserRoleViewer))
	now := t0.Add(2 * time.Hour)
	idleBefore := now.Add(-time.Hour)
	mk := func(name string, user int64, seen, expires time.Time) int64 {
		t.Helper()
		x := Session{IDHash: hashOf(name), Subject: name, Role: "viewer", CSRFToken: "c", CreatedAt: t0, LastSeen: seen, ExpiresAt: expires,
			UserID: user, MFA: SessionMFATOTP, ClientIP: "192.0.2.1", Browser: "Safari on iOS"}
		if err := s.CreateSession(ctx, x); err != nil {
			t.Fatal(err)
		}
		got, err := s.GetSession(ctx, x.IDHash)
		if err != nil {
			t.Fatal(err)
		}
		return got.ID
	}
	later := t0.Add(12 * time.Hour)
	first := mk("s-first", u.ID, now.Add(-time.Minute), later)
	last := mk("s-last", u.ID, now, later)
	edge := mk("s-edge", u.ID, idleBefore, later)
	mk("s-idle", u.ID, idleBefore.Add(-time.Second), later)
	mk("s-expired", u.ID, now, now)
	theirs := mk("s-theirs", other.ID, now, later)
	mk("s-nobody", 0, now, later)
	list := func(id int64) []int64 {
		t.Helper()
		xs, err := s.ListSessionsByUser(ctx, id, now, idleBefore)
		if err != nil || xs == nil {
			t.Fatalf("list of %d = %v, %v", id, xs, err)
		}
		ids := []int64{}
		for _, x := range xs {
			if x.IDHash != "" || x.CSRFToken != "" {
				t.Errorf("the list has a secret: %+v", x)
			}
			if x.UserID != id || x.MFA != SessionMFATOTP || x.ClientIP != "192.0.2.1" || x.Browser != "Safari on iOS" || !x.CreatedAt.Equal(us(t0)) {
				t.Errorf("listed %+v", x)
			}
			ids = append(ids, x.ID)
		}
		return ids
	}
	if got, want := list(u.ID), []int64{last, first, edge}; !slices.Equal(got, want) {
		t.Errorf("list = %v, want %v", got, want)
	}
	if got := list(1 << 40); len(got) != 0 {
		t.Errorf("list of nobody = %v", got)
	}
	// Another's session, though the number is right.
	for _, id := range []int64{theirs, 0, -1, 1 << 40} {
		if err := s.DeleteUserSession(ctx, u.ID, id); !errors.Is(err, ErrNotFound) {
			t.Errorf("end session %d: %v, want ErrNotFound", id, err)
		}
	}
	if err := s.DeleteUserSession(ctx, u.ID, first); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteUserSession(ctx, u.ID, first); !errors.Is(err, ErrNotFound) {
		t.Errorf("end it again: %v, want ErrNotFound", err)
	}
	if got, want := list(u.ID), []int64{last, edge}; !slices.Equal(got, want) {
		t.Errorf("after one ended: %v, want %v", got, want)
	}
	if err := s.DeleteOtherSessions(ctx, u.ID, last); err != nil {
		t.Fatal(err)
	}
	if got, want := list(u.ID), []int64{last}; !slices.Equal(got, want) {
		t.Errorf("after the others ended: %v, want %v", got, want)
	}
	// One that is not theirs to keep keeps none, and touches nobody else's.
	if err := s.DeleteOtherSessions(ctx, u.ID, theirs); err != nil {
		t.Fatal(err)
	}
	if got := list(u.ID); len(got) != 0 {
		t.Errorf("after all ended: %v", got)
	}
	if got, want := list(other.ID), []int64{theirs}; !slices.Equal(got, want) {
		t.Errorf("the other user's: %v, want %v", got, want)
	}
	wantSession(t, s, "s-nobody", true)

	for i := range MaxSessionList + 1 {
		mk(fmt.Sprint("s-many-", i), u.ID, now, later)
	}
	if got := list(u.ID); len(got) != MaxSessionList {
		t.Errorf("listed %d of %d, want %d", len(got), MaxSessionList+1, MaxSessionList)
	}
}

func testSessionGC(t *testing.T, s Store) {
	ctx := context.Background()
	mk := func(id string, seen, expires time.Time) Session {
		return Session{IDHash: hashOf(id), Subject: id, Role: "viewer", CSRFToken: "c",
			CreatedAt: t0, LastSeen: seen, ExpiresAt: expires}
	}
	now := t0.Add(2 * time.Hour)
	idleBefore := now.Add(-time.Hour)
	for _, x := range []Session{
		mk("live", now, t0.Add(12*time.Hour)),
		mk("idle", t0, t0.Add(12*time.Hour)), // last seen 2h ago, idle limit 1h
		mk("expired", now, now),              // expires exactly now
	} {
		if err := s.CreateSession(ctx, x); err != nil {
			t.Fatal(err)
		}
	}
	for i, exp := range []time.Time{now, now.Add(time.Minute)} {
		l := LoginState{StateHash: hashOf(string(rune('a' + i))), Nonce: "n", Verifier: "v", ReturnPath: "/ui/",
			CreatedAt: t0, ExpiresAt: exp}
		if err := s.PutLoginState(ctx, l); err != nil {
			t.Fatal(err)
		}
	}
	n, err := s.DeleteExpiredSessions(ctx, now, idleBefore)
	if err != nil || n != 3 {
		t.Fatalf("DeleteExpiredSessions = %d, %v; want 3 (idle, expired, one login state)", n, err)
	}
	if _, err := s.GetSession(ctx, hashOf("live")); err != nil {
		t.Errorf("live session collected: %v", err)
	}
	for _, id := range []string{"idle", "expired"} {
		if _, err := s.GetSession(ctx, hashOf(id)); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s session kept: %v", id, err)
		}
	}
	if _, err := s.TakeLoginState(ctx, hashOf("b"), now); err != nil {
		t.Errorf("unexpired login state collected: %v", err)
	}
}

func testSessionValidation(t *testing.T, s Store) {
	ctx := context.Background()
	okSession := Session{IDHash: hashOf("v"), Subject: "s", Role: "viewer", CSRFToken: "c",
		CreatedAt: t0, LastSeen: t0, ExpiresAt: t0.Add(time.Hour)}
	for name, mod := range map[string]func(*Session){
		"uppercase hash": func(x *Session) { x.IDHash = hashOf("V")[:63] + "A" },
		"short hash":     func(x *Session) { x.IDHash = "abc" },
		"no subject":     func(x *Session) { x.Subject = "" },
		"no role":        func(x *Session) { x.Role = "" },
		"no csrf":        func(x *Session) { x.CSRFToken = "" },
		"no created":     func(x *Session) { x.CreatedAt = time.Time{} },
		"seen before":    func(x *Session) { x.LastSeen = t0.Add(-time.Second) },
		"expiry not after creation": func(x *Session) {
			x.ExpiresAt = t0
		},
		"NUL in name":  func(x *Session) { x.Name = "a\x00b" },
		"bad csrf":     func(x *Session) { x.CSRFToken = "\xff" },
		"bad email":    func(x *Session) { x.Email = "\xff" },
		"bad subject":  func(x *Session) { x.Subject = "\xff" },
		"bad role NUL": func(x *Session) { x.Role = "\x00" },
	} {
		x := okSession
		mod(&x)
		if err := s.CreateSession(ctx, x); !errors.Is(err, ErrInvalid) {
			t.Errorf("session %s: %v, want ErrInvalid", name, err)
		}
	}
	okState := LoginState{StateHash: hashOf("v"), Nonce: "n", Verifier: "v", ReturnPath: "/ui/", CreatedAt: t0, ExpiresAt: t0.Add(time.Minute)}
	for name, mod := range map[string]func(*LoginState){
		"bad hash":    func(l *LoginState) { l.StateHash = "x" },
		"no nonce":    func(l *LoginState) { l.Nonce = "" },
		"no verifier": func(l *LoginState) { l.Verifier = "" },
		"no return":   func(l *LoginState) { l.ReturnPath = "" },
		"no expiry":   func(l *LoginState) { l.ExpiresAt = time.Time{} },
		"NUL verifier": func(l *LoginState) {
			l.Verifier = "a\x00"
		},
	} {
		l := okState
		mod(&l)
		if err := s.PutLoginState(ctx, l); !errors.Is(err, ErrInvalid) {
			t.Errorf("login state %s: %v, want ErrInvalid", name, err)
		}
	}
}
