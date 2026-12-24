package meta

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func testNPMLogins(t *testing.T, s Store) {
	ctx := context.Background()
	u, _, err := s.BootstrapLocalAdmin(ctx, User{Kind: UserLocal, Username: "npmlogin", PasswordHash: "x", Role: UserRoleAdmin, CreatedAt: t0},
		sha256.Sum256([]byte("npmlogin")), t0)
	if err != nil {
		t.Fatal(err)
	}
	mk := func(id string) NPMLogin {
		return NPMLogin{IDHash: hashOf(id), PollHash: hashOf("poll-" + id), Repository: "npm", ClientIP: "192.0.2.1", UserAgent: "npm/10",
			CreatedAt: t0, ExpiresAt: t0.Add(10 * time.Minute)}
	}
	put := func(id string) NPMLogin {
		t.Helper()
		l := mk(id)
		if err := s.PutNPMLogin(ctx, l); err != nil {
			t.Fatal(err)
		}
		return l
	}
	missing := func(what string, err error) {
		t.Helper()
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: %v, want ErrNotFound", what, err)
		}
	}
	now := t0.Add(time.Minute)
	ok := NPMLoginApproval{UserID: u.ID, Principal: "local:npmlogin", Role: UserRoleAdmin, Publish: true}

	l := put("a")
	if err := s.PutNPMLogin(ctx, l); !errors.Is(err, ErrConflict) {
		t.Errorf("second put: %v, want ErrConflict", err)
	}
	same := mk("other")
	same.PollHash = l.PollHash
	if err := s.PutNPMLogin(ctx, same); !errors.Is(err, ErrConflict) {
		t.Errorf("put of a poll hash in use: %v, want ErrConflict", err)
	}
	approved := mk("approved")
	approved.Approval = ok
	if err := s.PutNPMLogin(ctx, approved); !errors.Is(err, ErrInvalid) {
		t.Errorf("put of an approved login: %v, want ErrInvalid", err)
	}
	want := l
	want.CreatedAt, want.ExpiresAt = us(l.CreatedAt), us(l.ExpiresAt)
	if got, err := s.GetNPMLogin(ctx, l.IDHash, now); err != nil || got != want {
		t.Errorf("get = %+v, %v; want %+v", got, err, want)
	}
	if _, yes, err := s.TakeNPMLogin(ctx, l.PollHash, "npm", now); err != nil || yes {
		t.Errorf("take while waiting: %v, %v; want not approved", yes, err)
	}
	// The two values are not interchangeable: who sees the approval URL
	// cannot collect the token.
	_, _, err = s.TakeNPMLogin(ctx, l.IDHash, "npm", now)
	missing("take by the approval hash", err)
	_, err = s.GetNPMLogin(ctx, l.PollHash, now)
	missing("get by the poll hash", err)
	missing("approve by the poll hash", s.ApproveNPMLogin(ctx, l.PollHash, ok, now))
	_, err = s.GetNPMLogin(ctx, l.IDHash, l.ExpiresAt)
	missing("get at expiry", err)
	missing("approve at expiry", s.ApproveNPMLogin(ctx, l.IDHash, ok, l.ExpiresAt))
	if err := s.ApproveNPMLogin(ctx, l.IDHash, NPMLoginApproval{UserID: u.ID}, now); !errors.Is(err, ErrInvalid) {
		t.Errorf("approve without a principal: %v, want ErrInvalid", err)
	}
	bad := ok
	bad.UserID = u.ID + 1000
	missing("approve by no user", s.ApproveNPMLogin(ctx, l.IDHash, bad, now))

	if err := s.ApproveNPMLogin(ctx, l.IDHash, ok, now); err != nil {
		t.Fatal(err)
	}
	missing("second approve", s.ApproveNPMLogin(ctx, l.IDHash, ok, now))
	_, err = s.GetNPMLogin(ctx, l.IDHash, now)
	missing("get once approved", err)
	if err := s.DenyNPMLogin(ctx, l.IDHash); err != nil {
		t.Fatal(err)
	}
	_, _, err = s.TakeNPMLogin(ctx, l.PollHash, "elsewhere", now)
	missing("take through another repository", err)
	_, _, err = s.TakeNPMLogin(ctx, l.PollHash, "npm", l.ExpiresAt)
	missing("take at expiry", err)

	// Racing polls: one gets it.
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			got, yes, err := s.TakeNPMLogin(ctx, l.PollHash, "npm", now)
			switch {
			case err == nil && yes && got.Approval == ok:
				wins.Add(1)
			case !errors.Is(err, ErrNotFound):
				t.Errorf("racing take: %+v, %v, %v", got, yes, err)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Errorf("%d racing takes won, want 1", wins.Load())
	}

	d := put("denied")
	if err := s.DenyNPMLogin(ctx, d.IDHash); err != nil {
		t.Fatal(err)
	}
	_, _, err = s.TakeNPMLogin(ctx, d.PollHash, "npm", now)
	missing("take once denied", err)

	testNPMLoginsEndWithSessions(t, s, put, ok, now)

	put("old")
	if n, err := s.DeleteExpiredSessions(ctx, t0.Add(10*time.Minute), t0); err != nil || n != 1 {
		t.Errorf("GC removed %d, %v; want 1", n, err)
	}
	for _, h := range []string{"", "nope"} {
		_, err := s.GetNPMLogin(ctx, h, now)
		missing("get of a malformed hash", err)
		_, _, err = s.TakeNPMLogin(ctx, h, "npm", now)
		missing("take of a malformed hash", err)
		missing("approve of a malformed hash", s.ApproveNPMLogin(ctx, h, ok, now))
	}
}

// testNPMLoginsEndWithSessions: every write that ends all sessions of a
// user also drops the logins they approved, or an approval made with a
// stolen session would still become a token after an admin's reset. The
// logins others approved, and those that wait, stay.
func testNPMLoginsEndWithSessions(t *testing.T, s Store, put func(string) NPMLogin, other NPMLoginApproval, now time.Time) {
	ctx := context.Background()
	g := AdminGuard{Local: true}
	disable := func(id int64) error { _, err := s.DisableUser(ctx, id, now); return err }
	for name, end := range map[string]func(id int64) error{
		"reset password": func(id int64) error { _, err := s.ResetPassword(ctx, id, testPHC, now); return err },
		"end sessions":   func(id int64) error { _, err := s.DeleteSessionsByUser(ctx, id); return err },
		"end one session": func(id int64) error {
			mustSession(t, s, "one", id)
			x, err := s.GetSession(ctx, hashOf("one"))
			if err != nil {
				return err
			}
			return s.DeleteUserSession(ctx, id, x.ID)
		},
		"end the others":  func(id int64) error { return s.DeleteOtherSessions(ctx, id, 0) },
		"set role":        func(id int64) error { _, _, err := s.SetUserRole(ctx, id, UserRoleViewer, g); return err },
		"disable":         disable,
		"disable guarded": func(id int64) error { _, err := s.DisableUserGuarded(ctx, id, now, g); return err },
		"delete":          func(id int64) error { _, _, err := s.DeleteUser(ctx, id, now, g); return err },
		"enable": func(id int64) error {
			if err := disable(id); err != nil {
				return err
			}
			// Approved by a request that was under way at the disable.
			if err := s.ApproveNPMLogin(ctx, hashOf("late enable"), NPMLoginApproval{UserID: id, Principal: "local:x", Role: UserRoleAdmin}, now); err != nil {
				return err
			}
			_, err := s.EnableUser(ctx, id)
			return err
		},
	} {
		u, err := s.CreateLocalUser(ctx, localUser("npm-"+strings.ReplaceAll(name, " ", "-"), UserRoleAdmin))
		if err != nil {
			t.Fatal(err)
		}
		mine, late, theirs, waits := put("mine "+name), put("late "+name), put("theirs "+name), put("waits "+name)
		approval := NPMLoginApproval{UserID: u.ID, Principal: "local:x", Role: UserRoleAdmin}
		if err := errors.Join(s.ApproveNPMLogin(ctx, mine.IDHash, approval, now), s.ApproveNPMLogin(ctx, theirs.IDHash, other, now)); err != nil {
			t.Fatal(err)
		}
		if err := end(u.ID); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, _, err := s.TakeNPMLogin(ctx, mine.PollHash, "npm", now); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: take of a login approved before: %v, want ErrNotFound", name, err)
		}
		if _, yes, err := s.TakeNPMLogin(ctx, late.PollHash, "npm", now); name == "enable" && !errors.Is(err, ErrNotFound) || name != "enable" && (err != nil || yes) {
			t.Errorf("%s: take of the late login: %v, %v", name, yes, err)
		}
		if _, yes, err := s.TakeNPMLogin(ctx, theirs.PollHash, "npm", now); err != nil || !yes {
			t.Errorf("%s: take of a login someone else approved: %v, %v", name, yes, err)
		}
		if _, yes, err := s.TakeNPMLogin(ctx, waits.PollHash, "npm", now); err != nil || yes {
			t.Errorf("%s: take of a waiting login: %v, %v", name, yes, err)
		}
		if err := errors.Join(s.DenyNPMLogin(ctx, late.IDHash), s.DenyNPMLogin(ctx, waits.IDHash)); err != nil {
			t.Fatal(err)
		}
	}
}
