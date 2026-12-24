package meta

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func codeHashes(names ...string) [][sha256.Size]byte {
	out := make([][sha256.Size]byte, len(names))
	for i, n := range names {
		out[i] = sha256.Sum256([]byte(n))
	}
	return out
}

// mfaSession stores a session of the user and returns its hash.
func mfaSession(t *testing.T, s Store, u User, name string) string {
	t.Helper()
	h := hashOf(name)
	if err := s.CreateSession(context.Background(), Session{IDHash: h, Subject: "local:" + u.Username, Role: u.Role, CSRFToken: "c",
		CreatedAt: t0, LastSeen: t0, ExpiresAt: t0.Add(time.Hour), UserID: u.ID}); err != nil {
		t.Fatal(err)
	}
	return h
}

func totpOf(u User, at time.Time) TOTP {
	return TOTP{UserID: u.ID, Secret: []byte("sealed " + u.Username), EnrolledAt: at, LastStep: 100}
}

// enrolled returns a new local admin with an authenticator whose last step
// is 100 and the recovery codes "r1" and "r2".
func enrolled(t *testing.T, s Store, name string) (User, TOTP) {
	t.Helper()
	u := mustUser(t, s, localUser(name, UserRoleAdmin))
	in := totpOf(u, t0)
	u, err := s.EnrolTOTP(context.Background(), in, codeHashes("r1", "r2"), mfaSession(t, s, u, "enrol "+name), time.Time{})
	if err != nil {
		t.Fatalf("enrol %s: %v", name, err)
	}
	return u, in
}

// right returns a match that says the code is step's.
func right(step int64) func(TOTP) (int64, bool, error) {
	return func(TOTP) (int64, bool, error) { return step, true, nil }
}

func wrong(TOTP) (int64, bool, error) { return 0, false, nil }

func neverLock(int) time.Duration { return 0 }

func wantErr(t *testing.T, what string, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Errorf("%s: %v, want %v", what, err, want)
	}
}

func testMFAEnrol(t *testing.T, s Store) {
	ctx := context.Background()
	u := mustUser(t, s, localUser("mfa-enrol", UserRoleViewer))
	if u.MFAEnrolled() {
		t.Error("a new user is enrolled")
	}
	other := mustUser(t, s, localUser("mfa-other", UserRoleViewer))
	in := totpOf(u, t0)
	_, err := s.EnrolTOTP(ctx, in, codeHashes("a"), hashOf("no session"), time.Time{})
	wantErr(t, "enrol without a session", err, ErrConflict)
	_, err = s.EnrolTOTP(ctx, in, codeHashes("a"), mfaSession(t, s, other, "of another"), time.Time{})
	wantErr(t, "enrol in another user's session", err, ErrConflict)
	mine, theirs := mfaSession(t, s, u, "mine"), hashOf("of another")
	_, err = s.EnrolTOTP(ctx, in, codeHashes("a"), mine, t0)
	wantErr(t, "enrol in place of an authenticator that is not there", err, ErrConflict)
	for name, bad := range map[string]TOTP{"secret": {UserID: u.ID, EnrolledAt: t0}, "time": {UserID: u.ID, Secret: []byte("x")}} {
		_, err := s.EnrolTOTP(ctx, bad, codeHashes("a"), mine, time.Time{})
		wantErr(t, "enrol without a "+name, err, ErrInvalid)
	}
	_, err = s.EnrolTOTP(ctx, in, nil, mine, time.Time{})
	wantErr(t, "enrol without recovery codes", err, ErrInvalid)
	_, err = s.GetTOTP(ctx, u.ID)
	wantErr(t, "authenticator before", err, ErrNotFound)

	got, err := s.EnrolTOTP(ctx, in, codeHashes("a", "b"), mine, time.Time{})
	if err != nil || !got.MFAEnrolledAt.Equal(us(t0)) {
		t.Fatalf("enrol = %+v, %v", got, err)
	}
	if again, err := s.GetUser(ctx, u.ID); err != nil || !sameUser(again, got) {
		t.Errorf("user = %+v, %v; want %+v", again, err, got)
	}
	if x, err := s.GetTOTP(ctx, u.ID); err != nil || !bytes.Equal(x.Secret, in.Secret) || x.LastStep != 100 || !x.EnrolledAt.Equal(us(t0)) || x.FailedAttempts != 0 || !x.LockedUntil.IsZero() {
		t.Errorf("authenticator = %+v, %v", x, err)
	}
	_, err = s.GetSession(ctx, mine)
	wantErr(t, "session after enrolling", err, ErrNotFound)
	if _, err := s.GetSession(ctx, theirs); err != nil {
		t.Errorf("another user's session: %v", err)
	}

	// Another authenticator in its place.
	again := totpOf(u, t0.Add(time.Hour))
	again.Secret, again.LastStep = []byte("new"), 7
	mine = mfaSession(t, s, u, "mine again")
	_, err = s.EnrolTOTP(ctx, again, codeHashes("c"), mine, time.Time{})
	wantErr(t, "enrol as if there were none", err, ErrConflict)
	if _, err := s.EnrolTOTP(ctx, again, codeHashes("c"), mine, got.MFAEnrolledAt); err != nil {
		t.Fatal(err)
	}
	if x, err := s.GetTOTP(ctx, u.ID); err != nil || string(x.Secret) != "new" || x.LastStep != 7 {
		t.Errorf("after enrolling again: %+v, %v", x, err)
	}
	if n, err := s.CountRecoveryCodes(ctx, u.ID); err != nil || n != 1 {
		t.Errorf("%d recovery codes, %v; want only the new one", n, err)
	}

	// Removing it, and what that is no-op or refused for.
	mine = mfaSession(t, s, u, "before reset")
	got, removed, err := s.RemoveMFA(ctx, u.ID)
	if err != nil || !removed || got.MFAEnrolled() {
		t.Errorf("remove = %+v, %t, %v", got, removed, err)
	}
	_, err = s.GetSession(ctx, mine)
	wantErr(t, "session after a removal", err, ErrNotFound)
	_, err = s.GetTOTP(ctx, u.ID)
	wantErr(t, "authenticator after a removal", err, ErrNotFound)
	if n, err := s.CountRecoveryCodes(ctx, u.ID); err != nil || n != 0 {
		t.Errorf("%d recovery codes after a removal, %v", n, err)
	}
	mine = mfaSession(t, s, u, "not enrolled")
	if _, removed, err := s.RemoveMFA(ctx, u.ID); err != nil || removed {
		t.Errorf("second remove: %t, %v", removed, err)
	}
	if _, err := s.GetSession(ctx, mine); err != nil {
		t.Errorf("a removal of nothing ended a session: %v", err)
	}
	sso, err := s.UpsertSSOUser(ctx, User{Issuer: "https://idp", Subject: "mfa", Role: UserRoleViewer}, t0)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = s.RemoveMFA(ctx, sso.ID)
	wantErr(t, "remove of an SSO user", err, ErrInvalid)
	_, err = s.EnrolTOTP(ctx, totpOf(sso, t0), codeHashes("a"), mfaSession(t, s, sso, "sso"), time.Time{})
	wantErr(t, "enrol of an SSO user", err, ErrInvalid)
	_, _, err = s.RemoveMFA(ctx, 1<<40)
	wantErr(t, "remove of nobody", err, ErrNotFound)

	// Deleting the user takes it along.
	gone, _ := enrolled(t, s, "mfa-gone")
	if d, _, err := s.DeleteUser(ctx, gone.ID, t0, AdminGuard{}); err != nil || d.MFAEnrolled() {
		t.Errorf("delete = %+v, %v", d, err)
	}
	_, err = s.GetTOTP(ctx, gone.ID)
	wantErr(t, "authenticator of a deleted user", err, ErrNotFound)
	_, _, err = s.RemoveMFA(ctx, gone.ID)
	wantErr(t, "remove of a deleted user", err, ErrUserDeleted)
}

func testMFACheckTOTP(t *testing.T, s Store) {
	ctx := context.Background()
	u, in := enrolled(t, s, "mfa-check")
	lockFor := func(n int) time.Duration {
		if n < 3 {
			return 0
		}
		return time.Minute
	}
	check := func(what string, at time.Time, match func(TOTP) (int64, bool, error), want TOTPCheck) {
		t.Helper()
		got, err := s.CheckTOTP(ctx, u.ID, at, match, lockFor)
		if err != nil || got != want {
			t.Errorf("%s: %+v, %v; want %+v", what, got, err, want)
		}
	}
	check("the code that enrolled", t0, right(100), TOTPCheck{FailedAttempts: 1})
	check("an older one", t0, right(99), TOTPCheck{FailedAttempts: 2})
	check("the next one", t0, func(x TOTP) (int64, bool, error) { return 101, bytes.Equal(x.Secret, in.Secret), nil }, TOTPCheck{OK: true})
	check("it again", t0, right(101), TOTPCheck{FailedAttempts: 1})
	check("a wrong one", t0, wrong, TOTPCheck{FailedAttempts: 2})
	until := us(t0.Add(time.Minute))
	check("the one that locks", t0, wrong, TOTPCheck{FailedAttempts: 3, LockedUntil: until})
	never := func(TOTP) (int64, bool, error) { t.Error("a code was looked at while locked"); return 102, true, nil }
	check("a right one while locked", until.Add(-time.Microsecond), never, TOTPCheck{WasLocked: true, FailedAttempts: 3, LockedUntil: until})
	boom := errors.New("boom")
	_, err := s.CheckTOTP(ctx, u.ID, until, func(TOTP) (int64, bool, error) { return 0, false, boom }, lockFor)
	wantErr(t, "an error of match", err, boom)
	if x, err := s.GetTOTP(ctx, u.ID); err != nil || x.FailedAttempts != 3 || !x.LockedUntil.Equal(until) || x.LastStep != 101 {
		t.Errorf("after an error of match: %+v, %v", x, err)
	}
	if got, err := s.GetUser(ctx, u.ID); err != nil || got.FailedAttempts != 0 || !got.LockedUntil.IsZero() {
		t.Errorf("wrong codes count as wrong passwords: %+v, %v", got, err)
	}
	if _, err := s.UnlockUser(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	check("a right one once unlocked", t0, right(102), TOTPCheck{OK: true})
	_, err = s.CheckTOTP(ctx, mustUser(t, s, localUser("mfa-none", UserRoleViewer)).ID, t0, right(1), lockFor)
	wantErr(t, "without an authenticator", err, ErrNotFound)
	_, err = s.CheckTOTP(ctx, u.ID, time.Time{}, right(1), lockFor)
	wantErr(t, "without a time", err, ErrInvalid)
}

func testMFARecoveryCodes(t *testing.T, s Store) {
	ctx := context.Background()
	u, _ := enrolled(t, s, "mfa-recovery")
	other, _ := enrolled(t, s, "mfa-recovery-other")
	r := codeHashes("r1", "r2", "n1", "n2", "n3")
	if left, err := s.UseRecoveryCode(ctx, u.ID, r[0]); err != nil || left != 1 {
		t.Errorf("first use: %d left, %v; want 1", left, err)
	}
	_, err := s.UseRecoveryCode(ctx, u.ID, r[0])
	wantErr(t, "second use", err, ErrNotFound)
	_, err = s.UseRecoveryCode(ctx, u.ID, r[2])
	wantErr(t, "an unknown code", err, ErrNotFound)
	if n, err := s.CountRecoveryCodes(ctx, other.ID); err != nil || n != 2 {
		t.Errorf("another user's codes: %d, %v; want 2", n, err)
	}
	wantErr(t, "replace without a session", s.ReplaceRecoveryCodes(ctx, u.ID, r[2:], hashOf("none"), u.MFAEnrolledAt), ErrConflict)
	mine := mfaSession(t, s, u, "regenerate")
	wantErr(t, "replace of another enrolment's", s.ReplaceRecoveryCodes(ctx, u.ID, r[2:], mine, t0.Add(time.Second)), ErrConflict)
	wantErr(t, "replace by none", s.ReplaceRecoveryCodes(ctx, u.ID, nil, mine, u.MFAEnrolledAt), ErrInvalid)
	if err := s.ReplaceRecoveryCodes(ctx, u.ID, r[2:], mine, u.MFAEnrolledAt); err != nil {
		t.Fatal(err)
	}
	_, err = s.GetSession(ctx, mine)
	wantErr(t, "session after a replacement", err, ErrNotFound)
	_, err = s.UseRecoveryCode(ctx, u.ID, r[1])
	wantErr(t, "a replaced code", err, ErrNotFound)
	if left, err := s.UseRecoveryCode(ctx, u.ID, r[2]); err != nil || left != 2 {
		t.Errorf("a new code: %d left, %v; want 2", left, err)
	}
}

// testMFARaces: of concurrent uses of one code or recovery code one wins, and
// concurrent guesses cannot get past the lockout.
func testMFARaces(t *testing.T, s Store) {
	ctx := context.Background()
	u, _ := enrolled(t, s, "mfa-race")
	race := func(what string, want int32, use func() (bool, error)) {
		t.Helper()
		var wins atomic.Int32
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				ok, err := use()
				if err != nil {
					t.Errorf("%s: %v", what, err)
				}
				if ok {
					wins.Add(1)
				}
			})
		}
		wg.Wait()
		if wins.Load() != want {
			t.Errorf("%s: %d won, want %d", what, wins.Load(), want)
		}
	}
	race("one code", 1, func() (bool, error) {
		c, err := s.CheckTOTP(ctx, u.ID, t0, right(200), neverLock)
		return c.OK, err
	})
	race("one recovery code", 1, func() (bool, error) {
		_, err := s.UseRecoveryCode(ctx, u.ID, codeHashes("r1")[0])
		if errors.Is(err, ErrNotFound) {
			return false, nil
		}
		return err == nil, err
	})
	if _, err := s.UnlockUser(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	var looked atomic.Int32
	race("guesses", 0, func() (bool, error) {
		c, err := s.CheckTOTP(ctx, u.ID, t0, func(TOTP) (int64, bool, error) { looked.Add(1); return 0, false, nil }, func(n int) time.Duration {
			if n < 3 {
				return 0
			}
			return time.Minute
		})
		return c.OK, err
	})
	if looked.Load() != 3 {
		t.Errorf("%d guesses were looked at, want the 3 before the lockout", looked.Load())
	}
	p := MFASignIn{IDHash: hashOf("race"), UserID: u.ID, ReturnPath: "/ui/", CreatedAt: t0, ExpiresAt: t0.Add(time.Minute)}
	if err := s.PutMFASignIn(ctx, p); err != nil {
		t.Fatal(err)
	}
	race("one sign-in", 1, func() (bool, error) {
		_, err := s.TakeMFASignIn(ctx, p.IDHash, t0)
		if errors.Is(err, ErrNotFound) {
			return false, nil
		}
		return err == nil, err
	})
}

func testMFASignIns(t *testing.T, s Store) {
	ctx := context.Background()
	u, _ := enrolled(t, s, "mfa-pending")
	other, _ := enrolled(t, s, "mfa-pending-other")
	put := func(name string, who User) string {
		t.Helper()
		h := hashOf(name)
		if err := s.PutMFASignIn(ctx, MFASignIn{IDHash: h, UserID: who.ID, ReturnPath: "/ui/repositories", CreatedAt: t0, ExpiresAt: t0.Add(5 * time.Minute)}); err != nil {
			t.Fatal(err)
		}
		return h
	}
	h := put("a", u)
	wantErr(t, "the same hash again", s.PutMFASignIn(ctx, MFASignIn{IDHash: h, UserID: u.ID, ReturnPath: "/", CreatedAt: t0, ExpiresAt: t0.Add(1)}), ErrInvalid)
	wantErr(t, "the same hash again", s.PutMFASignIn(ctx, MFASignIn{IDHash: h, UserID: u.ID, ReturnPath: "/", CreatedAt: t0, ExpiresAt: t0.Add(time.Second)}), ErrConflict)
	wantErr(t, "of nobody", s.PutMFASignIn(ctx, MFASignIn{IDHash: hashOf("b"), UserID: 1 << 40, ReturnPath: "/", CreatedAt: t0, ExpiresAt: t0.Add(time.Second)}), ErrNotFound)
	if got, err := s.GetMFASignIn(ctx, h, t0); err != nil || got.UserID != u.ID || got.ReturnPath != "/ui/repositories" || !got.ExpiresAt.Equal(us(t0.Add(5*time.Minute))) {
		t.Errorf("get = %+v, %v", got, err)
	}
	// It is no session.
	_, err := s.GetSession(ctx, h)
	wantErr(t, "session of its hash", err, ErrNotFound)
	_, err = s.GetMFASignIn(ctx, h, t0.Add(5*time.Minute))
	wantErr(t, "get at expiry", err, ErrNotFound)
	_, err = s.GetMFASignIn(ctx, "nope", t0)
	wantErr(t, "get of a malformed hash", err, ErrNotFound)
	if _, err := s.TakeMFASignIn(ctx, h, t0); err != nil {
		t.Error(err)
	}
	_, err = s.TakeMFASignIn(ctx, h, t0)
	wantErr(t, "second take", err, ErrNotFound)
	h = put("c", u)
	_, err = s.TakeMFASignIn(ctx, h, t0.Add(time.Hour))
	wantErr(t, "take once expired", err, ErrNotFound)

	// Whatever ends a user's sessions ends these.
	for name, end := range map[string]func() error{
		"reset password": func() error { _, err := s.ResetPassword(ctx, u.ID, testPHC, t0); return err },
		"end sessions":   func() error { _, err := s.DeleteSessionsByUser(ctx, u.ID); return err },
		"end one session": func() error {
			mustSession(t, s, "one", u.ID)
			x, err := s.GetSession(ctx, hashOf("one"))
			if err != nil {
				return err
			}
			return s.DeleteUserSession(ctx, u.ID, x.ID)
		},
		"end the others": func() error { return s.DeleteOtherSessions(ctx, u.ID, 0) },
		"disable":        func() error { _, err := s.DisableUser(ctx, u.ID, t0); return err },
		"enable":         func() error { _, err := s.EnableUser(ctx, u.ID); return err },
		"remove":         func() error { _, _, err := s.RemoveMFA(ctx, u.ID); return err },
	} {
		if name == "enable" {
			if _, err := s.DisableUser(ctx, u.ID, t0); err != nil {
				t.Fatal(err)
			}
		}
		h, theirs := put(name, u), put("other "+name, other)
		if err := end(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		_, err := s.GetMFASignIn(ctx, h, t0)
		wantErr(t, "after "+name, err, ErrNotFound)
		if _, err := s.TakeMFASignIn(ctx, theirs, t0); err != nil {
			t.Errorf("%s ended another user's sign-in: %v", name, err)
		}
	}
	put("old", other)
	if n, err := s.DeleteExpiredSessions(ctx, t0.Add(5*time.Minute), t0); err != nil || n != 1 {
		t.Errorf("GC removed %d, %v; want 1", n, err)
	}
}

func testMFAReseal(t *testing.T, s Store) {
	ctx := context.Background()
	a, in := enrolled(t, s, "mfa-seal-a")
	b, _ := enrolled(t, s, "mfa-seal-b")
	list, err := s.ListTOTP(ctx, 0, 1)
	if err != nil || len(list) != 1 || list[0].UserID != a.ID {
		t.Fatalf("first page = %+v, %v", list, err)
	}
	if list, err = s.ListTOTP(ctx, a.ID, 10); err != nil || len(list) != 1 || list[0].UserID != b.ID {
		t.Fatalf("second page = %+v, %v", list, err)
	}
	if err := s.ResealTOTP(ctx, a.ID, in.Secret, []byte("other key")); err != nil {
		t.Fatal(err)
	}
	wantErr(t, "reseal of what is no longer there", s.ResealTOTP(ctx, a.ID, in.Secret, []byte("x")), ErrConflict)
	if x, err := s.GetTOTP(ctx, a.ID); err != nil || string(x.Secret) != "other key" || x.LastStep != 100 {
		t.Errorf("after a reseal: %+v, %v", x, err)
	}
	if x, err := s.GetTOTP(ctx, b.ID); err != nil || string(x.Secret) != "sealed mfa-seal-b" {
		t.Errorf("another's: %+v, %v", x, err)
	}
}
