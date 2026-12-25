package meta

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// UserConformance exposes the user tests the way SessionConformance does,
// for the in-memory store server tests use.
var UserConformance = map[string]func(t *testing.T, s Store){
	"Users":                  testUsers,
	"UserValidation":         testUserValidation,
	"UserSignInCounters":     testUserSignInCounters,
	"UserSSOUpsert":          testUserSSOUpsert,
	"UserDisableSessions":    testUserDisableSessions,
	"UserBootstrap":          testUserBootstrap,
	"UserBootstrapRace":      testUserBootstrapRace,
	"UserLastAdmin":          testUserLastAdmin,
	"UserLastAdminRace":      testUserLastAdminRace,
	"UserSetRole":            testUserSetRole,
	"UserDelete":             testUserDelete,
	"UserDeleteSSO":          testUserDeleteSSO,
	"UserResetPassword":      testUserResetPassword,
	"UserSessions":           testUserSessions,
	"MFAEnrol":               testMFAEnrol,
	"MFACheckTOTP":           testMFACheckTOTP,
	"MFARecoveryCodes":       testMFARecoveryCodes,
	"MFARaces":               testMFARaces,
	"MFASignIns":             testMFASignIns,
	"MFAReseal":              testMFAReseal,
	"SecurityKeys":           testSecurityKeys,
	"RobotTokensByOwner":     testRobotTokensByOwner,
	"RobotTokenMissingOwner": testRobotTokenMissingOwner,
	"RobotTokenOwners":       testRobotTokenOwners,
}

const testPHC = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g"

func localUser(name, role string) User {
	return User{Kind: UserLocal, Username: name, PasswordHash: testPHC, Role: role, CreatedAt: t0}
}

// sameUser compares users field by field; a User holds a slice.
func sameUser(a, b User) bool { return reflect.DeepEqual(a, b) }

func mustUser(t *testing.T, s Store, u User) User {
	t.Helper()
	got, err := s.CreateLocalUser(context.Background(), u)
	if err != nil {
		t.Fatalf("create %q: %v", u.Username, err)
	}
	return got
}

func testUsers(t *testing.T, s Store) {
	ctx := context.Background()
	in := localUser("Alice", UserRoleAdmin)
	in.DisplayName, in.Email, in.MustChangePassword = "Alice A", "alice@example.com", true
	in.ID, in.FailedAttempts, in.LastSignInAt = 99, 7, t0 // Ignored.
	got, err := s.CreateLocalUser(ctx, in)
	if err != nil || got.ID < 1 || got.ID == 99 || got.Kind != UserLocal || got.Username != "Alice" ||
		got.PasswordHash != testPHC || got.Role != UserRoleAdmin || got.DisplayName != "Alice A" ||
		got.Email != "alice@example.com" || !got.MustChangePassword || got.FailedAttempts != 0 ||
		!got.LastSignInAt.IsZero() || !got.LockedUntil.IsZero() || got.Disabled() ||
		!got.CreatedAt.Equal(us(t0)) || got.CreatedAt.Location() != time.UTC {
		t.Fatalf("create = %+v, %v", got, err)
	}
	for _, name := range []string{"Alice", "alice", "ALICE"} {
		if u, err := s.GetLocalUser(ctx, name); err != nil || !sameUser(u, got) {
			t.Errorf("get local %q = %+v, %v; want %+v", name, u, err, got)
		}
		if _, err := s.CreateLocalUser(ctx, localUser(name, UserRoleViewer)); !errors.Is(err, ErrConflict) {
			t.Errorf("create %q again: %v, want ErrConflict", name, err)
		}
	}
	for _, name := range []string{"bob", "", "al:ice", "\x00", "\u212alice"} {
		if _, err := s.GetLocalUser(ctx, name); !errors.Is(err, ErrNotFound) {
			t.Errorf("get local %q: %v, want ErrNotFound", name, err)
		}
	}
	if u, err := s.GetUser(ctx, got.ID); err != nil || !sameUser(u, got) {
		t.Fatalf("get = %+v, %v", u, err)
	}
	for _, id := range []int64{0, -1, got.ID + 1000} {
		if _, err := s.GetUser(ctx, id); !errors.Is(err, ErrNotFound) {
			t.Errorf("get %d: %v, want ErrNotFound", id, err)
		}
	}

	// Passwords: local only.
	if !got.PasswordChangedAt.Equal(us(t0)) {
		t.Errorf("a new user's password is from %v, want %v", got.PasswordChangedAt, us(t0))
	}
	changed := t0.Add(time.Hour)
	set, err := s.SetPassword(ctx, got.ID, testPHC, testPHC+"x", false, changed)
	if err != nil || set.PasswordHash != testPHC+"x" || set.MustChangePassword || !set.PasswordChangedAt.Equal(us(changed)) {
		t.Fatalf("set password = %+v, %v", set, err)
	}
	// A rehash: the password is as old as it was.
	if set, err = s.SetPassword(ctx, got.ID, testPHC+"x", testPHC+"y", false, time.Time{}); err != nil ||
		set.PasswordHash != testPHC+"y" || !set.PasswordChangedAt.Equal(us(changed)) {
		t.Fatalf("rehash = %+v, %v", set, err)
	}
	sso, err := s.UpsertSSOUser(ctx, User{Issuer: "https://idp", Subject: "alice", Role: UserRoleViewer}, t0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetPassword(ctx, sso.ID, "", testPHC, false, t0); !errors.Is(err, ErrInvalid) {
		t.Errorf("set password of sso user: %v, want ErrInvalid", err)
	}
	if _, err := s.SetPassword(ctx, got.ID, testPHC+"y", "", false, t0); !errors.Is(err, ErrInvalid) {
		t.Errorf("empty hash: %v, want ErrInvalid", err)
	}
	if _, err := s.SetPassword(ctx, got.ID+1000, "", testPHC, false, t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("set password of missing user: %v, want ErrNotFound", err)
	}

	// Keyset listing, disabled users included.
	var ids []int64
	ids = append(ids, got.ID, sso.ID)
	for i := range 3 {
		ids = append(ids, mustUser(t, s, localUser(fmt.Sprintf("u%d", i), UserRoleViewer)).ID)
	}
	if _, err := s.DisableUser(ctx, ids[2], t0); err != nil {
		t.Fatal(err)
	}
	var listed []int64
	sawDisabled := false
	for after := int64(0); ; {
		page, err := s.ListUsers(ctx, after, 2)
		if err != nil {
			t.Fatal(err)
		}
		if len(page) == 0 {
			break
		}
		for _, u := range page {
			listed = append(listed, u.ID)
			sawDisabled = sawDisabled || (u.ID == ids[2] && u.Disabled())
		}
		after = page[len(page)-1].ID
	}
	if fmt.Sprint(listed) != fmt.Sprint(ids) || !sawDisabled {
		t.Fatalf("listed %v (disabled seen %v), want %v", listed, sawDisabled, ids)
	}
	if page, err := s.ListUsers(ctx, ids[len(ids)-1], 10); err != nil || page == nil || len(page) != 0 {
		t.Fatalf("past the end = %v, %v", page, err)
	}
	for _, c := range []struct {
		after int64
		limit int
	}{{-1, 1}, {0, 0}, {0, MaxUserList + 1}} {
		if _, err := s.ListUsers(ctx, c.after, c.limit); !errors.Is(err, ErrInvalid) {
			t.Errorf("list %+v: %v, want ErrInvalid", c, err)
		}
	}
}

func testUserValidation(t *testing.T, s Store) {
	ctx := context.Background()
	for name, mod := range map[string]func(*User){
		"kind sso":      func(u *User) { u.Kind = UserSSO },
		"no kind":       func(u *User) { u.Kind = "" },
		"no username":   func(u *User) { u.Username = "" },
		"colon":         func(u *User) { u.Username = "a:b" },
		"space":         func(u *User) { u.Username = "a b" },
		"non-ascii":     func(u *User) { u.Username = "\u212alice" },
		"too long":      func(u *User) { u.Username = strings.Repeat("a", 65) },
		"issuer":        func(u *User) { u.Issuer = "https://idp" },
		"subject":       func(u *User) { u.Subject = "s" },
		"no hash":       func(u *User) { u.PasswordHash = "" },
		"bad role":      func(u *User) { u.Role = "owner" },
		"no created":    func(u *User) { u.CreatedAt = time.Time{} },
		"bad email":     func(u *User) { u.Email = "\xff" },
		"NUL in name":   func(u *User) { u.DisplayName = "a\x00" },
		"NUL in a hash": func(u *User) { u.PasswordHash = "a\x00" },
	} {
		u := localUser("valid", UserRoleViewer)
		mod(&u)
		if _, err := s.CreateLocalUser(ctx, u); !errors.Is(err, ErrInvalid) {
			t.Errorf("local %s: %v, want ErrInvalid", name, err)
		}
	}
	for name, u := range map[string]User{
		"no issuer":   {Subject: "s", Role: UserRoleViewer},
		"no subject":  {Issuer: "i", Role: UserRoleViewer},
		"bad role":    {Issuer: "i", Subject: "s", Role: ""},
		"bad subject": {Issuer: "i", Subject: "\xff", Role: UserRoleViewer},
	} {
		if _, err := s.UpsertSSOUser(ctx, u, t0); !errors.Is(err, ErrInvalid) {
			t.Errorf("sso %s: %v, want ErrInvalid", name, err)
		}
	}
	if _, err := s.UpsertSSOUser(ctx, User{Issuer: "i", Subject: "s", Role: UserRoleViewer}, time.Time{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("sso without time: %v, want ErrInvalid", err)
	}
	if page, err := s.ListUsers(ctx, 0, MaxUserList); err != nil || len(page) != 0 {
		t.Fatalf("invalid users were stored: %v, %v", page, err)
	}
}

func testUserSignInCounters(t *testing.T, s Store) {
	ctx := context.Background()
	u := mustUser(t, s, localUser("carol", UserRoleViewer))
	// A window that grows with the count: none for the first two, then a
	// minute per attempt after that.
	lockFor := func(n int) time.Duration {
		if n < 3 {
			return 0
		}
		return time.Duration(n) * time.Minute
	}
	var got User
	var err error
	for i := 1; i <= 4; i++ {
		got, err = s.RecordSignInFailure(ctx, u.ID, t0, lockFor)
		if err != nil || got.FailedAttempts != i {
			t.Fatalf("failure %d = %+v, %v", i, got, err)
		}
		if i < 3 && !got.LockedUntil.IsZero() {
			t.Fatalf("failure %d locked until %v", i, got.LockedUntil)
		}
	}
	if !got.LockedUntil.Equal(us(t0.Add(4*time.Minute))) || !got.Locked(t0) || got.Locked(t0.Add(4*time.Minute)) {
		t.Fatalf("after four failures locked until %v", got.LockedUntil)
	}
	// A shorter window never shortens the lockout.
	got, err = s.RecordSignInFailure(ctx, u.ID, t0, func(int) time.Duration { return time.Second })
	if err != nil || got.FailedAttempts != 5 || !got.LockedUntil.Equal(us(t0.Add(4*time.Minute))) {
		t.Fatalf("shorter window = %+v, %v", got, err)
	}
	if stored, err := s.GetUser(ctx, u.ID); err != nil || !sameUser(stored, got) {
		t.Fatalf("stored = %+v, %v; want %+v", stored, err, got)
	}
	ok, err := s.RecordSignInSuccess(ctx, u.ID, t0.Add(time.Hour))
	if err != nil || ok.FailedAttempts != 0 || !ok.LockedUntil.IsZero() || !ok.LastSignInAt.Equal(us(t0.Add(time.Hour))) {
		t.Fatalf("success = %+v, %v", ok, err)
	}

	// Concurrent failures each count.
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if _, err := s.RecordSignInFailure(ctx, u.ID, t0, lockFor); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if stored, err := s.GetUser(ctx, u.ID); err != nil || stored.FailedAttempts != 8 {
		t.Fatalf("after 8 concurrent failures = %+v, %v", stored, err)
	}

	// Unlocking clears the counters and nothing else: a disabled user stays
	// disabled, with the last sign-in it had.
	disabled, err := s.DisableUser(ctx, u.ID, t0.Add(2*time.Hour))
	if err != nil || !disabled.Locked(t0) {
		t.Fatalf("disable of a locked user = %+v, %v", disabled, err)
	}
	want := disabled
	want.FailedAttempts, want.LockedUntil = 0, time.Time{}
	for range 2 {
		if got, err := s.UnlockUser(ctx, u.ID); err != nil || !sameUser(got, want) {
			t.Fatalf("unlock = %+v, %v; want %+v", got, err, want)
		}
	}
	if stored, err := s.GetUser(ctx, u.ID); err != nil || !sameUser(stored, want) {
		t.Fatalf("stored after unlock = %+v, %v; want %+v", stored, err, want)
	}
	sso, err := s.UpsertSSOUser(ctx, User{Issuer: "https://idp.example", Subject: "carol", Role: UserRoleViewer}, t0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.UnlockUser(ctx, sso.ID); !errors.Is(err, ErrInvalid) {
		t.Errorf("unlock of an SSO user: %v, want ErrInvalid", err)
	}

	missing := u.ID + 1000
	if _, err := s.UnlockUser(ctx, missing); !errors.Is(err, ErrNotFound) {
		t.Errorf("unlock of missing user: %v", err)
	}
	if _, err := s.RecordSignInFailure(ctx, missing, t0, lockFor); !errors.Is(err, ErrNotFound) {
		t.Errorf("failure of missing user: %v", err)
	}
	if _, err := s.RecordSignInSuccess(ctx, missing, t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("success of missing user: %v", err)
	}
	if _, err := s.RecordSignInFailure(ctx, u.ID, t0, nil); !errors.Is(err, ErrInvalid) {
		t.Errorf("failure without a window: %v", err)
	}
	if _, err := s.RecordSignInSuccess(ctx, u.ID, time.Time{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("success without time: %v", err)
	}
}

func testUserSSOUpsert(t *testing.T, s Store) {
	ctx := context.Background()
	in := User{Issuer: "https://idp.example", Subject: "sub-1", Role: UserRoleViewer, DisplayName: "Dee", Email: "d@example.com",
		Username: "ignored", PasswordHash: "ignored", MustChangePassword: true}
	first, err := s.UpsertSSOUser(ctx, in, t0)
	if err != nil || first.ID < 1 || first.Kind != UserSSO || first.Issuer != in.Issuer || first.Subject != in.Subject ||
		first.Username != "" || first.PasswordHash != "" || first.MustChangePassword || first.Role != UserRoleViewer ||
		first.DisplayName != "Dee" || !first.CreatedAt.Equal(us(t0)) || !first.LastSignInAt.Equal(us(t0)) {
		t.Fatalf("first = %+v, %v", first, err)
	}
	in.Role, in.DisplayName, in.Email = UserRoleAdmin, "Dee D", "dd@example.com"
	second, err := s.UpsertSSOUser(ctx, in, t0.Add(time.Hour))
	if err != nil || second.ID != first.ID || second.Role != UserRoleAdmin || second.DisplayName != "Dee D" ||
		second.Email != "dd@example.com" || !second.CreatedAt.Equal(us(t0)) || !second.LastSignInAt.Equal(us(t0.Add(time.Hour))) {
		t.Fatalf("second = %+v, %v", second, err)
	}
	// Another issuer, or a subject differing in case, is another user.
	for _, other := range []User{
		{Issuer: "https://idp.example/", Subject: "sub-1", Role: UserRoleViewer},
		{Issuer: "https://idp.example", Subject: "SUB-1", Role: UserRoleViewer},
	} {
		if u, err := s.UpsertSSOUser(ctx, other, t0); err != nil || u.ID == first.ID {
			t.Errorf("%s %s = %+v, %v; want a new user", other.Issuer, other.Subject, u, err)
		}
	}
	// A local user with the subject as username is a separate user too.
	if _, err := s.CreateLocalUser(ctx, localUser("sub-1", UserRoleViewer)); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetSSOUser(ctx, in.Issuer, in.Subject); err != nil || !sameUser(got, second) {
		t.Fatalf("get sso = %+v, %v; want %+v", got, err, second)
	}
	for _, k := range [][2]string{{in.Issuer + "/", "SUB-1"}, {in.Issuer, "SUB-2"}, {"", "sub-1"}, {in.Issuer, "\x00"}} {
		if _, err := s.GetSSOUser(ctx, k[0], k[1]); !errors.Is(err, ErrNotFound) {
			t.Errorf("get sso %q %q: %v, want ErrNotFound", k[0], k[1], err)
		}
	}

	disabled, err := s.DisableUser(ctx, first.ID, t0.Add(2*time.Hour))
	if err != nil || !disabled.DisabledAt.Equal(us(t0.Add(2*time.Hour))) {
		t.Fatalf("disable = %+v, %v", disabled, err)
	}
	again, err := s.DisableUser(ctx, first.ID, t0.Add(3*time.Hour))
	if err != nil || !again.DisabledAt.Equal(disabled.DisabledAt) {
		t.Fatalf("second disable moved the time: %+v, %v", again, err)
	}
	// Signing in again never re-enables, and changes nothing.
	in.Role = UserRoleViewer
	after, err := s.UpsertSSOUser(ctx, in, t0.Add(4*time.Hour))
	if err != nil || !sameUser(after, disabled) {
		t.Fatalf("upsert of a disabled user = %+v, %v; want %+v unchanged", after, err, disabled)
	}
	if stored, err := s.GetUser(ctx, first.ID); err != nil || !sameUser(stored, disabled) {
		t.Fatalf("stored = %+v, %v", stored, err)
	}

	// Concurrent first sign-ins leave one row.
	var wg sync.WaitGroup
	ids := make([]int64, 8)
	for i := range ids {
		wg.Go(func() {
			u, err := s.UpsertSSOUser(ctx, User{Issuer: "https://idp.example", Subject: "racer", Role: UserRoleViewer}, t0)
			if err != nil {
				t.Error(err)
				return
			}
			ids[i] = u.ID
		})
	}
	wg.Wait()
	for _, id := range ids {
		if id != ids[0] {
			t.Fatalf("concurrent upserts made users %v", ids)
		}
	}
	if _, err := s.DisableUser(ctx, first.ID+1000, t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("disable missing: %v", err)
	}
	if _, err := s.DisableUser(ctx, first.ID, time.Time{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("disable without time: %v", err)
	}
}

func testUserDisableSessions(t *testing.T, s Store) {
	ctx := context.Background()
	a := mustUser(t, s, localUser("a", UserRoleAdmin))
	b := mustUser(t, s, localUser("b", UserRoleViewer))
	mk := func(id string, user int64) Session {
		return Session{IDHash: hashOf(id), Subject: id, Role: "viewer", CSRFToken: "c",
			CreatedAt: t0, LastSeen: t0, ExpiresAt: t0.Add(time.Hour), UserID: user}
	}
	all := []Session{mk("a1", a.ID), mk("a2", a.ID), mk("b1", b.ID), mk("none", 0)}
	for _, x := range all {
		if err := s.CreateSession(ctx, x); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := s.GetSession(ctx, hashOf("a1")); err != nil || got.UserID != a.ID {
		t.Fatalf("session a1 = %+v, %v", got, err)
	}
	if got, err := s.GetSession(ctx, hashOf("none")); err != nil || got.UserID != 0 {
		t.Fatalf("session none = %+v, %v", got, err)
	}
	if err := s.CreateSession(ctx, mk("ghost", b.ID+1000)); !errors.Is(err, ErrNotFound) {
		t.Errorf("session of a missing user: %v, want ErrNotFound", err)
	}
	if err := s.CreateSession(ctx, mk("neg", -1)); !errors.Is(err, ErrInvalid) {
		t.Errorf("session of a negative user: %v, want ErrInvalid", err)
	}

	if _, err := s.DisableUser(ctx, a.ID, t0); err != nil {
		t.Fatal(err)
	}
	for _, x := range all {
		_, err := s.GetSession(ctx, x.IDHash)
		if gone := errors.Is(err, ErrNotFound); gone != (x.UserID == a.ID) {
			t.Errorf("after disabling a, session %s: %v", x.Subject, err)
		}
	}

	// Enabling a: everything but DisabledAt stays, lockout included, and a
	// session created after the disable does not come alive.
	locked, err := s.RecordSignInFailure(ctx, a.ID, t0, func(int) time.Duration { return time.Minute })
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CreateSession(ctx, mk("raced", a.ID)); err != nil {
		t.Fatal(err)
	}
	want := locked
	want.DisabledAt = time.Time{}
	if got, err := s.EnableUser(ctx, a.ID); err != nil || !sameUser(got, want) || !got.Locked(t0) {
		t.Fatalf("enable = %+v, %v; want %+v", got, err, want)
	}
	if _, err := s.GetSession(ctx, hashOf("raced")); !errors.Is(err, ErrNotFound) {
		t.Errorf("a session made while a was disabled survived the enable: %v", err)
	}
	// Enabling an enabled user changes nothing and ends no session.
	if err := s.CreateSession(ctx, mk("a3", a.ID)); err != nil {
		t.Fatal(err)
	}
	if got, err := s.EnableUser(ctx, a.ID); err != nil || !sameUser(got, want) {
		t.Fatalf("second enable = %+v, %v; want %+v", got, err, want)
	}
	if _, err := s.GetSession(ctx, hashOf("a3")); err != nil {
		t.Errorf("enabling an enabled user ended a session: %v", err)
	}
	if _, err := s.EnableUser(ctx, b.ID+1000); !errors.Is(err, ErrNotFound) {
		t.Errorf("enable missing: %v", err)
	}

	if n, err := s.DeleteSessionsByUser(ctx, b.ID); err != nil || n != 1 {
		t.Fatalf("delete sessions of b = %d, %v", n, err)
	}
	if n, err := s.DeleteSessionsByUser(ctx, b.ID); err != nil || n != 0 {
		t.Fatalf("delete sessions of b again = %d, %v", n, err)
	}
	if n, err := s.DeleteSessionsByUser(ctx, 0); err != nil || n != 0 {
		t.Fatalf("delete sessions of no user = %d, %v", n, err)
	}
	if _, err := s.GetSession(ctx, hashOf("none")); err != nil {
		t.Fatalf("the session with no user went: %v", err)
	}
}

func testUserBootstrap(t *testing.T, s Store) {
	ctx := context.Background()
	v1, v2, v3 := sha256.Sum256([]byte("v1")), sha256.Sum256([]byte("v2")), sha256.Sum256([]byte("v3"))
	// A local viewer and an SSO admin are not a local admin.
	mustUser(t, s, localUser("viewer", UserRoleViewer))
	if _, err := s.UpsertSSOUser(ctx, User{Issuer: "i", Subject: "s", Role: UserRoleAdmin}, t0); err != nil {
		t.Fatal(err)
	}
	root, ok, err := s.BootstrapLocalAdmin(ctx, localUser("root", UserRoleAdmin), v1, t0)
	if err != nil || !ok || root.ID < 1 || root.Username != "root" || root.Role != UserRoleAdmin {
		t.Fatalf("first bootstrap = %+v, %v, %v", root, ok, err)
	}
	for name, v := range map[string][sha256.Size]byte{"same value": v1, "new value, admin exists": v2} {
		if u, ok, err := s.BootstrapLocalAdmin(ctx, localUser("other", UserRoleAdmin), v, t0); err != nil || ok || !sameUser(u, User{}) {
			t.Errorf("%s = %+v, %v, %v; want nothing created", name, u, ok, err)
		}
	}
	if _, err := s.DisableUser(ctx, root.ID, t0); err != nil {
		t.Fatal(err)
	}
	// A used value does not bring the admin back, under any username.
	if _, ok, err := s.BootstrapLocalAdmin(ctx, localUser("root2", UserRoleAdmin), v1, t0); err != nil || ok {
		t.Fatalf("used value after disable = %v, %v", ok, err)
	}
	// A new value whose username is taken creates nothing and stays usable.
	if _, _, err := s.BootstrapLocalAdmin(ctx, localUser("ROOT", UserRoleAdmin), v2, t0); !errors.Is(err, ErrConflict) {
		t.Fatalf("taken username: %v, want ErrConflict", err)
	}
	second, ok, err := s.BootstrapLocalAdmin(ctx, localUser("root2", UserRoleAdmin), v2, t0)
	if err != nil || !ok || second.ID == root.ID {
		t.Fatalf("new value after disable = %+v, %v, %v", second, ok, err)
	}
	if _, ok, err := s.BootstrapLocalAdmin(ctx, localUser("root3", UserRoleAdmin), v3, t0); err != nil || ok {
		t.Fatalf("with an enabled admin again = %v, %v", ok, err)
	}
	for name, u := range map[string]User{"viewer": localUser("x", UserRoleViewer), "sso": {Kind: UserSSO, Role: UserRoleAdmin}} {
		if _, _, err := s.BootstrapLocalAdmin(ctx, u, v3, t0); !errors.Is(err, ErrInvalid) {
			t.Errorf("bootstrap %s: %v, want ErrInvalid", name, err)
		}
	}
	if _, _, err := s.BootstrapLocalAdmin(ctx, localUser("x", UserRoleAdmin), v3, time.Time{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("bootstrap without time: %v, want ErrInvalid", err)
	}
}

// testUserBootstrapRace starts replicas at once, with the same value and
// with different values and usernames: exactly one creates an admin.
func testUserBootstrapRace(t *testing.T, s Store) {
	ctx := context.Background()
	const n = 8
	var wg sync.WaitGroup
	created := make([]bool, 2*n)
	for i := range 2 * n {
		wg.Go(func() {
			v := sha256.Sum256([]byte("same"))
			name := "admin"
			if i >= n {
				v, name = sha256.Sum256(fmt.Appendf(nil, "value-%d", i)), fmt.Sprintf("admin%d", i)
			}
			_, ok, err := s.BootstrapLocalAdmin(ctx, localUser(name, UserRoleAdmin), v, t0)
			if err != nil {
				t.Error(err)
			}
			created[i] = ok
		})
	}
	wg.Wait()
	count := 0
	for _, ok := range created {
		if ok {
			count++
		}
	}
	page, err := s.ListUsers(ctx, 0, MaxUserList)
	if err != nil {
		t.Fatal(err)
	}
	if count != 1 || len(page) != 1 {
		t.Fatalf("%d bootstraps reported creating, %d users stored; want 1 and 1", count, len(page))
	}
}

func testRobotTokensByOwner(t *testing.T, s Store) {
	ctx := context.Background()
	alice := mustUser(t, s, localUser("alice", UserRoleAdmin))
	bob := mustUser(t, s, localUser("bob", UserRoleViewer))
	n := 0
	mk := func(name string, owner int64) {
		n++
		tok, err := s.CreateRobotToken(ctx, RobotToken{Name: name, SHA256: hashOf(name), Repositories: []string{"r"},
			Scopes: []string{"read"}, CreatedAt: t0, CreatedBy: "admin", OwnerUserID: owner})
		if err != nil || tok.OwnerUserID != owner {
			t.Fatalf("create %s = %+v, %v", name, tok, err)
		}
	}
	mk("alice-1", alice.ID)
	mk("alice-2", alice.ID)
	mk("alice-old", alice.ID)
	mk("bob-1", bob.ID)
	mk("service", 0)
	if _, err := s.RevokeRobotToken(ctx, "alice-old", t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetRobotToken(ctx, "alice-1"); err != nil || got.OwnerUserID != alice.ID {
		t.Fatalf("get alice-1 = %+v, %v", got, err)
	}
	if got, err := s.GetRobotTokenByDigest(ctx, hashOf("service")); err != nil || got.OwnerUserID != 0 {
		t.Fatalf("service by digest = %+v, %v", got, err)
	}
	list, gen, err := s.ListRobotTokens(ctx)
	if err != nil || gen != int64(n+1) {
		t.Fatalf("list: generation %d, %v", gen, err)
	}
	owners := map[string]int64{}
	for _, tok := range list {
		owners[tok.Name] = tok.OwnerUserID
	}
	if owners["alice-1"] != alice.ID || owners["bob-1"] != bob.ID || owners["service"] != 0 {
		t.Fatalf("listed owners = %v", owners)
	}

	at := t0.Add(time.Hour)
	revoked, err := s.RevokeRobotTokensByOwner(ctx, alice.ID, at)
	if err != nil || len(revoked) != 2 || revoked[0].Name != "alice-1" || revoked[1].Name != "alice-2" {
		t.Fatalf("revoke alice's = %+v, %v", revoked, err)
	}
	if g, _ := s.RobotTokenGeneration(ctx); g != gen+1 {
		t.Fatalf("generation after revoke-all = %d, want %d", g, gen+1)
	}
	want := map[string]time.Time{"alice-1": us(at), "alice-2": us(at), "alice-old": us(t0.Add(time.Minute)), "bob-1": {}, "service": {}}
	for name, rev := range want {
		tok, err := s.GetRobotToken(ctx, name)
		if err != nil || !tok.RevokedAt.Equal(rev) {
			t.Errorf("%s revoked at %v, %v; want %v", name, tok.RevokedAt, err, rev)
		}
	}
	// Nothing left to revoke still bumps the generation, as a single
	// revoke of a revoked token does.
	if again, err := s.RevokeRobotTokensByOwner(ctx, alice.ID, at); err != nil || len(again) != 0 {
		t.Fatalf("revoke alice's again = %+v, %v", again, err)
	}
	if g, _ := s.RobotTokenGeneration(ctx); g != gen+2 {
		t.Fatalf("generation after second revoke-all = %d, want %d", g, gen+2)
	}
	for name, c := range map[string]struct {
		id int64
		at time.Time
	}{"no owner": {0, at}, "negative": {-1, at}, "no time": {alice.ID, time.Time{}}} {
		if _, err := s.RevokeRobotTokensByOwner(ctx, c.id, c.at); !errors.Is(err, ErrInvalid) {
			t.Errorf("revoke-all %s: %v, want ErrInvalid", name, err)
		}
	}
	if tok, err := s.GetRobotToken(ctx, "service"); err != nil || !tok.RevokedAt.IsZero() {
		t.Fatalf("service token = %+v, %v", tok, err)
	}
}

func testRobotTokenOwners(t *testing.T, s Store) {
	ctx := context.Background()
	owners := func(want ...RobotTokenOwner) {
		t.Helper()
		got, err := s.ListRobotTokenOwners(ctx)
		if err != nil || !slices.EqualFunc(got, want, func(a, b RobotTokenOwner) bool { return reflect.DeepEqual(a, b) }) {
			t.Fatalf("owners = %+v, %v; want %+v", got, err, want)
		}
	}
	mk := func(name string, owner int64) {
		t.Helper()
		if _, err := s.CreateRobotToken(ctx, RobotToken{Name: name, SHA256: hashOf(name), Repositories: []string{"r"},
			Scopes: []string{"read"}, CreatedAt: t0, ExpiresAt: t0.Add(time.Second), CreatedBy: "admin", OwnerUserID: owner}); err != nil {
			t.Fatal(err)
		}
	}
	alice := mustUser(t, s, localUser("alice", UserRoleAdmin))
	mustUser(t, s, localUser("no-tokens", UserRoleAdmin))
	sso := User{Issuer: "https://idp.example", Subject: "bob", Role: UserRoleAdmin}
	bob, err := s.UpsertSSOUser(ctx, sso, t0)
	if err != nil {
		t.Fatal(err)
	}
	mk("service", 0)
	owners()
	for name, id := range map[string]int64{"alice-1": alice.ID, "alice-2": alice.ID, "bob-1": bob.ID} {
		mk(name, id)
	}
	a := RobotTokenOwner{UserID: alice.ID, Role: UserRoleAdmin, CreatedAt: us(t0)}
	b := RobotTokenOwner{UserID: bob.ID, Role: UserRoleAdmin, CreatedAt: us(t0), LastSignInAt: us(t0)}
	owners(a, b)

	// Sign-ins and a role change show without a generation change.
	_, gen, err := s.ListRobotTokens(ctx)
	if err != nil {
		t.Fatal(err)
	}
	later := t0.Add(time.Hour)
	sso.Role = UserRoleViewer
	if _, err := s.UpsertSSOUser(ctx, sso, later); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RecordSignInSuccess(ctx, alice.ID, later); err != nil {
		t.Fatal(err)
	}
	a.LastSignInAt, b.LastSignInAt, b.Role = us(later), us(later), UserRoleViewer
	owners(a, b)
	if g, err := s.RobotTokenGeneration(ctx); err != nil || g != gen {
		t.Errorf("generation = %d, %v; want %d", g, err, gen)
	}

	// A disabled owner stays; one whose tokens are all revoked goes.
	if _, err := s.DisableUser(ctx, bob.ID, later); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RevokeRobotTokensByOwner(ctx, alice.ID, later); err != nil {
		t.Fatal(err)
	}
	owners(b)
}

func testRobotTokenMissingOwner(t *testing.T, s Store) {
	ctx := context.Background()
	base := RobotToken{Name: "t", SHA256: hashOf("t"), Repositories: []string{"r"}, Scopes: []string{"read"}, CreatedAt: t0, CreatedBy: "a"}
	ghost := base
	ghost.OwnerUserID = 12345
	if _, err := s.CreateRobotToken(ctx, ghost); !errors.Is(err, ErrNotFound) {
		t.Errorf("token of a missing owner: %v, want ErrNotFound", err)
	}
	neg := base
	neg.OwnerUserID = -1
	if _, err := s.CreateRobotToken(ctx, neg); !errors.Is(err, ErrInvalid) {
		t.Errorf("token of a negative owner: %v, want ErrInvalid", err)
	}
	if _, err := s.GetRobotToken(ctx, "t"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a refused token was stored: %v", err)
	}
}

// guardAll counts the local admins and those of testIssuer.
var guardAll = AdminGuard{Local: true, Issuer: testIssuer}

func mustSSOUser(t *testing.T, s Store, issuer, subject, role string) User {
	t.Helper()
	u, err := s.UpsertSSOUser(context.Background(), User{Issuer: issuer, Subject: subject, Role: role}, t0)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func mustSession(t *testing.T, s Store, id string, user int64) {
	t.Helper()
	if err := s.CreateSession(context.Background(), Session{IDHash: hashOf(id), Subject: id, Role: "admin", CSRFToken: "c",
		CreatedAt: t0, LastSeen: t0, ExpiresAt: t0.Add(time.Hour), UserID: user}); err != nil {
		t.Fatal(err)
	}
}

func wantSession(t *testing.T, s Store, id string, want bool) {
	t.Helper()
	if _, err := s.GetSession(context.Background(), hashOf(id)); (err == nil) != want || err != nil && !errors.Is(err, ErrNotFound) {
		t.Errorf("session %s: %v, want present %t", id, err, want)
	}
}

// takeAway are the three guarded writes that take an admin away.
var takeAway = map[string]func(s Store, id int64, g AdminGuard) error{
	"disable": func(s Store, id int64, g AdminGuard) error {
		_, err := s.DisableUserGuarded(context.Background(), id, t0, g)
		return err
	},
	"delete": func(s Store, id int64, g AdminGuard) error {
		_, _, err := s.DeleteUser(context.Background(), id, t0, g)
		return err
	},
	"demote": func(s Store, id int64, g AdminGuard) error {
		_, _, err := s.SetUserRole(context.Background(), id, UserRoleViewer, g)
		return err
	},
}

// testUserLastAdmin: the guard refuses to take away the only admin it
// counts, changing nothing; a viewer, a disabled admin and an admin who
// cannot sign in as configured do not stand in for them.
func testUserLastAdmin(t *testing.T, s Store) {
	ctx := context.Background()
	last := mustUser(t, s, localUser("last", UserRoleAdmin))
	viewer := mustUser(t, s, localUser("viewer", UserRoleViewer))
	off := mustUser(t, s, localUser("off", UserRoleAdmin))
	if _, err := s.DisableUser(ctx, off.ID, t0); err != nil {
		t.Fatal(err)
	}
	other := mustSSOUser(t, s, "https://old-idp.example", "old", UserRoleAdmin)
	mustSession(t, s, "last", last.ID)
	for name, f := range takeAway {
		if err := f(s, last.ID, guardAll); !errors.Is(err, ErrLastAdmin) {
			t.Errorf("%s the last admin: %v, want ErrLastAdmin", name, err)
		}
	}
	if u, err := s.GetUser(ctx, last.ID); err != nil || !sameUser(u, last) {
		t.Errorf("after the refusals = %+v, %v; want %+v", u, err, last)
	}
	wantSession(t, s, "last", true)

	// Not counted: free to go. Off again is no change.
	for _, id := range []int64{viewer.ID, off.ID, other.ID} {
		if _, err := s.DisableUserGuarded(ctx, id, t0, guardAll); err != nil {
			t.Errorf("disable user %d, no counted admin: %v", id, err)
		}
	}
	// With local sign-in off, the SSO admin is the one to keep.
	sso := mustSSOUser(t, s, testIssuer, "sso", UserRoleAdmin)
	ssoOnly := AdminGuard{Issuer: testIssuer}
	if _, err := s.DisableUserGuarded(ctx, sso.ID, t0, ssoOnly); !errors.Is(err, ErrLastAdmin) {
		t.Errorf("disable the only SSO admin with local users off: %v", err)
	}
	if _, _, err := s.DeleteUser(ctx, last.ID, t0, ssoOnly); err != nil {
		t.Errorf("delete a local admin with local users off: %v", err)
	}
	if _, err := s.DisableUserGuarded(ctx, sso.ID, t0, guardAll); !errors.Is(err, ErrLastAdmin) {
		t.Errorf("disable the admin left: %v", err)
	}
	// An LDAP directory's admin counts where the guard names the directory.
	dir := mustSSOUser(t, s, "ldap:directory", "uuid-1", UserRoleAdmin)
	withDir := AdminGuard{Local: true, Issuer: testIssuer, Directory: "ldap:directory"}
	if _, err := s.DisableUserGuarded(ctx, sso.ID, t0, withDir); err != nil {
		t.Errorf("disable an admin with the directory's left: %v", err)
	}
	if _, err := s.DisableUserGuarded(ctx, dir.ID, t0, AdminGuard{Directory: "ldap:directory"}); !errors.Is(err, ErrLastAdmin) {
		t.Errorf("disable the directory's only admin: %v", err)
	}
	if _, err := s.DisableUserGuarded(ctx, dir.ID, t0, withDir); !errors.Is(err, ErrLastAdmin) {
		t.Errorf("disable the last admin, of the directory: %v", err)
	}
	// So does one of another identity provider, where the guard names it.
	const partner = "https://partner.example"
	theirs := mustSSOUser(t, s, partner, "sso", UserRoleAdmin)
	withPartner := AdminGuard{Issuer: testIssuer, Directory: "ldap:directory", Providers: []string{"https://third.example", partner}}
	if _, err := s.DisableUserGuarded(ctx, dir.ID, t0, withDir); !errors.Is(err, ErrLastAdmin) {
		t.Errorf("disable the directory's admin with one left whose provider is not configured: %v", err)
	}
	if _, err := s.DisableUserGuarded(ctx, dir.ID, t0, withPartner); err != nil {
		t.Errorf("disable an admin with another provider's left: %v", err)
	}
	if _, err := s.DisableUserGuarded(ctx, theirs.ID, t0, withPartner); !errors.Is(err, ErrLastAdmin) {
		t.Errorf("disable the last admin, of another provider: %v", err)
	}
	if _, err := s.EnableUser(ctx, sso.ID); err != nil {
		t.Fatal(err)
	}
	// The identity provider's word is not guarded.
	if u, err := s.DisableUser(ctx, sso.ID, t0); err != nil || !u.Disabled() {
		t.Errorf("unguarded disable = %+v, %v", u, err)
	}
	for name, f := range takeAway {
		if err := f(s, 1<<40, guardAll); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s a missing user: %v", name, err)
		}
	}
}

// testUserLastAdminRace takes every admin away at once, each by a
// different write: exactly one admin is left, whatever the order.
func testUserLastAdminRace(t *testing.T, s Store) {
	ctx := context.Background()
	ways := []string{"disable", "delete", "demote"}
	for round := range 15 {
		const n = 4
		var ids [n]int64
		for i := range n {
			ids[i] = mustUser(t, s, localUser(fmt.Sprintf("r%d-%d", round, i), UserRoleAdmin)).ID
		}
		errs := make([]error, n)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range n {
			wg.Go(func() {
				<-start
				errs[i] = takeAway[ways[(i+round)%len(ways)]](s, ids[i], guardAll)
			})
		}
		close(start)
		wg.Wait()
		refused, left := 0, int64(0)
		for i, err := range errs {
			switch {
			case errors.Is(err, ErrLastAdmin):
				refused++
			case err != nil:
				t.Fatalf("round %d, admin %d: %v", round, i, err)
			}
			if u, err := s.GetUser(ctx, ids[i]); err != nil {
				t.Fatal(err)
			} else if guardAll.Counts(u) {
				left = u.ID
			}
		}
		if refused != 1 || left == 0 {
			t.Fatalf("round %d: %d refused, admin left %d; want exactly one of each (%v)", round, refused, left, errs)
		}
		if _, err := s.DisableUser(ctx, left, t0); err != nil {
			t.Fatal(err)
		}
	}
}

func testUserSetRole(t *testing.T, s Store) {
	ctx := context.Background()
	mustUser(t, s, localUser("root", UserRoleAdmin))
	u := mustUser(t, s, localUser("ada", UserRoleAdmin))
	mustSession(t, s, "ada", u.ID)
	if got, was, err := s.SetUserRole(ctx, u.ID, UserRoleAdmin, guardAll); err != nil || was != UserRoleAdmin || !sameUser(got, u) {
		t.Errorf("same role = %+v, %q, %v", got, was, err)
	}
	wantSession(t, s, "ada", true)
	for _, role := range []string{UserRoleViewer, UserRoleNone, UserRoleAdmin} {
		want := u
		want.Role = role
		if got, was, err := s.SetUserRole(ctx, u.ID, role, guardAll); err != nil || was != u.Role || !sameUser(got, want) {
			t.Errorf("set role %s = %+v, %q, %v", role, got, was, err)
		}
		wantSession(t, s, "ada", false)
		mustSession(t, s, "ada", u.ID)
		u = want
	}
	sso := mustSSOUser(t, s, testIssuer, "sso", UserRoleViewer)
	for id, role := range map[int64]string{sso.ID: UserRoleAdmin, u.ID: "root"} {
		if _, _, err := s.SetUserRole(ctx, id, role, guardAll); !errors.Is(err, ErrInvalid) {
			t.Errorf("set role %s of user %d: %v, want ErrInvalid", role, id, err)
		}
	}
}

// testUserDelete: a deleted local user keeps only what names them, loses
// everything that gives access, and nobody gets their username.
func testUserDelete(t *testing.T, s Store) {
	ctx := context.Background()
	mustUser(t, s, localUser("root", UserRoleAdmin))
	in := localUser("Ada", UserRoleViewer)
	in.DisplayName, in.Email, in.MustChangePassword = "Ada L", "ada@example.com", true
	u, keep := mustUser(t, s, in), mustUser(t, s, localUser("keep", UserRoleViewer))
	for _, id := range []int64{u.ID, keep.ID} {
		mustSession(t, s, fmt.Sprint(id), id)
		bind(t, s, UserSubject(id), RepositoryInFile, "npm", RepositoryPublisher)
		if _, err := s.CreateRobotToken(ctx, RobotToken{Name: fmt.Sprintf("t%d", id), SHA256: hashOf(fmt.Sprint("t", id)), Repositories: []string{"*"},
			Scopes: []string{"read"}, CreatedAt: t0, CreatedBy: "x", OwnerUserID: id}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.RecordSignInFailure(ctx, u.ID, t0, func(int) time.Duration { return time.Hour }); err != nil {
		t.Fatal(err)
	}
	gen, err := s.RobotTokenGeneration(ctx)
	if err != nil {
		t.Fatal(err)
	}

	got, revoked, err := s.DeleteUser(ctx, u.ID, t0, guardAll)
	want := User{ID: u.ID, Kind: UserLocal, Username: "Ada", PasswordHash: "!", Role: UserRoleNone, DisplayName: "Ada L", Email: "ada@example.com",
		CreatedAt: u.CreatedAt, DisabledAt: us(t0), DeletedAt: us(t0)}
	if err != nil || !sameUser(got, want) || !got.Deleted() || !got.Disabled() {
		t.Fatalf("delete = %+v, %v; want %+v", got, err, want)
	}
	if len(revoked) != 1 || revoked[0].Name != fmt.Sprintf("t%d", u.ID) || revoked[0].RevokedAt.IsZero() {
		t.Errorf("revoked = %+v", revoked)
	}
	if after, err := s.RobotTokenGeneration(ctx); err != nil || after <= gen {
		t.Errorf("token generation %d after %d, %v: other replicas would not reload", after, gen, err)
	}
	wantSession(t, s, fmt.Sprint(u.ID), false)
	wantSession(t, s, fmt.Sprint(keep.ID), true)
	countBindings(t, s, RepositoryInFile, "npm", 1)
	if tok, err := s.GetRobotToken(ctx, fmt.Sprintf("t%d", keep.ID)); err != nil || !tok.RevokedAt.IsZero() {
		t.Errorf("another user's token = %+v, %v", tok, err)
	}

	// Again: nothing changes, the first time stays.
	if got, revoked, err := s.DeleteUser(ctx, u.ID, t0.Add(time.Hour), guardAll); err != nil || !sameUser(got, want) || len(revoked) != 0 {
		t.Errorf("second delete = %+v, %v, %v", got, revoked, err)
	}
	// The name is nobody's, in any case, and stays so.
	if _, err := s.GetLocalUser(ctx, "ada"); !errors.Is(err, ErrNotFound) {
		t.Errorf("lookup of the deleted name: %v, want ErrNotFound", err)
	}
	for _, name := range []string{"Ada", "ada", "ADA"} {
		if _, err := s.CreateLocalUser(ctx, localUser(name, UserRoleViewer)); !errors.Is(err, ErrConflict) {
			t.Errorf("create %q after the delete: %v, want ErrConflict", name, err)
		}
	}
	// Nothing brings them back.
	for name, f := range map[string]func() error{
		"enable":         func() error { _, err := s.EnableUser(ctx, u.ID); return err },
		"set role":       func() error { _, _, err := s.SetUserRole(ctx, u.ID, UserRoleAdmin, guardAll); return err },
		"set password":   func() error { _, err := s.SetPassword(ctx, u.ID, "!", testPHC, false, t0); return err },
		"reset password": func() error { _, err := s.ResetPassword(ctx, u.ID, testPHC, t0); return err },
	} {
		if err := f(); !errors.Is(err, ErrUserDeleted) {
			t.Errorf("%s of a deleted user: %v, want ErrUserDeleted", name, err)
		}
	}
	if _, err := s.CreateRoleBinding(ctx, RoleBinding{Subject: UserSubject(u.ID), Source: RepositoryInFile, Repository: "npm",
		Role: RepositoryReader, CreatedAt: t0, CreatedBy: "x"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("a role binding of a deleted user: %v, want ErrNotFound", err)
	}
	if got, err := s.GetUser(ctx, u.ID); err != nil || !sameUser(got, want) {
		t.Errorf("in the end = %+v, %v; want %+v", got, err, want)
	}
	names := func(us []User, err error) (out []string) {
		if err != nil {
			t.Fatal(err)
		}
		for _, u := range us {
			out = append(out, u.Username)
		}
		return out
	}
	if got := names(s.ListUsers(ctx, 0, 10)); !slices.Equal(got, []string{"root", "Ada", "keep"}) {
		t.Errorf("all users = %v", got)
	}
	if got := names(s.ListCurrentUsers(ctx, 0, 2)); !slices.Equal(got, []string{"root", "keep"}) {
		t.Errorf("current users = %v", got)
	}
}

// testUserDeleteSSO: a deleted SSO user stays out until an admin enables
// them, and then starts with no token and no role binding.
func testUserDeleteSSO(t *testing.T, s Store) {
	ctx := context.Background()
	mustUser(t, s, localUser("root", UserRoleAdmin))
	u := mustSSOUser(t, s, testIssuer, "ada", UserRoleAdmin)
	bind(t, s, UserSubject(u.ID), RepositoryInFile, "npm", RepositoryPublisher)
	if got, _, err := s.DeleteUser(ctx, u.ID, t0, guardAll); err != nil || !got.Deleted() || got.Role != UserRoleNone || got.PasswordHash != "" {
		t.Fatalf("delete = %+v, %v", got, err)
	}
	// A sign-in finds the same row, still disabled, whatever the claims say.
	got, err := s.UpsertSSOUser(ctx, User{Issuer: testIssuer, Subject: "ada", Role: UserRoleAdmin}, t0.Add(time.Hour))
	if err != nil || got.ID != u.ID || !got.Disabled() || !got.Deleted() || got.Role != UserRoleNone {
		t.Errorf("sign-in of a deleted user = %+v, %v; want them disabled and deleted with role none", got, err)
	}
	got, err = s.EnableUser(ctx, u.ID)
	if err != nil || got.Disabled() || got.Deleted() || got.Role != UserRoleNone {
		t.Fatalf("enable = %+v, %v", got, err)
	}
	countBindings(t, s, RepositoryInFile, "npm", 0)
	if got, err := s.UpsertSSOUser(ctx, User{Issuer: testIssuer, Subject: "ada", Role: UserRoleViewer}, t0.Add(2*time.Hour)); err != nil ||
		got.ID != u.ID || got.Disabled() || got.Role != UserRoleViewer {
		t.Errorf("sign-in after the enable = %+v, %v", got, err)
	}
}

func testUserResetPassword(t *testing.T, s Store) {
	ctx := context.Background()
	u := mustUser(t, s, localUser("ada", UserRoleViewer))
	mustSession(t, s, "ada", u.ID)
	if _, err := s.RecordSignInFailure(ctx, u.ID, t0, func(int) time.Duration { return time.Hour }); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DisableUser(ctx, u.ID, t0); err != nil {
		t.Fatal(err)
	}
	mustSession(t, s, "raced", u.ID)
	want := u
	reset := t0.Add(time.Hour)
	want.PasswordHash, want.MustChangePassword, want.DisabledAt, want.PasswordChangedAt = "new", true, us(t0), us(reset)
	if got, err := s.ResetPassword(ctx, u.ID, "new", reset); err != nil || !sameUser(got, want) {
		t.Fatalf("reset = %+v, %v; want %+v", got, err, want)
	}
	wantSession(t, s, "raced", false)
	// A write that started from the old hash (a rehash, or a change by
	// whoever knew the old password) does not undo the reset.
	if _, err := s.SetPassword(ctx, u.ID, u.PasswordHash, "mine", false, t0); !errors.Is(err, ErrConflict) {
		t.Errorf("set from the old hash: %v, want ErrConflict", err)
	}
	if got, err := s.GetUser(ctx, u.ID); err != nil || !sameUser(got, want) {
		t.Errorf("after it = %+v, %v; want %+v", got, err, want)
	}
	sso := mustSSOUser(t, s, testIssuer, "sso", UserRoleViewer)
	if _, err := s.ResetPassword(ctx, sso.ID, "new", t0); !errors.Is(err, ErrInvalid) {
		t.Errorf("reset of an SSO user: %v, want ErrInvalid", err)
	}
	if _, err := s.ResetPassword(ctx, u.ID, "", t0); !errors.Is(err, ErrInvalid) {
		t.Errorf("reset to no hash: %v, want ErrInvalid", err)
	}
	if _, err := s.ResetPassword(ctx, 1<<40, "new", t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("reset of a missing user: %v, want ErrNotFound", err)
	}
}

// TestUserDeleteRaces: a token or role binding created for a user while
// they are being deleted goes with them or is refused; none is left.
func TestUserDeleteRaces(t *testing.T) {
	s := newTestPostgres(t)
	ctx := context.Background()
	for i := range 20 {
		u := mustUser(t, s, localUser(fmt.Sprintf("u%d", i), UserRoleViewer))
		name := fmt.Sprintf("t%d", i)
		var wg sync.WaitGroup
		wg.Go(func() {
			if _, err := s.CreateRobotToken(ctx, RobotToken{Name: name, SHA256: hashOf(name), Repositories: []string{"*"}, Scopes: []string{"read"},
				CreatedAt: t0, CreatedBy: "x", OwnerUserID: u.ID}); err != nil && !errors.Is(err, ErrOwnerDisabled) {
				t.Errorf("create token: %v", err)
			}
		})
		wg.Go(func() {
			if _, err := s.CreateRoleBinding(ctx, RoleBinding{Subject: UserSubject(u.ID), Source: RepositoryInFile, Repository: "npm",
				Role: RepositoryReader, CreatedAt: t0, CreatedBy: "x"}); err != nil && !errors.Is(err, ErrNotFound) {
				t.Errorf("create binding: %v", err)
			}
		})
		wg.Go(func() {
			if _, _, err := s.DeleteUser(ctx, u.ID, t0, AdminGuard{}); err != nil {
				t.Errorf("delete: %v", err)
			}
		})
		wg.Wait()
		if tok, err := s.GetRobotToken(ctx, name); err == nil && tok.RevokedAt.IsZero() {
			t.Errorf("round %d: an active token of a deleted user is left", i)
		}
		countBindings(t, s, RepositoryInFile, "npm", 0)
	}
}
