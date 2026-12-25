package meta

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func securityKeyOf(u User, id, name string) SecurityKey {
	return SecurityKey{ID: []byte(id), UserID: u.ID, Name: name, PublicKey: []byte("pkix " + id), Algorithm: -7, BackupEligible: true, CreatedAt: t0.Add(time.Minute)}
}

func testSecurityKeys(t *testing.T, s Store) {
	ctx := context.Background()
	u, _ := enrolled(t, s, "keys-ada")
	other, _ := enrolled(t, s, "keys-bob")
	mine, theirs := mfaSession(t, s, u, "keys ada"), mfaSession(t, s, other, "keys bob")
	was := u.MFAEnrolledAt

	if l, err := s.ListSecurityKeys(ctx, u.ID); err != nil || len(l) != 0 {
		t.Fatalf("list of none = %v, %v", l, err)
	}
	first := securityKeyOf(u, "key-1", "YubiKey")
	if err := s.AddSecurityKey(ctx, first, mine, was, nil); err != nil {
		t.Fatal(err)
	}
	second := securityKeyOf(u, "key-2", "Laptop")
	second.CreatedAt = t0.Add(2 * time.Minute)
	// What was read before the first key came is stale.
	wantErr(t, "add with a stale list", s.AddSecurityKey(ctx, second, mine, was, nil), ErrConflict)
	if err := s.AddSecurityKey(ctx, second, mine, was, [][]byte{first.ID}); err != nil {
		t.Fatal(err)
	}
	l, err := s.ListSecurityKeys(ctx, u.ID)
	if err != nil || len(l) != 2 || !bytes.Equal(l[0].ID, first.ID) || l[0].Name != "YubiKey" || !bytes.Equal(l[0].PublicKey, first.PublicKey) ||
		l[0].Algorithm != -7 || !l[0].BackupEligible || l[0].SignCount != 0 || !l[0].CreatedAt.Equal(fromDB(toDB(first.CreatedAt))) || !l[0].LastUsedAt.IsZero() ||
		!bytes.Equal(l[1].ID, second.ID) {
		t.Fatalf("list = %+v, %v", l, err)
	}
	both := [][]byte{second.ID, first.ID}

	// Refused additions.
	third := securityKeyOf(u, "key-3", "Phone")
	wantErr(t, "add in no session", s.AddSecurityKey(ctx, third, hashOf("no session"), was, both), ErrConflict)
	wantErr(t, "add in another's session", s.AddSecurityKey(ctx, third, theirs, was, both), ErrConflict)
	wantErr(t, "add for another enrolment", s.AddSecurityKey(ctx, third, mine, was.Add(time.Second), both), ErrConflict)
	wantErr(t, "add without a second factor", s.AddSecurityKey(ctx, third, mine, time.Time{}, both), ErrInvalid)
	again := securityKeyOf(u, "key-1", "Again")
	wantErr(t, "add a key twice", s.AddSecurityKey(ctx, again, mine, was, both), ErrConflict)
	stolen := securityKeyOf(other, "key-1", "Mine now")
	wantErr(t, "add another user's key", s.AddSecurityKey(ctx, stolen, theirs, other.MFAEnrolledAt, nil), ErrConflict)
	for name, bad := range map[string]SecurityKey{
		"no ID":       securityKeyOf(u, "", "x"),
		"a long ID":   securityKeyOf(u, strings.Repeat("i", MaxSecurityKeyID+1), "x"),
		"no name":     securityKeyOf(u, "key-4", ""),
		"a long name": securityKeyOf(u, "key-4", strings.Repeat("n", MaxSecurityKeyName+1)),
		"a NUL":       securityKeyOf(u, "key-4", "a\x00b"),
		"no key":      {ID: []byte("key-4"), UserID: u.ID, Name: "x", CreatedAt: t0},
		"no time":     {ID: []byte("key-4"), UserID: u.ID, Name: "x", PublicKey: []byte("k")},
	} {
		wantErr(t, "add with "+name, s.AddSecurityKey(ctx, bad, mine, was, both), ErrInvalid)
	}
	plain := mustUser(t, s, localUser("keys-plain", UserRoleViewer))
	wantErr(t, "add for a user without a second factor",
		s.AddSecurityKey(ctx, securityKeyOf(plain, "key-9", "x"), mfaSession(t, s, plain, "keys plain"), t0, nil), ErrConflict)

	// Use: the check sees the stored key and decides.
	at := t0.Add(time.Hour)
	refused := errors.New("refused")
	_, err = s.UseSecurityKey(ctx, u.ID, first.ID, at, func(k SecurityKey) (uint32, error) {
		if k.SignCount != 0 || !bytes.Equal(k.PublicKey, first.PublicKey) {
			t.Errorf("check got %+v", k)
		}
		return 9, refused
	})
	wantErr(t, "a refused use", err, refused)
	got, err := s.UseSecurityKey(ctx, u.ID, first.ID, at, func(SecurityKey) (uint32, error) { return 4294967295, nil })
	if err != nil || got.SignCount != 4294967295 || !got.LastUsedAt.Equal(fromDB(toDB(at))) {
		t.Fatalf("use = %+v, %v", got, err)
	}
	_, err = s.UseSecurityKey(ctx, other.ID, first.ID, at, func(SecurityKey) (uint32, error) { return 1, nil })
	wantErr(t, "use of another user's key", err, ErrNotFound)
	_, err = s.UseSecurityKey(ctx, u.ID, []byte("nope"), at, func(SecurityKey) (uint32, error) { return 1, nil })
	wantErr(t, "use of no key", err, ErrNotFound)
	_, err = s.UseSecurityKey(ctx, u.ID, first.ID, time.Time{}, func(SecurityKey) (uint32, error) { return 1, nil })
	wantErr(t, "use without a time", err, ErrInvalid)

	// Of concurrent answers with one counter, one is taken.
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			_, err := s.UseSecurityKey(ctx, u.ID, second.ID, at, func(k SecurityKey) (uint32, error) {
				if k.SignCount >= 1 {
					return 0, refused
				}
				return 1, nil
			})
			if err == nil {
				wins.Add(1)
			} else if !errors.Is(err, refused) {
				t.Errorf("concurrent use: %v", err)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Errorf("%d uses of one counter won, want 1", wins.Load())
	}

	// The limit.
	have := both
	for i := range MaxSecurityKeys - 2 {
		k := securityKeyOf(u, "more-"+string(rune('a'+i)), "more")
		if err := s.AddSecurityKey(ctx, k, mine, was, have); err != nil {
			t.Fatal(err)
		}
		have = append(have, k.ID)
	}
	wantErr(t, "add one too many", s.AddSecurityKey(ctx, third, mine, was, have), ErrInvalid)

	// Delete.
	_, err = s.DeleteSecurityKey(ctx, other.ID, first.ID)
	wantErr(t, "delete another user's key", err, ErrNotFound)
	if k, err := s.DeleteSecurityKey(ctx, u.ID, first.ID); err != nil || k.Name != "YubiKey" {
		t.Fatalf("delete = %+v, %v", k, err)
	}
	_, err = s.DeleteSecurityKey(ctx, u.ID, first.ID)
	wantErr(t, "delete twice", err, ErrNotFound)

	// A new authenticator leaves the keys; removing the second factor and
	// deleting the user take them.
	u, err = s.EnrolTOTP(ctx, totpOf(u, t0.Add(3*time.Hour)), codeHashes("n1"), mine, was)
	if err != nil {
		t.Fatal(err)
	}
	if l, err := s.ListSecurityKeys(ctx, u.ID); err != nil || len(l) != MaxSecurityKeys-1 {
		t.Fatalf("after enrolling again: %d keys, %v", len(l), err)
	}
	if _, removed, err := s.RemoveMFA(ctx, u.ID); err != nil || !removed {
		t.Fatalf("RemoveMFA = %v, %v", removed, err)
	}
	if l, err := s.ListSecurityKeys(ctx, u.ID); err != nil || len(l) != 0 {
		t.Fatalf("after RemoveMFA: %d keys, %v", len(l), err)
	}
	// The ID is free again.
	if err := s.AddSecurityKey(ctx, securityKeyOf(other, "key-2", "Second hand"), theirs, other.MFAEnrolledAt, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.DeleteUser(ctx, other.ID, at, AdminGuard{}); err != nil {
		t.Fatal(err)
	}
	if l, err := s.ListSecurityKeys(ctx, other.ID); err != nil || len(l) != 0 {
		t.Fatalf("after DeleteUser: %d keys, %v", len(l), err)
	}
}
