package meta

import (
	"context"
	"time"
)

// SessionMFAKey is the Session.MFA of a sign-in with a security key
// (ADR 0142).
const SessionMFAKey = "webauthn"

// Limits of security keys.
const (
	// MaxSecurityKeys is how many one user can have.
	MaxSecurityKeys = 10
	// MaxSecurityKeyID bounds a credential ID, as WebAuthn does.
	MaxSecurityKeyID = 1023
	// MaxSecurityKeyName bounds the name a user gives a key, in bytes.
	MaxSecurityKeyName = 64
	maxSecurityKeyPub  = 2048
)

// SecurityKey is a WebAuthn credential of a local user (ADR 0142): a second
// factor beside the authenticator app.
//
// Invariants: ID is the credential ID, 1 to MaxSecurityKeyID bytes, unique
// among all users; PublicKey is non-empty (PKIX DER) and public; Name is
// non-empty; CreatedAt is non-zero.
type SecurityKey struct {
	ID        []byte
	UserID    int64
	Name      string
	PublicKey []byte
	// Algorithm is the COSE algorithm of PublicKey.
	Algorithm int
	// SignCount is the authenticator's signature counter as last seen.
	SignCount uint32
	// BackupEligible is whether the key can be on more than one device.
	BackupEligible bool
	CreatedAt      time.Time
	// LastUsedAt is zero for a key never used.
	LastUsedAt time.Time
}

// SameSecurityKeys reports whether a and b are the same IDs, in any order.
func SameSecurityKeys(a, b [][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	seen := make(map[string]int, len(a))
	for _, id := range a {
		seen[string(id)]++
	}
	for _, id := range b {
		if seen[string(id)]--; seen[string(id)] < 0 {
			return false
		}
	}
	return true
}

// Validate checks k for AddSecurityKey and returns an error wrapping
// ErrInvalid. Stores call it; callers need not.
func (k SecurityKey) Validate() error {
	switch {
	case len(k.ID) == 0 || len(k.ID) > MaxSecurityKeyID:
		return invalid("security key: an ID of %d bytes", len(k.ID))
	case len(k.PublicKey) == 0 || len(k.PublicKey) > maxSecurityKeyPub:
		return invalid("security key: a public key of %d bytes", len(k.PublicKey))
	case k.Name == "" || len(k.Name) > MaxSecurityKeyName:
		return invalid("security key: the name is required, of at most %d bytes", MaxSecurityKeyName)
	case k.CreatedAt.IsZero():
		return invalid("security key: time is required")
	}
	return checkStorable("security key", "name", k.Name)
}

// SecurityKeys stores the security keys of local users. A user has them only
// beside an authenticator app: RemoveMFA and DeleteUser remove them, and
// EnrolTOTP leaves them.
type SecurityKeys interface {
	// AddSecurityKey gives a local user who has a second factor one more
	// key. In the same transaction it checks, as EnrolTOTP does, that
	// session is still a session of the user and that they enrolled at was,
	// and that the keys they have are still the ones with the IDs have, in
	// any order: what was confirmed on a page does not outlive a change.
	// ErrConflict otherwise, and for an ID that is some user's key already;
	// ErrInvalid for a user without a second factor or with
	// MaxSecurityKeys keys.
	AddSecurityKey(ctx context.Context, k SecurityKey, session string, was time.Time, have [][]byte) error
	// ListSecurityKeys returns the user's keys, oldest first.
	ListSecurityKeys(ctx context.Context, userID int64) ([]SecurityKey, error)
	// UseSecurityKey checks an answer of the user's key id, atomically:
	// check gets the key as stored and returns the signature counter to
	// store. Its error is returned as it is, with nothing changed;
	// otherwise the counter and LastUsedAt are stored. Of two concurrent
	// uses the second sees the counter of the first. check runs inside the
	// transaction, so it must be fast and must not call the store.
	// ErrNotFound if the user has no such key.
	UseSecurityKey(ctx context.Context, userID int64, id []byte, at time.Time, check func(k SecurityKey) (signCount uint32, err error)) (SecurityKey, error)
	// DeleteSecurityKey removes the user's key id. ErrNotFound if they have
	// no such key.
	DeleteSecurityKey(ctx context.Context, userID int64, id []byte) (SecurityKey, error)
}
