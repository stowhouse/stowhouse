package mfa

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"fmt"
	"strconv"
	"strings"
)

// RecoveryCodes is how many recovery codes a user gets at once.
const RecoveryCodes = 10

// recoveryBytes is the entropy of one: 80 bits, too many to guess even from
// a stolen hash, so a fast hash is enough, as for tokens.
const recoveryBytes = 10

// Hash is the stored form of a recovery code.
type Hash = [sha256.Size]byte

// recoveryEncoding has no 0, 1, 8 or 9, which look like letters.
var recoveryEncoding = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// NewRecoveryCodes returns new codes, to show once, and their hashes for the
// user userID.
func NewRecoveryCodes(userID int64) (codes []string, hashes []Hash, err error) {
	for range RecoveryCodes {
		b := make([]byte, recoveryBytes)
		if _, err := rand.Read(b); err != nil {
			return nil, nil, fmt.Errorf("mfa: recovery codes: %w", err)
		}
		c := group(recoveryEncoding.EncodeToString(b), "-")
		h, _ := HashRecoveryCode(userID, c)
		codes, hashes = append(codes, c), append(hashes, h)
	}
	return codes, hashes, nil
}

// HashRecoveryCode returns the hash of a recovery code as somebody typed it:
// the case of letters, spaces and hyphens do not count. It reports false for
// what cannot be one. The user is in the hash, so that a row copied to
// another user is no code of theirs.
func HashRecoveryCode(userID int64, code string) (Hash, bool) {
	if len(code) > 100 {
		return Hash{}, false
	}
	c := strings.ToLower(strings.NewReplacer("-", "", " ", "", "\t", "").Replace(code))
	if b, err := recoveryEncoding.DecodeString(c); err != nil || len(b) != recoveryBytes || len(c) != recoveryEncoding.EncodedLen(recoveryBytes) {
		return Hash{}, false
	}
	return sha256.Sum256([]byte("stowhouse recovery code\x00" + strconv.FormatInt(userID, 10) + "\x00" + c)), true
}
