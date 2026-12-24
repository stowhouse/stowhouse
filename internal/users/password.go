// Package users holds what stowhouse needs to know about a person's
// password: how it is hashed and checked, what a new one must look like, and
// how the first admin is bootstrapped (ADR 0062).
//
// It stores nothing and reads no configuration: the caller keeps the PHC
// string, and decides what a failure means.
package users

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// Password policy (NIST SP 800-63B): a length floor and a ceiling, no
// composition rules. The ceiling bounds the hash input, not the secret.
const (
	MinPasswordRunes = 12
	MaxPasswordBytes = 1024
)

// Default argon2id parameters: the OWASP minimum, m=19 MiB, t=2, p=1. ADR
// 0062 records the measurements behind them. The parameters live in each
// hash, so raising them later rehashes at the next sign-in (Verify reports
// it).
const (
	DefaultMemoryKiB   = 19 * 1024
	DefaultIterations  = 2
	DefaultParallelism = 1

	saltBytes = 16
	keyBytes  = 32
)

// Bounds on the parameters a stored hash may carry. A hash comes from our
// own database or the bootstrap variable, but a corrupt or hostile one must
// not make the server allocate without limit. Verify allocates what the
// stored hash says, so the worst case is the concurrency cap times this
// memory: 2 x 64 MiB by default, not the Hasher's own setting.
const (
	maxMemoryKiB   = 64 * 1024
	maxIterations  = 10
	maxParallelism = 16
	minMemoryKiB   = 8 * 1024
)

// Errors.
var (
	// ErrInvalidHash: the PHC string is malformed or its parameters are out
	// of bounds. A caller treats the account as unusable, not as a wrong
	// password.
	ErrInvalidHash = errors.New("users: invalid password hash")
	// ErrBusy: the hasher stayed at its concurrency cap for the whole wait.
	// A caller answers 503.
	ErrBusy = errors.New("users: too many password checks in progress")
	// ErrPasswordPolicy: a new password is too short or too long.
	ErrPasswordPolicy = errors.New("users: password does not meet the policy")
)

// Params are argon2id cost parameters.
type Params struct {
	MemoryKiB   uint32
	Iterations  uint32
	Parallelism uint8
}

// DefaultParams returns the default parameters.
func DefaultParams() Params {
	return Params{MemoryKiB: DefaultMemoryKiB, Iterations: DefaultIterations, Parallelism: DefaultParallelism}
}

// atLeast reports whether p costs at least as much as q in every dimension.
// A hash stored at higher cost than the Hasher's setting is kept, never
// replaced by a weaker one.
func (p Params) atLeast(q Params) bool {
	return p.MemoryKiB >= q.MemoryKiB && p.Iterations >= q.Iterations && p.Parallelism >= q.Parallelism
}

func (p Params) valid() bool {
	return p.MemoryKiB >= minMemoryKiB && p.MemoryKiB <= maxMemoryKiB &&
		p.Iterations >= 1 && p.Iterations <= maxIterations &&
		p.Parallelism >= 1 && p.Parallelism <= maxParallelism
}

// Hasher hashes and checks passwords, with at most a fixed number of
// argon2id computations at once. Each costs Params.MemoryKiB; without the
// cap, a burst of sign-in attempts is a memory-exhaustion lever on a small
// pod (ADR 0062, measured).
type Hasher struct {
	params Params
	sem    chan struct{}
	wait   time.Duration
}

// NewHasher returns a Hasher. maxConcurrent below 1 means 2; wait below or
// at zero means two seconds, how long a check queues before ErrBusy.
func NewHasher(p Params, maxConcurrent int, wait time.Duration) (*Hasher, error) {
	if !p.valid() {
		return nil, fmt.Errorf("users: argon2id parameters out of bounds: %+v", p)
	}
	if maxConcurrent < 1 {
		maxConcurrent = 2
	}
	if wait <= 0 {
		wait = 2 * time.Second
	}
	return &Hasher{params: p, sem: make(chan struct{}, maxConcurrent), wait: wait}, nil
}

// acquire takes a slot, or fails with ErrBusy after the wait, or with the
// context's error.
func (h *Hasher) acquire(ctx context.Context) error {
	select {
	case h.sem <- struct{}{}:
		return nil
	default:
	}
	t := time.NewTimer(h.wait)
	defer t.Stop()
	select {
	case h.sem <- struct{}{}:
		return nil
	case <-t.C:
		return ErrBusy
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (h *Hasher) release() { <-h.sem }

// ValidatePassword checks a new password against the policy. It does not
// normalise: the bytes are hashed as given.
func ValidatePassword(password string) error {
	if len(password) > MaxPasswordBytes {
		return fmt.Errorf("%w: longer than %d bytes", ErrPasswordPolicy, MaxPasswordBytes)
	}
	if !utf8.ValidString(password) {
		return fmt.Errorf("%w: not valid UTF-8", ErrPasswordPolicy)
	}
	if utf8.RuneCountInString(password) < MinPasswordRunes {
		return fmt.Errorf("%w: shorter than %d characters", ErrPasswordPolicy, MinPasswordRunes)
	}
	return nil
}

// Hash returns the PHC string of password. It enforces the policy, so a
// weak password never reaches the store.
func (h *Hasher) Hash(ctx context.Context, password string) (string, error) {
	if err := ValidatePassword(password); err != nil {
		return "", err
	}
	salt := make([]byte, saltBytes)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("users: salt: %w", err)
	}
	if err := h.acquire(ctx); err != nil {
		return "", err
	}
	defer h.release()
	return encode(h.params, salt, argon2.IDKey([]byte(password), salt, h.params.Iterations, h.params.MemoryKiB, h.params.Parallelism, keyBytes)), nil
}

// Verify reports whether password matches the PHC string encoded. rehash is
// true for a match whose stored parameters are weaker than the Hasher's, so
// the caller can store a fresh hash while it holds the password. A malformed
// hash is ErrInvalidHash, never "no match".
//
// Verify hashes at the parameters stored in the hash, and VerifyUnknown at
// the Hasher's. The two take the same time only while every stored hash is at
// the Hasher's parameters, so a caller must apply rehash on every sign-in.
func (h *Hasher) Verify(ctx context.Context, password, encoded string) (match, rehash bool, err error) {
	if len(password) > MaxPasswordBytes {
		// Bounded work for any input; nothing this long was ever stored.
		return false, false, nil
	}
	p, salt, want, err := decode(encoded)
	if err != nil {
		return false, false, err
	}
	if err := h.acquire(ctx); err != nil {
		return false, false, err
	}
	defer h.release()
	got := argon2.IDKey([]byte(password), salt, p.Iterations, p.MemoryKiB, p.Parallelism, uint32(len(want))) //nolint:gosec // decode bounds the key to 16..64 bytes
	if subtle.ConstantTimeCompare(got, want) != 1 {
		return false, false, nil
	}
	return true, !p.atLeast(h.params), nil
}

// VerifyUnknown does the work of a failed Verify for a user that does not
// exist (or has no password), at this Hasher's parameters. Use it so sign-in
// takes the same time whether or not the username exists. It follows the
// same rule as Verify for an over-long password: no work at all, so the two
// cannot be told apart by sending one.
func (h *Hasher) VerifyUnknown(ctx context.Context, password string) error {
	if len(password) > MaxPasswordBytes {
		return nil
	}
	if err := h.acquire(ctx); err != nil {
		return err
	}
	defer h.release()
	salt := make([]byte, saltBytes) // the content does not matter; the cost does
	_ = argon2.IDKey([]byte(password), salt, h.params.Iterations, h.params.MemoryKiB, h.params.Parallelism, keyBytes)
	return nil
}

func encode(p Params, salt, key []byte) string {
	b64 := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, p.MemoryKiB, p.Iterations, p.Parallelism, b64.EncodeToString(salt), b64.EncodeToString(key))
}

// decode parses a PHC string. It accepts only argon2id at the library's
// version, with parameters inside the bounds.
func decode(encoded string) (Params, []byte, []byte, error) {
	var p Params
	parts := strings.Split(encoded, "$")
	// "", "argon2id", "v=19", "m=..,t=..,p=..", salt, key
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return p, nil, nil, ErrInvalidHash
	}
	if parts[2] != "v="+strconv.Itoa(argon2.Version) {
		return p, nil, nil, ErrInvalidHash
	}
	fields := strings.Split(parts[3], ",")
	if len(fields) != 3 {
		return p, nil, nil, ErrInvalidHash
	}
	var vals [3]uint64
	for i, name := range []string{"m=", "t=", "p="} {
		s, ok := strings.CutPrefix(fields[i], name)
		if !ok || s == "" || len(s) > 10 {
			return p, nil, nil, ErrInvalidHash
		}
		v, err := strconv.ParseUint(s, 10, 32)
		if err != nil {
			return p, nil, nil, ErrInvalidHash
		}
		vals[i] = v
	}
	if vals[2] > 255 {
		return p, nil, nil, ErrInvalidHash
	}
	// ParseUint was given bitSize 32 and vals[2] is checked against 255 above.
	p = Params{MemoryKiB: uint32(vals[0]), Iterations: uint32(vals[1]), Parallelism: uint8(vals[2])} //nolint:gosec // bounded as the comment says
	if !p.valid() {
		return Params{}, nil, nil, ErrInvalidHash
	}
	b64 := base64.RawStdEncoding.Strict()
	salt, err := b64.DecodeString(parts[4])
	if err != nil || len(salt) < 8 || len(salt) > 64 {
		return Params{}, nil, nil, ErrInvalidHash
	}
	key, err := b64.DecodeString(parts[5])
	if err != nil || len(key) < 16 || len(key) > 64 {
		return Params{}, nil, nil, ErrInvalidHash
	}
	return p, salt, key, nil
}

// ParseHash reports whether encoded is a PHC string this package accepts.
func ParseHash(encoded string) error {
	_, _, _, err := decode(encoded)
	return err
}

// Bootstrap is the first local admin, read from the operator's
// configuration.
type Bootstrap struct {
	Username string
	Hash     string // PHC string
}

// ParseBootstrap parses "username:<PHC hash>". The value holds only a hash,
// never the password, so it is not the password; it can still be guessed at
// offline by anyone who reads it, hence the minimum cost and the advice to
// use a long random password. The username is trimmed of nothing: what is
// written is what is matched.
func ParseBootstrap(v string) (Bootstrap, error) {
	user, hash, ok := strings.Cut(v, ":")
	if !ok || user == "" || hash == "" {
		return Bootstrap{}, errors.New(`users: bootstrap value must be "username:<argon2id hash>"`)
	}
	if err := ValidateUsername(user); err != nil {
		return Bootstrap{}, err
	}
	p, _, _, err := decode(hash)
	if err != nil {
		return Bootstrap{}, fmt.Errorf("users: bootstrap hash: %w", err)
	}
	// The value sits in a Secret or a repository, so anyone who reads it can
	// guess offline: it must cost at least the defaults per guess.
	if !p.atLeast(DefaultParams()) {
		return Bootstrap{}, errors.New("users: bootstrap hash is cheaper than the default argon2id parameters")
	}
	return Bootstrap{Username: user, Hash: hash}, nil
}

// ValidateUsername accepts 1 to 64 ASCII letters, digits and ._- , starting
// with a letter or digit: no spaces, no case tricks, nothing a log line or
// a URL could misread.
func ValidateUsername(u string) error {
	if len(u) < 1 || len(u) > 64 {
		return errors.New("users: username must be 1 to 64 characters")
	}
	for i := 0; i < len(u); i++ {
		c := u[i]
		alnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if alnum || (i > 0 && (c == '.' || c == '_' || c == '-')) {
			continue
		}
		return errors.New("users: username may hold letters, digits and . _ - and must start with a letter or digit")
	}
	return nil
}
