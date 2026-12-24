// Package mfa has the second factors of local users (ADR 0120): time-based
// one-time passwords (RFC 6238), the recovery codes that stand in for them,
// and the sealing of the secret behind them for the database.
//
// It stores nothing: internal/session keeps the state and decides what a
// wrong code means. No error or value of this package holds a secret or a
// code but the ones it is asked to make.
package mfa

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 6238's default, and the only hash every authenticator app knows; HMAC does not need collision resistance.
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// What authenticator apps take for granted: the parameters are not in the
// enrolment address, since some apps ignore them there and all have these.
const (
	digits    = 6
	digitsMod = 1_000_000
	stepSecs  = 30
	// SecretBytes is the length RFC 4226 recommends, that of the HMAC.
	SecretBytes = sha1.Size
	// Skew is how many steps before and after the current one count too, for
	// a clock that is off and a code typed as it changes (RFC 6238, 5.2).
	Skew = 1
)

var secretEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewSecret returns a new random TOTP secret.
func NewSecret() ([]byte, error) {
	b := make([]byte, SecretBytes)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("mfa: secret: %w", err)
	}
	return b, nil
}

// Step is the time step t is in.
func Step(t time.Time) int64 { return t.Unix() / stepSecs }

// Code returns the code of secret in a time step.
func Code(secret []byte, step int64) string {
	return fmt.Sprintf("%0*d", digits, truncated(secret, step)%digitsMod)
}

// truncated is RFC 4226's dynamic truncation, before the modulus.
func truncated(secret []byte, step int64) uint32 {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step)) //nolint:gosec // The bits are what is hashed.
	h := hmac.New(sha1.New, secret)
	h.Write(msg[:])
	sum := h.Sum(nil)
	return binary.BigEndian.Uint32(sum[sum[len(sum)-1]&0xf:]) & 0x7fffffff
}

// Match reports whether code is the one of secret at now or within Skew, and
// in which step; of two it is the later. Spaces in code do not count, as
// apps show "123 456". Every step is compared, in constant time.
func Match(secret []byte, code string, now time.Time) (step int64, ok bool) {
	got := []byte(strings.ReplaceAll(strings.TrimSpace(code), " ", ""))
	for s := Step(now) - Skew; s <= Step(now)+Skew; s++ {
		if subtle.ConstantTimeCompare(got, []byte(Code(secret, s))) == 1 {
			step, ok = s, true
		}
	}
	return step, ok
}

// Key returns secret as people type it into an app: base32 in groups of 4.
func Key(secret []byte) string { return group(secretEncoding.EncodeToString(secret), " ") }

// URI returns the otpauth address of secret, which a QR code carries to an
// app. issuer and account are what the app shows.
func URI(issuer, account string, secret []byte) string {
	// PathEscape, also for the query: apps read a "+" as itself.
	i := url.PathEscape(strings.ReplaceAll(issuer, ":", " "))
	return "otpauth://totp/" + i + ":" + url.PathEscape(account) +
		"?secret=" + secretEncoding.EncodeToString(secret) + "&issuer=" + strings.ReplaceAll(i, "&", "%26")
}

// group puts sep between every 4 characters of s.
func group(s, sep string) string {
	var b strings.Builder
	for i := 0; i < len(s); i += 4 {
		if i > 0 {
			b.WriteString(sep)
		}
		b.WriteString(s[i:min(i+4, len(s))])
	}
	return b.String()
}
