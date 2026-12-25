package webhook

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
)

// The headers of a delivery, and the format of its signature, are those of
// the Standard Webhooks specification, so its published libraries verify
// them.
const (
	HeaderID        = "webhook-id"
	HeaderTimestamp = "webhook-timestamp"
	HeaderSignature = "webhook-signature"
)

const (
	secretPrefix = "whsec_"
	// minSecretBytes is the shortest signing key accepted.
	minSecretBytes = 24
	// maxSecretBytes bounds a secret as configured.
	maxSecretBytes = 4096
)

// parseSecret returns the signing key a configured secret stands for: the
// base64 after "whsec_", or the secret's own bytes. Its errors do not
// repeat the secret.
func parseSecret(s string) ([]byte, error) {
	s = strings.TrimRight(s, "\r\n")
	if s == "" {
		return nil, errors.New("is unset or empty")
	}
	key := []byte(s)
	if enc, ok := strings.CutPrefix(s, secretPrefix); ok {
		var err error
		if key, err = base64.StdEncoding.DecodeString(enc); err != nil {
			return nil, errors.New("starts with whsec_ but is not base64 after it")
		}
	}
	if len(key) < minSecretBytes {
		return nil, fmt.Errorf("is %d bytes long, at least %d are needed", len(key), minSecretBytes)
	}
	return key, nil
}

// signature is the webhook-signature value for one attempt.
func signature(key []byte, id string, at time.Time, body []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(id + "." + strconv.FormatInt(at.Unix(), 10) + "."))
	mac.Write(body)
	return "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// sign sets the headers a receiver verifies.
func sign(h http.Header, key []byte, id string, at time.Time, body []byte) {
	h.Set(HeaderID, id)
	h.Set(HeaderTimestamp, strconv.FormatInt(at.Unix(), 10))
	h.Set(HeaderSignature, signature(key, id, at, body))
}

// secret returns w's signing key. A variable is as the process started
// with; a file is read each time, so replacing it rotates the secret.
func (s *Service) secret(w config.Webhook) ([]byte, error) {
	if w.SecretEnv != "" {
		key, err := parseSecret(s.o.Getenv(w.SecretEnv))
		if err != nil {
			return nil, fmt.Errorf("the signing secret in environment variable %s %w", w.SecretEnv, err)
		}
		return key, nil
	}
	b, err := s.o.ReadFile(w.SecretFile)
	if err != nil {
		return nil, fmt.Errorf("read the signing secret: %w", err)
	}
	if len(b) > maxSecretBytes {
		return nil, fmt.Errorf("the signing secret in %s is longer than %d bytes", w.SecretFile, maxSecretBytes)
	}
	key, err := parseSecret(string(b))
	if err != nil {
		return nil, fmt.Errorf("the signing secret in %s %w", w.SecretFile, err)
	}
	return key, nil
}

// DefaultTolerance is how far a signed request's timestamp may be from the
// receiver's clock, as the Standard Webhooks specification recommends.
const DefaultTolerance = 5 * time.Minute

// MaxIDBytes bounds the webhook-id a receiver accepts.
const MaxIDBytes = 128

// Errors of Verify. None repeats the secret, the signature or the body.
var (
	// ErrUnsigned is a request without the three headers, or with one
	// that is malformed.
	ErrUnsigned = errors.New("webhook: the request is not signed")
	// ErrStale is a signature whose timestamp is further from now than
	// the tolerance: a replay, or clocks that disagree.
	ErrStale = errors.New("webhook: the signature's timestamp is outside the tolerance")
	// ErrSignature is a signature that the key did not make over this id,
	// timestamp and body.
	ErrSignature = errors.New("webhook: the signature does not match")
)

// ParseSecret returns the signing key a configured secret stands for, as
// a webhook's (ADR 0068): the base64 after "whsec_", or the secret's own
// bytes, at least 24 of them. Other packages that sign or verify requests
// in the same scheme (replication's change notifications, ADR 0143) use
// it. Its errors do not repeat the secret.
func ParseSecret(s string) ([]byte, error) { return parseSecret(s) }

// MaxSecretBytes bounds a secret as configured.
const MaxSecretBytes = maxSecretBytes

// Sign sets the headers a receiver verifies: the Standard Webhooks
// signature of body under key, for the message id at the time at.
func Sign(h http.Header, key []byte, id string, at time.Time, body []byte) {
	sign(h, key, id, at, body)
}

// Verify checks that h carries a Standard Webhooks signature that key made
// over body, with a timestamp within tolerance of now. It returns the
// message id and the time signed. The signature header may list several
// signatures separated by spaces (a sender rotating keys); one "v1" entry
// that matches is enough. The comparison takes the same time whether or
// not it matches.
func Verify(h http.Header, key []byte, body []byte, now time.Time, tolerance time.Duration) (id string, at time.Time, err error) {
	id = h.Get(HeaderID)
	ts, sigs := h.Get(HeaderTimestamp), h.Get(HeaderSignature)
	if id == "" || len(id) > MaxIDBytes || ts == "" || sigs == "" || len(sigs) > 1024 {
		return "", time.Time{}, ErrUnsigned
	}
	secs, perr := strconv.ParseInt(ts, 10, 64)
	if perr != nil || secs <= 0 || strconv.FormatInt(secs, 10) != ts {
		return "", time.Time{}, ErrUnsigned
	}
	at = time.Unix(secs, 0)
	want := []byte(signature(key, id, at, body))
	ok := false
	for s := range strings.FieldsSeq(sigs) {
		// Every entry is compared, so the time does not say which matched.
		if hmac.Equal([]byte(s), want) {
			ok = true
		}
	}
	if !ok {
		return "", time.Time{}, ErrSignature
	}
	// The age is judged after the signature: an unauthenticated caller
	// learns nothing of the receiver's clock.
	if d := now.Sub(at); d > tolerance || d < -tolerance {
		return "", time.Time{}, ErrStale
	}
	return id, at, nil
}
