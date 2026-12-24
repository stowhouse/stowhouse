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
