package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/stowhouse/stowhouse/internal/oidc"
)

// TokenPrefix starts every token NewToken generates, so that secret
// scanners (GitHub push protection, gitleaks, trufflehog) can recognise a
// leaked stowhouse token by TokenPattern.
const TokenPrefix = "stw_"

// TokenPattern is a regular expression matching exactly the tokens
// NewToken generates: TokenPrefix followed by 32 random bytes in unpadded
// base64url (43 characters). Operators register it with their secret
// scanner.
const TokenPattern = `stw_[A-Za-z0-9_-]{43}` //nolint:gosec // A pattern, not a credential.

// tokenBytes is the entropy of a generated token.
const tokenBytes = 32

// MaxTokenLength bounds a presented token. Generated tokens are 47 bytes;
// the bound leaves room for tokens imported from elsewhere while keeping
// what an unauthenticated client can make the server hash small.
const MaxTokenLength = 1024

// maxHeaderLength bounds the Authorization header value Extract looks at:
// a Basic header carrying an oidc.MaxJWTLength workload token and a long
// username fits.
const maxHeaderLength = 12 << 10

// Errors from Extract.
var (
	// ErrNoCredentials means the request carries no Authorization header,
	// or an empty one.
	ErrNoCredentials = errors.New("auth: no credentials")
	// ErrMalformed means the request carries an Authorization header that
	// is not one of the shapes Extract accepts.
	ErrMalformed = errors.New("auth: malformed credentials")
)

// NewToken returns a new random token: TokenPrefix followed by 32 bytes from
// crypto/rand in unpadded base64url.
func NewToken() (string, error) {
	b := make([]byte, tokenBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("auth: generate token: %w", err)
	}
	return TokenPrefix + base64.RawURLEncoding.EncodeToString(b), nil
}

// Hash returns the lowercase hex SHA-256 of token: the value a token's
// sha256 field in the configuration holds.
func Hash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// ValidToken reports whether s can be a token: 1 to MaxTokenLength
// printable ASCII characters with no whitespace. Every token NewToken
// generates is valid; so is any reasonable token imported from elsewhere.
func ValidToken(s string) bool {
	if s == "" || len(s) > MaxTokenLength {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] > '~' {
			return false
		}
	}
	return true
}

// Extract returns the token a request presents in its Authorization header.
// It accepts the shapes every supported client sends:
//
//   - "Bearer <token>" (npm _authToken, and cargo when the credential is
//     written with the scheme);
//   - "Basic base64(<user>:<token>)" (pip, uv, go through .netrc or GOAUTH,
//     npm _auth): the password is the token and the username is ignored.
//     When the password is empty the username is taken as the token, for
//     clients configured with the token as the username;
//   - "<token>" with no scheme (cargo, which sends its credential as is).
//
// Scheme names are case-insensitive. A request with no Authorization
// header, an empty one, or Basic with both username and password empty
// gets ErrNoCredentials: containers/image (podman, skopeo, CRI-O) answers
// the Basic challenge of GET /v2/ that way when it holds no credentials,
// and the request is anonymous, not a failed login. More than one
// Authorization header, an unknown scheme, undecodable base64, a Basic
// value without ':', or a token that fails ValidToken and is not shaped
// like a workload JWT (oidc.LooksLikeJWT, which allows up to
// oidc.MaxJWTLength bytes) gets ErrMalformed.
// The token is returned only to be hashed; callers must never log it.
func Extract(h http.Header) (string, error) {
	vals := h.Values("Authorization")
	switch len(vals) {
	case 0:
		return "", ErrNoCredentials
	case 1:
	default:
		return "", ErrMalformed
	}
	v := strings.TrimSpace(vals[0])
	if v == "" {
		return "", ErrNoCredentials
	}
	if len(v) > maxHeaderLength {
		return "", ErrMalformed
	}
	scheme, rest, hasScheme := strings.Cut(v, " ")
	var tok string
	switch {
	case !hasScheme && (strings.EqualFold(v, "Bearer") || strings.EqualFold(v, "Basic")):
		// A scheme with nothing after it, not a cargo token.
		return "", ErrMalformed
	case !hasScheme:
		tok = v
	case strings.EqualFold(scheme, "Bearer"):
		tok = strings.TrimSpace(rest)
	case strings.EqualFold(scheme, "Basic"):
		var err error
		if tok, err = basicToken(strings.TrimSpace(rest)); err != nil {
			return "", err
		}
	default:
		return "", ErrMalformed
	}
	if !ValidToken(tok) && !oidc.LooksLikeJWT(tok) {
		return "", ErrMalformed
	}
	return tok, nil
}

// basicToken decodes a Basic credential and returns its token: the
// password, or the username when the password is empty. Padded and
// unpadded standard base64 are both accepted; some clients drop padding.
// Both empty is ErrNoCredentials.
func basicToken(enc string) (string, error) {
	dec, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		if dec, err = base64.RawStdEncoding.DecodeString(enc); err != nil {
			return "", ErrMalformed
		}
	}
	user, pass, ok := strings.Cut(string(dec), ":")
	if !ok {
		return "", ErrMalformed
	}
	if user == "" && pass == "" {
		return "", ErrNoCredentials
	}
	if pass == "" {
		return user, nil
	}
	return pass, nil
}
