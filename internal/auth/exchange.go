package auth

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/oidc"
)

// Workload token exchange (ADR 0023, "Token exchange"). A platform token
// lives minutes, and a client sends the same credential on every request,
// so a publish that outlives it fails part-way. With
// auth.token_exchange.key_file set, a workload trades its platform token
// at ExchangePath for an exchanged token: a stowhouse credential that
// works for auth.token_exchange.token_lifetime, wherever a token is
// accepted.
//
// The platform token is verified by federation.check, the one path that
// verifies it when it is itself the credential: issuer, signature, times,
// audience, lifetime cap, subject and a rule's claims all hold, with no
// cache, or nothing is issued. Only a platform token is exchanged: never
// a configuration or robot token, and never an exchanged token, so an
// exchanged token cannot renew itself past the life of the workload's
// platform identity.
//
// An exchanged token is stateless: ExchangeTokenPrefix, the unpadded
// base64url of a small JSON object (the rule's name and fingerprint, the
// subject, when it was issued and when it expires, a random id), a dot and
// the unpadded base64url of an HMAC-SHA256 over the context string and the
// encoded object, keyed with the secret every replica reads from the key
// file. Nothing is stored and every replica verifies on its own. It
// carries no grants: each request takes them from the rule it names as
// that rule is now, so the token is never broader than the rule, and
// narrowing the rule's grants narrows the token at once. A token whose
// rule is gone, or admits something else than when it was issued (another
// issuer, audience, key source, lifetime cap or claims), or has other rules of its
// issuer ahead of it than it had (the first match decides, so another
// rule may now be the workload's: see fingerprint), is refused. Deleting
// a rule thus cuts off its exchanged tokens within one poll interval, as
// it does its platform tokens. The principal is the platform
// token's, "oidc:<rule>:<sub>".

// ExchangePath is the route of the exchange endpoint (POST).
const ExchangePath = "/auth/workload-token"

// ExchangeTokenPrefix starts every exchanged token, as TokenPrefix starts
// the tokens NewToken generates, so that secret scanners can tell them.
const ExchangeTokenPrefix = "stwx_"

// exchangeContext separates the MAC of an exchanged token from any other
// use the key might be put to.
const exchangeContext = "stowhouse workload token exchange v1\n"

// exchangeSkew is how far ahead of this replica's clock the replica that
// issued a token may have been.
const exchangeSkew = time.Minute

// exchanger issues and verifies exchanged tokens. Immutable.
type exchanger struct {
	key []byte
	ttl time.Duration
}

// exchangeClaims is the signed object of an exchanged token.
type exchangeClaims struct {
	Version     int    `json:"v"`
	Rule        string `json:"rule"`
	Fingerprint string `json:"fp"`
	Subject     string `json:"sub"`
	IssuedAt    int64  `json:"iat"`
	ExpiresAt   int64  `json:"exp"`
	ID          string `json:"jti"`
}

// newExchanger reads the key file of x. Nil when exchange is off.
func newExchanger(x config.TokenExchange) (*exchanger, error) {
	if x.KeyFile == "" {
		return nil, nil
	}
	key, err := readKeyFile("token exchange", x.KeyFile)
	if err != nil {
		return nil, err
	}
	ttl := x.TokenLifetime.Std()
	if ttl <= 0 {
		ttl = config.DefaultExchangeTokenLifetime
	}
	return &exchanger{key: key, ttl: min(ttl, config.MaxExchangeTokenLifetime)}, nil
}

// readKeyFile reads the HMAC key in the file at path; what names its use in
// errors, which never hold any of the key.
func readKeyFile(what, path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // The operator names the key file.
	if err != nil {
		return nil, fmt.Errorf("auth: %s key file: %w", what, err)
	}
	defer f.Close()
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(io.LimitReader(f, config.MaxFileSize+1)); err != nil {
		return nil, fmt.Errorf("auth: %s key file %s: %w", what, path, err)
	}
	if buf.Len() > config.MaxFileSize {
		return nil, fmt.Errorf("auth: %s key file %s is larger than %d bytes", what, path, config.MaxFileSize)
	}
	key := bytes.TrimSpace(buf.Bytes())
	if len(key) < config.MinExchangeKeyLength {
		return nil, fmt.Errorf("auth: %s key file %s holds %d bytes, fewer than %d", what, path, len(key), config.MinExchangeKeyLength)
	}
	return key, nil
}

// fingerprint identifies what rule r of issuer admits (its issuer,
// audience, lifetime cap and claim patterns) and, through ahead, the
// fingerprint of the issuer's rule before it ("" for the first), what
// every rule tried before r admits, in order. The first matching rule
// decides for a platform token, so a rule added, removed or changed ahead
// of r can make another rule, with other grants, the one that admits the
// same workload; a token issued under r must not outlive that. The token
// does not hold the platform token's claims to match again, so any such
// change ends it, whether or not the workload's own match moved: it
// exchanges again and gets the rule that decides now. Rules behind r, and
// other issuers' rules, are not part of it. Nor are r's grants, which an
// exchanged token takes from the rule at every request, and its address
// ranges with them.
//
// The configured key source is part of it too (jwks_url, jwks_file,
// ca_file and bearer_token_file as written; none means discovery): a rule
// pointed at other keys, to shut out compromised ones, must not leave the
// tokens exchanged under the old keys working. Keys that change behind
// the same source (the issuer rotating its JWKS) are not seen here: such
// tokens last until they expire, at most the token lifetime.
func fingerprint(c config.FederationRule, r *fedRule, ahead string) string {
	// json.Marshal sorts the claims by name; a pattern list keeps its
	// order. Marshalling strings and a map of string lists cannot fail.
	b, _ := json.Marshal(struct {
		Ahead, Issuer, Audience                    string
		JWKSURL, JWKSFile, CAFile, BearerTokenFile string
		MaxLifetime                                time.Duration
		Claims                                     map[string]config.ClaimPatterns
	}{ahead, c.Issuer, r.audience, c.JWKSURL, c.JWKSFile, c.CAFile, c.BearerTokenFile, r.maxLifetime, r.claims})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:16])
}

func (x *exchanger) mac(payload string) []byte {
	m := hmac.New(sha256.New, x.key)
	m.Write([]byte(exchangeContext))
	m.Write([]byte(payload))
	return m.Sum(nil)
}

// issue returns a token for the workload sub that rule admitted at now,
// with its id and expiry.
func (x *exchanger) issue(rule *fedRule, sub string, now time.Time) (tok, id string, expires time.Time, _ error) {
	rnd := make([]byte, 12)
	if _, err := rand.Read(rnd); err != nil {
		return "", "", time.Time{}, fmt.Errorf("auth: generate token id: %w", err)
	}
	id = base64.RawURLEncoding.EncodeToString(rnd)
	expires = now.Add(x.ttl).Truncate(time.Second)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(exchangeClaims{Version: 1, Rule: rule.name, Fingerprint: rule.fp, Subject: sub,
		IssuedAt: now.Unix(), ExpiresAt: expires.Unix(), ID: id}); err != nil {
		return "", "", time.Time{}, fmt.Errorf("auth: encode exchanged token: %w", err)
	}
	payload := base64.RawURLEncoding.EncodeToString(bytes.TrimSpace(buf.Bytes()))
	tok = ExchangeTokenPrefix + payload + "." + base64.RawURLEncoding.EncodeToString(x.mac(payload))
	if !ValidToken(tok) {
		// A subject near maxSubject under a long rule name: such a token
		// would be refused as malformed when presented.
		return "", "", time.Time{}, fmt.Errorf("%w: the subject is too long for an exchanged token", ErrNotExchangeable)
	}
	return tok, id, expires, nil
}

// errExchanged wraps the refusals of an exchanged token.
var errExchanged = errors.New("auth: exchanged token refused")

// verify returns the claims of tok, an exchanged token that this key
// signed and that has not expired at now. The MAC is checked, in constant
// time, before anything of the payload is read. The error never holds the
// token.
func (x *exchanger) verify(tok string, now time.Time) (*exchangeClaims, error) {
	payload, sig, ok := strings.Cut(strings.TrimPrefix(tok, ExchangeTokenPrefix), ".")
	if !ok || !strings.HasPrefix(tok, ExchangeTokenPrefix) {
		return nil, fmt.Errorf("%w: not an exchanged token", errExchanged)
	}
	// Strict decoding: no padding, no trailing bits, and (ValidToken) no
	// CR or LF for the decoder to skip, so one token has one spelling.
	got, err := base64.RawURLEncoding.Strict().DecodeString(sig)
	if err != nil || !hmac.Equal(got, x.mac(payload)) {
		return nil, fmt.Errorf("%w: signature does not verify", errExchanged)
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(payload)
	if err != nil {
		return nil, fmt.Errorf("%w: payload is not base64url", errExchanged)
	}
	var c exchangeClaims
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil || c.Version != 1 {
		return nil, fmt.Errorf("%w: payload is not a version 1 token", errExchanged)
	}
	iat, exp := time.Unix(c.IssuedAt, 0), time.Unix(c.ExpiresAt, 0)
	switch {
	case !now.Before(exp):
		return nil, fmt.Errorf("%w: expired at %s", errExchanged, exp.UTC().Format(time.RFC3339))
	case iat.After(now.Add(exchangeSkew)):
		return nil, fmt.Errorf("%w: issued in the future", errExchanged)
	case exp.Sub(iat) > config.MaxExchangeTokenLifetime:
		return nil, fmt.Errorf("%w: lifetime %s is longer than %s", errExchanged, exp.Sub(iat), config.MaxExchangeTokenLifetime)
	}
	return &c, nil
}

// exchanged returns the entry tok authenticates when it is an exchanged
// token: the grants, as they are now, of the rule that admitted its
// platform token. Nil and nil when tok is not shaped like one or exchange
// is off; an error says why an exchanged token is refused.
func (a *Authenticator) exchanged(tok string) (*entry, error) {
	if a.exchange == nil || !strings.HasPrefix(tok, ExchangeTokenPrefix) {
		return nil, nil
	}
	c, err := a.exchange.verify(tok, a.now())
	if err != nil {
		return nil, err
	}
	var rule *fedRule
	if fed := a.fed.Load(); fed != nil {
		rule = fed.byName[c.Rule]
	}
	switch {
	case rule == nil:
		return nil, fmt.Errorf("%w: federation rule %q no longer exists", errExchanged, c.Rule)
	case rule.fp != c.Fingerprint:
		return nil, fmt.Errorf("%w: federation rule %q, or a rule ahead of it, changed since the token was issued", errExchanged, c.Rule)
	}
	e := rule.entry(c.Subject)
	e.expires, e.workload = time.Unix(c.ExpiresAt, 0), &workload{rule: rule, sub: c.Subject}
	return e, nil
}

// workload is who an exchanged token was issued to.
type workload struct {
	rule *fedRule
	sub  string
}

// ExchangedToken is what Exchange issues.
type ExchangedToken struct {
	// Token is the credential. It is returned to the workload only: never
	// log it.
	Token string
	// Principal is who it authenticates: "oidc:<rule>:<sub>".
	Principal string
	// ExpiresAt is when it stops working.
	ExpiresAt time.Time
}

// Errors from Exchange, beside ErrNoCredentials, ErrInvalidToken, a
// *RateLimitedError and a *DeniedError.
var (
	// ErrExchangeDisabled means auth.token_exchange.key_file is not set.
	ErrExchangeDisabled = errors.New("auth: token exchange is not enabled")
	// ErrNotExchangeable means the credential is valid but is not a
	// platform token: a configuration, robot or exchanged token.
	ErrNotExchangeable = errors.New("auth: only a platform OIDC token can be exchanged")
)

// Exchange trades the platform token r presents (in its Authorization
// header, in any shape Extract accepts) for an exchanged token. The
// platform token is verified in full, without the cache. It returns
// ErrExchangeDisabled when exchange is off, ErrNoCredentials when r
// presents nothing, a *RateLimitedError for a client that has failed too
// often, ErrNotExchangeable for a valid credential that is no platform
// token, ErrInvalidToken for one that is malformed, does not verify or comes
// from outside the address ranges of its rule or token, and
// a *DeniedError (ErrForbidden) for a verified token that matches no
// rule's claims. The last two charge the client's failure budget, as they
// do on a repository; ErrNotExchangeable does not. Every refusal of a
// presented credential is logged with the client and the reason, never
// the credential. Failures are observed under repo "".
func (a *Authenticator) Exchange(r *http.Request) (ExchangedToken, error) {
	if a == nil || a.exchange == nil {
		return ExchangedToken{}, ErrExchangeDisabled
	}
	tok, err := Extract(r.Header)
	if errors.Is(err, ErrNoCredentials) {
		a.obs.ObserveAuthFailure("", ReasonMissing)
		return ExchangedToken{}, ErrNoCredentials
	}
	ctx := r.Context()
	ip := audit.ClientIP(r, a.trusted)
	if blocked, wait := a.limit.Blocked(ip); blocked {
		a.obs.ObserveAuthFailure("", ReasonRateLimited)
		return ExchangedToken{}, &RateLimitedError{Wait: wait}
	}
	fail := func(reason, why string) {
		if a.limit.Fail(ip) {
			a.log.LogAttrs(ctx, slog.LevelWarn, "auth: client rate-limited after repeated failures",
				slog.String("client_ip", ip), slog.String("repo", ""))
		}
		a.obs.ObserveAuthFailure("", reason)
		a.log.LogAttrs(ctx, slog.LevelInfo, "auth: workload token exchange refused",
			slog.String("client_ip", ip), slog.String("reason", reason), slog.String("error", why))
	}
	if err != nil {
		fail(ReasonMalformed, err.Error())
		return ExchangedToken{}, ErrInvalidToken
	}
	// A configuration or robot token (even one shaped like a JWT) and an
	// exchanged token are credentials, but not ones to exchange.
	// They are valid credentials, so the refusal is logged with who
	// presented it and does not charge the failure budget.
	notExchangeable := func(principal, why string) {
		a.obs.ObserveAuthFailure("", ReasonForbidden)
		a.log.LogAttrs(ctx, slog.LevelInfo, "auth: workload token exchange refused",
			slog.String("client_ip", ip), slog.String("reason", ReasonForbidden),
			slog.String("principal", principal), slog.String("error", why))
	}
	misplaced := func(e *entry) (ExchangedToken, error) {
		a.noteAddress(r, "", ip, e)
		fail(ReasonAddress, "the client's address is not in the token's allowed_cidrs")
		return ExchangedToken{}, ErrInvalidToken
	}
	if e := a.lookup(ctx, tok, ip); e != nil {
		if !e.from.allow(ip) {
			return misplaced(e)
		}
		notExchangeable(e.name, "a configuration or robot token is not a platform token")
		return ExchangedToken{}, ErrNotExchangeable
	}
	if e, _ := a.runToken(ctx, tok, ip); e != nil {
		if !e.from.allow(ip) {
			return misplaced(e)
		}
		notExchangeable(e.name, "the token of an agent run is not a platform token")
		return ExchangedToken{}, ErrNotExchangeable
	}
	if e, _ := a.exchanged(tok); e != nil {
		if !e.from.allow(ip) {
			return misplaced(e)
		}
		notExchangeable(e.name, "an exchanged token is not a platform token")
		return ExchangedToken{}, ErrNotExchangeable
	}
	fed := a.fed.Load()
	if fed == nil || !oidc.LooksLikeJWT(tok) {
		fail(ReasonInvalid, "not a platform token")
		return ExchangedToken{}, ErrInvalidToken
	}
	now := a.now()
	t, rule, matched, err := fed.check(ctx, tok, now)
	if err != nil {
		fail(ReasonInvalid, err.Error())
		return ExchangedToken{}, ErrInvalidToken
	}
	principal := PrincipalPrefix + rule.name + ":" + t.Subject
	if !matched {
		// As on a repository: authenticated, granted nothing, and charged,
		// since any account of a shared issuer can mint such a token.
		// logUnmatched says which token, at most once a minute; fail
		// says which client, every time, and charges it once. A client
		// cannot make that line faster than its failure budget refills:
		// once blocked it is answered 429 with no log line.
		fed.logUnmatched(ctx, now, fedLogAttrs(rule, t))
		fail(ReasonForbidden, fmt.Sprintf("%q matches no rule's claims", principal))
		return ExchangedToken{}, &DeniedError{Principal: principal, err: ErrForbidden}
	}
	if e := rule.entry(t.Subject); !e.from.allow(ip) {
		return misplaced(e)
	}
	out, id, expires, err := a.exchange.issue(rule, t.Subject, now)
	if err != nil {
		if errors.Is(err, ErrNotExchangeable) {
			notExchangeable(principal, "the subject is too long for an exchanged token")
		}
		return ExchangedToken{}, err
	}
	a.log.LogAttrs(ctx, slog.LevelInfo, "auth: workload token exchanged", append(fedLogAttrs(rule, t),
		slog.String("client_ip", ip), slog.String("exchanged_jti", id), slog.Time("expires", expires))...)
	return ExchangedToken{Token: out, Principal: principal, ExpiresAt: expires}, nil
}

// ExchangeEnabled reports whether the exchange endpoint is on.
func (a *Authenticator) ExchangeEnabled() bool { return a != nil && a.exchange != nil }

// ExchangeHandler serves ExchangePath: POST with the platform token as
// the request's credential and no body answers 200 with
// {"token", "token_type": "Bearer", "principal", "expires_at",
// "expires_in"}, never cached. Refusals are JSON {"error": "..."}: 401
// (with a Basic challenge) without credentials or with ones that do not
// verify, 400 for a credential that is no platform token, 403 for a
// verified token no rule's claims match, 429 with Retry-After, and 404
// when exchange is off. No response echoes the platform token.
func (a *Authenticator) ExchangeHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Type", "application/json")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cache-Control", "no-store")
		if r.Method != http.MethodPost {
			h.Set("Allow", http.MethodPost)
			writeExchange(w, http.StatusMethodNotAllowed, map[string]any{"error": "use POST"})
			return
		}
		tok, err := a.Exchange(r)
		var limited *RateLimitedError
		var denied *DeniedError
		switch {
		case err == nil:
			writeExchange(w, http.StatusOK, map[string]any{
				"token": tok.Token, "token_type": "Bearer", "principal": tok.Principal,
				"expires_at": tok.ExpiresAt.UTC().Format(time.RFC3339),
				"expires_in": int(tok.ExpiresAt.Sub(a.now()) / time.Second), // whole seconds, never more than is left
			})
		case errors.Is(err, ErrExchangeDisabled):
			writeExchange(w, http.StatusNotFound, map[string]any{"error": "token exchange is not enabled"})
		case errors.Is(err, ErrNoCredentials):
			h.Set("WWW-Authenticate", `Basic realm="`+Realm+`"`)
			writeExchange(w, http.StatusUnauthorized, map[string]any{"error": "authentication required: present the platform's OIDC token"})
		case errors.As(err, &limited):
			h.Set("Retry-After", limited.RetryAfter())
			writeExchange(w, http.StatusTooManyRequests, map[string]any{"error": "too many failed authentication attempts; retry later"})
		case errors.Is(err, ErrNotExchangeable):
			writeExchange(w, http.StatusBadRequest, map[string]any{"error": strings.TrimPrefix(err.Error(), "auth: ")})
		case errors.As(err, &denied):
			writeExchange(w, http.StatusForbidden, map[string]any{
				"error": fmt.Sprintf("%q matches no federation rule's claims", denied.Principal)})
		case errors.Is(err, ErrInvalidToken):
			h.Set("WWW-Authenticate", `Basic realm="`+Realm+`"`)
			writeExchange(w, http.StatusUnauthorized, map[string]any{"error": "invalid credentials"})
		default:
			a.log.LogAttrs(r.Context(), slog.LevelError, "auth: workload token exchange failed", slog.String("error", err.Error()))
			writeExchange(w, http.StatusInternalServerError, map[string]any{"error": "internal error"})
		}
	})
}

func writeExchange(w http.ResponseWriter, status int, body map[string]any) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
