package auth

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/config"
)

// Registry tokens (ADR 0144). The OCI clients' token flow has a client
// trade the credentials it holds, or none, for a short token that names
// the images and actions it is about to use, and present that token as
// "Authorization: Bearer" on the requests under /v2/.
//
// A registry token is a reference to the credential it was issued for,
// not a copy of its rights. It holds which credential that was (the
// digest of a configuration, robot or personal token; the ID of an agent
// run; the federation rule and subject of a workload; or nobody), the
// accesses it was issued for, and an expiry, under an HMAC. Each request
// that presents it looks its parent up again, as that parent is now, and
// is authorized twice: by the accesses in the token (the caller of
// AuthenticateRegistryToken does that, since it knows what the request
// addresses) and then, by the repository's own guard and handler, as a
// request of the parent itself. So the token never does what its parent
// may not do at that moment, stops with it (revoked, expired, suspended,
// its rule changed, its owner's rights narrowed, used from outside its
// address ranges), and never does more than it was issued for. The
// lifetime only bounds what a look-up cannot see: a platform token whose
// issuer withdrew its key.
//
// Nothing is stored. Every replica that holds the key verifies on its
// own.

// RegistryTokenPrefix starts every registry token, as TokenPrefix starts
// the tokens NewToken generates.
const RegistryTokenPrefix = "stwb_"

// registryContext separates the MAC of a registry token from any other use
// the key might be put to.
const registryContext = "stowhouse registry token v1\n"

// MaxRegistryTokenLength bounds a registry token: its claims and as many
// accesses as fit.
const MaxRegistryTokenLength = 4 << 10

// Kinds of a registry token's parent.
const (
	registryAnonymous = "a"
	registryToken     = "t"
	registryRun       = "r"
	registryWorkload  = "w"
)

// RegistryAccess is one access of a registry token: actions on one image
// of one repository, or the catalog.
type RegistryAccess struct {
	// Catalog is the access to GET /v2/_catalog; Repo and Name are then
	// empty.
	Catalog bool `json:"c,omitempty"`
	// Repo is the stowhouse repository and Name the image in it.
	Repo string `json:"r,omitempty"`
	Name string `json:"n,omitempty"`
	// Pull, Push and Delete are the actions.
	Pull   bool `json:"l,omitempty"`
	Push   bool `json:"s,omitempty"`
	Delete bool `json:"d,omitempty"`
}

// Empty reports whether a grants nothing.
func (a RegistryAccess) Empty() bool { return !a.Catalog && !a.Pull && !a.Push && !a.Delete }

// registryClaims is the signed object of a registry token.
type registryClaims struct {
	Version int    `json:"v"`
	Kind    string `json:"k"`
	// Principal is the parent's name, "" for nobody.
	Principal string `json:"p,omitempty"`
	// Digest is the hex SHA-256 of the parent token (registryToken).
	Digest string `json:"h,omitempty"`
	// Run is the parent agent run's ID (registryRun).
	Run int64 `json:"u,omitempty"`
	// Rule and Fingerprint are the federation rule that admitted the
	// parent workload, as it was then (registryWorkload); the subject is
	// the end of Principal.
	Rule        string           `json:"f,omitempty"`
	Fingerprint string           `json:"fp,omitempty"`
	IssuedAt    int64            `json:"iat"`
	ExpiresAt   int64            `json:"exp"`
	Access      []RegistryAccess `json:"a,omitempty"`
	ID          string           `json:"jti"`
}

// registryTokens issues and verifies registry tokens. Immutable.
type registryTokens struct {
	// keys are the keys a token may be signed with; the first signs.
	keys [][]byte
	ttl  time.Duration
}

func newRegistryTokens(t config.OCITokenAuth) (*registryTokens, error) {
	if t.KeyFile == "" {
		return nil, nil
	}
	rt := &registryTokens{ttl: t.TokenLifetime.Std()}
	if rt.ttl <= 0 {
		rt.ttl = config.DefaultOCITokenLifetime
	}
	rt.ttl = min(rt.ttl, config.MaxOCITokenLifetime)
	for _, f := range []string{t.KeyFile, t.PreviousKeyFile} {
		if f == "" {
			continue
		}
		key, err := readKeyFile("registry token", f)
		if err != nil {
			return nil, err
		}
		rt.keys = append(rt.keys, key)
	}
	return rt, nil
}

func registryMAC(key []byte, payload string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(registryContext))
	m.Write([]byte(payload))
	return m.Sum(nil)
}

// sign returns the token of c.
func (rt *registryTokens) sign(c registryClaims) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(c); err != nil {
		return "", fmt.Errorf("auth: encode registry token: %w", err)
	}
	payload := base64.RawURLEncoding.EncodeToString(bytes.TrimSpace(buf.Bytes()))
	return RegistryTokenPrefix + payload + "." + base64.RawURLEncoding.EncodeToString(registryMAC(rt.keys[0], payload)), nil
}

// Refusals of a registry token.
var (
	// ErrRegistryTokensDisabled means oci.token_auth.key_file is not set.
	ErrRegistryTokensDisabled = errors.New("auth: registry tokens are not enabled")
	// ErrRegistryToken wraps every refusal of a presented registry token
	// but an expired one.
	ErrRegistryToken = errors.New("auth: registry token refused")
	// ErrRegistryTokenExpired is a registry token that this server signed
	// and that has expired: the client asks for another.
	ErrRegistryTokenExpired = fmt.Errorf("%w: expired", ErrRegistryToken)
	// ErrRegistryScopes means the accesses asked for do not fit a token.
	ErrRegistryScopes = errors.New("auth: too many scopes for one registry token")
	// errRegistryForged is a token no key of this server signed.
	errRegistryForged = fmt.Errorf("%w: signature does not verify", ErrRegistryToken)
)

// verify returns the claims of tok, a registry token that one of the keys
// signed and that has not expired at now. The MAC is checked, in constant
// time, before anything of the payload is read. The error never holds the
// token.
func (rt *registryTokens) verify(tok string, now time.Time) (*registryClaims, error) {
	payload, sig, ok := strings.Cut(strings.TrimPrefix(tok, RegistryTokenPrefix), ".")
	if !ok || !strings.HasPrefix(tok, RegistryTokenPrefix) || len(tok) > MaxRegistryTokenLength {
		return nil, errRegistryForged
	}
	// Strict decoding, so that one token has one spelling.
	got, err := base64.RawURLEncoding.Strict().DecodeString(sig)
	if err != nil {
		return nil, errRegistryForged
	}
	signed := false
	for _, key := range rt.keys {
		// Every key is tried, so that the time does not say which signed.
		if hmac.Equal(got, registryMAC(key, payload)) {
			signed = true
		}
	}
	if !signed {
		return nil, errRegistryForged
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(payload)
	if err != nil {
		return nil, fmt.Errorf("%w: payload is not base64url", ErrRegistryToken)
	}
	var c registryClaims
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil || c.Version != 1 {
		return nil, fmt.Errorf("%w: payload is not a version 1 token", ErrRegistryToken)
	}
	iat, exp := time.Unix(c.IssuedAt, 0), time.Unix(c.ExpiresAt, 0)
	switch {
	case !now.Before(exp):
		return nil, ErrRegistryTokenExpired
	case iat.After(now.Add(exchangeSkew)):
		return nil, fmt.Errorf("%w: issued in the future", ErrRegistryToken)
	case exp.Sub(iat) > config.MaxOCITokenLifetime:
		return nil, fmt.Errorf("%w: lifetime %s is longer than %s", ErrRegistryToken, exp.Sub(iat), config.MaxOCITokenLifetime)
	}
	return &c, nil
}

// RegistryTokensEnabled reports whether registry tokens are issued and
// accepted (oci.token_auth.key_file).
func (a *Authenticator) RegistryTokensEnabled() bool { return a != nil && a.registry != nil }

// IssuedRegistryToken is what IssueRegistryToken returns.
type IssuedRegistryToken struct {
	// Token is the credential. It is returned to the client only: never
	// log it.
	Token string
	// Principal is whose it is, Anonymous for nobody's.
	Principal string
	// Access is what it was issued for.
	Access              []RegistryAccess
	IssuedAt, ExpiresAt time.Time
}

// IssueRegistryToken trades the credentials r presents, in any shape
// Extract accepts, or none, for a registry token. grant is asked what the
// token is for: it is given the identity of those credentials (the
// anonymous one for none) and returns the accesses that identity is
// allowed among those the client asked for, which it decides with
// Authorize.
//
// It returns ErrRegistryTokensDisabled when the flow is off, a
// *RateLimitedError for a client that has failed too often or a principal
// past its request limit, ErrInvalidToken for credentials that are
// malformed, match no token (a registry token among them: one is never
// traded for another) or are used from outside their address ranges, and
// ErrRegistryScopes when the accesses do not fit. A request without
// credentials, and a workload token that verifies but matches no rule's
// claims, get a token for nobody, which reads what anonymous read allows
// and nothing else. Failures are observed under repo "" and charge the
// client's failure budget as they do on a repository.
func (a *Authenticator) IssueRegistryToken(r *http.Request, grant func(Identity) []RegistryAccess) (IssuedRegistryToken, error) {
	if !a.RegistryTokensEnabled() {
		return IssuedRegistryToken{}, ErrRegistryTokensDisabled
	}
	e, reason, wait, limited := a.check(r, "")
	switch {
	case limited != nil:
		return IssuedRegistryToken{}, limited
	case reason == ReasonMissing:
	case reason == ReasonRateLimited:
		a.obs.ObserveAuthFailure("", reason)
		return IssuedRegistryToken{}, &RateLimitedError{Wait: wait}
	case e == nil:
		a.obs.ObserveAuthFailure("", reason)
		return IssuedRegistryToken{}, ErrInvalidToken
	}
	now := a.now()
	expires := now.Add(a.registry.ttl)
	c := registryClaims{Version: 1, Kind: registryAnonymous}
	var parentEnds time.Time
	switch {
	case e == nil:
	case e.run.ID != 0:
		c.Kind, c.Run, parentEnds = registryRun, e.run.ID, e.expires
	case e.workload != nil:
		c.Kind, c.Rule, c.Fingerprint, parentEnds = registryWorkload, e.workload.rule.name, e.workload.rule.fp, e.expires
	case e.platform != nil:
		c.Kind, c.Rule, c.Fingerprint, parentEnds = registryWorkload, e.platform.rule.name, e.platform.rule.fp, e.platform.expires
	case e.digest != [sha256.Size]byte{}:
		c.Kind, c.Digest, parentEnds = registryToken, hex.EncodeToString(e.digest[:]), e.expires
	default:
		// A workload no rule admits: never better than no credentials.
		e = nil
	}
	id := Identity{e: e}
	if e != nil {
		c.Principal = e.name
	}
	if !parentEnds.IsZero() && parentEnds.Before(expires) {
		expires = parentEnds
	}
	expires = expires.Truncate(time.Second)
	if !now.Before(expires) {
		a.obs.ObserveAuthFailure("", ReasonInvalid)
		return IssuedRegistryToken{}, ErrInvalidToken
	}
	rnd := make([]byte, 12)
	if _, err := rand.Read(rnd); err != nil {
		return IssuedRegistryToken{}, fmt.Errorf("auth: generate token id: %w", err)
	}
	c.ID, c.IssuedAt, c.ExpiresAt = base64.RawURLEncoding.EncodeToString(rnd), now.Unix(), expires.Unix()
	for _, acc := range grant(id) {
		if !acc.Empty() {
			c.Access = append(c.Access, acc)
		}
	}
	tok, err := a.registry.sign(c)
	if err != nil {
		return IssuedRegistryToken{}, err
	}
	if len(tok) > MaxRegistryTokenLength {
		return IssuedRegistryToken{}, ErrRegistryScopes
	}
	a.log.LogAttrs(r.Context(), slog.LevelDebug, "auth: registry token issued",
		slog.String("principal", id.Name()), slog.String("jti", c.ID), slog.Time("expires", expires),
		slog.Int("accesses", len(c.Access)), slog.String("client_ip", audit.ClientIP(r, a.trusted)))
	return IssuedRegistryToken{Token: tok, Principal: id.Name(), Access: c.Access, IssuedAt: now, ExpiresAt: expires}, nil
}

// RegistryTokenOf returns the registry token r presents ("Authorization:
// Bearer stwb_..."), or "" when it presents something else or nothing.
func RegistryTokenOf(r *http.Request) string {
	vals := r.Header.Values("Authorization")
	if len(vals) != 1 {
		return ""
	}
	scheme, tok, ok := strings.Cut(strings.TrimSpace(vals[0]), " ")
	if tok = strings.TrimSpace(tok); !ok || !strings.EqualFold(scheme, "Bearer") || !strings.HasPrefix(tok, RegistryTokenPrefix) {
		return ""
	}
	return tok
}

// RegistryIdentity is who a registry token stands for and what it was
// issued for.
type RegistryIdentity struct {
	// Identity is the token's parent as it is now, for Authorize and
	// WithIdentity: the anonymous identity for a token issued to nobody.
	Identity Identity
	// Access are the accesses in the token. The caller refuses whatever
	// the request needs beyond them.
	Access []RegistryAccess
}

// AuthenticateRegistryToken resolves the registry token r presents
// (RegistryTokenOf) for a request to repo ("" for one about no single
// repository): it verifies the token and looks its parent up as it is
// now. The caller then holds the request to the token's accesses and
// passes it on as its Identity's (WithIdentity), for the repository's
// guard and handler to authorize as any request of that identity.
//
// It returns ErrRegistryTokensDisabled when the flow is off,
// ErrRegistryTokenExpired for a token past its expiry (not a failure:
// clients ask for the next one when they are told), another error
// wrapping ErrRegistryToken for one that was not signed here, is
// malformed, or whose parent does not work any more or not from the
// client's address, and a *RateLimitedError. Only a token no key signed
// charges the client's failure budget: every other one was issued to
// whoever holds it. Refusals are observed and logged under repo.
func (a *Authenticator) AuthenticateRegistryToken(r *http.Request, repo string) (RegistryIdentity, error) {
	if !a.RegistryTokensEnabled() {
		return RegistryIdentity{}, ErrRegistryTokensDisabled
	}
	ctx := r.Context()
	ip := audit.ClientIP(r, a.trusted)
	if blocked, wait := a.limit.Blocked(ip); blocked {
		a.obs.ObserveAuthFailure(repo, ReasonRateLimited)
		return RegistryIdentity{}, &RateLimitedError{Wait: wait}
	}
	refuse := func(reason string, err error) (RegistryIdentity, error) {
		a.obs.ObserveAuthFailure(repo, reason)
		a.log.LogAttrs(ctx, slog.LevelInfo, "auth: registry token refused",
			slog.String("repo", repo), slog.String("client_ip", ip), slog.String("error", err.Error()))
		return RegistryIdentity{}, err
	}
	c, err := a.registry.verify(RegistryTokenOf(r), a.now())
	switch {
	case errors.Is(err, ErrRegistryTokenExpired):
		a.obs.ObserveAuthFailure(repo, ReasonInvalid)
		return RegistryIdentity{}, err
	case errors.Is(err, errRegistryForged):
		if a.limit.Fail(ip) {
			a.log.LogAttrs(ctx, slog.LevelWarn, "auth: client rate-limited after repeated failures",
				slog.String("client_ip", ip), slog.String("repo", repo))
		}
		return refuse(ReasonInvalid, err)
	case err != nil:
		return refuse(ReasonInvalid, err)
	}
	if c.Kind == registryAnonymous {
		if c.Principal != "" {
			return refuse(ReasonInvalid, fmt.Errorf("%w: a token for nobody names a principal", ErrRegistryToken))
		}
		if limited := a.countAnonymous(r, repo); limited != nil {
			return RegistryIdentity{}, limited
		}
		return RegistryIdentity{Access: c.Access}, nil
	}
	e, err := a.registryParent(ctx, c, ip)
	if err != nil {
		return refuse(ReasonInvalid, err)
	}
	audit.NoteRun(ctx, e.name, e.run)
	if !e.from.allow(ip) {
		a.noteAddress(r, repo, ip, e)
		return refuse(ReasonAddress, fmt.Errorf("%w: the client's address is outside the ranges of %q", ErrRegistryToken, e.name))
	}
	if limited := a.countPrincipal(r, repo, e); limited != nil {
		return RegistryIdentity{}, limited
	}
	return RegistryIdentity{Identity: Identity{e: e}, Access: c.Access}, nil
}

// registryParent returns the credential c was issued for as it is now, or
// an error when it does not work any more.
func (a *Authenticator) registryParent(ctx context.Context, c *registryClaims, ip string) (*entry, error) {
	var e *entry
	switch c.Kind {
	case registryToken:
		var d [sha256.Size]byte
		if n, err := hex.Decode(d[:], []byte(c.Digest)); err != nil || n != len(d) || len(c.Digest) != 2*len(d) {
			return nil, fmt.Errorf("%w: malformed parent", ErrRegistryToken)
		}
		// The name is compared as well: a digest that moved to another
		// token is another principal's (as for agent runs).
		if e = a.lookupDigest(ctx, d, ip); e == nil {
			return nil, fmt.Errorf("%w: the token it was issued for (%q) does not work any more", ErrRegistryToken, c.Principal)
		}
	case registryRun:
		var err error
		if e, err = a.runByID(ctx, c.Run, ip); err != nil {
			return nil, fmt.Errorf("%w: the agent run it was issued for does not work any more: %w", ErrRegistryToken, err)
		}
	case registryWorkload:
		var rule *fedRule
		if fed := a.fed.Load(); fed != nil {
			rule = fed.byName[c.Rule]
		}
		sub, ok := strings.CutPrefix(c.Principal, PrincipalPrefix+c.Rule+":")
		switch {
		case rule == nil || !ok:
			return nil, fmt.Errorf("%w: federation rule %q no longer exists", ErrRegistryToken, c.Rule)
		case rule.fp != c.Fingerprint:
			return nil, fmt.Errorf("%w: federation rule %q, or a rule ahead of it, changed since the token was issued", ErrRegistryToken, c.Rule)
		}
		e = rule.entry(sub)
	default:
		return nil, fmt.Errorf("%w: unknown kind of parent", ErrRegistryToken)
	}
	if e.name != c.Principal {
		return nil, fmt.Errorf("%w: the credential it was issued for (%q) does not work any more", ErrRegistryToken, c.Principal)
	}
	return e, nil
}
