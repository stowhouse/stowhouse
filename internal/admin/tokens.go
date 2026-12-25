package admin

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// Robot tokens are tokens created at runtime for CI and other automation:
// the same grants as a configuration token (repositories, scopes, path
// patterns, config.Token), validated by the same code, plus an optional
// expiry. The plaintext token is returned once, by CreateToken or
// RotateToken; only its SHA-256 is stored. A revoked token stays listed (its name is never
// reused) and stops working on this replica at once and on every other
// replica within the robot token poll interval (internal/auth).

var (
	// ErrTokenNotFound is wrapped by errors for a robot token that does
	// not exist. It wraps ErrNotFound.
	ErrTokenNotFound error = &kindError{"token not found", ErrNotFound}
	// ErrTokenConflict is wrapped by errors for a create of a name a robot
	// token has, or had: names of revoked tokens are not reused, so that
	// the audit log's principal stays unambiguous. It wraps ErrConflict.
	ErrTokenConflict error = &kindError{"a token with that name exists or existed; names of revoked tokens are not reused", ErrConflict}
	// errNoTokens is the error of a token operation on a Service built
	// without a robot token store.
	errNoTokens = errors.New("admin: robot tokens are not available")
)

// TokenAuthority is the local authenticator's side of robot tokens, which
// *auth.Authenticator implements.
type TokenAuthority interface {
	// FileTokenNamed reports whether a configuration token (inline or in
	// the tokens file) is named name.
	FileTokenNamed(name string) bool
	// ApplyRobotTokens loads the stored robot tokens now.
	ApplyRobotTokens(ctx context.Context) error
	// ForgetRobotToken stops accepting the token with that digest, and any
	// other digest the token has, at once.
	ForgetRobotToken(sha256Hex string)
}

// Auditor records administrative events; *audit.Recorder implements it.
type Auditor interface {
	Activity(ctx context.Context, req audit.Request, a audit.Activity) error
}

// TokenSpec is a robot token to create.
type TokenSpec struct {
	Name         string
	Repositories []string
	Scopes       []string
	Paths        []string
	// AllowedCIDRs are the address ranges the token is accepted from (ADR
	// 0130); nil is every address.
	AllowedCIDRs []string
	// ExpiresAt is when the token stops working. It must be in the future
	// and within auth.max_token_lifetime. Zero means config.Auth.TokenLifetime from
	// now, which is never unless the configuration sets a default or a
	// maximum. NeverExpires asks for never in spite of a default; a maximum
	// refuses it.
	ExpiresAt    time.Time
	NeverExpires bool
	// OwnerUserID is the user the token is minted for, a personal token
	// (ADR 0062); 0 makes a service token. A personal token's scopes are
	// capped by the owner's role as its user row holds it now: a viewer
	// may not grant write, delete or admin. With auth.repository_roles on,
	// what the owner's role bindings give on a repository is allowed there
	// too.
	OwnerUserID int64
	// OwnerRole, when not empty, is the global role of the owner's session.
	// It caps the token too where it is less than what the user row holds:
	// a session from before a promotion does not gain by minting.
	OwnerRole string
	// Grants, when not nil, say what the token may do in place of
	// Repositories and Scopes, which must then be empty: each its scopes on
	// its repositories, under the same Paths (ADR 0063). It needs
	// auth.repository_roles.
	Grants []meta.RobotGrant
}

// CreatedToken is a token CreateToken or RotateToken stored, with its secret.
type CreatedToken struct {
	Token meta.RobotToken
	// Secret is the plaintext token: shown to the caller once, never
	// stored or logged.
	Secret string
}

// CreateToken generates a robot token for spec, stores its digest and
// applies it on this replica. spec is validated as a configuration token
// is (config.Config.ValidateRuntimeToken), each of its Grants as if it were
// the only one; its name may not be one a configuration token has, nor
// Anonymous or meta.AuditPrincipalSystem. Validation errors wrap config.ErrInvalid with one
// *config.FieldError per problem ("name", "scopes[1]",
// "grants[0].scopes[1]", "expires_at"); a taken name is ErrTokenConflict.
func (s *Service) CreateToken(ctx context.Context, actor string, spec TokenSpec) (CreatedToken, error) {
	if actor == "" && s.tokens != nil {
		return CreatedToken{}, errors.New("admin: a write needs an actor")
	}
	secret, t, err := s.newToken(ctx, spec)
	if err != nil {
		return CreatedToken{}, err
	}
	t.CreatedBy = actor
	t, err = s.tokens.CreateRobotToken(ctx, t)
	switch {
	case errors.Is(err, meta.ErrConflict):
		return CreatedToken{}, fmt.Errorf("admin: create token %q: %w", spec.Name, ErrTokenConflict)
	case errors.Is(err, meta.ErrOwnerDisabled):
		return CreatedToken{}, fmt.Errorf("admin: create token %q: %w", spec.Name, ErrOwnerDisabled)
	case err != nil:
		return CreatedToken{}, fmt.Errorf("admin: create token %q: %w", spec.Name, err)
	}
	s.applyTokens(ctx, "create", t.Name)
	s.auditToken(ctx, meta.ActionTokenCreate, actor, t)
	return CreatedToken{Token: t, Secret: secret}, nil
}

// CheckToken returns the error CreateToken would for spec now, but for a
// name that is taken, and creates nothing.
func (s *Service) CheckToken(ctx context.Context, spec TokenSpec) error {
	_, _, err := s.newToken(ctx, spec)
	return err
}

// newToken validates spec and returns the token to store, without its
// CreatedBy, and its secret.
func (s *Service) newToken(ctx context.Context, spec TokenSpec) (secret string, _ meta.RobotToken, _ error) {
	fail := func(err error) (string, meta.RobotToken, error) { return "", meta.RobotToken{}, err }
	if s.tokens == nil {
		return fail(errNoTokens)
	}
	if err := s.checkGrantsField(spec); err != nil {
		return fail(err)
	}
	secret, err := auth.NewToken()
	if err != nil {
		return fail(err)
	}
	now := s.now()
	grants, perGrant := spec.Grants, spec.Grants != nil
	if !perGrant {
		grants = []meta.RobotGrant{{Repositories: spec.Repositories, Scopes: spec.Scopes}}
	}
	asGrants := perGrant // How it is stored.
	var owner *auth.OwnerRights
	if spec.OwnerUserID != 0 && s.repositoryRoles() {
		rights, isAdmin, err := s.tokenOwner(ctx, spec)
		if err != nil {
			return fail(err)
		}
		owner, asGrants = &rights, perGrant || !isAdmin
		if !isAdmin {
			if err := s.checkOwnToken(ctx, spec); err != nil {
				return fail(err)
			}
		}
	}
	ct := config.Token{Name: spec.Name, SHA256: auth.Hash(secret), Paths: spec.Paths, AllowedCIDRs: spec.AllowedCIDRs}
	errs := s.validateGrants(ct, grants, perGrant, owner)
	switch {
	case spec.Name == auth.Anonymous:
		errs = append(errs, &config.FieldError{Path: "name", Msg: fmt.Sprintf("%q is the principal of requests without credentials; choose another name", spec.Name)})
	case spec.Name == meta.AuditPrincipalSystem:
		errs = append(errs, &config.FieldError{Path: "name", Msg: fmt.Sprintf("%q is the principal of stowhouse's own audit events; choose another name", spec.Name)})
	case s.authority != nil && s.authority.FileTokenNamed(spec.Name):
		errs = append(errs, &config.FieldError{Path: "name", Msg: fmt.Sprintf("%q is a token in the tokens file; choose another name", spec.Name)})
	}
	if spec.OwnerUserID != 0 && slices.ContainsFunc(grants, func(g meta.RobotGrant) bool { return slices.Contains(g.Scopes, config.ScopeSCIM) }) {
		// Whatever the owner's role: it would stop with its owner, and
		// internal/auth takes it from no token that has one.
		errs = append(errs, &config.FieldError{Path: "scopes", Msg: fmt.Sprintf("%q is for a service token, which no person owns: create it with an admin token, or in the configuration", config.ScopeSCIM)})
	}
	if spec.OwnerUserID != 0 {
		trusted, err := s.vexSender(ctx, spec.Name)
		if err != nil {
			return fail(err)
		}
		if trusted {
			errs = append(errs, &config.FieldError{Path: "name", Msg: fmt.Sprintf("%q is a sender whose VEX documents a rule trusts, so no personal token may have it; choose another name", spec.Name)})
		}
	}
	expires, err := s.tokenExpiry(now, spec.ExpiresAt, spec.NeverExpires, s.cfg.Auth.TokenLifetime(0))
	if err != nil {
		errs = append(errs, err)
	}
	if spec.OwnerUserID != 0 && owner == nil {
		capErrs, err := s.capPersonalScopes(ctx, spec)
		if err != nil {
			return fail(err)
		}
		errs = append(errs, capErrs...)
	}
	if len(errs) > 0 {
		return fail(errors.Join(errs...))
	}
	paths := spec.Paths
	if paths == nil {
		paths = []string{}
	}
	t := meta.RobotToken{Name: spec.Name, SHA256: ct.SHA256, Paths: paths, AllowedCIDRs: spec.AllowedCIDRs,
		ExpiresAt: expires, CreatedAt: now, OwnerUserID: spec.OwnerUserID}
	if asGrants {
		t.Grants = grants
	} else {
		t.Repositories, t.Scopes = spec.Repositories, spec.Scopes
	}
	return secret, t, nil
}

// vexSender reports whether a rule trusts the VEX documents of a principal
// called name (vex_from, ADR 0101). Such a rule goes by the name alone, and
// everyone names their own personal tokens.
func (s *Service) vexSender(ctx context.Context, name string) (bool, error) {
	rules, err := s.ListRules(ctx)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(rules, func(r Rule) bool {
		p, ok := r.Config.Params.(*config.VulnerabilityParams)
		return ok && p != nil && slices.Contains(p.VEXFrom, name)
	}), nil
}

// ListTokens returns every robot token, revoked ones included, by name.
func (s *Service) ListTokens(ctx context.Context) ([]meta.RobotToken, error) {
	if s.tokens == nil {
		return nil, errNoTokens
	}
	ts, _, err := s.tokens.ListRobotTokens(ctx)
	if err != nil {
		return nil, fmt.Errorf("admin: list tokens: %w", err)
	}
	return ts, nil
}

// GetToken returns the robot token name, or an error wrapping
// ErrTokenNotFound.
func (s *Service) GetToken(ctx context.Context, name string) (meta.RobotToken, error) {
	if s.tokens == nil {
		return meta.RobotToken{}, errNoTokens
	}
	t, err := s.tokens.GetRobotToken(ctx, name)
	return t, tokenStoreError(err, "get", name)
}

// RevokeToken revokes the robot token name and stops accepting it on this
// replica at once; other replicas follow within their poll interval. A
// token already revoked is returned as it is (and not audited again). A
// missing token is an error wrapping ErrTokenNotFound.
func (s *Service) RevokeToken(ctx context.Context, actor, name string) (meta.RobotToken, error) {
	if s.tokens == nil {
		return meta.RobotToken{}, errNoTokens
	}
	if actor == "" {
		return meta.RobotToken{}, errors.New("admin: a write needs an actor")
	}
	t, err := s.tokens.GetRobotToken(ctx, name)
	if err != nil {
		return meta.RobotToken{}, tokenStoreError(err, "revoke", name)
	}
	if !t.RevokedAt.IsZero() {
		return t, nil
	}
	if t, err = s.tokens.RevokeRobotToken(ctx, name, s.now()); err != nil {
		return meta.RobotToken{}, tokenStoreError(err, "revoke", name)
	}
	s.forgetToken(t)
	s.applyTokens(ctx, "revoke", name)
	s.auditToken(ctx, meta.ActionTokenRevoke, actor, t)
	return t, nil
}

// tokenStoreError maps the store's errors for robot token name.
func tokenStoreError(err error, action, name string) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, meta.ErrNotFound):
		return fmt.Errorf("admin: %s token %q: %w", action, name, ErrTokenNotFound)
	}
	return fmt.Errorf("admin: %s token %q: %w", action, name, err)
}

// applyTokens loads the robot tokens on this replica after a committed
// write; a failure is logged and left to the next poll.
func (s *Service) applyTokens(ctx context.Context, action, name string) {
	if s.authority == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), applyTimeout)
	defer cancel()
	if err := s.authority.ApplyRobotTokens(ctx); err != nil {
		s.log.LogAttrs(ctx, slog.LevelError, "admin: robot token written but not applied yet; the next poll retries",
			slog.String("action", action), slog.String("token", name), slog.String("error", err.Error()))
	}
}

// auditToken records a robot token event: who acted, the token's name and
// grants, never its secret or digest.
func (s *Service) auditToken(ctx context.Context, action, actor string, t meta.RobotToken) {
	if s.audit == nil {
		return
	}
	reason := fmt.Sprintf("repositories=%s scopes=%s paths=%s", strings.Join(t.Repositories, ","),
		strings.Join(t.Scopes, ","), strings.Join(t.Paths, ","))
	attrs := []slog.Attr{slog.Any("repositories", t.Repositories), slog.Any("scopes", t.Scopes), slog.Any("paths", t.Paths)}
	if len(t.Grants) > 0 {
		reason = fmt.Sprintf("grants=%s paths=%s", describeGrants(t.Grants), strings.Join(t.Paths, ","))
		attrs = []slog.Attr{slog.Any("grants", t.Grants), slog.Any("paths", t.Paths)}
	}
	if len(t.AllowedCIDRs) > 0 {
		reason += " allowed_cidrs=" + strings.Join(t.AllowedCIDRs, ",")
		attrs = append(attrs, slog.Any("allowed_cidrs", t.AllowedCIDRs))
	}
	if !t.ExpiresAt.IsZero() {
		reason += " expires_at=" + t.ExpiresAt.UTC().Format(time.RFC3339)
		attrs = append(attrs, slog.Time("expires_at", t.ExpiresAt))
	}
	if action == meta.ActionTokenRotate {
		more, attr := rotationAudit(t)
		reason += more
		attrs = append(attrs, attr)
	}
	if t.OwnerUserID != 0 {
		// A personal token: whose it is. Service token events stay as
		// they were.
		reason += " owner_user_id=" + strconv.FormatInt(t.OwnerUserID, 10)
		attrs = append(attrs, slog.Int64("owner_user_id", t.OwnerUserID))
	}
	err := s.audit.Activity(ctx, audit.Request{Principal: actor}, audit.Activity{
		Action: action, Coordinates: coord.Coordinates{Ecosystem: meta.AuditEcosystemToken, Name: t.Name},
		Reason: reason, Attrs: attrs,
	})
	if err != nil {
		s.log.LogAttrs(ctx, slog.LevelError, "admin: audit robot token event", slog.String("action", action),
			slog.String("token", t.Name), slog.String("error", err.Error()))
	}
}
