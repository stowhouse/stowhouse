package meta

import (
	"context"
	"errors"
	"time"
)

// RobotToken is a token created at runtime through the admin API, for CI
// and other automation (the file's tokens, ADR 0012, stay as they are).
// Only its SHA-256 is stored. The store does not interpret Repositories,
// Scopes, Paths or AllowedCIDRs: internal/config validates them as it does a file
// token's.
//
// Invariants: Name and CreatedBy are non-empty and storable; OwnerUserID
// is 0 or more; SHA256 is 64
// lowercase hex digits; either Repositories and Scopes are non-empty and
// Grants is empty, or Grants is non-empty, each grant with repositories and
// scopes, and Repositories and Scopes are empty; these lists and
// Paths and AllowedCIDRs hold non-empty storable strings; CreatedAt is non-zero; ExpiresAt
// is zero or after CreatedAt.
type RobotToken struct {
	// ID is assigned by CreateRobotToken.
	ID   int64
	Name string
	// SHA256 is the lowercase hex SHA-256 of the token.
	SHA256       string
	Repositories []string
	Scopes       []string
	// Paths are the token's path patterns; empty (read back: empty, not
	// nil) means every path.
	Paths []string
	// AllowedCIDRs are the address ranges the token is accepted from (ADR
	// 0130); nil means every address. A previous-release replica does not
	// know them and accepts the token from everywhere.
	AllowedCIDRs []string
	// ExpiresAt is when the token stops working; zero means never.
	ExpiresAt time.Time
	CreatedAt time.Time
	CreatedBy string
	// RevokedAt is when the token was revoked; zero while it is not.
	RevokedAt time.Time
	// LastUsedAt is when the token was last used, as touched (about once a
	// minute at most); zero if never.
	LastUsedAt time.Time
	// OwnerUserID is the user who owns the token (ADR 0062); 0 for a
	// service token, which no person stands behind.
	OwnerUserID int64
	// Grants are what the token may do per group of repositories (ADR
	// 0063), for a token that one set of scopes over one set of
	// repositories cannot describe; nil for any other. A reader that does
	// not know Grants sees no repository and no scope, and so must give
	// the token no rights: that is how a previous-release replica fails
	// closed.
	Grants []RobotGrant
	// Project is the key of the project the token belongs to (ADR 0156);
	// "" for any other token. A project's token is a service token
	// (OwnerUserID is 0) that counts only on the repositories the project
	// has when it is used. A reader that does not know the field holds
	// the token to its grants alone, which name repositories of the
	// project one by one.
	Project string
	// RotatedAt is when RotateRobotToken last replaced SHA256 (ADR 0083);
	// zero if never. PreviousSHA256 is the digest it replaced, "" if never.
	// That digest authenticates too until PreviousExpiresAt, unless this is
	// not after RotatedAt: the rotation then ended it at once
	// (PreviousAccepted). A reader that does not know these fields sees the
	// new digest alone, so a previous-release replica refuses the old one.
	RotatedAt         time.Time
	PreviousSHA256    string
	PreviousExpiresAt time.Time
}

// RobotGrant is scopes over repositories, both as in RobotToken.
type RobotGrant struct {
	Repositories []string `json:"repositories"`
	Scopes       []string `json:"scopes"`
}

// Active reports whether t may authenticate at now: not revoked and not
// expired.
func (t RobotToken) Active(now time.Time) bool {
	return t.RevokedAt.IsZero() && (t.ExpiresAt.IsZero() || now.Before(t.ExpiresAt))
}

// PreviousAccepted reports whether the last rotation left the digest it
// replaced working for a while. It compares two times the store holds and no
// clock, so that a replica whose clock is behind does not accept a digest
// that a rotation ended at once.
func (t RobotToken) PreviousAccepted() bool {
	return t.PreviousSHA256 != "" && t.PreviousExpiresAt.After(t.RotatedAt)
}

// Overlapping reports whether two digests of t authenticate at now.
func (t RobotToken) Overlapping(now time.Time) bool {
	return t.Active(now) && t.PreviousAccepted() && now.Before(t.PreviousExpiresAt)
}

// IssuedAt is when the secret of SHA256 was made: at the last rotation or,
// without one, at the token's creation.
func (t RobotToken) IssuedAt() time.Time {
	if t.RotatedAt.IsZero() {
		return t.CreatedAt
	}
	return t.RotatedAt
}

// Outlives reports whether t was given more than limit to live when its
// secret was made, or no end at all. A limit of 0 is none.
func (t RobotToken) Outlives(limit time.Duration) bool {
	return limit > 0 && (t.ExpiresAt.IsZero() || t.ExpiresAt.Sub(t.IssuedAt()) > limit)
}

// RobotTokenRotation replaces the digest of a robot token.
//
// Invariants: Name is storable; FromSHA256 and SHA256 are two different
// digests, 64 lowercase hex digits each; At is non-zero; ExpiresAt is zero
// or after At; PreviousExpiresAt is not before At, nor after a non-zero
// ExpiresAt.
type RobotTokenRotation struct {
	Name string
	// FromSHA256 is the digest the token must have now.
	FromSHA256 string
	// SHA256 is the digest it gets.
	SHA256 string
	// At becomes RotatedAt, ExpiresAt the token's (zero: never), and
	// PreviousExpiresAt when FromSHA256 stops working; At ends it at once.
	At, ExpiresAt, PreviousExpiresAt time.Time
}

// Validate checks r's invariants and returns an error wrapping ErrInvalid.
// Stores call it; callers need not.
func (r RobotTokenRotation) Validate() error {
	switch at := toDB(r.At); {
	case !hexHash(r.FromSHA256) || !hexHash(r.SHA256) || r.FromSHA256 == r.SHA256:
		// The digests of secrets: never echoed.
		return invalid("rotate robot token %q: two different lowercase hex SHA-256 digests are required", r.Name)
	case r.At.IsZero():
		return invalid("rotate robot token %q: time is required", r.Name)
	case !r.ExpiresAt.IsZero() && !toDB(r.ExpiresAt).After(at):
		return invalid("rotate robot token %q: expires at or before its rotation", r.Name)
	case toDB(r.PreviousExpiresAt).Before(at):
		return invalid("rotate robot token %q: the previous digest ends before the rotation", r.Name)
	case !r.ExpiresAt.IsZero() && toDB(r.PreviousExpiresAt).After(toDB(r.ExpiresAt)):
		return invalid("rotate robot token %q: the previous digest outlives the token", r.Name)
	}
	return nil
}

// ErrOwnerDisabled is wrapped by CreateRobotToken and RotateRobotToken for a
// disabled owner.
var ErrOwnerDisabled = errors.New("the owner is disabled")

// RobotTokenOwner is what deciding a personal token at use needs of the
// user who owns it (ADR 0062). It says nothing of a disable: disabling a
// user revokes their tokens unless the admin kept them, and a kept token
// keeps working.
type RobotTokenOwner struct {
	UserID int64
	// Role is the user's role as of their last sign-in.
	Role string
	// CreatedAt is when the user was created.
	CreatedAt time.Time
	// LastSignInAt is the last successful sign-in; zero if never.
	LastSignInAt time.Time
	// Bound is what the user's role bindings give (ADR 0063), as
	// RoleBindings.GetUserRoles returns it. BoundRoles.Equal notices a
	// change, BoundRoles.Resolve gives the roles.
	Bound BoundRoles
}

// RobotTokens stores robot tokens. Every create, rotation and revoke increments the
// robot token generation in the same transaction, so a replica that sees
// it unchanged knows its loaded tokens are current; touches do not.
type RobotTokens interface {
	// CreateRobotToken stores a new token and returns it with its ID and
	// times as stored. A token of that name or digest already existing
	// (revoked or not) fails with ErrConflict; an OwnerUserID with no
	// user, with ErrNotFound, and with a disabled one, with
	// ErrOwnerDisabled: a create that runs while its owner is disabled is
	// refused, or done in time for RevokeRobotTokensByOwner to see it.
	CreateRobotToken(ctx context.Context, t RobotToken) (RobotToken, error)
	// GetRobotToken returns the token named name, or an error wrapping
	// ErrNotFound.
	GetRobotToken(ctx context.Context, name string) (RobotToken, error)
	// GetRobotTokenByDigest returns the token whose SHA256 is sha256Hex
	// (not one whose PreviousSHA256 is), revoked or expired or not, or an error wrapping ErrNotFound.
	GetRobotTokenByDigest(ctx context.Context, sha256Hex string) (RobotToken, error)
	// ListRobotTokens returns every token, revoked ones included, ordered
	// by name, and the generation they are current as of, read in one
	// snapshot.
	ListRobotTokens(ctx context.Context) ([]RobotToken, int64, error)
	// ListUnrevokedRobotTokens is ListRobotTokens without the revoked ones.
	ListUnrevokedRobotTokens(ctx context.Context) ([]RobotToken, int64, error)
	// CountActiveRobotTokens returns how many tokens of the owner userID
	// are neither revoked nor expired at now.
	CountActiveRobotTokens(ctx context.Context, userID int64, now time.Time) (int, error)
	// RotateRobotToken gives the token r.Name the digest r.SHA256, keeps the
	// one it had as PreviousSHA256, dropping an earlier one, and returns the
	// token as stored. What the token may do and whose it is stay as they
	// are. Of concurrent rotations from one digest exactly one succeeds: a
	// token whose digest is not r.FromSHA256, or that is revoked, fails with
	// ErrConflict, as does an r.SHA256 another token has. A missing token
	// fails with ErrNotFound, one whose owner is disabled with
	// ErrOwnerDisabled.
	RotateRobotToken(ctx context.Context, r RobotTokenRotation) (RobotToken, error)
	// RevokeRobotToken sets the token's RevokedAt to at, unless it is
	// already revoked, and returns the token as stored. A missing token
	// is an error wrapping ErrNotFound.
	RevokeRobotToken(ctx context.Context, name string, at time.Time) (RobotToken, error)
	// RevokeRobotTokensByOwner sets RevokedAt to at on every token of
	// the owner userID that is not yet revoked (expired ones included),
	// in one transaction that bumps the generation once, as a single
	// revoke does, and returns the tokens it revoked, ordered by name.
	// Service tokens (no owner) are never touched. An owner with no
	// tokens is not an error.
	RevokeRobotTokensByOwner(ctx context.Context, userID int64, at time.Time) ([]RobotToken, error)
	// TouchRobotToken sets the token's LastUsedAt to at unless it is
	// already later. A missing token is an error wrapping ErrNotFound.
	TouchRobotToken(ctx context.Context, name string, at time.Time) error
	// ListRobotTokenOwners returns the users who own at least one token
	// that is not revoked (expired ones count), disabled users included,
	// ordered by ID, each with their role and role bindings as of one
	// moment. A user's sign-in, role change or binding change shows here
	// without a generation change.
	ListRobotTokenOwners(ctx context.Context) ([]RobotTokenOwner, error)
	// RobotTokenGeneration returns the generation: 0 before any create,
	// rotation or revoke, then one more after each.
	RobotTokenGeneration(ctx context.Context) (int64, error)
}

// Validate checks t's invariants for CreateRobotToken (ID, RevokedAt,
// LastUsedAt and what a rotation sets are ignored) and returns an error wrapping ErrInvalid. Stores
// call it; callers need not.
func (t RobotToken) Validate() error {
	switch {
	case t.Name == "" || t.CreatedBy == "":
		return invalid("robot token: name and creator are required")
	case !hexHash(t.SHA256):
		// The digest of a secret: never echoed.
		return invalid("robot token %q: digest is not a lowercase hex SHA-256", t.Name)
	case len(t.Grants) == 0 && (len(t.Repositories) == 0 || len(t.Scopes) == 0):
		return invalid("robot token %q: repositories and scopes are required", t.Name)
	case len(t.Grants) > 0 && (len(t.Repositories) > 0 || len(t.Scopes) > 0):
		return invalid("robot token %q: a token with grants has no repositories and scopes of its own", t.Name)
	case t.CreatedAt.IsZero():
		return invalid("robot token %q: creation time is required", t.Name)
	case !t.ExpiresAt.IsZero() && !toDB(t.ExpiresAt).After(toDB(t.CreatedAt)):
		return invalid("robot token %q: expires at or before its creation", t.Name)
	case t.AllowedCIDRs != nil && len(t.AllowedCIDRs) == 0:
		return invalid("robot token %q: an empty list of allowed ranges", t.Name)
	case t.OwnerUserID < 0:
		return invalid("robot token %q: owner user ID is negative", t.Name)
	case t.Project != "" && (!ValidProjectKey(t.Project) || t.OwnerUserID != 0):
		return invalid("robot token %q: a project's token names a project and has no owner", t.Name)
	}
	fields := []string{"name", t.Name, "creator", t.CreatedBy}
	type list struct {
		what string
		vals []string
	}
	lists := []list{{"repository", t.Repositories}, {"scope", t.Scopes}, {"path", t.Paths}, {"allowed range", t.AllowedCIDRs}}
	for i, g := range t.Grants {
		if len(g.Repositories) == 0 || len(g.Scopes) == 0 {
			return invalid("robot token %q: grant %d: repositories and scopes are required", t.Name, i)
		}
		lists = append(lists, list{"repository", g.Repositories}, list{"scope", g.Scopes})
	}
	for _, list := range lists {
		for _, v := range list.vals {
			if v == "" {
				return invalid("robot token %q: empty %s", t.Name, list.what)
			}
			fields = append(fields, list.what, v)
		}
	}
	return checkStorable("robot token", fields...)
}
