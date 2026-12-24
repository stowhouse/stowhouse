package meta

import (
	"context"
	"time"
)

// NPMLogin is one `npm login` waiting for approval in the web UI (ADR
// 0069). It lives in the store, not in a replica's memory: npm polls, and
// the browser approves, on whichever replica answers.
//
// Invariants: IDHash and PollHash are 64 lowercase hex digits (the SHA-256
// of the random values in the approval URL and in the URL npm polls, which
// are never stored); Repository is non-empty; the times are non-zero and
// ExpiresAt is after CreatedAt.
type NPMLogin struct {
	IDHash   string
	PollHash string
	// Repository is the repository npm asked to log in to.
	Repository string
	// ClientIP and UserAgent are where the request came from and what it
	// called itself, for the person who decides. Both are the requester's
	// word.
	ClientIP  string
	UserAgent string
	CreatedAt time.Time
	ExpiresAt time.Time
	// Approval is the zero value while the login waits.
	Approval NPMLoginApproval
}

// NPMLoginApproval is who approved an npm login, and for what.
//
// Invariants: UserID is positive, Principal and Role are non-empty.
type NPMLoginApproval struct {
	UserID int64
	// Principal is the approver's session's principal, and Role its global
	// role, which caps the token.
	Principal string
	Role      string
	// Publish is whether the token may publish as well as read.
	Publish bool
}

// NPMLogins stores npm logins in progress. DeleteExpiredSessions removes
// the expired ones, and whatever ends all sessions of a user removes those
// the user approved.
type NPMLogins interface {
	// PutNPMLogin stores a new login without an approval. A hash already
	// stored fails with ErrConflict.
	PutNPMLogin(ctx context.Context, l NPMLogin) error
	// GetNPMLogin returns the login of idHash that waits for approval. One
	// that is missing, approved already, or expired at or before now is an
	// error wrapping ErrNotFound.
	GetNPMLogin(ctx context.Context, idHash string, now time.Time) (NPMLogin, error)
	// ApproveNPMLogin records a on the login GetNPMLogin would return, or
	// fails with ErrNotFound as it does: of two approvals one wins.
	ApproveNPMLogin(ctx context.Context, idHash string, a NPMLoginApproval, now time.Time) error
	// DenyNPMLogin removes the login of idHash while it waits; there being
	// none is not an error.
	DenyNPMLogin(ctx context.Context, idHash string) error
	// TakeNPMLogin removes the approved login of pollHash in repository and
	// returns it, so that it is used at most once, even by two replicas
	// racing. While it waits for approval it stays, and approved is false.
	// One that is missing, of another repository, or expired at or before
	// now is an error wrapping ErrNotFound.
	TakeNPMLogin(ctx context.Context, pollHash, repository string, now time.Time) (l NPMLogin, approved bool, err error)
}

func (l NPMLogin) validate() error {
	switch {
	case !hexHash(l.IDHash) || !hexHash(l.PollHash):
		return invalid("npm login: a hash is not a lowercase hex SHA-256")
	case l.Repository == "":
		return invalid("npm login: repository is required")
	case l.CreatedAt.IsZero() || !toDB(l.ExpiresAt).After(toDB(l.CreatedAt)):
		return invalid("npm login: created and expiry times are required, expiry after creation")
	case l.Approval != (NPMLoginApproval{}):
		return invalid("npm login: a new login has no approval")
	}
	return checkStorable("npm login", "repository", l.Repository, "client IP", l.ClientIP, "user agent", l.UserAgent)
}

func (a NPMLoginApproval) validate() error {
	if a.UserID <= 0 || a.Principal == "" || a.Role == "" {
		return invalid("npm login approval: user, principal and role are required")
	}
	return checkStorable("npm login approval", "principal", a.Principal, "role", a.Role)
}
