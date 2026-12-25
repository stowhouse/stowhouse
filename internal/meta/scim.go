package meta

import (
	"context"
	"time"
)

// This file is what an identity provider's provisioning client (SCIM 2.0,
// ADR 0141) stores: which users it provisioned, with the attributes a
// user's own row has no place for, and which groups of users it manages.

// Bounds of a provisioned user's strings, in bytes, and of one list.
const (
	MaxSCIMText = 256
	MaxSCIMList = 1000
	// MaxSCIMMembers bounds the members one change of a group names.
	MaxSCIMMembers = 10000
)

// SCIMUser is what a provisioning client said of a user beyond the user's
// row.
//
// Invariants: UserID is a user's; Issuer is that user's; UserName is 1 to
// MaxSCIMText bytes and unique among the provisioned users of Issuer
// without the case of ASCII letters; ExternalID is empty or unique among
// them; every string is storable; CreatedAt is set.
type SCIMUser struct {
	UserID int64
	Issuer string
	// UserName and ExternalID are the SCIM attributes of those names. One
	// of them is the user's Subject, whichever the client's configuration
	// names; the store does not know which.
	UserName   string
	ExternalID string
	GivenName  string
	FamilyName string
	// CreatedAt is when the client first provisioned the user, UpdatedAt
	// when it last changed an attribute here or on the user.
	CreatedAt time.Time
	UpdatedAt time.Time
}

// ProvisionedUser is a user a client provisioned: the user, whose
// ProvisionedBy names the client, and what the client said of them.
type ProvisionedUser struct {
	User User
	SCIM SCIMUser
}

// SCIMProvision is a user for a client to provision.
type SCIMProvision struct {
	// Client is the client's name; it becomes the user's ProvisionedBy.
	Client string
	// Issuer and Subject are who signs in as the user.
	Issuer  string
	Subject string
	// The attributes, as SCIMUser has them; DisplayName and Email go to
	// the user's row.
	UserName    string
	ExternalID  string
	GivenName   string
	FamilyName  string
	DisplayName string
	Email       string
	At          time.Time
}

// Validate checks p and returns an error wrapping ErrInvalid.
func (p SCIMProvision) Validate() error {
	switch {
	case p.Client == "" || p.Issuer == "" || p.Subject == "" || p.At.IsZero():
		return invalid("provision user: a client, an issuer, a subject and a time are required")
	case p.UserName == "" || len(p.UserName) > MaxSCIMText || len(p.ExternalID) > MaxSCIMText || len(p.Subject) > MaxSCIMText:
		return invalid("provision user: a user name of at most %d bytes is required, and the external ID and the subject are no longer", MaxSCIMText)
	case len(p.GivenName) > MaxSCIMText || len(p.FamilyName) > MaxSCIMText || len(p.DisplayName) > MaxSCIMText || len(p.Email) > MaxSCIMText:
		return invalid("provision user %q: a name or the email is longer than %d bytes", p.UserName, MaxSCIMText)
	}
	return checkStorable("provision user", "client", p.Client, "issuer", p.Issuer, "subject", p.Subject, "user name", p.UserName,
		"external ID", p.ExternalID, "given name", p.GivenName, "family name", p.FamilyName, "display name", p.DisplayName, "email", p.Email)
}

// SCIMUserUpdate replaces the attributes of a provisioned user.
type SCIMUserUpdate struct {
	UserID int64
	// Issuer is the client's: a user of another is not found.
	Issuer      string
	UserName    string
	ExternalID  string
	GivenName   string
	FamilyName  string
	DisplayName string
	Email       string
	At          time.Time
}

// Validate checks u and returns an error wrapping ErrInvalid.
func (u SCIMUserUpdate) Validate() error {
	return SCIMProvision{Client: "-", Issuer: u.Issuer, Subject: "-", UserName: u.UserName, ExternalID: u.ExternalID,
		GivenName: u.GivenName, FamilyName: u.FamilyName, DisplayName: u.DisplayName, Email: u.Email, At: u.At}.Validate()
}

// SCIMUserFilter selects the provisioned users of an issuer. Zero fields
// do not filter.
type SCIMUserFilter struct {
	Issuer string
	// UserName matches without the case of ASCII letters, ExternalID
	// exactly.
	UserName   string
	ExternalID string
	// Offset is how many users to skip, by ID; Limit is 0 to MaxSCIMList,
	// and 0 returns the count alone.
	Offset int
	Limit  int
}

// Validate checks f and returns an error wrapping ErrInvalid.
func (f SCIMUserFilter) Validate() error {
	if f.Issuer == "" || f.Offset < 0 || f.Limit < 0 || f.Limit > MaxSCIMList {
		return invalid("list provisioned users: an issuer is required, an offset of 0 or more and a limit of 0 to %d", MaxSCIMList)
	}
	return checkStorable("list provisioned users", "issuer", f.Issuer, "user name", f.UserName, "external ID", f.ExternalID)
}

// SCIMGroupFilter selects the groups a client manages. Zero fields do not
// filter.
type SCIMGroupFilter struct {
	ManagedBy string
	// Name and ExternalID match exactly; MemberUserID selects the groups
	// the user was added to.
	Name         string
	ExternalID   string
	MemberUserID int64
	Offset       int
	Limit        int
}

// Validate checks f and returns an error wrapping ErrInvalid.
func (f SCIMGroupFilter) Validate() error {
	if f.ManagedBy == "" || f.Offset < 0 || f.Limit < 0 || f.Limit > MaxSCIMList || f.MemberUserID < 0 {
		return invalid("list managed groups: a client is required, an offset of 0 or more and a limit of 0 to %d", MaxSCIMList)
	}
	return checkStorable("list managed groups", "client", f.ManagedBy, "name", f.Name, "external ID", f.ExternalID)
}

// SCIMMemberChange changes who was added to a managed group.
type SCIMMemberChange struct {
	GroupID int64
	// ManagedBy is the client: a group of another, or of none, is not
	// found. Issuer is whose provisioned users it may add.
	ManagedBy string
	Issuer    string
	// Replace makes Add the members, removing every other; without it Add
	// are added and Remove removed. A user in both stays.
	Replace bool
	Add     []int64
	Remove  []int64
	At      time.Time
	By      string
}

// Validate checks c and returns an error wrapping ErrInvalid.
func (c SCIMMemberChange) Validate() error {
	if c.GroupID < 1 || c.ManagedBy == "" || c.Issuer == "" || c.At.IsZero() || c.By == "" || !storable(c.By) ||
		len(c.Add) > MaxSCIMMembers || len(c.Remove) > MaxSCIMMembers {
		return invalid("change group members: a group, a client, an issuer, a time and who changes them are required, and at most %d members each way", MaxSCIMMembers)
	}
	return nil
}

// SCIMMemberError is the error of a SCIMMemberChange that adds a user the
// client did not provision, or one who is deleted. It wraps ErrInvalid.
type SCIMMemberError struct{ UserID int64 }

func (e *SCIMMemberError) Error() string {
	return "meta: change group members: no provisioned user of this client has that ID"
}

// Unwrap returns ErrInvalid.
func (e *SCIMMemberError) Unwrap() error { return ErrInvalid }

// SCIM stores what provisioning clients provision. A client sees only the
// users of its issuer that some client provisioned and that are not
// deleted, and only the groups it manages: every method that takes an
// issuer or a client returns an error wrapping ErrNotFound for another's.
type SCIM interface {
	// ProvisionSCIMUser makes the SSO user of (p.Issuer, p.Subject) a
	// provisioned one, in one transaction, and returns them. Without a row
	// it creates one, enabled, with the role none and no sign-in. A user
	// who signed in before is adopted as they are, with the role, the
	// tokens and the bindings they have, disabled if they were; a deleted
	// one is deleted no longer and stays disabled, with nothing, as a
	// delete left them. adopted then reports true. In every case
	// DisplayName and Email are set. A user that is provisioned already,
	// and a user name or an external ID another provisioned user of the
	// issuer has, fail with ErrConflict.
	ProvisionSCIMUser(ctx context.Context, p SCIMProvision) (u ProvisionedUser, adopted bool, err error)
	// GetSCIMUser returns the provisioned user id of issuer.
	GetSCIMUser(ctx context.Context, issuer string, id int64) (ProvisionedUser, error)
	// ListSCIMUsers returns the users f selects, by ID, and how many it
	// selects before Offset and Limit.
	ListSCIMUsers(ctx context.Context, f SCIMUserFilter) ([]ProvisionedUser, int, error)
	// UpdateSCIMUser replaces the attributes of a provisioned user and the
	// display name and email of their row, and returns them. Conflicts are
	// as for ProvisionSCIMUser. It changes nothing a sign-in is decided on:
	// not the subject, the role or whether the user is disabled.
	UpdateSCIMUser(ctx context.Context, u SCIMUserUpdate) (ProvisionedUser, error)
	// ListSCIMGroups returns the groups f selects, by ID, and how many it
	// selects before Offset and Limit.
	ListSCIMGroups(ctx context.Context, f SCIMGroupFilter) ([]UserGroup, int, error)
	// ChangeSCIMGroupMembers applies c in one transaction and returns the
	// users it added and removed, each sorted. A user to add that c.Issuer
	// has no provisioned, undeleted user for fails with a
	// *SCIMMemberError and changes nothing.
	ChangeSCIMGroupMembers(ctx context.Context, c SCIMMemberChange) (added, removed []int64, err error)
}
