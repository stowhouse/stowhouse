package admin

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// Provisioning by an identity provider (SCIM 2.0, ADR 0141). internal/scim
// speaks the protocol; what a client may do, and every write, is here, so
// that the rules and the audit events are those of the admin API where
// they are the same thing: deactivating a user is DisableLeaver, deleting
// one is DeleteUser, a managed group is a group of users.
//
// A client acts for one identity provider (config.SCIMClient.Issuer). It
// sees the users of that issuer that a client provisioned and the groups
// it made itself, and nothing else: no local user, no user of another
// provider, no group an admin made. Nothing here sets a user's role, a
// password, a token or a role binding.

// SCIMPrincipalPrefix starts the principal of a provisioning client in the
// audit log, "scim:<client>".
const SCIMPrincipalPrefix = "scim:"

// Audit actions of provisioning. Their Coordinates are those of the other
// user events ({Ecosystem: meta.AuditEcosystemUser, Name: the user's ID}),
// the Principal is the client, and the Reason has the user name and
// external ID. What else a client does is audited as an admin doing it is:
// user_disable, user_enable, user_delete, token_revoke and the user_group
// events.
const (
	// ActionUserProvision is a client provisioning a user: creating the
	// user, or adopting one who signed in before.
	ActionUserProvision = "user_provision"
	// ActionUserProvisionUpdate is a client changing a provisioned user's
	// attributes.
	ActionUserProvisionUpdate = "user_provision_update"
)

var (
	// ErrSCIMDisabled is the error of provisioning while scim.enabled is
	// off or the service has no store for it.
	ErrSCIMDisabled = errors.New("provisioning is off (scim.enabled)")
	// ErrSCIMConflict is wrapped by the error of provisioning a user that
	// is provisioned already or whose user name or external ID another
	// has, and of a group whose name or external ID another has. It wraps
	// ErrConflict.
	ErrSCIMConflict error = &kindError{"a resource with that identifier already exists", ErrConflict}
	// ErrSCIMImmutable is wrapped by the error of changing the attribute
	// that is a user's subject.
	ErrSCIMImmutable = errors.New("the attribute identifies the user at sign-in and cannot change")
	// ErrUserGroupManaged is wrapped by errors for an admin changing a
	// group that a provisioning client manages. It wraps ErrReadOnly.
	ErrUserGroupManaged error = &kindError{"the group is managed by a provisioning client (SCIM): change its name and members at the identity provider. Role bindings on it are yours to change, and it can be deleted once its client is out of scim.clients", ErrReadOnly}
)

// SCIMUserSpec is a user as a client describes them.
type SCIMUserSpec struct {
	UserName    string
	ExternalID  string
	GivenName   string
	FamilyName  string
	DisplayName string
	Email       string
	// Active is whether the person may sign in. False disables the user,
	// ends their sessions and revokes their tokens.
	Active bool
}

// SCIMGroupSpec is a group as a client describes it.
type SCIMGroupSpec struct {
	DisplayName string
	ExternalID  string
}

// SCIMMembers changes who is in a managed group; see meta.SCIMMemberChange.
type SCIMMembers struct {
	Replace bool
	Add     []int64
	Remove  []int64
}

// SCIMActor is the principal of the client c in the audit log.
func SCIMActor(c config.SCIMClient) string { return SCIMPrincipalPrefix + c.Name }

func (s *Service) scimReady() error {
	if s.scim == nil || s.users == nil || s.groups == nil || !s.cfg.SCIM.Enabled {
		return ErrSCIMDisabled
	}
	return nil
}

// scimText checks one attribute. Every problem is a *config.FieldError
// named by the SCIM attribute.
func scimText(field, v string, required bool) error {
	switch {
	case v == "" && required:
		return &config.FieldError{Path: field, Msg: "is required"}
	case len(v) > meta.MaxSCIMText:
		return &config.FieldError{Path: field, Msg: fmt.Sprintf("is longer than %d bytes", meta.MaxSCIMText)}
	case !utf8.ValidString(v) || strings.ContainsFunc(v, unicode.IsControl):
		return &config.FieldError{Path: field, Msg: "must be valid text without control characters"}
	}
	return nil
}

// scimSubject returns the subject spec gives a user of c: the value of the
// attribute the client's configuration names.
func scimSubject(c config.SCIMClient, spec SCIMUserSpec) (string, error) {
	sub := spec.UserName
	if c.SubjectAttribute == config.SCIMSubjectExternalID {
		sub = spec.ExternalID
	}
	if sub == "" {
		return "", &config.FieldError{Path: c.SubjectAttribute, Msg: "is required: it is who the person is when they sign in (scim.clients[].subject_attribute)"}
	}
	return sub, nil
}

func checkSCIMUser(spec SCIMUserSpec) error {
	return errors.Join(scimText("userName", spec.UserName, true), scimText("externalId", spec.ExternalID, false),
		scimText("name.givenName", spec.GivenName, false), scimText("name.familyName", spec.FamilyName, false),
		scimText("displayName", spec.DisplayName, false), scimText("emails", spec.Email, false))
}

func scimUserError(err error, action string) error {
	switch {
	case errors.Is(err, meta.ErrNotFound):
		return fmt.Errorf("admin: %s provisioned user: %w", action, ErrUserNotFound)
	case errors.Is(err, meta.ErrConflict):
		return fmt.Errorf("admin: %s provisioned user: %w: %w", action, ErrSCIMConflict, err)
	}
	return fmt.Errorf("admin: %s provisioned user: %w", action, err)
}

// SCIMGetUser returns the provisioned user id of c's issuer, or an error
// wrapping ErrUserNotFound.
func (s *Service) SCIMGetUser(ctx context.Context, c config.SCIMClient, id int64) (meta.ProvisionedUser, error) {
	if err := s.scimReady(); err != nil {
		return meta.ProvisionedUser{}, err
	}
	p, err := s.scim.GetSCIMUser(ctx, c.Issuer, id)
	return p, wrapIf(err, scimUserError, "get")
}

func wrapIf(err error, wrap func(error, string) error, action string) error {
	if err == nil {
		return nil
	}
	return wrap(err, action)
}

// SCIMListUsers returns the provisioned users of c's issuer that f
// selects, and how many it selects in all. f.Issuer is set here.
func (s *Service) SCIMListUsers(ctx context.Context, c config.SCIMClient, f meta.SCIMUserFilter) ([]meta.ProvisionedUser, int, error) {
	if err := s.scimReady(); err != nil {
		return nil, 0, err
	}
	f.Issuer = c.Issuer
	ps, total, err := s.scim.ListSCIMUsers(ctx, f)
	return ps, total, wrapIf(err, scimUserError, "list")
}

// SCIMCreateUser provisions a user for c: the SSO user of c's issuer whose
// subject is the attribute c names. Somebody who signed in before is
// adopted with what they have; a deleted user comes back with nothing. The
// user is then enabled or disabled as spec.Active says. It never creates a
// local user and never gives a role.
func (s *Service) SCIMCreateUser(ctx context.Context, c config.SCIMClient, spec SCIMUserSpec) (meta.ProvisionedUser, error) {
	if err := s.scimReady(); err != nil {
		return meta.ProvisionedUser{}, err
	}
	sub, err := scimSubject(c, spec)
	if err = errors.Join(err, checkSCIMUser(spec)); err != nil {
		return meta.ProvisionedUser{}, err
	}
	p, adopted, err := s.scim.ProvisionSCIMUser(ctx, meta.SCIMProvision{Client: c.Name, Issuer: c.Issuer, Subject: sub, UserName: spec.UserName,
		ExternalID: spec.ExternalID, GivenName: spec.GivenName, FamilyName: spec.FamilyName, DisplayName: spec.DisplayName, Email: spec.Email, At: s.now()})
	if err != nil {
		return meta.ProvisionedUser{}, scimUserError(err, "create")
	}
	s.auditUser(ctx, ActionUserProvision, SCIMActor(c), p.User, fmt.Sprintf(" client=%s user_name=%q external_id=%q adopted=%t", c.Name, spec.UserName, spec.ExternalID, adopted),
		slog.String("scim_client", c.Name), slog.String("user_name", spec.UserName), slog.String("external_id", spec.ExternalID), slog.Bool("adopted", adopted))
	return s.scimSetActive(ctx, c, p, spec.Active)
}

// scimSetActive enables or disables p's user to match active, and returns
// p as it then is. Deactivating is what a sign-in that shows the person
// lost every role does (DisableLeaver): the sessions end, the tokens are
// revoked, and the last admin is not spared, because the identity provider
// said so. Activating gives back the right to sign in and nothing else.
func (s *Service) scimSetActive(ctx context.Context, c config.SCIMClient, p meta.ProvisionedUser, active bool) (meta.ProvisionedUser, error) {
	switch {
	case !active:
		// Also for a user disabled already: tokens a disable kept, or a
		// revoke that failed, go now (as disableSSOUser at a sign-in).
		d, err := s.DisableLeaver(ctx, SCIMActor(c), p.User.ID)
		if err != nil {
			return meta.ProvisionedUser{}, err
		}
		p.User = d.User
	case p.User.Disabled():
		u, err := s.EnableUser(ctx, SCIMActor(c), p.User.ID)
		if err != nil {
			return meta.ProvisionedUser{}, err
		}
		p.User = u
	}
	return p, nil
}

// SCIMUpdateUser replaces the attributes of the provisioned user id with
// spec, and enables or disables them as spec.Active says. The attribute
// that is the user's subject cannot change (ErrSCIMImmutable): the person
// would be somebody else at their next sign-in. A deactivation is applied
// first, so that nothing wrong with the other attributes delays it.
func (s *Service) SCIMUpdateUser(ctx context.Context, c config.SCIMClient, id int64, spec SCIMUserSpec) (meta.ProvisionedUser, error) {
	if err := s.scimReady(); err != nil {
		return meta.ProvisionedUser{}, err
	}
	p, err := s.scim.GetSCIMUser(ctx, c.Issuer, id)
	if err != nil {
		return meta.ProvisionedUser{}, scimUserError(err, "update")
	}
	if !spec.Active {
		if p, err = s.scimSetActive(ctx, c, p, false); err != nil {
			return meta.ProvisionedUser{}, err
		}
	}
	sub, err := scimSubject(c, spec)
	if err = errors.Join(err, checkSCIMUser(spec)); err != nil {
		return meta.ProvisionedUser{}, err
	}
	if sub != p.User.Subject {
		return meta.ProvisionedUser{}, fmt.Errorf("admin: update provisioned user %d: %s: %w", id, c.SubjectAttribute, ErrSCIMImmutable)
	}
	if spec.UserName != p.SCIM.UserName || spec.ExternalID != p.SCIM.ExternalID || spec.GivenName != p.SCIM.GivenName ||
		spec.FamilyName != p.SCIM.FamilyName || spec.DisplayName != p.User.DisplayName || spec.Email != p.User.Email {
		up, err := s.scim.UpdateSCIMUser(ctx, meta.SCIMUserUpdate{UserID: id, Issuer: c.Issuer, UserName: spec.UserName, ExternalID: spec.ExternalID,
			GivenName: spec.GivenName, FamilyName: spec.FamilyName, DisplayName: spec.DisplayName, Email: spec.Email, At: s.now()})
		if err != nil {
			return meta.ProvisionedUser{}, scimUserError(err, "update")
		}
		s.auditUser(ctx, ActionUserProvisionUpdate, SCIMActor(c), up.User, fmt.Sprintf(" client=%s user_name=%q external_id=%q", c.Name, spec.UserName, spec.ExternalID),
			slog.String("scim_client", c.Name), slog.String("user_name", spec.UserName), slog.String("external_id", spec.ExternalID))
		p = up
	}
	if spec.Active {
		return s.scimSetActive(ctx, c, p, true)
	}
	return p, nil
}

// SCIMDeleteUser deprovisions the user id for good: it disables them as a
// deactivation does, without the last-admin check, and then deletes them
// as an admin does (DeleteUser, ADR 0071): the row stays for the audit
// log, with no role, no token, no binding and no group, and no client sees
// it any more. Provisioning the same subject again brings the row back
// with none of that.
func (s *Service) SCIMDeleteUser(ctx context.Context, c config.SCIMClient, id int64) error {
	if err := s.scimReady(); err != nil {
		return err
	}
	p, err := s.scim.GetSCIMUser(ctx, c.Issuer, id)
	if err != nil {
		return scimUserError(err, "delete")
	}
	if _, err := s.scimSetActive(ctx, c, p, false); err != nil {
		return err
	}
	// Disabled, they are no admin who counts, so the guard refuses nothing.
	_, err = s.DeleteUser(ctx, SCIMActor(c), id)
	return err
}

func checkSCIMGroup(spec SCIMGroupSpec) error {
	var errs []error
	if spec.DisplayName == "" || strings.TrimSpace(spec.DisplayName) != spec.DisplayName || len(spec.DisplayName) > meta.MaxGroupName ||
		!utf8.ValidString(spec.DisplayName) || strings.ContainsFunc(spec.DisplayName, unicode.IsControl) {
		errs = append(errs, &config.FieldError{Path: "displayName", Msg: fmt.Sprintf("is required: text of at most %d bytes on one line, without space at its ends", meta.MaxGroupName)})
	}
	return errors.Join(append(errs, scimText("externalId", spec.ExternalID, false))...)
}

func scimGroupError(err error, action string) error {
	var member *meta.SCIMMemberError
	switch {
	case errors.As(err, &member):
		return &config.FieldError{Path: "members", Msg: fmt.Sprintf("%q is no user this client provisioned", strconv.FormatInt(member.UserID, 10))}
	case errors.Is(err, meta.ErrNotFound):
		return fmt.Errorf("admin: %s managed group: %w", action, ErrUserGroupNotFound)
	case errors.Is(err, meta.ErrConflict):
		return fmt.Errorf("admin: %s managed group: %w: %w", action, ErrSCIMConflict, err)
	}
	return fmt.Errorf("admin: %s managed group: %w", action, err)
}

// SCIMGetGroup returns the group id if c manages it, or an error wrapping
// ErrUserGroupNotFound: a group an admin made, or another client's, is not
// there for c.
func (s *Service) SCIMGetGroup(ctx context.Context, c config.SCIMClient, id int64) (meta.UserGroup, error) {
	if err := s.scimReady(); err != nil {
		return meta.UserGroup{}, err
	}
	g, err := s.groups.GetUserGroup(ctx, id)
	switch {
	case err != nil:
		return meta.UserGroup{}, scimGroupError(err, "get")
	case g.ManagedBy != c.Name:
		return meta.UserGroup{}, fmt.Errorf("admin: get managed group %d: %w", id, ErrUserGroupNotFound)
	}
	return g, nil
}

// SCIMListGroups returns the groups c manages that f selects, and how many
// it selects in all. f.ManagedBy is set here.
func (s *Service) SCIMListGroups(ctx context.Context, c config.SCIMClient, f meta.SCIMGroupFilter) ([]meta.UserGroup, int, error) {
	if err := s.scimReady(); err != nil {
		return nil, 0, err
	}
	f.ManagedBy = c.Name
	gs, total, err := s.scim.ListSCIMGroups(ctx, f)
	return gs, total, wrapIf(err, scimGroupError, "list")
}

// SCIMGroupMembers returns the IDs of the users in the group id, which c
// manages, sorted.
func (s *Service) SCIMGroupMembers(ctx context.Context, c config.SCIMClient, id int64) ([]int64, error) {
	if _, err := s.SCIMGetGroup(ctx, c, id); err != nil {
		return nil, err
	}
	out := []int64{}
	for after := int64(0); ; {
		ms, err := s.groups.ListUserGroupMembers(ctx, id, after, meta.MaxGroupMemberList)
		if err != nil {
			return nil, scimGroupError(err, "members of")
		}
		for _, m := range ms {
			out = append(out, m.UserID)
		}
		if len(ms) < meta.MaxGroupMemberList {
			return out, nil
		}
		after = ms[len(ms)-1].UserID
	}
}

// SCIMCreateGroup makes a group that c manages, with members: users c's
// issuer has provisioned. A name or an external ID that any group has,
// one an admin made too, is ErrSCIMConflict: a client never takes over a
// group made by hand.
func (s *Service) SCIMCreateGroup(ctx context.Context, c config.SCIMClient, spec SCIMGroupSpec, members []int64) (meta.UserGroup, error) {
	if err := s.scimReady(); err != nil {
		return meta.UserGroup{}, err
	}
	if err := checkSCIMGroup(spec); err != nil {
		return meta.UserGroup{}, err
	}
	actor := SCIMActor(c)
	g, err := s.groups.CreateUserGroup(ctx, meta.UserGroup{Name: spec.DisplayName, ExternalID: spec.ExternalID, ManagedBy: c.Name,
		CreatedAt: s.now(), CreatedBy: actor})
	if err != nil {
		return meta.UserGroup{}, scimGroupError(err, "create")
	}
	s.auditAccess(ctx, ActionUserGroupCreate, AuditEcosystemUserGroup, actor, g.Name, groupReason(g))
	if len(members) == 0 {
		return g, nil
	}
	if err := s.scimChangeMembers(ctx, c, g, SCIMMembers{Add: members}); err != nil {
		// A group nobody asked for with these members: take it back.
		if _, _, derr := s.groups.DeleteUserGroup(ctx, g.ID); derr == nil {
			s.auditAccess(ctx, ActionUserGroupDelete, AuditEcosystemUserGroup, actor, g.Name, groupReason(g)+" members=0 role_bindings=0")
		}
		return meta.UserGroup{}, err
	}
	return s.SCIMGetGroup(ctx, c, g.ID)
}

// scimChangeMembers applies m to g, which c manages, and audits each user
// added and removed.
func (s *Service) scimChangeMembers(ctx context.Context, c config.SCIMClient, g meta.UserGroup, m SCIMMembers) error {
	actor := SCIMActor(c)
	added, removed, err := s.scim.ChangeSCIMGroupMembers(ctx, meta.SCIMMemberChange{GroupID: g.ID, ManagedBy: c.Name, Issuer: c.Issuer,
		Replace: m.Replace, Add: m.Add, Remove: m.Remove, At: s.now(), By: actor})
	if err != nil {
		return scimGroupError(err, "change the members of")
	}
	if len(added)+len(removed) > 0 {
		// Personal tokens follow their owner's groups on this replica at
		// once, and on the others within one poll.
		s.applyTokens(ctx, "user group", g.Name)
	}
	for _, id := range added {
		s.auditAccess(ctx, ActionUserGroupMemberAdd, AuditEcosystemUserGroup, actor, g.Name, fmt.Sprintf("group=%d user_id=%d", g.ID, id))
	}
	for _, id := range removed {
		s.auditAccess(ctx, ActionUserGroupMemberRemove, AuditEcosystemUserGroup, actor, g.Name, fmt.Sprintf("group=%d user_id=%d", g.ID, id))
	}
	return nil
}

// SCIMUpdateGroup changes the group id, which c manages: its name and
// external ID to spec's when spec is not nil, and its members by members
// when that is not nil. The members are changed first: a user that cannot
// be added refuses the whole request.
func (s *Service) SCIMUpdateGroup(ctx context.Context, c config.SCIMClient, id int64, spec *SCIMGroupSpec, members *SCIMMembers) (meta.UserGroup, error) {
	g, err := s.SCIMGetGroup(ctx, c, id)
	if err != nil {
		return meta.UserGroup{}, err
	}
	if spec != nil {
		if err := checkSCIMGroup(*spec); err != nil {
			return meta.UserGroup{}, err
		}
	}
	if members != nil {
		if err := s.scimChangeMembers(ctx, c, g, *members); err != nil {
			return meta.UserGroup{}, err
		}
	}
	if spec != nil && (spec.DisplayName != g.Name || spec.ExternalID != g.ExternalID) {
		g.Name, g.ExternalID = spec.DisplayName, spec.ExternalID
		if _, err := s.groups.UpdateUserGroup(ctx, g, s.now()); err != nil {
			return meta.UserGroup{}, scimGroupError(err, "update")
		}
		s.auditAccess(ctx, ActionUserGroupUpdate, AuditEcosystemUserGroup, SCIMActor(c), g.Name, groupReason(g))
	}
	return s.SCIMGetGroup(ctx, c, id)
}

// SCIMDeleteGroup deletes the group id, which c manages, with its members
// and the role bindings on it: what the group gave is gone at its members'
// next request.
func (s *Service) SCIMDeleteGroup(ctx context.Context, c config.SCIMClient, id int64) error {
	if _, err := s.SCIMGetGroup(ctx, c, id); err != nil {
		return err
	}
	_, err := s.deleteUserGroup(ctx, SCIMActor(c), id)
	return err
}

// groupManaged returns ErrUserGroupManaged for a group that a provisioning
// client manages, for a write only that client makes.
func groupManaged(g meta.UserGroup, action string) error {
	if g.ManagedBy == "" {
		return nil
	}
	return fmt.Errorf("admin: %s user group %d, of the provisioning client %q: %w", action, g.ID, g.ManagedBy, ErrUserGroupManaged)
}
