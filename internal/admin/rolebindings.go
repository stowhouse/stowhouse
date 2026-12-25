package admin

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/ldap"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// Role bindings (ADR 0063) give a user, or everyone whose last sign-in
// carried a claim value, a role on one repository. What a role allows is
// internal/auth's and internal/api's business; here bindings are written
// and explained. Giving a role needs auth.repository_roles.enabled; reading
// and deleting bindings do not, so that an operator who turned the key off
// can clean up.

var (
	// ErrRoleBindingNotFound is wrapped by errors for a role binding that
	// does not exist. It wraps ErrNotFound.
	ErrRoleBindingNotFound error = &kindError{"role binding not found", ErrNotFound}
	// ErrRoleBindingConflict is wrapped by errors for a second binding of
	// one subject on one repository name. It wraps ErrConflict.
	ErrRoleBindingConflict error = &kindError{"the subject already has a role binding on that repository name", ErrConflict}
	// ErrRepositoryRolesDisabled is wrapped by errors for giving a role
	// while the key is off. It wraps ErrDisabled.
	ErrRepositoryRolesDisabled error = &kindError{"roles on repositories are off (auth.repository_roles.enabled); set it after every replica runs a release that knows it", ErrDisabled}
	// ErrRoleBindingRepository is wrapped by errors for changing the role
	// of a binding whose repository is not there any more. It wraps
	// ErrConflict.
	ErrRoleBindingRepository error = &kindError{"the binding's repository is gone, so its role cannot change; delete the binding", ErrConflict}
)

// RoleBinding is a role binding as the API and UI show it.
type RoleBinding struct {
	meta.RoleBinding
	// User is the subject's user; nil for a claim value and for a group.
	User *meta.User
	// Group is the subject's group of users (ADR 0139); nil for the other
	// subjects.
	Group *meta.UserGroup
	// Problem says why the binding grants nothing now, or is "".
	Problem string
	// Note says of a binding that nobody new gets it now, although those
	// who have it keep it: in tokens, and in sessions that are open. It is
	// "" for one with a Problem.
	Note string
}

// RoleBindingSpec is a binding to create. Exactly one of UserID,
// ClaimValue and GroupID is set. It is on one repository (Repository) or,
// with a scope, on patterns of repository names (Repositories) and, in
// them, on the paths Paths and ExcludePaths leave (ADR 0139).
type RoleBindingSpec struct {
	Repository string
	UserID     int64
	ClaimValue string
	// GroupID is a group of users.
	GroupID int64
	// Repositories are names or patterns of names of repositories, in the
	// syntax of a token's path patterns: "npm-*", or "*" for every one.
	// Paths limit the binding to the packages or paths that match one of
	// them, and ExcludePaths take those that match one of them out again.
	// A binding with any of the three has a scope and no Repository.
	Repositories []string
	Paths        []string
	ExcludePaths []string
	// Issuer is whose value ClaimValue is: that of ui.oidc or of one of
	// ui.oidc_providers, "ldap:<name>" of ui.ldap, whose values are the
	// DNs of groups, "saml:<name>" of an entry of ui.saml_providers, or "proxy:<name>" of ui.proxy_sign_in. Empty means that of ui.oidc, or without it the only one
	// there is.
	Issuer string
	// Role is a built-in role or the name of a custom one.
	Role meta.RepositoryRole
}

// scoped reports whether spec asks for a binding with a scope.
func (spec RoleBindingSpec) scoped() bool {
	return len(spec.Repositories) > 0 || len(spec.Paths) > 0 || len(spec.ExcludePaths) > 0
}

// RoleBindingQuery selects bindings. Zero fields do not filter.
type RoleBindingQuery struct {
	Repository string
	UserID     int64
	// ClaimValue matches a value of any issuer, so that bindings left from
	// an earlier issuer are found too.
	ClaimValue string
	// GroupID selects the bindings on a group of users.
	GroupID int64
	// Scoped selects the bindings with a scope.
	Scoped bool
	// Role selects the bindings of a role, built in or custom.
	Role string
}

// RoleBindingsEnabled reports whether roles may be given.
func (s *Service) RoleBindingsEnabled() bool { return s.cfg.Auth.RepositoryRoles.Enabled }

// ListRoleBindings returns at most limit bindings with an ID above after,
// by ID, those that grant nothing included.
func (s *Service) ListRoleBindings(ctx context.Context, q RoleBindingQuery, after int64, limit int) ([]RoleBinding, error) {
	if s.roles == nil {
		return nil, errNoUsers
	}
	if err := errors.Join(checkText("repository", q.Repository), checkText("claim_value", q.ClaimValue)); err != nil {
		return nil, err
	}
	if q.UserID != 0 && q.ClaimValue != "" || q.GroupID != 0 && (q.UserID != 0 || q.ClaimValue != "") {
		return nil, &config.FieldError{Path: "claim_value", Msg: "a binding is on a user, on a group or on a claim value; filter by one of them"}
	}
	if err := checkText("role", q.Role); err != nil {
		return nil, err
	}
	f := meta.RoleBindingFilter{Repository: q.Repository, Subject: meta.UserSubject(q.UserID), ClaimValue: q.ClaimValue,
		Role: meta.RepositoryRole(q.Role), After: after, Limit: limit}
	if q.GroupID != 0 {
		f.Subject = meta.GroupSubject(q.GroupID)
	}
	if q.Scoped {
		f.Source = meta.RepositoryPatterns
	}
	bs, err := s.roles.ListRoleBindings(ctx, f)
	if err != nil {
		return nil, fmt.Errorf("admin: list role bindings: %w", err)
	}
	return s.explainBindings(ctx, bs)
}

// UserRoleBindings returns, by ID, the bindings that count for the user id:
// those on the user, and those on the claim values of their last sign-in.
func (s *Service) UserRoleBindings(ctx context.Context, id int64) ([]RoleBinding, error) {
	if s.roles == nil {
		return nil, errNoUsers
	}
	bs, err := s.roles.ListUserRoleBindings(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("admin: role bindings of user %d: %w", id, err)
	}
	return s.explainBindings(ctx, bs)
}

// CountRoleBindings returns how many bindings deleting the runtime
// repository name removes.
func (s *Service) CountRoleBindings(ctx context.Context, name string) (int64, error) {
	if s.roles == nil {
		return 0, errNoUsers
	}
	n, err := s.roles.CountRoleBindings(ctx, meta.RepositoryAtRuntime, name)
	if err != nil {
		return 0, fmt.Errorf("admin: count role bindings of %q: %w", name, err)
	}
	return n, nil
}

// GetRoleBinding returns the binding id, or an error wrapping
// ErrRoleBindingNotFound.
func (s *Service) GetRoleBinding(ctx context.Context, id int64) (RoleBinding, error) {
	if s.roles == nil {
		return RoleBinding{}, errNoUsers
	}
	b, err := s.roles.GetRoleBinding(ctx, id)
	if err != nil {
		return RoleBinding{}, roleBindingError(err, "get", id)
	}
	return s.explainBinding(ctx, b)
}

// CreateRoleBinding gives the subject of spec a role on a repository that
// exists. Whether the repository is the file's or a runtime one is decided
// here. Validation errors join one *config.FieldError per problem
// ("repository", "role", "user_id", "claim_value").
func (s *Service) CreateRoleBinding(ctx context.Context, actor string, spec RoleBindingSpec) (RoleBinding, error) {
	if err := s.rolesWritable(actor); err != nil {
		return RoleBinding{}, err
	}
	var errs []error
	var scope *meta.RoleScope
	source := meta.RepositoryPatterns
	var err error
	if spec.scoped() {
		scope = &meta.RoleScope{Repositories: spec.Repositories, Paths: spec.Paths, ExcludePaths: spec.ExcludePaths}
		if spec.Repository != "" {
			errs = append(errs, &config.FieldError{Path: "repository", Msg: "give repository, for a binding on one repository, or repositories, for one with patterns or paths, not both"})
		}
		errs = append(errs, scopePatterns(*scope))
		err = s.checkRole(ctx, spec.Role)
	} else {
		source, err = s.checkBoundRepository(ctx, spec.Repository, spec.Role)
	}
	if err != nil && !errors.Is(err, config.ErrInvalid) {
		return RoleBinding{}, err
	}
	errs = append(errs, err)
	subject, err := s.bindingSubject(ctx, spec)
	if err != nil && !errors.Is(err, config.ErrInvalid) {
		return RoleBinding{}, err
	}
	if err := errors.Join(append(errs, err)...); err != nil {
		return RoleBinding{}, err
	}
	b, err := s.roles.CreateRoleBinding(ctx, meta.RoleBinding{Subject: subject, Repository: spec.Repository, Source: source,
		Role: spec.Role, Scope: scope, CreatedAt: s.now(), CreatedBy: actor})
	switch {
	case errors.Is(err, meta.ErrConflict):
		return RoleBinding{}, fmt.Errorf("admin: create role binding on %q: %w", spec.Repository, ErrRoleBindingConflict)
	case errors.Is(err, meta.ErrInvalid):
		// The custom role, deleted since it was checked.
		if err := s.checkRole(ctx, spec.Role); err != nil {
			return RoleBinding{}, err
		}
		return RoleBinding{}, fmt.Errorf("admin: create role binding: %w", err)
	case errors.Is(err, meta.ErrNotFound):
		// The user, the group or the runtime repository, deleted since it
		// was checked.
		if _, err := s.bindingSubject(ctx, spec); err != nil {
			return RoleBinding{}, err
		}
		return RoleBinding{}, noRepository(spec.Repository)
	case err != nil:
		return RoleBinding{}, fmt.Errorf("admin: create role binding on %q: %w", spec.Repository, err)
	}
	s.applyTokens(ctx, "role binding", bindingName(b))
	s.auditRoleBinding(ctx, meta.ActionRoleBindingCreate, actor, b, "")
	return s.explainBinding(ctx, b)
}

// SetRoleBindingRole gives the binding id another role in one step. The
// role it has already changes nothing and is not audited.
func (s *Service) SetRoleBindingRole(ctx context.Context, actor string, id int64, role meta.RepositoryRole) (RoleBinding, error) {
	if err := s.rolesWritable(actor); err != nil {
		return RoleBinding{}, err
	}
	b, err := s.roles.GetRoleBinding(ctx, id)
	if err != nil {
		return RoleBinding{}, roleBindingError(err, "change", id)
	}
	gone := fmt.Errorf("admin: change role binding %d: %w", id, ErrRoleBindingRepository)
	if b.Source == meta.RepositoryPatterns {
		// On names, not on a repository that can be gone.
		if err := s.checkRole(ctx, role); err != nil {
			return RoleBinding{}, err
		}
	} else {
		if _, err := s.Get(ctx, b.Repository); errors.Is(err, ErrNotFound) {
			return RoleBinding{}, gone
		}
		switch source, err := s.checkBoundRepository(ctx, b.Repository, role); {
		case err != nil:
			return RoleBinding{}, err
		case source != b.Source:
			return RoleBinding{}, gone
		}
	}
	b, was, err := s.roles.SetRoleBindingRole(ctx, id, role)
	if errors.Is(err, meta.ErrInvalid) {
		// The custom role, deleted since it was checked.
		if err := s.checkRole(ctx, role); err != nil {
			return RoleBinding{}, err
		}
	}
	if err != nil {
		return RoleBinding{}, roleBindingError(err, "change", id)
	}
	if was != role {
		s.applyTokens(ctx, "role binding", bindingName(b))
		s.auditRoleBinding(ctx, meta.ActionRoleBindingUpdate, actor, b, was)
	}
	return s.explainBinding(ctx, b)
}

// DeleteRoleBinding removes the binding id, also while roles on
// repositories are off. Its subject loses the role at the next request.
func (s *Service) DeleteRoleBinding(ctx context.Context, actor string, id int64) error {
	if s.roles == nil {
		return errNoUsers
	}
	if actor == "" {
		return errors.New("admin: a write needs an actor")
	}
	b, err := s.roles.DeleteRoleBinding(ctx, id)
	if err != nil {
		return roleBindingError(err, "delete", id)
	}
	s.applyTokens(ctx, "role binding", bindingName(b))
	s.auditRoleBinding(ctx, meta.ActionRoleBindingDelete, actor, b, "")
	return nil
}

func (s *Service) rolesWritable(actor string) error {
	switch {
	case s.roles == nil:
		return errNoUsers
	case !s.RoleBindingsEnabled():
		return fmt.Errorf("admin: %w", ErrRepositoryRolesDisabled)
	case actor == "":
		return errors.New("admin: a write needs an actor")
	}
	return nil
}

// checkBoundRepository checks that role may be given on the repository name
// and returns where the repository is declared. Every problem of the
// request is a *config.FieldError.
func (s *Service) checkBoundRepository(ctx context.Context, name string, role meta.RepositoryRole) (meta.RepositorySource, error) {
	roleErr := s.checkRole(ctx, role)
	if roleErr != nil && !errors.Is(roleErr, config.ErrInvalid) {
		return "", roleErr
	}
	if name == "" {
		return "", errors.Join(&config.FieldError{Path: "repository", Msg: "is required"}, roleErr)
	}
	if len(name) > meta.MaxBindingRepository || checkText("repository", name) != nil {
		return "", errors.Join(noRepository(name), roleErr)
	}
	r, err := s.Get(ctx, name)
	switch {
	case errors.Is(err, ErrNotFound):
		return "", errors.Join(noRepository(name), roleErr)
	case err != nil:
		return "", err
	case r.Config.Name == "":
		// A stored specification this release cannot read: a group could
		// not be told from a hosted repository.
		return "", errors.Join(&config.FieldError{Path: "repository", Msg: fmt.Sprintf("the stored settings of %q cannot be read: %s", name, r.Problem)}, roleErr)
	case roleErr != nil:
		return "", roleErr
	case r.Config.Type == config.TypeGroup && role != meta.RepositoryReader:
		return "", &config.FieldError{Path: "role", Msg: fmt.Sprintf(
			"%q is a group, which takes only reader; to let someone publish through it, give them the role on its writable member", name)}
	}
	if r.Source == SourceFile {
		return meta.RepositoryInFile, nil
	}
	return meta.RepositoryAtRuntime, nil
}

// checkGroupBindings refuses to make a group of a repository on which
// someone is bound to more than reader, all that a group takes
// (checkBinding): a binding made for one repository would remain on every
// member.
func (s *Service) checkGroupBindings(ctx context.Context, r config.Repository) error {
	if s.roles == nil || r.Type != config.TypeGroup {
		return nil
	}
	f := meta.RoleBindingFilter{Repository: r.Name, Source: meta.RepositoryAtRuntime, Limit: meta.MaxRoleBindingList}
	for {
		bs, err := s.roles.ListRoleBindings(ctx, f)
		if err != nil {
			return fmt.Errorf("admin: role bindings on %q: %w", r.Name, err)
		}
		for _, b := range bs {
			if b.Role != meta.RepositoryReader {
				return &config.FieldError{Path: "type", Msg: fmt.Sprintf(
					"a group takes only the role reader, and role binding %d gives %s on %q; change or delete it first", b.ID, b.Role, r.Name)}
			}
		}
		if len(bs) < f.Limit {
			return nil
		}
		f.After = bs[len(bs)-1].ID
	}
}

// checkRole checks that role is a built-in role or the name of a custom
// one. A role that is neither is a *config.FieldError at "role".
func (s *Service) checkRole(ctx context.Context, role meta.RepositoryRole) error {
	if role.Valid() {
		return nil
	}
	unknown := &config.FieldError{Path: "role", Msg: "must be reader, publisher, maintainer or the name of a custom role"}
	if s.customRoles == nil || !meta.ValidRoleName(string(role)) {
		return unknown
	}
	switch _, err := s.customRoles.GetCustomRole(ctx, string(role)); {
	case errors.Is(err, meta.ErrNotFound):
		return unknown
	case err != nil:
		return fmt.Errorf("admin: custom role %q: %w", role, err)
	}
	return nil
}

func noRepository(name string) error {
	return &config.FieldError{Path: "repository", Msg: fmt.Sprintf("there is no repository %q", name)}
}

// bindingSubject returns the subject of spec, checked.
func (s *Service) bindingSubject(ctx context.Context, spec RoleBindingSpec) (meta.RoleSubject, error) {
	invalid := func(path, msg string) (meta.RoleSubject, error) {
		return meta.RoleSubject{}, &config.FieldError{Path: path, Msg: msg}
	}
	switch {
	case spec.GroupID != 0 && (spec.UserID != 0 || spec.ClaimValue != ""):
		return invalid("group_id", "give a user, a group or a claim value, not several")
	case spec.GroupID < 0:
		return invalid("group_id", "must be a group's numeric id")
	case spec.GroupID != 0 && spec.Issuer != "":
		return invalid("issuer", "is for a claim value; a group has its own mappings")
	case spec.GroupID != 0:
		if s.groups == nil {
			return invalid("group_id", "groups of users are not available")
		}
		if _, err := s.groups.GetUserGroup(ctx, spec.GroupID); errors.Is(err, meta.ErrNotFound) {
			return invalid("group_id", fmt.Sprintf("there is no user group %d", spec.GroupID))
		} else if err != nil {
			return meta.RoleSubject{}, userGroupError(err, "bind", spec.GroupID)
		}
		return meta.GroupSubject(spec.GroupID), nil
	case spec.UserID != 0 && spec.ClaimValue != "":
		return invalid("claim_value", "give a user or a claim value, not both")
	case spec.UserID < 0:
		return invalid("user_id", "must be a user's numeric id")
	case spec.UserID != 0 && spec.Issuer != "":
		return invalid("issuer", "is for a claim value; a user has their own")
	case spec.UserID != 0:
		if u, err := s.users.GetUser(ctx, spec.UserID); errors.Is(err, meta.ErrNotFound) || err == nil && u.Deleted() {
			return invalid("user_id", fmt.Sprintf("there is no user %d", spec.UserID))
		} else if err != nil {
			return meta.RoleSubject{}, userStoreError(err, "bind", spec.UserID)
		}
		return meta.UserSubject(spec.UserID), nil
	case spec.ClaimValue == "":
		return invalid("claim_value", "a user, a group or a claim value is required")
	}
	return s.claimSubject(spec.Issuer, spec.ClaimValue)
}

// claimSubject returns the subject that is the claim value v of the
// issuer asked for, checked and as a sign-in has it: a binding's subject,
// and what a mapping of a group of users names. Problems are
// *config.FieldError at "issuer" or "claim_value".
func (s *Service) claimSubject(issuer, v string) (meta.RoleSubject, error) {
	invalid := func(path, msg string) (meta.RoleSubject, error) {
		return meta.RoleSubject{}, &config.FieldError{Path: path, Msg: msg}
	}
	iss := cmp.Or(issuer, s.issuer())
	issuers := s.claimIssuers()
	if iss == "" && len(issuers) == 1 {
		iss = issuers[0]
	}
	switch {
	case v == "":
		return invalid("claim_value", "is required")
	case len(issuers) == 0:
		return invalid("claim_value", "claim values need single sign-on or a directory, and none of ui.oidc, ui.oidc_providers, ui.saml_providers, ui.ldap and ui.proxy_sign_in is configured; name a user instead")
	case iss == "":
		return invalid("issuer", "is required: several identity providers are configured, and none of them is ui.oidc")
	case !slices.Contains(issuers, iss):
		return invalid("issuer", "is neither the issuer of ui.oidc or of one of ui.oidc_providers nor saml:<name> of one of ui.saml_providers nor the directory of ui.ldap nor the reverse proxy of ui.proxy_sign_in")
	case len(v) > meta.MaxBindingClaimValue:
		return invalid("claim_value", fmt.Sprintf("is longer than %d bytes", meta.MaxBindingClaimValue))
	case strings.TrimSpace(v) != v:
		return invalid("claim_value", "starts or ends with white space; values are compared exactly")
	case strings.ContainsFunc(v, unicode.IsControl):
		return invalid("claim_value", "has a control character")
	}
	if err := checkText("claim_value", v); err != nil {
		return meta.RoleSubject{}, err
	}
	if iss == s.directory() {
		// As a sign-in has it, whatever the spelling here.
		dn, err := ldap.NormalizeDN(v)
		if err != nil {
			return invalid("claim_value", "a directory's group is given by its DN; this "+err.Error())
		}
		if v = dn; len(v) > meta.MaxBindingClaimValue {
			return invalid("claim_value", fmt.Sprintf("is longer than %d bytes", meta.MaxBindingClaimValue))
		}
	}
	return meta.ClaimSubject(iss, v), nil
}

// directory is the issuer of the configured LDAP directory, or "".
func (s *Service) directory() string {
	if s.cfg.UI.LDAP == nil {
		return ""
	}
	return s.cfg.UI.LDAP.Issuer()
}

// claimIssuers are the issuers whose claim values can be bound.
func (s *Service) claimIssuers() []string {
	return slices.DeleteFunc(append([]string{s.issuer(), s.directory()}, s.providers()...), func(iss string) bool { return iss == "" })
}

// providers are the issuers of ui.oidc_providers, of ui.saml_providers and of
// ui.proxy_sign_in.
func (s *Service) providers() []string {
	var out []string
	for _, o := range s.cfg.UI.OIDCProviders {
		out = append(out, o.Issuer)
	}
	for i := range s.cfg.UI.SAMLProviders {
		out = append(out, s.cfg.UI.SAMLProviders[i].Issuer())
	}
	if p := s.cfg.UI.ProxySignIn; p != nil {
		out = append(out, p.Issuer())
	}
	return out
}

// issuer is the issuer of ui.oidc, or "".
func (s *Service) issuer() string {
	if s.cfg.UI.OIDC == nil {
		return ""
	}
	return s.cfg.UI.OIDC.Issuer
}

// checkText refuses a string the store cannot hold or compare.
func checkText(field, v string) error {
	if !utf8.ValidString(v) || strings.ContainsRune(v, 0) {
		return &config.FieldError{Path: field, Msg: "is not valid UTF-8 text"}
	}
	return nil
}

func (s *Service) explainBinding(ctx context.Context, b meta.RoleBinding) (RoleBinding, error) {
	out, err := s.explainBindings(ctx, []meta.RoleBinding{b})
	if err != nil {
		return RoleBinding{}, err
	}
	return out[0], nil
}

// explainBindings adds each binding's user and why it grants nothing.
func (s *Service) explainBindings(ctx context.Context, bs []meta.RoleBinding) ([]RoleBinding, error) {
	users, err := s.boundUsers(ctx, bs)
	if err != nil {
		return nil, err
	}
	groups := map[int64]*meta.UserGroup{}
	out := make([]RoleBinding, len(bs))
	for i, b := range bs {
		out[i] = RoleBinding{RoleBinding: b}
		if u, ok := users[b.Subject.UserID]; ok {
			out[i].User = &u
		}
		if id := b.Subject.GroupID; id != 0 && s.groups != nil {
			if _, read := groups[id]; !read {
				groups[id] = nil
				if g, err := s.groups.GetUserGroup(ctx, id); err == nil {
					groups[id] = &g
				} else if !errors.Is(err, meta.ErrNotFound) {
					return nil, userGroupError(err, "read", id)
				}
			}
			out[i].Group = groups[id]
		}
		if out[i].Problem = s.bindingProblem(out[i]); out[i].Problem == "" {
			out[i].Note = s.bindingNote(out[i])
		}
	}
	return out, nil
}

// bindingProblem says why b grants nothing now, or "". What a user's
// global role gives already is not a problem of the binding.
func (s *Service) bindingProblem(b RoleBinding) string {
	switch {
	case !s.RoleBindingsEnabled():
		return "auth.repository_roles.enabled is off"
	case !b.Role.Valid() && b.Actions == 0:
		return "the custom role has no action this release knows"
	case b.Source == meta.RepositoryPatterns:
		// On names: no repository to be gone.
		return ""
	case !b.Grants(s.cfg.DeclaresRepository) && b.Source == meta.RepositoryInFile:
		return "the configuration file no longer declares this repository"
	case !b.Grants(s.cfg.DeclaresRepository):
		return "the configuration file now declares a repository of this name, which is not the one the binding was made for"
	case b.Source == meta.RepositoryAtRuntime && !s.Enabled():
		return "runtime repositories are off (runtime_repositories.enabled)"
	}
	return ""
}

// NoteDisabled is the Note of a binding on a disabled user, whose tokens
// an admin may have kept.
const NoteDisabled = "the user is disabled and cannot sign in; any tokens of theirs that were not revoked keep this access"

// NoteLimitedToPaths is the Note of a binding limited to paths.
const NoteLimitedToPaths = "limited to paths: it counts for package clients and for the tokens of the people it is given to, " +
	"not in the web UI and the API, which show a repository as a whole; on a proxy it does not limit reads"

// bindingNote returns b's Note.
func (s *Service) bindingNote(b RoleBinding) string {
	const kept = "; people who signed in before keep this access in their tokens and open sessions until they are disabled or it is deleted"
	switch {
	case b.Source == meta.RepositoryPatterns && b.Scope != nil && (len(b.Scope.Paths) > 0 || len(b.Scope.ExcludePaths) > 0):
		return NoteLimitedToPaths
	case b.Subject.ClaimValue != "" && slices.Contains(s.claimIssuers(), b.Subject.Issuer):
	case b.Subject.ClaimValue != "" && strings.HasPrefix(b.Subject.Issuer, config.DirectoryIssuerPrefix):
		return "the group is of directory " + b.Subject.Issuer + ", which is not the one of ui.ldap now" + kept
	case b.Subject.ClaimValue != "" && strings.HasPrefix(b.Subject.Issuer, config.ProxyIssuerPrefix):
		return "the group is of reverse proxy " + b.Subject.Issuer + ", which is not the one of ui.proxy_sign_in now" + kept
	case b.Subject.ClaimValue != "" && strings.HasPrefix(b.Subject.Issuer, config.SAMLIssuerPrefix):
		return "the group is of SAML provider " + b.Subject.Issuer + ", which is not one of ui.saml_providers now" + kept
	case b.Subject.ClaimValue != "" && len(s.cfg.UI.SSO()) == 0:
		return "single sign-on (ui.oidc) is not configured" + kept
	case b.Subject.ClaimValue != "":
		return "the value is of issuer " + b.Subject.Issuer + ", which is not that of ui.oidc or of one of ui.oidc_providers now" + kept
	case b.User != nil && b.User.Disabled():
		return NoteDisabled
	}
	return ""
}

// boundUsers returns the users bs name, by ID. It reads users by the page,
// skipping to the next one not read yet.
func (s *Service) boundUsers(ctx context.Context, bs []meta.RoleBinding) (map[int64]meta.User, error) {
	var want []int64
	for _, b := range bs {
		if b.Subject.UserID != 0 {
			want = append(want, b.Subject.UserID)
		}
	}
	slices.Sort(want)
	want = slices.Compact(want)
	out := make(map[int64]meta.User, len(want))
	for len(want) > 0 {
		page, err := s.users.ListUsers(ctx, want[0]-1, len(want))
		if err != nil {
			return nil, fmt.Errorf("admin: users of role bindings: %w", err)
		}
		if len(page) == 0 {
			break
		}
		for _, u := range page {
			if _, ok := slices.BinarySearch(want, u.ID); ok {
				out[u.ID] = u
			}
		}
		i, _ := slices.BinarySearch(want, page[len(page)-1].ID+1)
		want = want[i:]
	}
	return out, nil
}

// roleBindingError maps the store's errors for binding id.
func roleBindingError(err error, action string, id int64) error {
	if errors.Is(err, meta.ErrNotFound) {
		return fmt.Errorf("admin: %s role binding %d: %w", action, id, ErrRoleBindingNotFound)
	}
	return fmt.Errorf("admin: %s role binding %d: %w", action, id, err)
}

func bindingName(b meta.RoleBinding) string { return "binding:" + strconv.FormatInt(b.ID, 10) }

// auditRoleBinding records a write of b; was is the role an update
// replaced. The repository is the event's name, not its Repo: a
// repository's own audit log, which its maintainers may read (ADR 0063
// section 6), does not say who else has access.
func (s *Service) auditRoleBinding(ctx context.Context, action, actor string, b meta.RoleBinding, was meta.RepositoryRole) {
	if s.audit == nil {
		return
	}
	attrs := []slog.Attr{slog.Int64("binding_id", b.ID), slog.String("source", string(b.Source)), slog.String("role", string(b.Role))}
	reason := fmt.Sprintf("binding=%d role=%s", b.ID, b.Role)
	name := b.Repository
	if b.Scope != nil {
		// The event's name is one string: the patterns as they were typed.
		if name = strings.Join(b.Scope.Repositories, ","); len(name) > meta.MaxBindingRepository {
			name = name[:strings.LastIndexByte(name[:meta.MaxBindingRepository], ',')] + ",..."
		}
		reason += fmt.Sprintf(" repositories=%q", b.Scope.Repositories)
		attrs = append(attrs, slog.Any("repositories", b.Scope.Repositories))
		if len(b.Scope.Paths) > 0 {
			reason += fmt.Sprintf(" paths=%q", b.Scope.Paths)
			attrs = append(attrs, slog.Any("paths", b.Scope.Paths))
		}
		if len(b.Scope.ExcludePaths) > 0 {
			reason += fmt.Sprintf(" exclude_paths=%q", b.Scope.ExcludePaths)
			attrs = append(attrs, slog.Any("exclude_paths", b.Scope.ExcludePaths))
		}
	}
	if was != "" {
		reason += " was=" + string(was)
		attrs = append(attrs, slog.String("was", string(was)))
	}
	switch {
	case b.Subject.UserID != 0:
		reason += fmt.Sprintf(" user_id=%d", b.Subject.UserID)
		attrs = append(attrs, slog.Int64("user_id", b.Subject.UserID))
	case b.Subject.GroupID != 0:
		reason += fmt.Sprintf(" group_id=%d", b.Subject.GroupID)
		attrs = append(attrs, slog.Int64("group_id", b.Subject.GroupID))
	default:
		reason += fmt.Sprintf(" claim_value=%q issuer=%s", b.Subject.ClaimValue, b.Subject.Issuer)
		attrs = append(attrs, slog.String("claim_value", b.Subject.ClaimValue), slog.String("issuer", b.Subject.Issuer))
	}
	err := s.audit.Activity(ctx, audit.Request{Principal: actor}, audit.Activity{
		Action: action, Coordinates: coord.Coordinates{Ecosystem: meta.AuditEcosystemRoleBinding, Name: name},
		Reason: reason, Attrs: attrs,
	})
	if err != nil {
		s.log.LogAttrs(ctx, slog.LevelError, "admin: audit role binding event", slog.String("action", action),
			slog.Int64("binding", b.ID), slog.String("error", err.Error()))
	}
}
