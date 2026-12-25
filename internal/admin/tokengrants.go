package admin

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// With auth.repository_roles on (ADR 0063 section 5) a personal token is
// checked against what its owner holds on each repository, and it may have
// several grants. A token whose owner is not an admin is always stored as
// meta.RobotToken.Grants, which a previous-release replica, unable to
// narrow it to bindings, gives no rights; an admin's and a service token
// only when the request had grants.

// repositoryRoles reports whether auth.repository_roles is on.
func (s *Service) repositoryRoles() bool { return s.cfg.Auth.RepositoryRoles.Enabled }

// Limits of what people mint for themselves: every replica holds every
// token in memory and reads them all when one changes.
const (
	// maxTokenGrants bounds TokenSpec.Grants, for admins too.
	maxTokenGrants = 100
	// maxOwnTokenPaths bounds TokenSpec.Paths, and maxOwnTokens the active
	// tokens a user has, unless they are an admin.
	maxOwnTokenPaths = 100
	maxOwnTokens     = 100
)

// checkOwnToken checks what limits the token spec of a user who is not an
// admin, besides their rights.
func (s *Service) checkOwnToken(ctx context.Context, spec TokenSpec) error {
	if len(spec.Paths) > maxOwnTokenPaths {
		return &config.FieldError{Path: "paths", Msg: fmt.Sprintf("has %d entries; at most %d are allowed", len(spec.Paths), maxOwnTokenPaths)}
	}
	n, err := s.tokens.CountActiveRobotTokens(ctx, spec.OwnerUserID, s.now())
	switch {
	case err != nil:
		return fmt.Errorf("admin: create token %q: %w", spec.Name, err)
	case n >= maxOwnTokens:
		return &config.FieldError{Path: "name", Msg: fmt.Sprintf("you have %d active tokens, the most allowed; revoke one first", n)}
	}
	// An audit row of the token's use has its name as the principal, as
	// one of a person's session has their subject. Those of
	// ui.oidc_providers and ui.proxy_sign_in have a prefix that no token
	// name can have.
	for _, iss := range []string{s.issuer(), s.directory()} {
		if iss == "" || spec.Name == "" || checkText("name", spec.Name) != nil {
			continue
		}
		switch _, err := s.users.GetSSOUser(ctx, iss, spec.Name); {
		case err == nil:
			return &config.FieldError{Path: "name", Msg: "is how the audit log names a person; choose another name"}
		case !errors.Is(err, meta.ErrNotFound):
			return fmt.Errorf("admin: create token %q: %w", spec.Name, err)
		}
	}
	return nil
}

// checkGrantsField checks how spec says what the token may do: with
// Grants, or with Repositories and Scopes.
func (s *Service) checkGrantsField(spec TokenSpec) error {
	var msg string
	switch {
	case spec.Grants == nil:
		return nil
	case !s.repositoryRoles():
		msg = "needs auth.repository_roles.enabled in the configuration; use repositories and scopes"
	case len(spec.Repositories) > 0 || len(spec.Scopes) > 0:
		msg = "set grants, or repositories and scopes, not both"
	case len(spec.Grants) == 0:
		msg = "must not be empty"
	case len(spec.Grants) > maxTokenGrants:
		msg = fmt.Sprintf("has %d entries; at most %d are allowed", len(spec.Grants), maxTokenGrants)
	default:
		return nil
	}
	return &config.FieldError{Path: "grants", Msg: msg}
}

// tokenOwner returns the rights of the user a token is minted for, as the
// database has them now rather than as a session remembers them, and
// whether they are an admin.
func (s *Service) tokenOwner(ctx context.Context, spec TokenSpec) (_ auth.OwnerRights, admin bool, _ error) {
	if s.roles == nil {
		return auth.OwnerRights{}, false, errNoUsers
	}
	u, bound, err := s.roles.GetUserRoles(ctx, spec.OwnerUserID)
	if err != nil {
		return auth.OwnerRights{}, false, userStoreError(err, "token owner", spec.OwnerUserID)
	}
	if u.Disabled() {
		return auth.OwnerRights{}, false, fmt.Errorf("admin: create token %q: %w", spec.Name, ErrOwnerDisabled)
	}
	role := u.Role
	if spec.OwnerRole != "" {
		role = meta.LesserUserRole(role, spec.OwnerRole)
	}
	if !s.cfg.Projects.Enabled {
		bound = bound.WithoutProjects()
	}
	return auth.NewOwnerAccess(role, bound.Access(s.cfg.DeclaresRepository)), role == meta.UserRoleAdmin, nil
}

// validateGrants validates the token ct with each of grants in turn, as a
// configuration token is, and against what its owner holds (nil: nothing
// limits it). Problems are at "scopes[0]", or with indexed at
// "grants[1].scopes[0]". A repository the owner has no role on gives the
// same problem whether it exists or not.
func (s *Service) validateGrants(ct config.Token, grants []meta.RobotGrant, indexed bool, owner *auth.OwnerRights) []error {
	var errs []error
	seen := map[config.FieldError]bool{}
	add := func(fe config.FieldError) {
		if !seen[fe] {
			seen[fe] = true
			errs = append(errs, &fe)
		}
	}
	for i, g := range grants {
		prefix := ""
		if indexed {
			prefix = fmt.Sprintf("grants[%d].", i)
		}
		over := map[string]string{}
		if owner != nil {
			over = beyondOwner(*owner, g)
		}
		ct.Repositories, ct.Scopes = g.Repositories, g.Scopes
		if i == 1 && len(ct.Paths) > 1 {
			// Checked with the first; that there are any still matters.
			ct.Paths = ct.Paths[:1]
		}
		for _, fe := range configErrors(s.cfg.ValidateRuntimeToken(ct)) {
			if over[fe.Path] != "" {
				// Said below, without what the configuration knows of a
				// repository the owner may not know.
				continue
			}
			if strings.HasPrefix(fe.Path, "repositories") || strings.HasPrefix(fe.Path, "scopes") {
				fe.Path = prefix + fe.Path
			}
			add(fe)
		}
		for j := range g.Repositories {
			if p := fieldAt("repositories", j); over[p] != "" {
				add(config.FieldError{Path: prefix + p, Msg: over[p]})
			}
		}
		for j := range g.Scopes {
			if p := fieldAt("scopes", j); over[p] != "" {
				add(config.FieldError{Path: prefix + p, Msg: over[p]})
			}
		}
	}
	return errs
}

func fieldAt(field string, i int) string { return field + "[" + strconv.Itoa(i) + "]" }

// beyondOwner returns what of g the owner does not hold, as a message per
// field ("repositories[0]", "scopes[1]").
func beyondOwner(owner auth.OwnerRights, g meta.RobotGrant) map[string]string {
	out := map[string]string{}
	var known []string
	for j, repo := range g.Repositories {
		// Every role on a repository gives read, so without read there is
		// no role.
		switch {
		case owner.Holds(repo, config.ScopeRead):
			known = append(known, repo)
		case repo == config.WildcardRepositories:
			out[fieldAt("repositories", j)] = "you have no role on every repository; name the repositories you have a role on"
		default:
			out[fieldAt("repositories", j)] = fmt.Sprintf("you have no role on a repository %q", repo)
		}
	}
	// An admin holds every scope there is; the rest is for the
	// configuration's validation to refuse.
	exists := auth.NewOwnerRights(meta.UserRoleAdmin, nil)
	for j, sc := range g.Scopes {
		if !exists.Holds(config.WildcardRepositories, sc) {
			continue
		}
		p := fieldAt("scopes", j)
		switch sc {
		case config.ScopeAdmin, config.ScopeReplicate, config.ScopeViewer:
			// About the whole registry, or given by no role on a repository.
			if !owner.Holds(config.WildcardRepositories, sc) {
				out[p] = fmt.Sprintf("%q is more than your role allows; no role on a repository gives it", sc)
			}
			continue
		}
		var lacking []string
		for _, repo := range known {
			if owner.Holds(repo, sc) {
				continue
			}
			if repo == config.WildcardRepositories {
				out[p] = fmt.Sprintf("you do not hold %q on every repository; name the repositories you hold it on", sc)
				break
			}
			lacking = append(lacking, strconv.Quote(repo))
		}
		if len(lacking) > 0 && out[p] == "" {
			out[p] = fmt.Sprintf("%q is more than your role allows on %s", sc, strings.Join(slices.Compact(lacking), ", "))
		}
	}
	return out
}

// configErrors flattens the joined *config.FieldErrors of err. Any other
// error is kept, without a path, so that no refusal is lost.
func configErrors(err error) []config.FieldError {
	switch e := err.(type) { //nolint:errorlint // Walking the join itself.
	case nil:
		return nil
	case *config.FieldError:
		return []config.FieldError{*e}
	case interface{ Unwrap() []error }:
		var out []config.FieldError
		for _, x := range e.Unwrap() {
			out = append(out, configErrors(x)...)
		}
		return out
	}
	return []config.FieldError{{Msg: err.Error()}}
}

// describeGrants is grants as the audit row's reason has them:
// "npm,files:read,write;pypi:read".
func describeGrants(grants []meta.RobotGrant) string {
	out := make([]string, len(grants))
	for i, g := range grants {
		out[i] = strings.Join(g.Repositories, ",") + ":" + strings.Join(g.Scopes, ",")
	}
	return strings.Join(out, ";")
}
