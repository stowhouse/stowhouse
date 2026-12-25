package api

import (
	"cmp"
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/oidc"
	"github.com/stowhouse/stowhouse/internal/session"
)

// This file is authorization per repository (ADR 0063, section 6) and what
// a caller limited to its bindings is not shown of the repositories it may
// read.

// repositoryActions are the actions a role on one repository can allow
// there, with the role action that does (ADR 0139). The built-in roles
// hold them as ADR 0063 gave them: reader reads; publisher also promotes,
// publishes and annotates; maintainer also deletes content and reads the
// repository's audit log. Any other action is registry-wide.
var repositoryActions = map[Action]meta.RoleAction{
	ActionRead:          meta.RoleRead,
	ActionPromote:       meta.RolePromote,
	ActionPublish:       meta.RoleWrite,
	ActionAnnotate:      meta.RoleAnnotate,
	ActionDeleteContent: meta.RoleDelete,
	ActionAudit:         meta.RoleAudit,
}

// AuthorizeRepository decides whether id may do a to the repository repo:
// by its global role (Authorize) or by what its bindings allow on the whole
// of repo (session.Identity.Actions): a built-in or custom role bound to it
// or to a group it is in, on the repository or on a pattern of names. A
// binding limited to paths allows nothing here, because every operation
// decided here is on a repository as a whole or shows all of it; it counts
// where a path is asked about, in internal/auth. It returns nil,
// an error wrapping ErrForbidden or, when id reads single repositories
// only and repo is not one of them, an error wrapping admin.ErrNotFound:
// a repository the caller may not read answers as one that is missing.
//
// Only the endpoints ADR 0063 lists use it; every other one asks Authorize,
// which no binding satisfies.
func AuthorizeRepository(id session.Identity, a Action, repo string) error {
	err := Authorize(id, a)
	if err == nil {
		return nil
	}
	if id.Principal == "" || id.Role != oidc.RoleViewer && id.Role != oidc.RoleNone {
		return err
	}
	allowed := id.Actions(repo)
	if need, ok := repositoryActions[a]; ok && allowed.Has(need) {
		return nil
	}
	if id.RepositoryRoles != nil && Limited(id) && !allowed.Has(meta.RoleRead) {
		return fmt.Errorf("api: %w: %q", admin.ErrNotFound, repo)
	}
	return err
}

// Limited reports whether id does not read the whole registry: what it may
// read, if anything, are the repositories it has a role on.
func Limited(id session.Identity) bool { return Authorize(id, ActionRead) != nil }

// authorizeSome refuses a caller that may read nothing at all: neither the
// registry nor, with per-repository roles on, single repositories.
func authorizeSome(id session.Identity) error {
	err := Authorize(id, ActionRead)
	if err != nil && id.Principal != "" && id.Role == oidc.RoleNone && id.RepositoryRoles != nil {
		return nil
	}
	return err
}

// mayReadRepository reports whether id may read repository repo's
// packages.
func mayReadRepository(id session.Identity, repo string) bool {
	return AuthorizeRepository(id, ActionRead, repo) == nil
}

// ReadableRepositories returns the names of the repositories a Limited id
// may read, sorted and never nil; nil for one that reads every repository.
func ReadableRepositories(id session.Identity) []string {
	if !Limited(id) {
		return nil
	}
	out := []string{}
	for _, name := range id.BoundRepositories() {
		if mayReadRepository(id, name) {
			out = append(out, name)
		}
	}
	return out
}

// MayPromote reports whether id may promote into some repository.
func MayPromote(id session.Identity) bool {
	if Authorize(id, ActionPromote) == nil {
		return true
	}
	for _, name := range id.BoundRepositories() {
		if AuthorizeRepository(id, ActionPromote, name) == nil {
			return true
		}
	}
	return false
}

// PromoteAuthorize returns what promote.Caller.Authorize asks for the
// session caller id: read is ActionRead on the repository, write (into the
// target) ActionPromote, delete (the source of a move)
// ActionDeleteContent. A refusal is a *auth.DeniedError and says nothing
// of whether the repository exists.
func PromoteAuthorize(id session.Identity) func(repo string, action auth.Action, path string) error {
	return func(repo string, action auth.Action, path string) error {
		var a Action
		switch action {
		case auth.ActionRead:
			a = ActionRead
		case auth.ActionWrite:
			a = ActionPromote
		case auth.ActionDelete:
			a = ActionDeleteContent
		default:
			return auth.DeniedUser(id.Principal, repo, action, path)
		}
		if AuthorizeRepository(id, a, repo) != nil {
			return auth.DeniedUser(id.Principal, repo, action, path)
		}
		return nil
	}
}

// limitedRepository is what a caller limited to its bindings sees of a
// repository: its name, format and type. The configuration names
// upstreams, rules and members.
func limitedRepository(r admin.Repository) admin.Repository {
	return admin.Repository{Name: r.Name, Config: config.Repository{Name: r.Name, Format: r.Config.Format, Type: r.Config.Type}}
}

// getReadable returns repository name with its whole configuration, for
// Service's own use, when id may read it.
func (s *Service) getReadable(ctx context.Context, id session.Identity, name string) (admin.Repository, error) {
	if err := AuthorizeRepository(id, ActionRead, name); err != nil {
		return admin.Repository{}, err
	}
	return s.admin.Get(ctx, name)
}

// visibleEvent returns e, an audit event of repository e.Repo, as id may
// see it. Below maintainer of the repository, and without a global role,
// the event has no principal, owner, agent run or client address; a caller without a
// global role is also not told what e says of repositories it may not
// read.
func visibleEvent(id session.Identity, e meta.AuditEvent) meta.AuditEvent {
	if AuthorizeRepository(id, ActionAudit, e.Repo) != nil {
		e.Principal, e.ClientIP, e.OwnerUserID = "", "", 0
		e.AgentRun, e.AgentName, e.RunID = 0, "", ""
	}
	if !Limited(id) {
		return e
	}
	switch e.Action {
	case meta.ActionPromote:
		e.Reason = redactPromotion(id, e.Reason)
	case meta.ActionPromoteRefuse:
		// A refusal by the repository's own rules is its own business;
		// any other names the source, or another repository.
		if !strings.HasPrefix(e.Reason, "promote: repository "+e.Repo+" refuses ") {
			e.Rule, e.Reason = "", refusedPromotion(e.Reason)
		}
	case meta.ActionImport, meta.ActionImportRefuse:
		// They name the bundle or the replication source they came from,
		// and claims of other repositories.
		e.Reason = importedElsewhere[e.Action]
	}
	e.Reason = RedactReason(id, e.Reason)
	return e
}

func visibleEvents(id session.Identity, es []meta.AuditEvent) []meta.AuditEvent {
	out := make([]meta.AuditEvent, len(es))
	for i, e := range es {
		out[i] = visibleEvent(id, e)
	}
	return out
}

// unreadable stands in a reason for a repository the reader may not read.
const unreadable = "a repository you cannot read"

var importedElsewhere = map[string]string{
	meta.ActionImport:       "written by a bundle import or replication",
	meta.ActionImportRefuse: "a bundle import or replication could not write this",
}

// redactPromotion replaces the other repository of a promotion's reason,
// "<verb> <coordinates> from|to <repository>", when id may not read it.
func redactPromotion(id session.Identity, reason string) string {
	i := strings.LastIndexByte(reason, ' ')
	if i < 0 || mayReadRepository(id, reason[i+1:]) {
		return reason
	}
	return reason[:i+1] + unreadable
}

// refusedPromotion keeps the kind of a refused promotion's error only.
func refusedPromotion(reason string) string {
	for _, kind := range []string{"invalid request", "not found", "conflict"} {
		if strings.HasPrefix(reason, "promote: "+kind) {
			return "promotion refused: " + kind
		}
	}
	return "promotion refused"
}

// The parts of policy and held name reasons (internal/policy, the
// dependency-confusion rule; internal/admin, held names) that name other
// repositories, what those hold, or who decided.
var reasonRedactions = []struct {
	re   *regexp.Regexp
	with string
}{
	// The error may name the upstream; whatever follows it goes too.
	{regexp.MustCompile(`(?s)(could not decide, (?:allowed \(fail-open\)|denied \(fail-closed\))): .*`), "$1"},
	{regexp.MustCompile(`(?s)approved by \S+ \(.*\) until (\S+;)`), "approved until $1"},
	{regexp.MustCompile(`matches internal name pattern "(?:[^"\\]|\\.)*":`), "matches an internal name pattern:"},
	{regexp.MustCompile(`is claimed by hosted (?:repository|repositories) [^:]*:`), "is claimed by a hosted repository:"},
	{regexp.MustCompile(`internal name "(?:[^"\\]|\\.)*" \((?:claimed by hosted|listed in internal_names)[^)]*\)`), "an internal name"},
	{regexp.MustCompile(` \(one edit from internal name "(?:[^"\\]|\\.)*"\)`), ""},
	{regexp.MustCompile(`(approved|refused) by .* in the held names queue`), "$1 in the held names queue"},
	// Whatever other text comes to hold one.
	{regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://[^\s"]+`), "(a URL)"},
}

// RedactReason returns reason, a policy decision's or refusal's, as id may
// see it: a Limited caller is not told which repositories claim a name,
// which of their packages or which internal names a name resembles, who
// reviewed or approved it and why, or any URL.
func RedactReason(id session.Identity, reason string) string {
	if !Limited(id) {
		return reason
	}
	return Redact(reason)
}

// Redact is RedactReason for a caller known to be limited: a token that
// may not read every repository.
func Redact(reason string) string {
	for _, r := range reasonRedactions {
		reason = r.re.ReplaceAllString(reason, r.with)
	}
	return reason
}

// groupDecision is the decision e of a group's member as shown beside the
// group's package: the verdict, without the member or its rules.
func groupDecision(group string, e meta.AuditEvent) meta.AuditEvent {
	return meta.AuditEvent{ID: e.ID, Time: e.Time, Repo: group, Action: e.Action, Coordinates: e.Coordinates,
		Decision: e.Decision, DryRun: e.DryRun}
}

// OwnRole is a caller's role on one repository, as /api/v1/me shows it.
type OwnRole struct {
	Repository string `json:"repository"`
	Role       string `json:"role"`
}

// OwnRoles returns id's roles on single repositories by name: nil
// when the server has them off or id is no user's session, else never nil.
func OwnRoles(id session.Identity) []OwnRole {
	if id.RepositoryRoles == nil {
		return nil
	}
	out := make([]OwnRole, 0, len(id.RepositoryRoles))
	for name, role := range id.RepositoryRoles {
		out = append(out, OwnRole{Repository: name, Role: string(role)})
	}
	slices.SortFunc(out, func(a, b OwnRole) int { return cmp.Compare(a.Repository, b.Repository) })
	return out
}

// OwnGrant is something a caller's bindings give that a role per repository
// cannot say, as /api/v1/me shows it (ADR 0139).
type OwnGrant struct {
	// Repositories are patterns of repository names.
	Repositories []string `json:"repositories"`
	Actions      []string `json:"actions"`
	// Paths and ExcludePaths limit the grant to packages or paths; with
	// either, it counts for package clients and tokens only.
	Paths        []string `json:"paths,omitempty"`
	ExcludePaths []string `json:"exclude_paths,omitempty"`
}

// OwnGrants returns id's grants beyond OwnRoles, nil without any.
func OwnGrants(id session.Identity) []OwnGrant {
	var out []OwnGrant
	for _, g := range id.Grants {
		out = append(out, OwnGrant{Repositories: g.Repositories, Actions: g.Actions.Names(), Paths: g.Paths, ExcludePaths: g.ExcludePaths})
	}
	return out
}

// Can reports whether id may do a to repo, for a front end deciding
// whether to show a control. It is advice: the operation checks again.
func (s *Service) Can(id session.Identity, a Action, repo string) bool {
	return AuthorizeRepository(id, a, repo) == nil
}
