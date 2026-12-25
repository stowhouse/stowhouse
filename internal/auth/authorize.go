package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/inquiry"
)

// Action is what a request does to a repository, the unit of Authorize.
type Action int

// Actions.
const (
	// ActionRead lists or downloads.
	ActionRead Action = iota + 1
	// ActionWrite publishes: a new version or file, a redeploy the
	// repository's deployment policy allows, an npm dist-tag change or
	// deprecation.
	ActionWrite
	// ActionDelete unpublishes or deletes a version or file.
	ActionDelete
	// ActionAdmin administers stowhouse (the admin API decides through
	// internal/session and internal/api; a repository handler never asks
	// for it, and Authorize grants it to admin tokens only).
	ActionAdmin
	// ActionReplicate reads a hosted repository's replication feed and
	// the blobs it references (ADR 0045): everything stored, whatever
	// the repository's read-time policy would serve. It needs the
	// replicate scope; read does not imply it, nor does anonymous read.
	ActionReplicate
)

func (a Action) String() string {
	switch a {
	case ActionRead:
		return "read"
	case ActionWrite:
		return "write"
	case ActionDelete:
		return "delete"
	case ActionAdmin:
		return "admin"
	case ActionReplicate:
		return "replicate"
	}
	return fmt.Sprintf("action %d", int(a))
}

// Errors from Authorize, each wrapped by a *DeniedError.
var (
	// ErrUnauthenticated means the request presented no credentials and
	// needs some: answer 401 with a challenge.
	ErrUnauthenticated = errors.New("auth: authentication required")
	// ErrForbidden means the request's token does not grant the action:
	// answer 403.
	ErrForbidden = errors.New("auth: not permitted")
)

// DeniedError is the error of a refused authorization. It wraps
// ErrUnauthenticated or ErrForbidden. Its message names the principal, the
// repository, the action and the path, never a credential.
type DeniedError struct {
	// Principal is the token name, or Anonymous.
	Principal string
	// Repo is the repository, or "" for the metrics endpoint.
	Repo   string
	Action Action
	// Path is the package path the action was asked for, or "".
	Path string
	// user is whether Principal is a user's session, not a token.
	user bool
	err  error
}

// DeniedUser is the refusal of a signed-in user: the front ends that
// decide by a session's roles return it where Authorize returns its own.
func DeniedUser(principal, repo string, action Action, path string) *DeniedError {
	return &DeniedError{Principal: principal, Repo: repo, Action: action, Path: path, user: true, err: ErrForbidden}
}

func (e *DeniedError) Error() string {
	what := e.Action.String()
	if e.Path != "" {
		what += fmt.Sprintf(" %q", e.Path)
	}
	if errors.Is(e.err, ErrUnauthenticated) {
		return fmt.Sprintf("auth: %s in repository %q needs credentials", what, e.Repo)
	}
	if e.user {
		return fmt.Sprintf("auth: you may not %s in repository %q", what, e.Repo)
	}
	return fmt.Sprintf("auth: token %q may not %s in repository %q", e.Principal, what, e.Repo)
}

// Unwrap returns ErrUnauthenticated or ErrForbidden.
func (e *DeniedError) Unwrap() error { return e.err }

// Status is the HTTP status of the refusal: 401 or 403.
func (e *DeniedError) Status() int {
	if errors.Is(e.err, ErrUnauthenticated) {
		return http.StatusUnauthorized
	}
	return http.StatusForbidden
}

// Identity is who a request authenticated as: a token, or anonymous (the
// zero Identity). Only this package builds a token's Identity, so an
// Identity in a request context is one a guard checked.
type Identity struct {
	e *entry
}

// Name is the principal: the token name, or Anonymous.
func (id Identity) Name() string {
	if id.e == nil {
		return Anonymous
	}
	return id.e.name
}

// OwnerUserID is the user who owns the robot token (ADR 0062); 0 for a
// service token, a configuration token, a federated workload and
// anonymous.
func (id Identity) OwnerUserID() int64 {
	if id.e == nil {
		return 0
	}
	return id.e.owner
}

// ProvisionsOnly reports whether the identity is a token for an identity
// provider's provisioning client (ADR 0141): a configuration token or a
// service token whose one scope is scim. A token with any other scope,
// the admin scope too, is none, so that what provisions can do nothing
// else and nothing else can provision; neither is a personal token, a
// workload, an agent run or a signed-in person.
func (id Identity) ProvisionsOnly() bool {
	e := id.e
	return e != nil && !e.user && e.owner == 0 && e.workload == nil && e.run == (audit.Run{}) && e.rights.held == scopeSCIM
}

// IsAnonymous reports whether the request presented no credentials.
func (id Identity) IsAnonymous() bool { return id.e == nil }

// isUser reports whether the identity is a signed-in person's (WithUser).
func (id Identity) isUser() bool { return id.e != nil && id.e.user }

// WithUser returns ctx carrying the identity of a signed-in person: the
// principal a session acts as, with rights, which are those of a personal
// token of theirs that was given everything (NewOwnerRights). A repository
// handler answers a request with it as it answers one that presented that
// token, and records principal. The web UI's upload (ADR 0084) uses it, and
// the evaluation of a refused version (ADR 0105), which records nothing,
// both after the session middleware accepted the request.
func WithUser(ctx context.Context, principal string, rights OwnerRights) context.Context {
	e := newRightsEntry(principal, rights.r, nil)
	e.user = true
	return withIdentity(ctx, Identity{e: e})
}

type identityKey struct{}

// identityFrom returns the Identity a guard stored in ctx, if any.
func identityFrom(ctx context.Context) (Identity, bool) {
	id, ok := ctx.Value(identityKey{}).(Identity)
	return id, ok
}

// IdentityFrom returns the Identity a guard stored in ctx; a context that
// never passed through one is anonymous.
func IdentityFrom(ctx context.Context) Identity {
	id, _ := identityFrom(ctx)
	return id
}

// Authenticated returns the Identity a guard or WithIdentity stored in ctx,
// and whether there is one: false for a request nothing has authenticated
// yet.
func Authenticated(ctx context.Context) (Identity, bool) { return identityFrom(ctx) }

type readAuthorizedKey struct{}

// readAuthorization is what WithReadAuthorized stores: reads of member
// are decided as reads of group.
type readAuthorization struct{ member, group string }

// WithReadAuthorized returns ctx marking reads of repository member as
// reads of repository group: a group handler calls it on the request it
// hands a member, after authorizing ActionRead on the group itself (with
// the package path). The principal may read every member of a group it
// may read, as in Nexus, and no more of it than of the group: a member
// asked for a path, or filtering a listing, decides as if the principal
// read that path in the group, so a token scoped to paths of the group
// sees the same paths through every member. Neither the member's guard nor
// AuthorizeRequest(ActionRead) on member checks member's own grants.
// Writes and deletes are never marked: routed to a group's writable
// member, they are authorized against that member.
func WithReadAuthorized(ctx context.Context, member, group string) context.Context {
	return context.WithValue(ctx, readAuthorizedKey{}, readAuthorization{member: member, group: group})
}

// ReadAuthorizedBy returns the group whose read rights ctx gives reads of
// repository repo (see WithReadAuthorized): whether repo is answering a
// group's read, and which group's.
func ReadAuthorizedBy(ctx context.Context, repo string) (group string, ok bool) {
	return readAuthorizedAs(ctx, repo)
}

// readAuthorizedAs returns the group whose read rights ctx gives reads of
// repo, if any.
func readAuthorizedAs(ctx context.Context, repo string) (string, bool) {
	ra, ok := ctx.Value(readAuthorizedKey{}).(readAuthorization)
	if !ok || ra.member != repo {
		return "", false
	}
	return ra.group, true
}

// Authorize is the one authorization rule for repository requests: it
// returns nil when id may do action to path in repository repo, and a
// *DeniedError otherwise. A nil Authenticator (a handler mounted without
// authentication, as in format tests) allows everything.
//
//   - Anonymous (no credentials): ActionRead when anonymous read is on for
//     repo (SetAnonymousRead); anything else is ErrUnauthenticated (401).
//   - A token with the admin scope (whose repositories are always "*")
//     may do every action everywhere: the admin API can grant itself any
//     token, so withholding repository actions from an admin protects
//     nothing.
//   - Any other token needs the action's scope (read, write, delete) on
//     repo, from a grant that names it or "*". With path patterns
//     (Token.Paths, config.MatchPathPattern), path must match one of them. Path "" (a
//     request about the repository rather than one package, such as an
//     index) passes for ActionRead; for ActionWrite and ActionDelete,
//     which always name what they change, it is refused whatever the
//     patterns (even none, or "**", which matches ""), so a handler that
//     failed to pass the path fails closed. A refusal is ErrForbidden
//     (403), except that with anonymous read on for repo a token is never
//     refused ActionRead: it could read anonymously anyway.
//   - ActionReplicate (ADR 0045) needs the replicate scope, path "" and a
//     token with no path patterns; anonymous read never grants it.
//
// Callers pass the path patterns apply to: the npm package name with its
// scope, the normalized PyPI project name, the generic file path.
// Proxy repositories pass "" for reads (path patterns restrict reads of
// hosted content only); writes and deletes always pass a path.
func (a *Authenticator) Authorize(id Identity, repo string, action Action, path string) error {
	return a.authorize(id, repo, action, path, "")
}

// authorize is Authorize. member, when not "", is the member of the group
// repo that a marked read asks (WithReadAuthorized): what the token's own
// grants on the group do not allow is then allowed only if the member is
// open to anonymous reads as well as the group.
func (a *Authenticator) authorize(id Identity, repo string, action Action, path, member string) error {
	if a == nil {
		return nil
	}
	e := id.e
	anonymous := action == ActionRead && a.anonymousRead(repo) && (member == "" || a.anonymousRead(member))
	deny := func(err error) error {
		return &DeniedError{Principal: id.Name(), Repo: repo, Action: action, Path: path, user: id.isUser(), err: err}
	}
	if action < ActionRead || action > ActionReplicate {
		return deny(ErrForbidden)
	}
	if e == nil {
		if anonymous {
			return nil
		}
		return deny(ErrUnauthenticated)
	}
	if e.allows(repo, action, path) {
		return nil
	}
	if anonymous {
		return nil
	}
	return deny(ErrForbidden)
}

// ReadableRepositories returns the repositories id may be allowed to read,
// for a query to leave the others out, or nil when that may be any: those
// its token reads and those open to anonymous reads. It leaves path patterns
// out: Authorize decides on what the query returns.
func (a *Authenticator) ReadableRepositories(id Identity) []string {
	if a == nil {
		return nil
	}
	out := []string{}
	if id.e != nil {
		own := id.e.rights.readable(maps.Keys(a.openRepositories()))
		if own == nil {
			return nil
		}
		out = append(out, own...)
	}
	for repo, open := range a.openRepositories() {
		if open {
			out = append(out, repo)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// ReadsWhole reports whether id may read every path of repository repo, now
// and whatever is published to it: where a decision is made on a repository
// rather than on each path (a query's relations, ADR 0145), only such a
// repository counts. It is false for a token limited to paths even when its
// patterns match everything there is, and for a person whose only grants on
// repo are limited to paths. Whoever ReadsWhole is true for, Authorize
// allows to read each path of repo.
func (a *Authenticator) ReadsWhole(id Identity, repo string) bool {
	if a == nil || a.anonymousRead(repo) {
		return true
	}
	e := id.e
	if e == nil {
		return false
	}
	if e.rights.registryWide(scopeAdmin) {
		return true
	}
	if len(e.paths) > 0 || len(e.ceiling) > 0 {
		return false
	}
	if e.rights.on(repo).hasAny(scopeRead) {
		return true
	}
	for i := range e.rights.scoped {
		if g := &e.rights.scoped[i]; g.scopes.hasAny(scopeRead) && g.Whole() && g.OnRepository(repo) {
			return true
		}
	}
	return false
}

// ReadPrefixes returns prefixes that between them start every path id may
// read in repository repo, for a listing to look nowhere else: the literal
// starts of its token's path patterns, sorted, none starting another; one
// "" when any path may be readable, and none when id may not read repo at
// all. It is a bound, not a decision: Authorize decides on each path.
func (a *Authenticator) ReadPrefixes(id Identity, repo string) []string {
	if a.Authorize(id, repo, ActionRead, "") != nil {
		return nil
	}
	if a == nil || id.e == nil || len(id.e.readPatterns()) == 0 || a.anonymousRead(repo) || id.e.rights.registryWide(scopeAdmin) {
		return []string{""}
	}
	starts := make([]string, 0, len(id.e.readPatterns()))
	for _, p := range id.e.readPatterns() {
		if i := strings.IndexAny(p, `*?[\`); i >= 0 {
			whole := strings.HasPrefix(p[i:], config.AnySegments)
			if p = p[:i]; whole {
				p = strings.TrimSuffix(p, "/") // "team/**" matches "team" too
			}
		}
		starts = append(starts, p)
	}
	slices.Sort(starts)
	out := starts[:0]
	for _, p := range starts {
		if len(out) == 0 || !strings.HasPrefix(p, out[len(out)-1]) {
			out = append(out, p)
		}
	}
	return out
}

// AuthorizeRequest is Authorize for the Identity in r's context, which a
// guard stored there, except that ActionRead on a repository the request
// is marked WithReadAuthorized for is decided as ActionRead on the group
// that marked it, with the same path. A read allowed only because the group
// is open to anonymous reads needs the member to be open too: a group with a
// closed member is closed (config.AnonymousReadFor), and this holds that
// also while the set of repositories is being replaced.
func (a *Authenticator) AuthorizeRequest(r *http.Request, repo string, action Action, path string) error {
	if action == ActionRead {
		if group, ok := readAuthorizedAs(r.Context(), repo); ok {
			return a.authorize(IdentityFrom(r.Context()), group, action, path, repo)
		}
	}
	return a.Authorize(IdentityFrom(r.Context()), repo, action, path)
}

// Deny answers a request Authorize or AuthorizeRequest refused, with the
// error's status: 401 with a Basic challenge, or 403 naming the principal
// and what it may not do. It observes the refusal under repo and logs a
// 403 at INFO, neither for a question about policy (package inquiry). Any
// error that is not a *DeniedError is answered 403.
func (a *Authenticator) Deny(w http.ResponseWriter, r *http.Request, repo string, err error) {
	a.deny(w, r, repo, repo, err)
}

// DenyRepository is Deny for a route that authorizes before it knows
// whether the repository exists: one that is not served is answered and
// logged alike, but observed under "", so that requests cannot add values
// of the metric's label.
func (a *Authenticator) DenyRepository(w http.ResponseWriter, r *http.Request, err *DeniedError, served bool) {
	observed := ""
	if served {
		observed = err.Repo
	}
	a.deny(w, r, err.Repo, observed, err)
}

// deny is Deny, observed under observed.
func (a *Authenticator) deny(w http.ResponseWriter, r *http.Request, repo, observed string, err error) {
	var de *DeniedError
	if !errors.As(err, &de) {
		de = &DeniedError{Principal: Principal(r.Context()), Repo: repo, err: ErrForbidden}
	}
	if de.Status() == http.StatusUnauthorized {
		a.refuse(w, r, observed, ReasonMissing, http.StatusUnauthorized, "")
		return
	}
	attrs := []slog.Attr{slog.String("repo", repo), slog.String("client_ip", audit.ClientIP(r, a.trusted)),
		slog.String("reason", ReasonForbidden), slog.String("principal", de.Principal)}
	if de.Action != 0 {
		attrs = append(attrs, slog.String("action", de.Action.String()))
	}
	if de.Path != "" {
		attrs = append(attrs, slog.String("path", de.Path))
	}
	if !inquiry.Active(r.Context()) {
		a.log.LogAttrs(r.Context(), slog.LevelInfo, "auth: refused", attrs...)
	}
	who := fmt.Sprintf("token %q", de.Principal)
	if de.user {
		who = "you"
	}
	var msg string
	switch {
	case repo == "":
		msg = fmt.Sprintf("token %q is not granted read on every repository", de.Principal)
	case de.Path != "":
		msg = fmt.Sprintf("%s may not %s %q in this repository", who, de.Action, de.Path)
	case de.Action != 0:
		msg = fmt.Sprintf("%s may not %s this repository", who, de.Action)
	default:
		msg = fmt.Sprintf("token %q is not permitted here", de.Principal)
	}
	a.refuse(w, r, observed, ReasonForbidden, http.StatusForbidden, msg)
}
