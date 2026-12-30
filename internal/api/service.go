// Package api is the admin API (ADR 0015): JSON under /api/v1 over the
// repository service layer (internal/admin) and the metadata store, for
// automation with a bearer token that has the admin scope and for signed-in
// browsers with a session cookie (internal/session).
//
// Authorization is decided in one place, Authorize (and, for the operations
// on one repository's content that a role on that repository allows,
// AuthorizeRepository), and every operation of Service calls it before
// doing anything else. The HTTP handlers in this
// package and the web UI both call Service in process, so neither front end
// has a path to a repository write, an export or a read that skips the
// check: the UI's lack of edit controls for a viewer is a convenience, the
// 403 from Service is the rule.
//
// Service returns errors that Status maps to an HTTP status and the field
// at fault, so the JSON API and the UI agree on what each failure means:
//
//   - 400: validation (config.ErrInvalid, the field from config.FieldError,
//     including a name taken by a repository in the configuration file,
//     which is a property of the request the merged validation reports on
//     "name", like any other invalid name), a malformed query parameter or
//     If-Match header, or an undecodable body.
//   - 403: the caller's role does not allow the operation (ErrForbidden).
//   - 404: no such repository (or, for a caller limited to roles on
//     single repositories, none it may read), rule, change, robot token, federation
//     rule, held name, user or role binding; for the hosted
//     content operations also a repository that is not hosted, and a
//     package, version or file the repository does not hold.
//   - 409: a create of a name that exists (for a robot token, also one
//     revoked), a write to a repository, rule or federation rule
//     in the configuration file (read-only here), a write while runtime
//     repositories are disabled, a delete of a rule that runtime
//     repositories name (admin.InUseError; the message names them), a
//     delete of a repository that runtime groups name
//     (admin.MemberInUseError), or an update of one to a format or type
//     those groups cannot serve (admin.MemberMismatchError), or a delete
//     of an npm tarball as a file (admin.ErrVersionedFile).
//   - 412: an update, delete or restore whose If-Match version is no
//     longer current (ErrStale): the representation the caller read has
//     changed, which is precisely RFC 9110's Precondition Failed.
//   - 428: an update or delete without If-Match, or a restore over an
//     object that exists without it (RFC 6585): writes must say which
//     version they replace, so that two admins cannot silently overwrite
//     each other.
//
// Rules have their own sentinels (ErrRuleStale, ErrRulePreconditionRequired
// and admin's rule errors), which wrap the general ones, so each status is
// the same for both kinds and only the message says "rule"; federation
// rules likewise (ErrFederationStale, ErrFederationPreconditionRequired).
//
// Anything else is a 500 whose details go to the log, never to the caller,
// so no SQL, connection string or secret reaches a response.
package api

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/admin"
	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/oidc"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/sbom"
	"github.com/stowhouse/stowhouse/internal/session"
	"github.com/stowhouse/stowhouse/internal/trash"
)

// Page sizes.
const (
	// DefaultPageLimit is the page size of package and audit listings
	// without a limit.
	DefaultPageLimit = 50
	// MaxPageLimit is the largest page size a caller may ask for.
	MaxPageLimit = 500
	// recentDecisions is how many of a package's latest decision events its
	// versions view reads.
	recentDecisions = meta.RecentDecisions
)

var (
	// ErrForbidden is wrapped by errors for an operation the caller's role
	// does not allow.
	ErrForbidden = errors.New("not allowed for your role")
	// ErrStale is wrapped by errors for an update or delete whose expected
	// version is no longer current.
	ErrStale = errors.New("repository changed since it was read; fetch it again and retry with its current version")
	// ErrPreconditionRequired is wrapped by errors for an update or delete
	// without an expected version.
	ErrPreconditionRequired = errors.New("If-Match with the repository's version (its ETag) is required")
	// ErrRuleStale is ErrStale for a rule. It wraps ErrStale.
	ErrRuleStale error = &kindError{"rule changed since it was read; fetch it again and retry with its current version", ErrStale}
	// ErrRulePreconditionRequired is ErrPreconditionRequired for a rule. It
	// wraps ErrPreconditionRequired.
	ErrRulePreconditionRequired error = &kindError{"If-Match with the rule's version (its ETag) is required", ErrPreconditionRequired}
)

// kindError is a sentinel error of one kind of object that matches the
// general sentinel it refines.
type kindError struct {
	msg  string
	base error
}

func (e *kindError) Error() string { return e.msg }
func (e *kindError) Unwrap() error { return e.base }

// InvalidError is a malformed request parameter, located by Field (a query
// parameter or header name). It wraps config.ErrInvalid so that Status
// treats it like a validation error.
type InvalidError struct {
	Field string
	Msg   string
}

func (e *InvalidError) Error() string { return e.Field + ": " + e.Msg }

// Unwrap returns config.ErrInvalid.
func (e *InvalidError) Unwrap() error { return config.ErrInvalid }

// Action is a kind of operation, the unit of authorization.
type Action int

// Actions.
const (
	// ActionRead is every read but the audit log: repositories, rules,
	// their history and the changes log, packages, versions and the OSV
	// feed state.
	ActionRead Action = iota
	// ActionWrite creates, replaces, deletes or restores a runtime
	// repository or rule.
	ActionWrite
	// ActionExport exports the runtime repositories or rules as
	// configuration.
	ActionExport
	// ActionTokens creates, rotates or revokes a robot token, anyone's. Listing them
	// is ActionRead: a listing holds no secret. AuthorizeTokens adds what
	// people may do with their own.
	ActionTokens
	// ActionDeleteContent deletes a version or file of a hosted
	// repository. Listing them is ActionRead.
	ActionDeleteContent
	// ActionPromote promotes a version into a hosted repository. Taking
	// it out of its source (a move) is ActionDeleteContent there.
	ActionPromote
	// ActionPublish uploads files into a hosted repository in the web UI
	// (ADR 0084). It is what a token's write scope allows, and a user's
	// rights as a token's owner (auth.NewOwnerRights) must agree with it.
	ActionPublish
	// ActionAudit reads the audit log, which names who did what from
	// which address. A viewer may; below that it takes a role on the
	// repository (AuthorizeRepository).
	ActionAudit
	// ActionGC starts a blob garbage collection run. Reading the runs'
	// reports is ActionRead.
	ActionGC
	// ActionFederation creates, replaces or deletes a runtime federation
	// rule. Listing them is ActionRead: a rule holds no secret.
	ActionFederation
	// ActionRetention starts a retention run. Reading the runs' reports
	// is ActionRead.
	ActionRetention
	// ActionReconcileUsage runs the storage usage reconcile (ADR 0044).
	// Reading usage is ActionRead.
	ActionReconcileUsage
	// ActionReviewNames approves or refuses a name a dependency-confusion
	// rule held (ADR 0032, as amended). Reading the queue is ActionRead.
	ActionReviewNames
	// ActionScan asks for a full vulnerability rescan (ADR 0055). Reading
	// findings is ActionRead.
	ActionScan
	// ActionApprovals adds, changes or revokes a runtime policy approval
	// (ADR 0052). Reading them is ActionRead.
	ActionApprovals
	// ActionUsers lists, reads, disables or enables users (ADR 0062). Unlike the
	// other reads, listing users is for admins only: the list names every
	// person who signs in.
	ActionUsers
	// ActionInvalidateCache makes a proxy's cached upstream metadata
	// expired (ADR 0064). It is registry-wide like the settings: no
	// repository role has it (ADR 0063).
	ActionInvalidateCache
	// ActionRoleBindings lists, creates, changes or deletes role bindings
	// (ADR 0063). Like ActionUsers its reads are for admins only: the list
	// says who may do what.
	ActionRoleBindings
	// ActionWebhooks sends a test event or a delivery again (ADR 0068).
	// Reading webhooks and deliveries is ActionAudit: a delivery says who
	// did what.
	ActionWebhooks
	// ActionJobs starts a background job ahead of its schedule (ADR 0116).
	// Listing the jobs is ActionRead.
	ActionJobs
	// ActionAnnotate changes the properties of a version or file of a
	// hosted repository (ADR 0139). A publisher of the repository may, as
	// before, and a custom role can allow it without publishing.
	ActionAnnotate
	// ActionAccess lists, creates, changes or deletes groups of users and
	// custom roles (ADR 0139). Like ActionRoleBindings its reads are for
	// admins only: they say who may do what.
	ActionAccess
	// ActionProjects makes, changes or deletes projects and assigns
	// repositories to them (ADR 0156). What a project's administrator may
	// do in their project is decided by authorizeProject.
	ActionProjects
	// ActionLogLevel changes the level of the operational log at runtime
	// (ADR 0155). Reading it is ActionRead, like the settings.
	ActionLogLevel
)

func (a Action) String() string {
	switch a {
	case ActionRead:
		return "read"
	case ActionWrite:
		return "change repositories or rules"
	case ActionExport:
		return "export repositories or rules"
	case ActionTokens:
		return "create or revoke tokens"
	case ActionDeleteContent:
		return "delete hosted content"
	case ActionPromote:
		return "promote"
	case ActionPublish:
		return "publish"
	case ActionAudit:
		return "read the audit log"
	case ActionGC:
		return "run garbage collection"
	case ActionFederation:
		return "change federation rules"
	case ActionRetention:
		return "run retention"
	case ActionReconcileUsage:
		return "reconcile storage usage"
	case ActionReviewNames:
		return "approve or refuse held names"
	case ActionScan:
		return "start a vulnerability rescan"
	case ActionApprovals:
		return "add, change or revoke policy approvals"
	case ActionUsers:
		return "list, disable or enable users"
	case ActionInvalidateCache:
		return "invalidate a proxy's cache"
	case ActionWebhooks:
		return "send webhook deliveries"
	case ActionJobs:
		return "start a background job"
	case ActionRoleBindings:
		return "list or change role bindings"
	case ActionAnnotate:
		return "change properties"
	case ActionAccess:
		return "list or change groups of users or custom roles"
	case ActionProjects:
		return "make or change projects"
	case ActionLogLevel:
		return "change the log level"
	}
	return fmt.Sprintf("action %d", int(a))
}

// Authorize is the one authorization rule of the admin API and web UI: an
// admin may do everything, a viewer may only read, and anyone else (role
// none, an unknown role) nothing. It is about the registry as a whole:
// roles on single repositories (ADR 0063) count only in
// AuthorizeRepository, so an endpoint that does not ask that one refuses a
// caller who has nothing else. It returns nil or an error wrapping
// ErrForbidden.
func Authorize(id session.Identity, a Action) error {
	switch {
	case id.Principal == "":
	case id.Role == oidc.RoleAdmin:
		return nil
	case id.Role == oidc.RoleViewer && (a == ActionRead || a == ActionAudit):
		return nil
	}
	return fmt.Errorf("api: %s may not %s: %w", cmp.Or(string(id.Role), "an unidentified caller"), a, ErrForbidden)
}

// Store is the part of the metadata store the API reads.
type Store interface {
	meta.Packages
	meta.DownloadCounts
	meta.SBOMs
	meta.SBOMIndex
	ListVEX(ctx context.Context, f meta.VEXFilter) ([]meta.VEXDocument, error)
	ListRepositoryFindings(ctx context.Context, f meta.RepositoryFindingFilter) ([]meta.RepositoryFinding, error)
	SummarizeFindings(ctx context.Context, repos []meta.SBOMRepo, scanners []string) (meta.FindingSummary, error)
	CountPromoteRefusals(ctx context.Context, repos, rules []string, since time.Time) (int64, error)
	ListScanResults(ctx context.Context, ids []int64) ([]meta.ScanResult, error)
	ListInspections(ctx context.Context, f meta.InspectionFilter) ([]meta.Inspection, error)
	CountInspections(ctx context.Context) (map[string]int64, error)
	sbom.Content
	SearchPackages(ctx context.Context, q meta.SearchQuery) ([]meta.SearchEntry, error)
	meta.Assets
	ListAudit(ctx context.Context, f meta.AuditFilter) ([]meta.AuditEvent, error)
	ListRefused(ctx context.Context, f meta.RefusedFilter) (meta.RefusedVersions, error)
	GetFeedState(ctx context.Context, ecosystem string) (meta.FeedState, error)
	GetVulnerabilityFeed(ctx context.Context, ecosystem string) (meta.FeedState, error)
	VulnerabilitiesFor(ctx context.Context, ecosystem, name string) ([]meta.VulnerabilityRecord, error)
	ListAdvisedCachedVersions(ctx context.Context, f meta.AdvisedVersionFilter) ([]meta.CachedVersion, error)
	meta.LicenceReport
	policy.ExploitStore
}

// Service is every admin API operation, authorized. It is safe for
// concurrent use.
type Service struct {
	cfg   *config.Config
	admin *admin.Service
	store Store
	// exploits reads what the exploit feeds say about listed findings.
	exploits *policy.ExploitSource
	// evaluator is nil until SetEvaluator.
	evaluator Evaluator
	// licenceReads holds one value for each page of the licence report
	// being read.
	licenceReads chan struct{}
	// trash is the trash can (ADR 0137), nil until SetTrash: its
	// operations then answer ErrTrashUnavailable.
	trash Trash
}

// NewService returns a Service over the repository service a and the
// store.
func NewService(cfg *config.Config, a *admin.Service, store Store) (*Service, error) {
	if cfg == nil || a == nil || store == nil {
		return nil, errors.New("api: NewService needs a config, an admin service and a store")
	}
	return &Service{cfg: cfg, admin: a, store: store,
		exploits: policy.NewExploitSource(store, exploitFeedTTL, time.Now), licenceReads: make(chan struct{}, maxLicenceReads)}, nil
}

// Me returns who the caller is. Every identified caller may ask.
func (s *Service) Me(id session.Identity) session.Identity { return id }

// CanWrite reports whether id may change repositories, for a front end
// deciding whether to show edit controls. It is advice: the writes check
// again.
func (s *Service) CanWrite(id session.Identity) bool { return Authorize(id, ActionWrite) == nil }

// ListRepositories returns every repository: the file's, then the runtime
// ones. A Limited caller gets those it may read, each with its name, format
// and type only.
func (s *Service) ListRepositories(ctx context.Context, id session.Identity) ([]admin.Repository, error) {
	if err := authorizeSome(id); err != nil {
		return nil, err
	}
	all, err := s.admin.List(ctx)
	if err != nil {
		return all, err
	}
	return listedRepositories(id, all), nil
}

// listedRepositories returns those of all (admin.Service.List) that
// ListRepositories shows id, as it shows them.
func listedRepositories(id session.Identity, all []admin.Repository) []admin.Repository {
	if !Limited(id) {
		return all
	}
	out, seen := []admin.Repository{}, map[string]bool{}
	for _, r := range all {
		// The first of a name is the one served (repositoriesByName).
		if !seen[r.Name] && mayReadRepository(id, r.Name) {
			seen[r.Name] = true
			out = append(out, limitedRepository(r))
		}
	}
	return out
}

// GetRepository returns one repository; a Limited caller gets its name,
// format and type only.
func (s *Service) GetRepository(ctx context.Context, id session.Identity, name string) (admin.Repository, error) {
	r, err := s.getReadable(ctx, id, name)
	if err != nil {
		return admin.Repository{}, err
	}
	if Limited(id) {
		r = limitedRepository(r)
	}
	return r, nil
}

// CreateRepository creates a runtime repository.
func (s *Service) CreateRepository(ctx context.Context, id session.Identity, spec config.Repository) (admin.Repository, error) {
	if err := Authorize(id, ActionWrite); err != nil {
		return admin.Repository{}, err
	}
	return s.admin.Create(ctx, id.Principal, spec)
}

// UpdateRepository replaces the runtime repository name, which must be at
// version (> 0).
func (s *Service) UpdateRepository(ctx context.Context, id session.Identity, name string, version int64, spec config.Repository) (admin.Repository, error) {
	if err := Authorize(id, ActionWrite); err != nil {
		return admin.Repository{}, err
	}
	if version <= 0 {
		return admin.Repository{}, fmt.Errorf("api: update %q: %w", name, ErrPreconditionRequired)
	}
	r, err := s.admin.Update(ctx, id.Principal, name, version, spec)
	return r, stale(err)
}

// DeleteRepository deletes the runtime repository name, which must be at
// version (> 0).
func (s *Service) DeleteRepository(ctx context.Context, id session.Identity, name string, version int64) error {
	if err := Authorize(id, ActionWrite); err != nil {
		return err
	}
	if version <= 0 {
		return fmt.Errorf("api: delete %q: %w", name, ErrPreconditionRequired)
	}
	return stale(s.admin.Delete(ctx, id.Principal, name, version))
}

// stale marks a lost version check of an update or delete as ErrStale, or
// ErrRuleStale for a rule.
func stale(err error) error {
	switch {
	case errors.Is(err, admin.ErrRuleConflict):
		return fmt.Errorf("%w: %w", ErrRuleStale, err)
	case errors.Is(err, admin.ErrConflict):
		return fmt.Errorf("%w: %w", ErrStale, err)
	}
	return err
}

// ListRules returns every policy rule: the file's, then the runtime ones.
func (s *Service) ListRules(ctx context.Context, id session.Identity) ([]admin.Rule, error) {
	if err := Authorize(id, ActionRead); err != nil {
		return nil, err
	}
	return s.admin.ListRules(ctx)
}

// GetRule returns one rule.
func (s *Service) GetRule(ctx context.Context, id session.Identity, name string) (admin.Rule, error) {
	if err := Authorize(id, ActionRead); err != nil {
		return admin.Rule{}, err
	}
	return s.admin.GetRule(ctx, name)
}

// CreateRule creates a runtime rule.
func (s *Service) CreateRule(ctx context.Context, id session.Identity, spec config.Rule) (admin.Rule, error) {
	if err := Authorize(id, ActionWrite); err != nil {
		return admin.Rule{}, err
	}
	return s.admin.CreateRule(ctx, id.Principal, spec)
}

// UpdateRule replaces the runtime rule name, which must be at version
// (> 0).
func (s *Service) UpdateRule(ctx context.Context, id session.Identity, name string, version int64, spec config.Rule) (admin.Rule, error) {
	if err := Authorize(id, ActionWrite); err != nil {
		return admin.Rule{}, err
	}
	if version <= 0 {
		return admin.Rule{}, fmt.Errorf("api: update rule %q: %w", name, ErrRulePreconditionRequired)
	}
	r, err := s.admin.UpdateRule(ctx, id.Principal, name, version, spec)
	return r, stale(err)
}

// DeleteRule deletes the runtime rule name, which must be at version
// (> 0). A rule runtime repositories name is not deleted (an
// *admin.InUseError).
func (s *Service) DeleteRule(ctx context.Context, id session.Identity, name string, version int64) error {
	if err := Authorize(id, ActionWrite); err != nil {
		return err
	}
	if version <= 0 {
		return fmt.Errorf("api: delete rule %q: %w", name, ErrRulePreconditionRequired)
	}
	return stale(s.admin.DeleteRule(ctx, id.Principal, name, version))
}

// RuleHistory returns up to limit changes of the rule name, newest first.
// A name that is neither a rule now nor has any history is not found.
func (s *Service) RuleHistory(ctx context.Context, id session.Identity, name string, limit int) ([]admin.RuleChange, error) {
	if err := Authorize(id, ActionRead); err != nil {
		return nil, err
	}
	changes, err := s.admin.RuleHistory(ctx, name, limit)
	if err != nil || len(changes) > 0 {
		return changes, err
	}
	if _, err := s.admin.GetRule(ctx, name); err != nil {
		return nil, err
	}
	return changes, nil
}

// ExportRules returns the runtime rules as a configuration file's policy:
// block (admins only, as Export).
func (s *Service) ExportRules(ctx context.Context, id session.Identity) ([]byte, error) {
	if err := Authorize(id, ActionExport); err != nil {
		return nil, err
	}
	return s.admin.ExportRules(ctx)
}

// PreviewFileRule validates spec as an edit of the configuration file rule
// name and returns it as the file's YAML with a diff against the rule now
// (admins only, as a write). Nothing is stored or audited: a file rule
// changes only when the file does.
func (s *Service) PreviewFileRule(ctx context.Context, id session.Identity, name string, spec config.Rule) (admin.FileRuleEdit, error) {
	if err := Authorize(id, ActionWrite); err != nil {
		return admin.FileRuleEdit{}, err
	}
	return s.admin.PreviewFileRule(ctx, name, spec)
}

// ChangeDetail returns the change changeID of the runtime object of kind
// (meta.ChangeKindRepository or meta.ChangeKindRule) named name, with the
// previous version and the diff between them.
func (s *Service) ChangeDetail(ctx context.Context, id session.Identity, kind, name string, changeID int64) (admin.ChangeDetail, error) {
	if err := Authorize(id, ActionRead); err != nil {
		return admin.ChangeDetail{}, err
	}
	return s.admin.ChangeDetail(ctx, kind, name, changeID)
}

// RestoreRepository writes the specification of change changeID of the
// runtime repository name back. When the repository exists, version must
// be its current version (> 0, else ErrPreconditionRequired); when it was
// deleted, version must be 0 and the restore creates it. created reports
// which happened.
func (s *Service) RestoreRepository(ctx context.Context, id session.Identity, name string, changeID, version int64) (r admin.Repository, created bool, err error) {
	if err := Authorize(id, ActionWrite); err != nil {
		return admin.Repository{}, false, err
	}
	r, created, err = s.admin.RestoreRepository(ctx, id.Principal, name, changeID, version)
	if errors.Is(err, admin.ErrVersionRequired) {
		// It exists: restoring over it needs its version.
		return r, false, fmt.Errorf("api: restore %q: %w: %w", name, ErrPreconditionRequired, err)
	}
	return r, created, stale(err)
}

// RestoreRule is RestoreRepository for a runtime rule.
func (s *Service) RestoreRule(ctx context.Context, id session.Identity, name string, changeID, version int64) (r admin.Rule, created bool, err error) {
	if err := Authorize(id, ActionWrite); err != nil {
		return admin.Rule{}, false, err
	}
	r, created, err = s.admin.RestoreRule(ctx, id.Principal, name, changeID, version)
	if errors.Is(err, admin.ErrVersionRequired) {
		return r, false, fmt.Errorf("api: restore rule %q: %w: %w", name, ErrRulePreconditionRequired, err)
	}
	return r, created, stale(err)
}

// ChangesQuery selects a page of the global changes log, newest first.
type ChangesQuery struct {
	// Kind is meta.ChangeKindRepository, meta.ChangeKindRule, or "" for
	// both.
	Kind string
	// Before is the cursor: only changes after it in the log (older ones).
	// The zero cursor starts at the newest.
	Before meta.RuntimeChangeCursor
	// Limit is the page size; 0 means DefaultPageLimit.
	Limit int
}

// ChangesPage is one page of the global changes log.
type ChangesPage struct {
	Changes []admin.ChangeEntry
	// Next is the cursor of the next page (its Before), or the zero cursor
	// on the last page.
	Next meta.RuntimeChangeCursor
}

// Changes returns a page of the changes of runtime repositories and rules,
// newest first.
func (s *Service) Changes(ctx context.Context, id session.Identity, q ChangesQuery) (ChangesPage, error) {
	if err := Authorize(id, ActionRead); err != nil {
		return ChangesPage{}, err
	}
	limit, err := pageLimit(q.Limit)
	if err != nil {
		return ChangesPage{}, err
	}
	changes, err := s.admin.Changes(ctx, q.Kind, q.Before, limit+1)
	if err != nil {
		return ChangesPage{}, err
	}
	page := ChangesPage{Changes: changes}
	if len(changes) > limit {
		page.Changes = changes[:limit]
		page.Next = changes[limit-1].Cursor()
	}
	return page, nil
}

// Export returns the runtime repositories as a configuration file's
// repositories: list (admins only: it is the whole runtime configuration in
// one document).
func (s *Service) Export(ctx context.Context, id session.Identity) ([]byte, error) {
	if err := Authorize(id, ActionExport); err != nil {
		return nil, err
	}
	return s.admin.Export(ctx)
}

// History returns up to limit changes of the repository name, newest
// first. A name that is neither a repository now nor has any history is
// not found.
func (s *Service) History(ctx context.Context, id session.Identity, name string, limit int) ([]admin.Change, error) {
	if err := Authorize(id, ActionRead); err != nil {
		return nil, err
	}
	changes, err := s.admin.History(ctx, name, limit)
	if err != nil || len(changes) > 0 {
		return changes, err
	}
	if _, err := s.admin.Get(ctx, name); err != nil {
		return nil, err
	}
	return changes, nil
}

// PackagePage is one page of a repository's cached package names.
type PackagePage struct {
	Packages []string
	// Next is the cursor of the next page (its After), or "" on the last
	// page.
	Next string
}

// Packages lists the names of the packages repo has cached artifacts of,
// in byte order, starting after the cursor after.
func (s *Service) Packages(ctx context.Context, id session.Identity, repo, prefix, after string, limit int) (PackagePage, error) {
	if err := AuthorizeRepository(id, ActionRead, repo); err != nil {
		return PackagePage{}, err
	}
	limit, err := pageLimit(limit)
	if err != nil {
		return PackagePage{}, err
	}
	if _, err := s.admin.Get(ctx, repo); err != nil {
		return PackagePage{}, err
	}
	names, err := s.store.ListPackages(ctx, meta.PackageFilter{Repo: repo, Prefix: prefix, After: after, Limit: limit + 1})
	if err != nil {
		return PackagePage{}, fmt.Errorf("api: packages of %q: %w", repo, err)
	}
	page := PackagePage{Packages: names}
	if len(names) > limit {
		page.Packages = names[:limit]
		page.Next = names[limit-1]
	}
	return page, nil
}

// pageLimit checks a requested page size: 0 means DefaultPageLimit.
func pageLimit(limit int) (int, error) {
	switch {
	case limit == 0:
		return DefaultPageLimit, nil
	case limit < 0 || limit > MaxPageLimit:
		return 0, &InvalidError{Field: "limit", Msg: fmt.Sprintf("must be between 1 and %d", MaxPageLimit)}
	}
	return limit, nil
}

// Version is one version of a package as a repository has seen it: its
// cached files, if any, and the latest policy decision on it, if any. A
// version a rule refused is usually not cached, so it may have a decision
// and no files.
type Version struct {
	Version string
	Files   []meta.Artifact
	// Decision is the most recent decision event, or nil.
	Decision *meta.AuditEvent
	// Latest is the most recent of its files' and decision's times.
	Latest time.Time
	// Downloads is the count of a cached version, or nil: a version with no
	// file here, or downloads are not counted.
	Downloads *DownloadCount
}

// PackageVersions is a package's versions in one repository.
type PackageVersions struct {
	Repo, Package string
	// Versions are ordered by Latest, newest first.
	Versions []Version
	// Decisions are the package's most recent decision events in the
	// repository, newest first.
	Decisions []meta.AuditEvent
	// DownloadsSince is when counting downloads began, zero when they are not
	// counted, or in the members only (a group).
	DownloadsSince time.Time
	// Published are the counts of a hosted repository's downloaded versions,
	// the most recent first: they have no cached files, so Versions has no
	// count of them.
	Published []meta.Downloads
}

// Versions returns the cached artifacts of package pkg in repo grouped by
// version, with the most recent policy decisions from the audit log.
func (s *Service) Versions(ctx context.Context, id session.Identity, repo, pkg string) (PackageVersions, error) {
	if err := AuthorizeRepository(id, ActionRead, repo); err != nil {
		return PackageVersions{}, err
	}
	if pkg == "" {
		return PackageVersions{}, &InvalidError{Field: "package", Msg: "required"}
	}
	r, err := s.admin.Get(ctx, repo)
	if err != nil {
		return PackageVersions{}, err
	}
	arts, err := s.store.ListPackageArtifacts(ctx, repo, pkg, 0)
	if err != nil {
		return PackageVersions{}, fmt.Errorf("api: artifacts of %q in %q: %w", pkg, repo, err)
	}
	events, err := s.store.ListAudit(ctx, meta.AuditFilter{Repo: repo, Name: pkg, Action: meta.ActionDecision, Newest: true, Limit: recentDecisions})
	if err != nil {
		return PackageVersions{}, fmt.Errorf("api: decisions on %q in %q: %w", pkg, repo, err)
	}
	events = visibleEvents(id, events)
	if Limited(id) {
		for i := range arts {
			arts[i].UpstreamURL = ""
		}
	}
	byVersion := map[string]*Version{}
	get := func(v string) *Version {
		if byVersion[v] == nil {
			byVersion[v] = &Version{Version: v, Files: []meta.Artifact{}}
		}
		return byVersion[v]
	}
	for _, a := range arts {
		v := get(a.Coordinates.Version)
		v.Files = append(v.Files, a)
		if a.CreatedAt.After(v.Latest) {
			v.Latest = a.CreatedAt
		}
	}
	for i := range events {
		e := &events[i]
		v := get(e.Coordinates.Version)
		if v.Decision == nil { // newest first: the first seen is the latest
			v.Decision = e
			if e.Time.After(v.Latest) {
				v.Latest = e.Time
			}
		}
	}
	out := PackageVersions{Repo: repo, Package: pkg, Versions: make([]Version, 0, len(byVersion)), Decisions: events}
	if err := s.countVersions(ctx, r.Config.Type, &out, byVersion); err != nil {
		return PackageVersions{}, err
	}
	for _, v := range byVersion {
		out.Versions = append(out.Versions, *v)
	}
	slices.SortFunc(out.Versions, func(a, b Version) int {
		return cmp.Or(b.Latest.Compare(a.Latest), strings.Compare(a.Version, b.Version))
	})
	return out, nil
}

// AuditQuery selects audit events, newest first.
type AuditQuery struct {
	Repo, Package, Decision string
	// Version, Principal and Action select events with exactly this value.
	Version, Principal, Action string
	// AgentRun, AgentName and RunID select the events of agent runs: of the
	// one with this ID, or of those with these labels (ADR 0134).
	AgentRun         int64
	AgentName, RunID string
	// Since and Until select events from Since on and before Until.
	Since, Until time.Time
	// Before is the cursor: only events with a smaller ID. 0 starts at the
	// newest.
	Before int64
	// Limit is the page size; 0 means DefaultPageLimit.
	Limit int
}

// AuditPage is one page of the audit log.
type AuditPage struct {
	Events []meta.AuditEvent
	// Next is the cursor of the next page (its Before), or 0 on the last
	// page.
	Next int64
}

// Audit returns a page of the audit log, newest first. A caller without a
// global role reads one repository's log, as its maintainer: any other
// request is refused alike, whether the repository exists or not.
func (s *Service) Audit(ctx context.Context, id session.Identity, q AuditQuery) (AuditPage, error) {
	if err := authorizeAudit(id, q.Repo); err != nil {
		return AuditPage{}, err
	}
	limit, err := pageLimit(q.Limit)
	if err != nil {
		return AuditPage{}, err
	}
	events, err := s.audit(ctx, id, q, limit+1)
	if err != nil {
		return AuditPage{}, err
	}
	page := AuditPage{Events: visibleEvents(id, events)}
	if len(events) > limit {
		page.Events = page.Events[:limit]
		page.Next = events[limit-1].ID
	}
	return page, nil
}

// authorizeAudit lets an admin or viewer read the whole audit log, and a
// maintainer of repo the log of repo.
func authorizeAudit(id session.Identity, repo string) error {
	err := Authorize(id, ActionAudit)
	if err != nil && repo != "" && AuthorizeRepository(id, ActionAudit, repo) == nil {
		return nil
	}
	return err
}

// audit reads up to limit events for id, not yet as id may see them
// (visibleEvents).
func (s *Service) audit(ctx context.Context, id session.Identity, q AuditQuery, limit int) ([]meta.AuditEvent, error) {
	if err := authorizeAudit(id, q.Repo); err != nil {
		return nil, err
	}
	if q.Before < 0 {
		return nil, &InvalidError{Field: "before", Msg: "must be a positive event ID"}
	}
	if !q.Since.IsZero() && !q.Until.IsZero() && !q.Since.Before(q.Until) {
		return nil, &InvalidError{Field: "until", Msg: "must be after since"}
	}
	events, err := s.store.ListAudit(ctx, meta.AuditFilter{
		Repo: q.Repo, Name: q.Package, Decision: q.Decision, Version: q.Version, Principal: q.Principal, Action: q.Action,
		Since: q.Since, Until: q.Until, BeforeID: q.Before, Newest: true, Limit: limit,
		AgentRun: q.AgentRun, AgentName: q.AgentName, RunID: q.RunID,
	})
	if err != nil {
		return nil, fmt.Errorf("api: audit: %w", err)
	}
	return events, nil
}

// ListTokens returns the robot tokens the caller may see (seesTokens),
// revoked ones included, by name.
func (s *Service) ListTokens(ctx context.Context, id session.Identity) ([]meta.RobotToken, error) {
	all, owner, err := s.seesTokens(id)
	if err != nil {
		return nil, err
	}
	ts, err := s.admin.ListTokens(ctx)
	if err != nil || all {
		return ts, err
	}
	return slices.DeleteFunc(ts, func(t meta.RobotToken) bool { return !ownsToken(owner, t) }), nil
}

// GetToken returns one robot token. One the caller may not see is not
// found, as one that does not exist.
func (s *Service) GetToken(ctx context.Context, id session.Identity, name string) (meta.RobotToken, error) {
	all, owner, err := s.seesTokens(id)
	if err != nil {
		return meta.RobotToken{}, err
	}
	t, err := s.admin.GetToken(ctx, name)
	if err == nil && !all && !ownsToken(owner, t) {
		return meta.RobotToken{}, fmt.Errorf("api: token %q: %w", name, admin.ErrTokenNotFound)
	}
	return t, err
}

// CreateToken creates a robot token; the result carries its secret, to
// be shown once. A session of a user mints a personal token, owned by
// that user and capped by the user's role (ADR 0062) and roles on
// repositories (ADR 0063); a token caller, or a session without a user,
// mints a service token. spec.OwnerUserID is ignored: the owner is always
// the caller.
func (s *Service) CreateToken(ctx context.Context, id session.Identity, spec admin.TokenSpec) (admin.CreatedToken, error) {
	if err := s.AuthorizeTokens(id); err != nil {
		return admin.CreatedToken{}, err
	}
	spec.OwnerUserID, spec.OwnerRole = 0, ""
	if id.Via == session.ViaSession {
		spec.OwnerUserID, spec.OwnerRole = id.UserID, string(id.Role)
	}
	return s.admin.CreateToken(ctx, id.Principal, spec)
}

// ErrNotTokenOwner is the error of a rotation of a personal token by anyone
// but its owner, signed in.
var ErrNotTokenOwner = errors.New("a personal token is rotated by its owner only, signed in to the web UI; revoke it instead")

// RotateToken gives a robot token a new secret, which the result carries, to
// be shown once (ADR 0083). MayRotateToken says who may; a token the caller
// may not see is not found.
func (s *Service) RotateToken(ctx context.Context, id session.Identity, name string, r admin.TokenRotation) (admin.CreatedToken, error) {
	if err := s.AuthorizeTokens(id); err != nil {
		return admin.CreatedToken{}, err
	}
	t, err := s.GetToken(ctx, id, name)
	if err != nil {
		return admin.CreatedToken{}, err
	}
	// A token's owner never changes, so this holds for what is rotated.
	if !s.MayRotateToken(id, t) {
		return admin.CreatedToken{}, fmt.Errorf("api: rotate token %q: %w", name, ErrNotTokenOwner)
	}
	r.CallerRole = ""
	if id.Via == session.ViaSession {
		r.CallerRole = string(id.Role)
	}
	return s.admin.RotateToken(ctx, id.Principal, name, r)
}

// RevokeToken revokes a robot token; revoking a revoked one returns it
// unchanged. A caller who is not an admin revokes their own only, and any
// other is not found.
func (s *Service) RevokeToken(ctx context.Context, id session.Identity, name string) (meta.RobotToken, error) {
	if err := s.AuthorizeTokens(id); err != nil {
		return meta.RobotToken{}, err
	}
	if Authorize(id, ActionTokens) != nil {
		// Names are never reused and a token's owner never changes, so
		// what this finds is what is revoked.
		if _, err := s.GetToken(ctx, id, name); err != nil {
			return meta.RobotToken{}, err
		}
	}
	return s.admin.RevokeToken(ctx, id.Principal, name)
}

// HostedPackages lists the names of the packages the hosted repository
// repo holds, in byte order, starting after the cursor after. A generic
// file's package name is its path.
func (s *Service) HostedPackages(ctx context.Context, id session.Identity, repo, prefix, after string, limit int) (PackagePage, error) {
	if err := AuthorizeRepository(id, ActionRead, repo); err != nil {
		return PackagePage{}, err
	}
	limit, err := pageLimit(limit)
	if err != nil {
		return PackagePage{}, err
	}
	names, err := s.admin.HostedNames(ctx, repo, prefix, after, limit+1)
	if err != nil {
		return PackagePage{}, err
	}
	page := PackagePage{Packages: names}
	if len(names) > limit {
		page.Packages = names[:limit]
		page.Next = names[limit-1]
	}
	return page, nil
}

// HostedPackage returns a package of the hosted repository repo: every
// version as stored, including those the policy refuses, with its files.
func (s *Service) HostedPackage(ctx context.Context, id session.Identity, repo, name string) (HostedPackage, error) {
	if err := AuthorizeRepository(id, ActionRead, repo); err != nil {
		return HostedPackage{}, err
	}
	p, err := s.admin.HostedPackage(ctx, repo, name)
	if err != nil {
		return HostedPackage{}, err
	}
	out := HostedPackage{HostedPackage: p}
	since, on, err := s.downloadsSince(ctx)
	if err != nil || !on {
		return out, err
	}
	counts, err := s.packageDownloads(ctx, repo, name)
	if err != nil {
		return HostedPackage{}, err
	}
	out.DownloadsSince = since
	out.Downloads = make(map[string]*DownloadCount, len(p.Versions))
	for _, v := range p.Versions {
		out.Downloads[v.Version] = newDownloadCount(counts[v.Version], v.CreatedAt, since)
	}
	out.FileDownloads = map[string]*DownloadCount{}
	if err := s.countFiles(ctx, repo, p.Files, since, out.FileDownloads); err != nil {
		return HostedPackage{}, err
	}
	return out, nil
}

// FilePage is one page of a hosted repository's files.
type FilePage struct {
	Files []meta.HostedFile
	// DownloadsSince and FileDownloads are as HostedPackage's.
	DownloadsSince time.Time
	FileDownloads  map[string]*DownloadCount
	// Next is the cursor of the next page (its After), or "" on the last
	// page.
	Next string
}

// HostedFiles lists the files of the hosted repository repo whose paths
// start with prefix, by path, starting after the cursor after.
func (s *Service) HostedFiles(ctx context.Context, id session.Identity, repo, prefix, after string, limit int) (FilePage, error) {
	if err := AuthorizeRepository(id, ActionRead, repo); err != nil {
		return FilePage{}, err
	}
	limit, err := pageLimit(limit)
	if err != nil {
		return FilePage{}, err
	}
	files, err := s.admin.HostedFiles(ctx, repo, prefix, after, limit+1)
	if err != nil {
		return FilePage{}, err
	}
	page := FilePage{Files: files}
	if len(files) > limit {
		page.Files = files[:limit]
		page.Next = files[limit-1].Path
	}
	since, on, err := s.downloadsSince(ctx)
	if err != nil || !on {
		return page, err
	}
	page.DownloadsSince, page.FileDownloads = since, map[string]*DownloadCount{}
	if err := s.countFiles(ctx, repo, page.Files, since, page.FileDownloads); err != nil {
		return FilePage{}, err
	}
	return page, nil
}

// maxFolderBytes bounds the path of a folder: four times the longest path a
// generic repository takes.
const maxFolderBytes = 4096

// FolderPage is one page of a folder of a hosted repository (ADR 0103).
type FolderPage struct {
	// Path is the folder: "" for the root, else it ends in "/".
	Path string
	// Entries are the files directly in the folder and the folders in it,
	// together by path.
	Entries []meta.HostedEntry
	// DownloadsSince and FileDownloads are as HostedPackage's.
	DownloadsSince time.Time
	FileDownloads  map[string]*DownloadCount
	// Next is the cursor of the next page (its after), or "" on the last
	// page.
	Next string
}

// HostedFolder lists a folder of the hosted repository repo, starting after
// the cursor after. The names of folders are parts of package names, so it
// is for who may read the whole repository, as every operation on hosted
// content here: a token limited to path patterns is no caller of this API.
func (s *Service) HostedFolder(ctx context.Context, id session.Identity, repo, folder, after string, limit int) (FolderPage, error) {
	if err := AuthorizeRepository(id, ActionRead, repo); err != nil {
		return FolderPage{}, err
	}
	limit, err := pageLimit(limit)
	if err != nil {
		return FolderPage{}, err
	}
	if len(folder) > maxFolderBytes {
		return FolderPage{}, &InvalidError{Field: "path", Msg: fmt.Sprintf("must be at most %d bytes", maxFolderBytes)}
	}
	entries, err := s.admin.HostedFolder(ctx, repo, folder, after, limit+1)
	if err != nil {
		return FolderPage{}, err
	}
	page := FolderPage{Path: admin.FolderPath(folder), Entries: entries}
	if len(entries) > limit {
		page.Entries = entries[:limit]
		page.Next = entries[limit-1].Path
	}
	since, on, err := s.downloadsSince(ctx)
	if err != nil || !on {
		return page, err
	}
	var files []meta.HostedFile
	for _, e := range page.Entries {
		if !e.Folder {
			files = append(files, e.File)
		}
	}
	page.DownloadsSince, page.FileDownloads = since, map[string]*DownloadCount{}
	if err := s.countFiles(ctx, repo, files, since, page.FileDownloads); err != nil {
		return FolderPage{}, err
	}
	return page, nil
}

// DeleteHostedVersion deletes a version of a package in the hosted
// repository repo with its files and dist-tags (admins and the
// repository's maintainers), whatever its policy decision, and returns the files removed.
func (s *Service) DeleteHostedVersion(ctx context.Context, id session.Identity, repo, name, version string) ([]meta.HostedFile, error) {
	if err := AuthorizeRepository(id, ActionDeleteContent, repo); err != nil {
		return nil, err
	}
	return s.admin.DeleteHostedVersion(ctx, id.Principal, repo, name, version)
}

// YankHostedRelease yanks a release of a hosted pypi repository (PEP 592),
// or takes the yank back (admins and the repository's maintainers, as a
// delete: it takes the release away from installers).
func (s *Service) YankHostedRelease(ctx context.Context, id session.Identity, clientIP, repo, name, version, reason string, yank bool) error {
	if err := AuthorizeRepository(id, ActionDeleteContent, repo); err != nil {
		return err
	}
	return s.admin.YankHostedRelease(ctx, audit.Request{Repo: repo, ClientIP: clientIP, Principal: id.Principal}, name, version, reason, yank)
}

// DeleteHostedFile deletes the file at path in the hosted repository repo
// (admins and the repository's maintainers) and returns it.
func (s *Service) DeleteHostedFile(ctx context.Context, id session.Identity, repo, path string) (meta.HostedFile, error) {
	if err := AuthorizeRepository(id, ActionDeleteContent, repo); err != nil {
		return meta.HostedFile{}, err
	}
	return s.admin.DeleteHostedFile(ctx, id.Principal, repo, path)
}

// ChangeHostedProperties applies c to the custom properties of a version of
// package name in the hosted repository repo, or with version "" of the
// generic file name (ADR 0098), for who may annotate there: admins, the
// repository's publishers, and who has a custom role with the action
// annotate (ADR 0139). clientIP is for the audit log.
func (s *Service) ChangeHostedProperties(ctx context.Context, id session.Identity, clientIP, repo, name, version string, c meta.PropertyChange) (meta.Properties, error) {
	if err := AuthorizeRepository(id, ActionAnnotate, repo); err != nil {
		return nil, err
	}
	return s.admin.ChangeHostedProperties(ctx, audit.Request{Repo: repo, ClientIP: clientIP, Principal: id.Principal}, name, version, c)
}

// ClaimPage is one page of a hosted repository's claimed package names.
type ClaimPage struct {
	Claims []meta.HostedClaim
	// Next is the cursor of the next page (its After), or "" on the last
	// page.
	Next string
}

// HostedClaims lists the package names the hosted repository repo has
// claimed (published once; kept when the content is deleted), by name,
// starting after the cursor after.
func (s *Service) HostedClaims(ctx context.Context, id session.Identity, repo, prefix, after string, limit int) (ClaimPage, error) {
	if err := AuthorizeRepository(id, ActionRead, repo); err != nil {
		return ClaimPage{}, err
	}
	limit, err := pageLimit(limit)
	if err != nil {
		return ClaimPage{}, err
	}
	claims, err := s.admin.HostedClaims(ctx, repo, prefix, after, limit+1)
	if err != nil {
		return ClaimPage{}, err
	}
	page := ClaimPage{Claims: claims}
	if len(claims) > limit {
		page.Claims = claims[:limit]
		page.Next = claims[limit-1].Name
	}
	return page, nil
}

// ReleaseHostedClaim releases the hosted repository repo's claim of a
// package name with nothing published under it (admins only), so groups
// may serve a public package of that name again, and returns the claim.
func (s *Service) ReleaseHostedClaim(ctx context.Context, id session.Identity, repo, name string) (meta.HostedClaim, error) {
	if err := Authorize(id, ActionDeleteContent); err != nil {
		return meta.HostedClaim{}, err
	}
	return s.admin.ReleaseHostedClaim(ctx, id.Principal, repo, name)
}

// Feeds returns the sync state of every OSV ecosystem the node syncs, in
// configuration order. A feed that has never been recorded has only its
// Ecosystem set. With OSV off there are none.
func (s *Service) Feeds(ctx context.Context, id session.Identity) ([]meta.FeedState, error) {
	if err := Authorize(id, ActionRead); err != nil {
		return nil, err
	}
	out := []meta.FeedState{}
	if !s.cfg.OSV.Enabled {
		return out, nil
	}
	for _, eco := range s.cfg.OSV.Ecosystems {
		st, err := s.store.GetFeedState(ctx, eco)
		switch {
		case errors.Is(err, meta.ErrNotFound):
			st = meta.FeedState{Ecosystem: eco}
		case err != nil:
			return nil, fmt.Errorf("api: feed state %s: %w", eco, err)
		}
		out = append(out, st)
	}
	return out, nil
}

// ExploitFeeds returns the sync state of every exploit feed the node syncs
// (ADR 0099), each named by its Ecosystem, as Feeds does OSV's.
func (s *Service) ExploitFeeds(ctx context.Context, id session.Identity) ([]meta.FeedState, error) {
	if err := Authorize(id, ActionRead); err != nil {
		return nil, err
	}
	out := []meta.FeedState{}
	for _, f := range []struct {
		name string
		on   bool
	}{{meta.FeedKEV, s.cfg.ExploitFeeds.KEV.Enabled}, {meta.FeedEPSS, s.cfg.ExploitFeeds.EPSS.Enabled}} {
		if !f.on {
			continue
		}
		st, err := s.store.GetExploitFeed(ctx, f.name)
		switch {
		case errors.Is(err, meta.ErrNotFound):
			st = meta.FeedState{Ecosystem: f.name}
		case err != nil:
			return nil, fmt.Errorf("api: exploit feed state %s: %w", f.name, err)
		}
		out = append(out, st)
	}
	return out, nil
}

// Problem is how a front end reports an error from Service.
type Problem struct {
	// Status is the HTTP status.
	Status int
	// Message is safe to show the caller.
	Message string
	// Field locates a validation problem ("upstream.url", "limit",
	// "If-Match"), or is "".
	Field string
	// Code is the stable, machine-readable kind of the problem (one of
	// the Code constants), for automation to branch on rather than on
	// Message. "" means the default for Status (DefaultCode).
	Code string
}

// Error codes: the "code" of an admin API error body (ADR 0046). The set
// only grows; automation branches on these, never on the message.
const (
	CodeInvalid              = "invalid"
	CodeUnauthenticated      = "unauthenticated"
	CodeForbidden            = "forbidden"
	CodeCSRF                 = "csrf"
	CodeNotFound             = "not_found"
	CodeNoSuchEndpoint       = "no_such_endpoint"
	CodeConflict             = "conflict"
	CodeExists               = "exists"
	CodeReadOnly             = "read_only"
	CodeDisabled             = "disabled"
	CodeInUse                = "in_use"
	CodeMemberMismatch       = "member_mismatch"
	CodeVersionedFile        = "versioned_file"
	CodeBusy                 = "busy"
	CodeUnsupported          = "unsupported"
	CodeStale                = "stale"
	CodeTooLarge             = "too_large"
	CodeUnsupportedMediaType = "unsupported_media_type"
	CodePreconditionRequired = "precondition_required"
	CodeRateLimited          = "rate_limited"
	CodeInternal             = "internal"
	CodeLastAdmin            = "last_admin"
)

// DefaultCode is the code of a problem with status that sets none.
func DefaultCode(status int) string {
	switch status {
	case http.StatusBadRequest:
		return CodeInvalid
	case http.StatusUnauthorized:
		return CodeUnauthenticated
	case http.StatusForbidden:
		return CodeForbidden
	case http.StatusNotFound:
		return CodeNotFound
	case http.StatusConflict:
		return CodeConflict
	case http.StatusPreconditionFailed:
		return CodeStale
	case http.StatusRequestEntityTooLarge:
		return CodeTooLarge
	case http.StatusUnsupportedMediaType:
		return CodeUnsupportedMediaType
	case http.StatusPreconditionRequired:
		return CodePreconditionRequired
	case http.StatusTooManyRequests:
		return CodeRateLimited
	}
	return CodeInternal
}

// Status maps an error from Service to what a front end shows. For a
// status of 500 the message is generic and the caller should log err.
func Status(err error) Problem {
	var inv *InvalidError
	var inUse *admin.InUseError
	var memberInUse *admin.MemberInUseError
	var mismatch *admin.MemberMismatchError
	switch {
	case errors.Is(err, ErrForbidden):
		return Problem{Status: http.StatusForbidden, Message: "forbidden: " + ErrForbidden.Error()}
	case errors.Is(err, ErrRulePreconditionRequired):
		return Problem{Status: http.StatusPreconditionRequired, Message: ErrRulePreconditionRequired.Error(), Field: "If-Match"}
	case errors.Is(err, ErrRuleStale):
		return Problem{Status: http.StatusPreconditionFailed, Message: ErrRuleStale.Error(), Field: "If-Match"}
	case errors.Is(err, ErrFederationPreconditionRequired):
		return Problem{Status: http.StatusPreconditionRequired, Message: ErrFederationPreconditionRequired.Error(), Field: "If-Match"}
	case errors.Is(err, ErrFederationStale):
		return Problem{Status: http.StatusPreconditionFailed, Message: ErrFederationStale.Error(), Field: "If-Match"}
	case errors.Is(err, ErrRefusalNotFound):
		return Problem{Status: http.StatusNotFound, Message: ErrRefusalNotFound.Error()}
	case errors.Is(err, ErrEvaluatorBusy):
		return Problem{Status: http.StatusServiceUnavailable, Message: ErrEvaluatorBusy.Error(), Code: CodeBusy}
	case errors.Is(err, admin.ErrFederationNotFound):
		return Problem{Status: http.StatusNotFound, Message: admin.ErrFederationNotFound.Error()}
	case errors.Is(err, admin.ErrFederationConflict):
		return Problem{Status: http.StatusConflict, Message: "a federation rule with that name already exists", Field: "name", Code: CodeExists}
	case errors.Is(err, admin.ErrFederationReadOnly):
		return Problem{Status: http.StatusConflict, Message: admin.ErrFederationReadOnly.Error(), Code: CodeReadOnly}
	case errors.As(err, &inUse):
		return Problem{Status: http.StatusConflict, Message: inUseMessage(inUse), Code: CodeInUse}
	case errors.As(err, &memberInUse):
		return Problem{Status: http.StatusConflict, Message: strings.TrimPrefix(memberInUse.Error(), "admin: "), Code: CodeInUse}
	case errors.As(err, &mismatch):
		return Problem{Status: http.StatusConflict, Message: strings.TrimPrefix(mismatch.Error(), "admin: "), Code: CodeMemberMismatch}
	case errors.Is(err, ErrTrashUnavailable):
		return Problem{Status: http.StatusNotFound, Message: ErrTrashUnavailable.Error()}
	case errors.Is(err, trash.ErrNotFound):
		return Problem{Status: http.StatusNotFound, Message: "no such trash entry in that repository"}
	case errors.Is(err, trash.ErrRepository):
		return Problem{Status: http.StatusConflict, Message: trashMessage(err), Code: CodeUnsupported}
	case errors.Is(err, trash.ErrConflict):
		return Problem{Status: http.StatusConflict, Message: trashMessage(err) +
			"; delete what is in its place first, or purge the entry", Code: CodeExists}
	case errors.Is(err, ErrTrashOverQuota):
		return Problem{Status: http.StatusConflict, Message: trashMessage(err), Code: CodeConflict}
	case errors.Is(err, admin.ErrNotHosted):
		return Problem{Status: http.StatusNotFound, Message: admin.ErrNotHosted.Error()}
	case errors.Is(err, admin.ErrNotProxy):
		return Problem{Status: http.StatusNotFound, Message: admin.ErrNotProxy.Error()}
	case errors.Is(err, admin.ErrContentNotFound):
		return Problem{Status: http.StatusNotFound, Message: admin.ErrContentNotFound.Error()}
	case errors.Is(err, admin.ErrNoFolders):
		return Problem{Status: http.StatusBadRequest, Message: admin.ErrNoFolders.Error()}
	case errors.Is(err, admin.ErrClaimInUse):
		return Problem{Status: http.StatusConflict, Message: admin.ErrClaimInUse.Error(), Code: CodeInUse}
	case errors.Is(err, admin.ErrVersionedFile):
		return Problem{Status: http.StatusConflict, Message: admin.ErrVersionedFile.Error() + ": DELETE " + Prefix + "hosted/{repo}/packages/{name}/versions/{version}", Code: CodeVersionedFile}
	case errors.Is(err, admin.ErrScanDisabled):
		return Problem{Status: http.StatusConflict, Message: admin.ErrScanDisabled.Error(), Code: CodeDisabled}
	case errors.Is(err, admin.ErrRescanPending):
		return Problem{Status: http.StatusConflict, Message: "a full rescan is already pending; wait for it to finish", Code: CodeBusy}
	case errors.Is(err, admin.ErrApprovalNotFound):
		return Problem{Status: http.StatusNotFound, Message: admin.ErrApprovalNotFound.Error()}
	case errors.Is(err, admin.ErrApprovalConflict):
		return Problem{Status: http.StatusConflict, Message: admin.ErrApprovalConflict.Error() +
			"; an id is never reused, also not a revoked or expired approval's", Field: "id", Code: CodeExists}
	case errors.Is(err, admin.ErrApprovalRevoked):
		return Problem{Status: http.StatusConflict, Message: admin.ErrApprovalRevoked.Error(), Code: CodeConflict}
	case errors.Is(err, admin.ErrHeldNameNotFound):
		return Problem{Status: http.StatusNotFound, Message: admin.ErrHeldNameNotFound.Error()}
	case errors.Is(err, admin.ErrOwnerDisabled):
		return Problem{Status: http.StatusForbidden, Message: "forbidden: " + admin.ErrOwnerDisabled.Error()}
	case errors.Is(err, admin.ErrRoleBindingNotFound):
		return Problem{Status: http.StatusNotFound, Message: admin.ErrRoleBindingNotFound.Error()}
	case errors.Is(err, admin.ErrRoleBindingConflict):
		return Problem{Status: http.StatusConflict, Message: admin.ErrRoleBindingConflict.Error() +
			"; change its role, or delete it first when it is left from another repository of the name", Code: CodeExists}
	case errors.Is(err, admin.ErrRoleBindingRepository):
		return Problem{Status: http.StatusConflict, Message: admin.ErrRoleBindingRepository.Error(), Code: CodeConflict}
	case errors.Is(err, admin.ErrCustomRoleNotFound):
		return Problem{Status: http.StatusNotFound, Message: admin.ErrCustomRoleNotFound.Error()}
	case errors.Is(err, admin.ErrCustomRoleInUse):
		return Problem{Status: http.StatusConflict, Message: admin.ErrCustomRoleInUse.Error(), Code: CodeInUse}
	case errors.Is(err, admin.ErrCustomRoleConflict):
		return Problem{Status: http.StatusConflict, Message: admin.ErrCustomRoleConflict.Error(), Field: "name", Code: CodeExists}
	case errors.Is(err, admin.ErrUserGroupNotFound):
		return Problem{Status: http.StatusNotFound, Message: admin.ErrUserGroupNotFound.Error()}
	case errors.Is(err, admin.ErrUserGroupConflict):
		return Problem{Status: http.StatusConflict, Message: admin.ErrUserGroupConflict.Error(), Field: "name", Code: CodeExists}
	case errors.Is(err, admin.ErrRepositoryRolesDisabled):
		return Problem{Status: http.StatusConflict, Message: admin.ErrRepositoryRolesDisabled.Error(), Code: CodeDisabled}
	case errors.Is(err, admin.ErrUserNotFound):
		return Problem{Status: http.StatusNotFound, Message: admin.ErrUserNotFound.Error()}
	case errors.Is(err, admin.ErrSessionNotFound):
		return Problem{Status: http.StatusNotFound, Message: admin.ErrSessionNotFound.Error()}
	case errors.Is(err, admin.ErrUserConflict):
		return Problem{Status: http.StatusConflict, Message: admin.ErrUserConflict.Error(), Field: "username", Code: CodeExists}
	case errors.Is(err, admin.ErrUserDeleted):
		return Problem{Status: http.StatusConflict, Message: admin.ErrUserDeleted.Error(), Code: CodeConflict}
	case errors.Is(err, admin.ErrLastAdmin):
		return Problem{Status: http.StatusConflict, Message: admin.ErrLastAdmin.Error(), Code: CodeLastAdmin}
	case errors.Is(err, admin.ErrSSOUser):
		return Problem{Status: http.StatusConflict, Message: admin.ErrSSOUser.Error(), Code: CodeUnsupported}
	case errors.Is(err, ErrOwnPassword):
		return Problem{Status: http.StatusConflict, Message: ErrOwnPassword.Error(), Code: CodeUnsupported}
	case errors.Is(err, ErrOwnMFA):
		return Problem{Status: http.StatusConflict, Message: ErrOwnMFA.Error(), Code: CodeUnsupported}
	case errors.Is(err, admin.ErrLocalUsersDisabled):
		return Problem{Status: http.StatusConflict, Message: admin.ErrLocalUsersDisabled.Error(), Code: CodeDisabled}
	case errors.Is(err, admin.ErrPasswordBusy):
		return Problem{Status: http.StatusServiceUnavailable, Message: admin.ErrPasswordBusy.Error(), Code: CodeBusy}
	case errors.Is(err, ErrReportBusy):
		return Problem{Status: http.StatusServiceUnavailable, Message: ErrReportBusy.Error(), Code: CodeBusy}
	case errors.Is(err, admin.ErrTokenNotFound):
		return Problem{Status: http.StatusNotFound, Message: admin.ErrTokenNotFound.Error()}
	case errors.Is(err, admin.ErrTokenConflict):
		return Problem{Status: http.StatusConflict, Message: admin.ErrTokenConflict.Error(), Field: "name", Code: CodeExists}
	case errors.Is(err, ErrNotTokenOwner):
		return Problem{Status: http.StatusForbidden, Message: "forbidden: " + ErrNotTokenOwner.Error()}
	case errors.Is(err, admin.ErrRoleRaised):
		return Problem{Status: http.StatusForbidden, Message: "forbidden: " + admin.ErrRoleRaised.Error()}
	case errors.Is(err, admin.ErrTokenOverlap):
		return Problem{Status: http.StatusConflict, Message: admin.ErrTokenOverlap.Error(), Field: "overlap", Code: CodeBusy}
	case errors.Is(err, admin.ErrTokenEnded):
		return Problem{Status: http.StatusConflict, Message: admin.ErrTokenEnded.Error(), Code: CodeConflict}
	case errors.Is(err, admin.ErrTokenChanged):
		return Problem{Status: http.StatusConflict, Message: admin.ErrTokenChanged.Error(), Code: CodeConflict}
	case errors.Is(err, admin.ErrProjectNotFound):
		return Problem{Status: http.StatusNotFound, Message: admin.ErrProjectNotFound.Error()}
	case errors.Is(err, admin.ErrProjectConflict):
		return Problem{Status: http.StatusConflict, Message: admin.ErrProjectConflict.Error(), Field: "key", Code: CodeExists}
	case errors.Is(err, admin.ErrProjectNotEmpty):
		return Problem{Status: http.StatusConflict, Message: admin.ErrProjectNotEmpty.Error(), Code: CodeInUse}
	case errors.Is(err, admin.ErrProjectFull):
		return Problem{Status: http.StatusConflict, Message: admin.ErrProjectFull.Error(), Code: CodeConflict}
	case errors.Is(err, admin.ErrProjectRepositoryConflict):
		return Problem{Status: http.StatusConflict, Message: admin.ErrProjectRepositoryConflict.Error(), Code: CodeExists}
	case errors.Is(err, admin.ErrProjectMemberNotFound):
		return Problem{Status: http.StatusNotFound, Message: admin.ErrProjectMemberNotFound.Error()}
	case errors.Is(err, admin.ErrProjectMemberConflict):
		return Problem{Status: http.StatusConflict, Message: admin.ErrProjectMemberConflict.Error(), Code: CodeExists}
	case errors.Is(err, admin.ErrProjectShared):
		return Problem{Status: http.StatusConflict, Message: strings.TrimPrefix(err.Error(), "admin: "), Code: CodeInUse}
	case errors.Is(err, admin.ErrProjectsDisabled):
		return Problem{Status: http.StatusConflict, Message: admin.ErrProjectsDisabled.Error(), Code: CodeDisabled}
	case errors.Is(err, admin.ErrRuleNotFound):
		return Problem{Status: http.StatusNotFound, Message: admin.ErrRuleNotFound.Error()}
	case errors.Is(err, admin.ErrRuleConflict):
		return Problem{Status: http.StatusConflict, Message: "a rule with that name already exists", Code: CodeExists}
	case errors.Is(err, admin.ErrRuleReplicated):
		return Problem{Status: http.StatusConflict, Message: admin.ErrRuleReplicated.Error(), Code: CodeReadOnly}
	case errors.Is(err, admin.ErrRuleReadOnly):
		return Problem{Status: http.StatusConflict, Message: admin.ErrRuleReadOnly.Error(), Code: CodeReadOnly}
	case errors.Is(err, ErrPreconditionRequired):
		return Problem{Status: http.StatusPreconditionRequired, Message: ErrPreconditionRequired.Error(), Field: "If-Match"}
	case errors.Is(err, ErrStale):
		return Problem{Status: http.StatusPreconditionFailed, Message: ErrStale.Error(), Field: "If-Match"}
	case errors.Is(err, admin.ErrNotFound):
		return Problem{Status: http.StatusNotFound, Message: admin.ErrNotFound.Error()}
	case errors.Is(err, admin.ErrConflict):
		return Problem{Status: http.StatusConflict, Message: "a repository with that name already exists", Code: CodeExists}
	case errors.Is(err, admin.ErrReplicated):
		return Problem{Status: http.StatusConflict, Message: admin.ErrReplicated.Error(), Code: CodeReadOnly}
	case errors.Is(err, admin.ErrUserGroupManaged):
		return Problem{Status: http.StatusConflict, Message: admin.ErrUserGroupManaged.Error(), Code: CodeReadOnly}
	case errors.Is(err, admin.ErrReadOnly):
		return Problem{Status: http.StatusConflict, Message: admin.ErrReadOnly.Error(), Code: CodeReadOnly}
	case errors.Is(err, admin.ErrDisabled):
		return Problem{Status: http.StatusConflict, Message: admin.ErrDisabled.Error(), Code: CodeDisabled}
	case errors.As(err, &inv):
		return Problem{Status: http.StatusBadRequest, Message: inv.Error(), Field: inv.Field}
	case errors.Is(err, config.ErrInvalid):
		return invalid(err)
	}
	return Problem{Status: http.StatusInternalServerError, Message: "internal error; the server log has the details"}
}

// inUseMessage says which runtime repositories keep a rule from being
// deleted.
func inUseMessage(e *admin.InUseError) string {
	q := make([]string, len(e.Repositories))
	for i, r := range e.Repositories {
		q[i] = strconv.Quote(r)
	}
	return fmt.Sprintf("rule %q is used by runtime repositories %s; remove it from their policy first", e.Rule, strings.Join(q, ", "))
}

// invalid reports a validation error: every field problem, located by the
// first field; an error without field problems (an undecodable body) by
// its own message.
func invalid(err error) Problem {
	fes := FieldErrors(err)
	if len(fes) == 0 {
		return Problem{Status: http.StatusBadRequest, Message: err.Error()}
	}
	msgs := make([]string, len(fes))
	for i, fe := range fes {
		msgs[i] = fe.Path + ": " + fe.Msg
	}
	return Problem{Status: http.StatusBadRequest, Message: strings.Join(msgs, "; "), Field: fes[0].Path}
}

// FieldErrors returns the *config.FieldErrors in err's wrap tree, in
// order, so that a front end can show each next to its field (Status
// locates only the first).
func FieldErrors(err error) []*config.FieldError {
	var out []*config.FieldError
	fieldErrors(err, &out)
	return out
}

// fieldErrors appends the *config.FieldErrors in err's wrap tree to out, in
// order.
func fieldErrors(err error, out *[]*config.FieldError) {
	switch e := err.(type) { //nolint:errorlint // Walking the wrap tree itself.
	case *config.FieldError:
		*out = append(*out, e)
	case interface{ Unwrap() []error }:
		for _, x := range e.Unwrap() {
			fieldErrors(x, out)
		}
	case interface{ Unwrap() error }:
		fieldErrors(e.Unwrap(), out)
	}
}
