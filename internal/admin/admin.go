// Package admin is the service layer behind the admin API and the web UI
// (ADR 0015): listing repositories and policy rules, and creating,
// replacing, deleting, restoring and exporting runtime repositories (ADR
// 0014) and runtime rules, with their history; creating, listing and
// revoking robot tokens (tokens.go); listing and disabling users
// (users.go); runtime workload identity federation
// rules (federation.go); and listing and deleting hosted repositories'
// content (hosted.go).
//
// Both front ends call this package rather than each other, so that every
// rule about what a write may do lives here once: a runtime repository is
// validated merged with the effective configuration (the file and the
// runtime rules) by config's own code, its upstream may not point at an
// internal address unless the operator allowed it, and it may not shadow
// a repository in the file. A runtime rule may not shadow a rule in the
// file. Updates, deletes and restores carry the version the caller read
// (optimistic concurrency, HTTP If-Match). Who may call what is the front
// ends' business (one authorization point in the API layer); this package
// only records the actor it is given.
//
// The metadata store holds the current state, so every read here goes to
// it and a response reflects writes made on any replica. After a write the
// service asks its Applier (the local server) to apply the change at once;
// other replicas pick it up on their next poll.
package admin

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/netguard"
	"github.com/stowhouse/stowhouse/internal/trash"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// Repository and rule sources.
const (
	// SourceFile is a repository or rule declared in the configuration
	// file, read-only through this package.
	SourceFile = "file"
	// SourceRuntime is a repository or rule stored in the metadata store.
	SourceRuntime = "runtime"
)

var (
	// ErrNotFound is wrapped by errors for a repository that does not
	// exist.
	ErrNotFound = errors.New("repository not found")
	// ErrConflict is wrapped by errors for a write that lost a race: a
	// create of an existing name, or an update or delete whose expected
	// version is no longer current.
	ErrConflict = errors.New("repository changed since it was read")
	// ErrReadOnly is wrapped by errors for an update or delete of a
	// repository in the configuration file.
	ErrReadOnly = errors.New("repository is defined in the configuration file and is read-only here")
	// ErrReplicated is wrapped by errors for a write by hand of a repository
	// that replication.config takes from another installation. It wraps
	// ErrReadOnly.
	ErrReplicated error = &kindError{"repository comes from the replication source and is read-only here: change it there, or take its name out of replication.config", ErrReadOnly}
	// ErrDisabled is wrapped by errors for a write while
	// runtime_repositories.enabled is false.
	ErrDisabled = errors.New("runtime repositories are disabled (runtime_repositories.enabled)")
	// ErrVersionRequired is wrapped, with ErrConflict, by errors for a
	// restore over an existing object that names no version.
	ErrVersionRequired = errors.New("it exists; restoring over it needs its current version")
)

// The rule errors wrap the repository errors of the same meaning, so a
// front end that maps ErrNotFound, ErrConflict or ErrReadOnly to a status
// does so for rules too, and can match these first for their message.
var (
	// ErrRuleNotFound is wrapped by errors for a rule that does not exist.
	// It wraps ErrNotFound.
	ErrRuleNotFound error = &kindError{"rule not found", ErrNotFound}
	// ErrRuleConflict is wrapped by errors for a rule write that lost a
	// race. It wraps ErrConflict.
	ErrRuleConflict error = &kindError{"rule changed since it was read", ErrConflict}
	// ErrRuleReadOnly is wrapped by errors for an update or delete of a
	// rule in the configuration file. It wraps ErrReadOnly.
	ErrRuleReadOnly error = &kindError{"rule is defined in the configuration file and is read-only here", ErrReadOnly}
	// ErrRuleReplicated is ErrReplicated for a rule. It wraps
	// ErrRuleReadOnly.
	ErrRuleReplicated error = &kindError{"rule comes from the replication source and is read-only here: change it there, or take its name out of replication.config", ErrRuleReadOnly}
	// ErrInUse is wrapped by the *InUseError of a delete of a runtime rule
	// that runtime repositories name. It is not an ErrConflict: retrying
	// with a fresh version does not help.
	ErrInUse = errors.New("rule is used by runtime repositories")
	// ErrMemberInUse is wrapped by the *MemberInUseError of a delete of a
	// runtime repository that runtime groups name as a member. Like
	// ErrInUse it is not an ErrConflict.
	ErrMemberInUse = errors.New("repository is a member of runtime groups")
)

// kindError is a sentinel error of one kind of object that matches the
// general sentinel it refines.
type kindError struct {
	msg  string
	base error
}

func (e *kindError) Error() string { return e.msg }
func (e *kindError) Unwrap() error { return e.base }

// InUseError is the error of deleting a runtime rule that runtime
// repositories name. It wraps ErrInUse.
type InUseError struct {
	Rule string
	// Repositories are the runtime repositories naming Rule, by name.
	Repositories []string
}

func (e *InUseError) Error() string {
	q := make([]string, len(e.Repositories))
	for i, r := range e.Repositories {
		q[i] = strconv.Quote(r)
	}
	return fmt.Sprintf("admin: rule %q is used by runtime repositories %s; remove it from their policy first", e.Rule, strings.Join(q, ", "))
}

// Unwrap returns ErrInUse.
func (e *InUseError) Unwrap() error { return ErrInUse }

// MemberInUseError is the error of deleting a runtime repository that
// runtime groups name as a member. It wraps ErrMemberInUse.
type MemberInUseError struct {
	Repository string
	// Groups are the runtime groups naming Repository, by name.
	Groups []string
}

func (e *MemberInUseError) Error() string {
	q := make([]string, len(e.Groups))
	for i, g := range e.Groups {
		q[i] = strconv.Quote(g)
	}
	return fmt.Sprintf("admin: repository %q is a member of groups %s; remove it from their members first", e.Repository, strings.Join(q, ", "))
}

// Unwrap returns ErrMemberInUse.
func (e *MemberInUseError) Unwrap() error { return ErrMemberInUse }

// MemberMismatchError is the error of updating a runtime repository that
// runtime groups name as a member to a format or type they cannot serve
// (another format, a group, or anything but hosted for the member a group
// writes to). It wraps ErrMemberInUse.
type MemberMismatchError struct {
	Repository string
	// Groups are the runtime groups that cannot serve the update, by name.
	Groups []string
}

func (e *MemberMismatchError) Error() string {
	q := make([]string, len(e.Groups))
	for i, g := range e.Groups {
		q[i] = strconv.Quote(g)
	}
	return fmt.Sprintf("admin: repository %q is a member of groups %s, which cannot serve it with that format or type; remove it from their members first", e.Repository, strings.Join(q, ", "))
}

// Unwrap returns ErrMemberInUse.
func (e *MemberMismatchError) Unwrap() error { return ErrMemberInUse }

// Validation errors wrap config.ErrInvalid and join one *config.FieldError
// per problem, with paths relative to the repository ("upstream.url").

// applyTimeout bounds applying a write locally. The write is already
// committed, so the apply runs even when the caller has gone away.
const applyTimeout = 30 * time.Second

// Repository is one repository as the API and UI show it.
type Repository struct {
	Name   string
	Source string
	// Config is the effective configuration, with defaults applied. For a
	// runtime repository with a Problem it is the stored specification as
	// decoded.
	Config config.Repository
	// DryRun is whether the repository's policy runs in dry-run mode.
	DryRun bool
	// AnonymousRead is whether the repository may be read without
	// credentials (config.AnonymousReadFor).
	AnonymousRead bool
	// Version, CreatedBy, CreatedAt, UpdatedBy and UpdatedAt are set for a
	// runtime repository only.
	Version   int64
	CreatedBy string
	CreatedAt time.Time
	UpdatedBy string
	UpdatedAt time.Time
	// Replicated is whether replication.config takes the repository from
	// another installation, so that it is read-only here (ADR 0125).
	Replicated bool
	// Problem is non-empty for a stored runtime repository that does not
	// validate against the current configuration file, and is therefore
	// not served.
	Problem string
	// CredentialProblem is why this replica cannot use the credential the
	// repository names in upstream.credentials.name (ADR 0088), or "". The
	// repository is served all the same, from its cache alone.
	CredentialProblem string
}

// Change is one entry of a runtime repository's history.
type Change struct {
	ID     int64
	Action string // meta.ChangeCreate, ChangeUpdate, ChangeDelete or ChangeRestore
	// RestoredFrom is the ID of the change a restore wrote back, and zero
	// for any other action.
	RestoredFrom int64
	// Config is the repository after a create, update or restore, and the
	// removed repository for a delete.
	Config config.Repository
	Actor  string
	Time   time.Time
}

// Applier applies the stored runtime repositories and rules to the local
// server. The server implements it.
type Applier interface {
	ApplyRuntimeRepositories(ctx context.Context) error
}

// Options configure a Service.
type Options struct {
	// Config is the validated file configuration. Required.
	Config *config.Config
	// Store holds runtime repositories and rules. Required when
	// Config.RuntimeRepositories.Enabled.
	Store meta.RuntimeRepositories
	// Applier is told after every successful write. Nil skips it.
	Applier Applier
	// Resolver resolves upstream hosts for the write-time address check.
	// Nil means net.DefaultResolver.
	Resolver netguard.Resolver
	// RemoteKeys are the keys of signing_keys that a key management
	// service holds, as the server opened them (ADR 0155). Nil: none.
	RemoteKeys *format.RemoteKeys
	// Getenv reads the environment for the write-time check that the
	// variables a runtime repository's upstream credentials name are set.
	// Nil means os.Getenv.
	Getenv func(string) string
	// Credentials is upstream_credentials.dir, for the write-time check
	// that a runtime repository can use the credential it names. Nil:
	// there is none.
	Credentials *upstream.CredentialDir
	// Now is the clock. Nil means time.Now.
	Now func() time.Time
	// Logger receives failures to apply a committed write. Nil discards.
	Logger *slog.Logger
	// Tokens stores robot tokens. Nil: the token operations fail.
	Tokens meta.RobotTokens
	// TokenAuthority is the local authenticator, told about robot token
	// writes and asked about configuration token names. Nil skips it.
	TokenAuthority TokenAuthority
	// Audit records robot token creates and revokes and hosted content
	// deletes. Nil skips it.
	Audit Auditor
	// Hosted stores hosted repositories' content. Nil: the hosted content
	// operations fail.
	Hosted HostedStore
	// Federation stores runtime federation rules. Nil: the federation rule
	// operations fail.
	Federation meta.FederationRules
	// FederationAuthority is the local authenticator, told about
	// federation rule writes. Nil skips it.
	FederationAuthority FederationAuthority
	// Search is the package search index, from which a hosted delete
	// removes a package left with nothing (meta.PruneSearchEntry), and a
	// repository's delete or create removes every entry of its name. Nil
	// skips it.
	Search meta.Search
	// Trash, when set, keeps what DeleteHostedVersion and DeleteHostedFile
	// remove from a repository the trash is on for (ADR 0137). Nil: those
	// deletes are final.
	Trash *trash.Service
	// HeldNames is the approval queue of held names. Nil: the held name
	// operations fail.
	HeldNames meta.HeldNames
	// HeldNameAuthority is the local review source, told about every
	// decision. Nil skips it.
	HeldNameAuthority HeldNameAuthority
	// Rescans holds the full vulnerability rescan request. Set it only
	// when scanning is enabled; nil: the rescan operations fail with
	// ErrScanDisabled.
	Rescans Rescans
	// Approvals stores the runtime policy approvals (ADR 0052). Nil: the
	// approval operations fail.
	Approvals meta.PolicyApprovals
	// ApprovalAuthority is the local approval source, told about every
	// add, change and revocation. Nil skips it.
	ApprovalAuthority ApprovalAuthority
	// Users stores users (ADR 0062). Nil: the user operations, and
	// creating a personal token, fail.
	Users UserStore
	// Passwords hashes the passwords admins set for local users: the hasher
	// sign-in uses, so that both share its cap (session.NewHasher). Nil:
	// creating a local user and resetting a password fail with
	// ErrLocalUsersDisabled.
	Passwords PasswordHasher
	// Documents is the cache of upstream metadata. Nil: InvalidateCache
	// fails.
	Documents meta.Documents
	// CachedPackager returns the format's format.CachedPackager, or nil
	// for one without. Nil: no format has one.
	CachedPackager func(format string) format.CachedPackager
	// RoleBindings stores the roles on repositories (ADR 0063). Nil, or
	// without Users: the role binding operations fail, and so does creating
	// a personal token while auth.repository_roles is on.
	RoleBindings meta.RoleBindings
	// CustomRoles and UserGroups store the custom roles and the groups of
	// users that bindings can name (ADR 0139). Nil: RoleBindings itself
	// when it is such a store, as the metadata store is; else their
	// operations fail and a binding names neither.
	CustomRoles meta.CustomRoles
	UserGroups  meta.UserGroups
	// SCIM stores what provisioning clients provision (ADR 0141). Nil:
	// RoleBindings itself when it is such a store; else provisioning fails.
	SCIM meta.SCIM
	// Projects stores projects (ADR 0156). Nil: RoleBindings itself when
	// it is such a store; else the project operations fail.
	Projects meta.Projects
}

// PasswordHasher hashes a new password; *users.Hasher is one.
type PasswordHasher interface {
	Hash(ctx context.Context, password string) (string, error)
}

// Service implements the repository operations. It is safe for concurrent
// use.
type Service struct {
	cfg      *config.Config
	store    meta.RuntimeRepositories
	applier  Applier
	resolver netguard.Resolver
	getenv   func(string) string
	// remoteKeys are Options.RemoteKeys.
	remoteKeys *format.RemoteKeys
	creds      *upstream.CredentialDir
	signing    map[string]signingKey // by name; read-only after New
	now        func() time.Time
	log        *slog.Logger

	tokens    meta.RobotTokens
	authority TokenAuthority
	audit     Auditor
	hosted    HostedStore
	search    meta.Search
	trash     *trash.Service

	federation   meta.FederationRules
	fedAuthority FederationAuthority

	held          meta.HeldNames
	heldAuthority HeldNameAuthority

	rescans           Rescans
	approvals         meta.PolicyApprovals
	approvalAuthority ApprovalAuthority

	users     UserStore
	passwords PasswordHasher

	documents meta.Documents
	packager  func(format string) format.CachedPackager
	roles     meta.RoleBindings
	// customRoles and groups are nil without roles.
	customRoles meta.CustomRoles
	groups      meta.UserGroups
	scim        meta.SCIM
	// projects is nil without roles.
	projects meta.Projects
}

// New returns a Service for o.
func New(o Options) (*Service, error) {
	if o.Config == nil {
		return nil, errors.New("admin: Options.Config is required")
	}
	if o.Config.RuntimeRepositories.Enabled && o.Store == nil {
		return nil, errors.New("admin: Options.Store is required with runtime repositories enabled")
	}
	s := &Service{cfg: o.Config, store: o.Store, applier: o.Applier, resolver: o.Resolver, getenv: o.Getenv, creds: o.Credentials, now: o.Now, log: o.Logger,
		tokens: o.Tokens, authority: o.TokenAuthority, audit: o.Audit, hosted: o.Hosted, search: o.Search, trash: o.Trash,
		federation: o.Federation, fedAuthority: o.FederationAuthority, held: o.HeldNames, heldAuthority: o.HeldNameAuthority,
		rescans: o.Rescans, approvals: o.Approvals, approvalAuthority: o.ApprovalAuthority, users: o.Users, passwords: o.Passwords,
		documents: o.Documents, packager: o.CachedPackager}
	if o.Users != nil {
		s.roles = o.RoleBindings
	}
	if s.roles != nil {
		s.customRoles, s.groups = o.CustomRoles, o.UserGroups
		if cr, ok := s.roles.(meta.CustomRoles); ok && s.customRoles == nil {
			s.customRoles = cr
		}
		if ug, ok := s.roles.(meta.UserGroups); ok && s.groups == nil {
			s.groups = ug
		}
		s.scim = o.SCIM
		if sc, ok := s.roles.(meta.SCIM); ok && s.scim == nil {
			s.scim = sc
		}
		s.projects = o.Projects
		if ps, ok := s.roles.(meta.Projects); ok && s.projects == nil {
			s.projects = ps
		}
	}
	if s.now == nil {
		s.now = time.Now
	}
	s.remoteKeys = o.RemoteKeys
	if s.getenv == nil {
		s.getenv = os.Getenv
	}
	if s.log == nil {
		s.log = slog.New(slog.DiscardHandler)
	}
	s.readSigningKeys()
	return s, nil
}

// Enabled reports whether runtime repositories may be written.
func (s *Service) Enabled() bool { return s.cfg.RuntimeRepositories.Enabled }

func (s *Service) fileRepository(r config.Repository) Repository {
	return Repository{Name: r.Name, Source: SourceFile, Config: r, DryRun: s.cfg.DryRunFor(r), AnonymousRead: s.cfg.AnonymousReadFor(r),
		CredentialProblem: s.credentialProblem(r)}
}

// storedRepository is a stored runtime repository with its specification
// decoded. A listing looks at each specification more than once, and
// decoding and merging them is nearly all it costs, so each is decoded and,
// a group aside, merged once.
type storedRepository struct {
	meta.RuntimeRepository
	spec config.Repository
	err  error // of decoding spec

	// merged is set once eff and effErr hold what MergeRuntimeRepository
	// says of spec.
	merged bool
	eff    config.Repository
	effErr error
}

func decodeRepository(m meta.RuntimeRepository) storedRepository {
	out := storedRepository{RuntimeRepository: m}
	out.spec, out.err = config.ParseRepositoryJSON(m.Spec)
	return out
}

func decodeRepositories(stored []meta.RuntimeRepository) []storedRepository {
	out := make([]storedRepository, len(stored))
	for i, m := range stored {
		out[i] = decodeRepository(m)
	}
	return out
}

// isGroup reports whether the stored specification is a group's.
func (m *storedRepository) isGroup() bool {
	return m.err == nil && m.spec.Type == config.TypeGroup
}

// isGroup reports whether a stored repository is a group.
func isGroup(m meta.RuntimeRepository) bool {
	d := decodeRepository(m)
	return d.isGroup()
}

// merge returns what cfg.MergeRuntimeRepository says of the decoded
// specification. Every call must be with the same rules. The possible group
// members of cfg (withMembers) may differ: only a group's answer depends on
// them, so a group's is not kept.
func (m *storedRepository) merge(cfg *config.Config) (config.Repository, error) {
	if m.isGroup() {
		return cfg.MergeRuntimeRepository(m.spec)
	}
	if !m.merged {
		m.eff, m.effErr = cfg.MergeRuntimeRepository(m.spec)
		m.merged = true
	}
	return m.eff, m.effErr
}

// runtimeRepository validates a stored repository against the effective
// configuration of rs. A stored spec that does not decode or validate is
// returned with its Problem set.
func (s *Service) runtimeRepository(m *storedRepository, rs ruleSet) Repository {
	out := Repository{Name: m.Name, Source: SourceRuntime, Version: m.Version,
		CreatedBy: m.CreatedBy, CreatedAt: m.CreatedAt, UpdatedBy: m.UpdatedBy, UpdatedAt: m.UpdatedAt, Replicated: s.followsRepository(m.RuntimeRepository)}
	if m.err != nil {
		out.Problem = m.err.Error()
		return out
	}
	out.Config = m.spec
	eff, err := m.merge(rs.cfg)
	switch {
	case err != nil:
		out.Problem = err.Error()
	case eff.Name != m.Name:
		out.Problem = fmt.Sprintf("stored under %q but named %q", m.Name, eff.Name)
	default:
		out.Config = eff
		out.DryRun = s.cfg.DryRunFor(eff)
		out.AnonymousRead = rs.cfg.AnonymousReadFor(eff)
		if err := s.checkEnv(eff); err != nil {
			// Stored while the variable was set, or by another replica:
			// this one does not serve it.
			out.Problem, out.AnonymousRead = err.Error(), false
		} else {
			out.CredentialProblem = s.credentialProblem(eff)
		}
	}
	return out
}

// storedAs is runtimeRepository of a repository just written.
func (s *Service) storedAs(m meta.RuntimeRepository, rs ruleSet) Repository {
	stored := decodeRepository(m)
	return s.runtimeRepository(&stored, rs)
}

// List returns the file's repositories in file order, then the runtime
// repositories by name.
func (s *Service) List(ctx context.Context) ([]Repository, error) {
	out := make([]Repository, 0, len(s.cfg.Repositories))
	for _, r := range s.cfg.Repositories {
		out = append(out, s.fileRepository(r))
	}
	if !s.Enabled() {
		return out, nil
	}
	state, err := s.store.RuntimeSnapshot(ctx)
	if err != nil {
		return nil, fmt.Errorf("admin: list repositories: %w", err)
	}
	stored := decodeRepositories(state.Repositories)
	rs := s.withMembers(s.ruleSet(state.Rules), stored)
	for i := range stored {
		out = append(out, s.runtimeRepository(&stored[i], rs))
	}
	return out, nil
}

// Get returns one repository, or an error wrapping ErrNotFound.
func (s *Service) Get(ctx context.Context, name string) (Repository, error) {
	if r, ok := s.cfg.Repository(name); ok {
		return s.fileRepository(r), nil
	}
	if !s.Enabled() {
		return Repository{}, fmt.Errorf("admin: %w: %q", ErrNotFound, name)
	}
	m, err := s.store.GetRuntimeRepository(ctx, name)
	if err != nil {
		return Repository{}, storeError(err, "get", name)
	}
	rs, err := s.currentRules(ctx)
	if err != nil {
		return Repository{}, err
	}
	stored := decodeRepository(m)
	if stored.isGroup() {
		if rs, err = s.currentMembers(ctx, rs); err != nil {
			return Repository{}, err
		}
	}
	return s.runtimeRepository(&stored, rs), nil
}

// withMembers returns rs with the runtime repositories of stored that
// validate against it (groups aside, which are no members) as possible
// group members (config.WithRuntimeRepositories): a runtime group may
// name them. planned are taken as members too (Check).
func (s *Service) withMembers(rs ruleSet, stored []storedRepository, planned ...config.Repository) ruleSet {
	members := slices.Clone(planned)
	for i := range stored {
		m := &stored[i]
		if m.err != nil || m.isGroup() || m.spec.Name != m.Name {
			continue
		}
		// A proxy whose credential variable is unset here, or a hosted
		// repository whose signing key is unusable here, is not served
		// by this replica, so it is no member either.
		if eff, err := m.merge(rs.cfg); err == nil && s.checkEnv(eff) == nil {
			members = append(members, eff)
		}
	}
	rs.cfg = rs.cfg.WithRuntimeRepositories(members)
	return rs
}

// currentMembers is withMembers of the stored runtime repositories.
func (s *Service) currentMembers(ctx context.Context, rs ruleSet, planned ...config.Repository) (ruleSet, error) {
	stored, _, err := s.store.ListRuntimeRepositories(ctx)
	if err != nil {
		return ruleSet{}, fmt.Errorf("admin: list repositories: %w", err)
	}
	return s.withMembers(rs, decodeRepositories(stored), planned...), nil
}

// Create stores spec as a new runtime repository and applies it (its
// version is the store's generation of the write, so it never repeats for
// a name; see meta.RuntimeRepository). spec is validated merged with the
// effective configuration (the file and the runtime rules, so it may name
// rules of both) and checked against internal upstream addresses; it is
// stored and returned with its defaults applied.
func (s *Service) Create(ctx context.Context, actor string, spec config.Repository) (Repository, error) {
	if err := s.writable(actor); err != nil {
		return Repository{}, err
	}
	return s.create(ctx, actor, spec, origin{})
}

// Check validates spec as Create does and returns it with its defaults
// applied, writing nothing. planned are repositories a group may name as
// members although they are not stored yet: those the caller, having
// checked them, would create first. It says nothing about a repository
// that already has the name.
func (s *Service) Check(ctx context.Context, spec config.Repository, planned []config.Repository) (config.Repository, error) {
	if !s.Enabled() {
		return config.Repository{}, fmt.Errorf("admin: %w", ErrDisabled)
	}
	eff, _, _, _, err := s.validate(ctx, spec, planned...)
	return eff, err
}

// origin is where a create or update has its specification from, other than
// its caller; both fields are as meta.RuntimeRepositoryWrite's.
type origin struct {
	restoredFrom int64
	replicated   bool
}

// create validates and stores a new runtime repository.
func (s *Service) create(ctx context.Context, actor string, spec config.Repository, from origin) (Repository, error) {
	eff, b, refs, rs, err := s.validate(ctx, spec)
	if err != nil {
		return Repository{}, err
	}
	m, err := s.store.CreateRuntimeRepository(ctx, meta.RuntimeRepositoryWrite{
		Name: eff.Name, Spec: b, RuleRefs: refs, MemberRefs: s.memberRefs(eff), RestoredFrom: from.restoredFrom, Replicated: from.replicated, Actor: actor, Time: s.now(),
	})
	if err != nil {
		return Repository{}, repositoryWriteError(err, "create", eff)
	}
	s.dropSearch(ctx, eff.Name)
	s.auditCredentialUse(ctx, actor, config.Repository{}, eff)
	s.apply(ctx, "repository", "create", eff.Name)
	return s.storedAs(m, rs), nil
}

// Update replaces the runtime repository name, which must be at version,
// with spec, and applies it. spec.Name may be empty (it is name) but not
// another name: renaming is a create and a delete.
func (s *Service) Update(ctx context.Context, actor, name string, version int64, spec config.Repository) (Repository, error) {
	if err := s.writable(actor); err != nil {
		return Repository{}, err
	}
	if _, ok := s.cfg.Repository(name); ok {
		return Repository{}, fmt.Errorf("admin: update %q: %w", name, ErrReadOnly)
	}
	if err := s.checkNotReplicated(ctx, "update", name); err != nil {
		return Repository{}, err
	}
	return s.update(ctx, actor, name, version, spec, origin{})
}

// update validates and stores a runtime repository over the one at
// version.
func (s *Service) update(ctx context.Context, actor, name string, version int64, spec config.Repository, from origin) (Repository, error) {
	switch spec.Name {
	case "":
		spec.Name = name
	case name:
	default:
		return Repository{}, &config.FieldError{Path: "name", Msg: fmt.Sprintf("%q cannot be renamed to %q; create a new repository and delete this one", name, spec.Name)}
	}
	eff, b, refs, rs, err := s.validate(ctx, spec)
	if err != nil {
		return Repository{}, err
	}
	if err := s.checkGroupBindings(ctx, eff); err != nil {
		return Repository{}, err
	}
	if key, _, err := s.ProjectOf(ctx, name); err != nil {
		return Repository{}, err
	} else if key != "" {
		// Whoever changes it: a group of a project has only members its
		// project may read (ADR 0156).
		if err := s.checkProjectGroup(ctx, key, eff); err != nil {
			return Repository{}, err
		}
	}
	before := s.storedRepository(ctx, eff)
	m, err := s.store.UpdateRuntimeRepository(ctx, meta.RuntimeRepositoryWrite{
		Name: name, Spec: b, Version: version, RuleRefs: refs, MemberRefs: s.memberRefs(eff), RestoredFrom: from.restoredFrom, Replicated: from.replicated, Actor: actor, Time: s.now(),
	})
	if err != nil && from.restoredFrom == 0 && errors.Is(err, meta.ErrConflict) {
		if cur, gerr := s.store.GetRuntimeRepository(ctx, name); gerr == nil && alreadyApplied(version, cur.Version, cur.Spec, b) {
			return s.storedAs(cur, rs), nil
		}
	}
	if err != nil {
		return Repository{}, repositoryWriteError(err, "update", eff)
	}
	s.auditCredentialUse(ctx, actor, before, eff)
	s.apply(ctx, "repository", "update", name)
	return s.storedAs(m, rs), nil
}

// Delete removes the runtime repository name, which must be at version,
// and applies the removal. A repository a runtime group names as a member
// is not deleted: the error is a *MemberInUseError naming the groups.
// (A group in the file names only file repositories, which are read-only
// here.) Cached documents and artifacts, and a hosted repository's
// content, stay in the stores; a repository created again under the name
// finds them.
func (s *Service) Delete(ctx context.Context, actor, name string, version int64) error {
	if err := s.writable(actor); err != nil {
		return err
	}
	if _, ok := s.cfg.Repository(name); ok {
		return fmt.Errorf("admin: delete %q: %w", name, ErrReadOnly)
	}
	if err := s.checkNotReplicated(ctx, "delete", name); err != nil {
		return err
	}
	return s.delete(ctx, actor, name, version)
}

func (s *Service) delete(ctx context.Context, actor, name string, version int64) error {
	err := s.store.DeleteRuntimeRepository(ctx, meta.RuntimeRepositoryWrite{
		Name: name, Version: version, Actor: actor, Time: s.now(),
	})
	var inUse *meta.RepositoryInUseError
	switch {
	case errors.As(err, &inUse):
		return &MemberInUseError{Repository: name, Groups: slices.Clone(inUse.Groups)}
	case err != nil:
		return storeError(err, "delete", name)
	}
	s.dropSearch(ctx, name)
	s.apply(ctx, "repository", "delete", name)
	if s.repositoryRoles() {
		// Its role bindings went with it, and one created under the name
		// must not find them in the tokens' rights.
		s.applyTokens(ctx, "delete repository", "")
	}
	return nil
}

// Export returns the runtime repositories as a YAML document holding one
// repositories: list, ready to paste into the configuration file. Stored
// repositories that no longer validate are exported as stored. One whose
// stored specification does not even decode (written by a newer or older
// stowhouse, or edited in the database) cannot be a list entry; it is left
// out, with a comment line after the list naming it, giving the reason and
// its stored JSON, so one bad row never blocks the export of the others.
func (s *Service) Export(ctx context.Context) ([]byte, error) {
	e := specExport[config.Repository]{kind: "repository", attr: "repo", parse: config.ParseRepositoryJSON, marshal: config.MarshalRepositoriesYAML}
	if s.Enabled() {
		stored, _, err := s.store.ListRuntimeRepositories(ctx)
		if err != nil {
			return nil, fmt.Errorf("admin: export: %w", err)
		}
		for _, m := range stored {
			e.add(ctx, s.log, m.Name, m.Spec)
		}
	}
	out, err := e.yaml()
	if err != nil {
		return nil, fmt.Errorf("admin: export: %w", err)
	}
	return out, nil
}

// specExport gathers the stored specifications of one kind of runtime object
// for an export (see Export).
type specExport[T any] struct {
	// kind names the objects in the log and the comment lines, and attr is
	// the log attribute their name goes in.
	kind, attr string
	parse      func([]byte) (T, error)
	marshal    func([]T) ([]byte, error)

	specs []T
	// skipped are the comment lines of the objects left out.
	skipped []string
}

func (e *specExport[T]) add(ctx context.Context, log *slog.Logger, name string, spec []byte) {
	t, err := e.parse(spec)
	if err != nil {
		log.LogAttrs(ctx, slog.LevelWarn, "admin: export: runtime "+e.kind+" left out: its stored specification does not decode",
			slog.String(e.attr, name), slog.String("error", err.Error()))
		e.skipped = append(e.skipped, fmt.Sprintf("# not exported: runtime %s %q: stored specification does not decode (%s); as stored: %s\n",
			e.kind, name, oneLine(err.Error()), oneLine(string(spec))))
		return
	}
	e.specs = append(e.specs, t)
}

func (e *specExport[T]) yaml() ([]byte, error) {
	out, err := e.marshal(e.specs)
	if err != nil {
		return nil, err
	}
	for _, line := range e.skipped {
		out = append(out, line...)
	}
	return out, nil
}

// oneLine replaces line breaks in s with spaces, so s fits in a YAML
// comment line.
func oneLine(s string) string {
	return strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ").Replace(s)
}

// History returns up to limit changes of the runtime repository name,
// newest first, including those of a deleted repository. A file
// repository has none. A limit that is not positive means
// meta.DefaultChangeLimit.
func (s *Service) History(ctx context.Context, name string, limit int) ([]Change, error) {
	out := []Change{}
	if !s.Enabled() {
		return out, nil
	}
	changes, err := s.store.ListRuntimeRepositoryChanges(ctx, name, limit)
	if err != nil {
		return nil, fmt.Errorf("admin: history %q: %w", name, err)
	}
	for _, c := range changes {
		spec, err := config.ParseRepositoryJSON(c.Spec)
		if err != nil {
			// History is informational: show the entry without its spec
			// rather than failing the whole page.
			s.log.LogAttrs(ctx, slog.LevelWarn, "admin: undecodable runtime repository history entry",
				slog.String("repo", name), slog.Int64("change", c.ID), slog.String("error", err.Error()))
		}
		out = append(out, Change{ID: c.ID, Action: c.Action, RestoredFrom: c.RestoredFrom, Config: spec, Actor: c.Actor, Time: c.Time})
	}
	return out, nil
}

// writable checks a write may be attempted at all.
func (s *Service) writable(actor string) error {
	if !s.Enabled() {
		return fmt.Errorf("admin: %w", ErrDisabled)
	}
	if actor == "" {
		return errors.New("admin: a write needs an actor")
	}
	return nil
}

// validate merges spec with the effective configuration (the file and the
// stored runtime rules that validate), checks its upstream addresses and
// encodes the effective repository for the store. refs are the runtime
// rules it names, for the store to check still exist as it writes; rs is
// the rule set it was validated against. planned are as Check's.
func (s *Service) validate(ctx context.Context, spec config.Repository, planned ...config.Repository) (eff config.Repository, b []byte, refs []string, rs ruleSet, err error) {
	rs, err = s.currentRules(ctx)
	if err != nil {
		return config.Repository{}, nil, nil, ruleSet{}, err
	}
	if spec.Type == config.TypeGroup && s.Enabled() {
		if rs, err = s.currentMembers(ctx, rs, planned...); err != nil {
			return config.Repository{}, nil, nil, ruleSet{}, err
		}
	}
	eff, err = rs.cfg.MergeRuntimeRepository(spec)
	if err != nil {
		return config.Repository{}, nil, nil, ruleSet{}, err
	}
	if !s.cfg.RuntimeRepositories.AllowPrivateUpstreams {
		if err := s.checkAddresses(ctx, eff); err != nil {
			return config.Repository{}, nil, nil, ruleSet{}, err
		}
	}
	if err := s.checkEnv(eff); err != nil {
		return config.Repository{}, nil, nil, ruleSet{}, err
	}
	if err := s.checkCredential(ctx, eff); err != nil {
		return config.Repository{}, nil, nil, ruleSet{}, err
	}
	b, err = config.MarshalRepositoryJSON(eff)
	if err != nil {
		return config.Repository{}, nil, nil, ruleSet{}, fmt.Errorf("admin: %w", err)
	}
	refs = []string{}
	for _, name := range eff.Policy {
		if _, file := s.cfg.Rule(name); !file {
			refs = append(refs, name)
		}
	}
	return eff, b, refs, rs, nil
}

// memberRefs are the runtime repositories r, a group, names as members,
// for the store to check still exist as it writes (nil for a repository
// that is no group).
func (s *Service) memberRefs(r config.Repository) []string {
	if r.Group == nil {
		return nil
	}
	refs := []string{}
	for _, name := range r.Group.Members {
		if _, file := s.cfg.Repository(name); !file {
			refs = append(refs, name)
		}
	}
	return refs
}

// checkEnv refuses a repository that needs a secret of the environment this
// replica does not have: an upstream credential, or a signing key.
func (s *Service) checkEnv(r config.Repository) error {
	if err := s.checkCredentialEnv(r); err != nil {
		return err
	}
	return s.checkSigningKey(r)
}

// checkCredentialEnv refuses a repository whose upstream credentials name
// a variable that is unset or empty on this replica: the repository would
// be stored but not served (the server reads the variables when it builds
// the handler). It runs after MergeRuntimeRepository, so it only ever
// looks at variables in runtime_repositories.credential_env, and it says
// set or unset, as check-config does, or what is wrong with a value's
// form, never a value.
func (s *Service) checkCredentialEnv(r config.Repository) error {
	return upstream.CheckRuntimeCredentials(s.cfg.RuntimeRepositories, r.Upstream.Credentials, s.getenv, "on this replica; set it on every replica and restart them")
}

// checkAddresses resolves every host the repository fetches from and
// refuses internal addresses (see internal/netguard). The dial-time guard
// on the runtime repositories' transport repeats the check for every
// connection; this one gives the admin a clear error up front. Only a
// proxy fetches from anywhere: a hosted or group repository has no
// upstream to check.
func (s *Service) checkAddresses(ctx context.Context, r config.Repository) error {
	if r.Type != config.TypeProxy {
		return nil
	}
	var errs []error
	check := func(path string, err error) {
		if err != nil {
			errs = append(errs, &config.FieldError{Path: path, Msg: err.Error() +
				"; runtime repositories may not use internal addresses unless runtime_repositories.allow_private_upstreams is set"})
		}
	}
	check("upstream.url", netguard.CheckURL(ctx, s.resolver, r.Upstream.URL))
	for i, h := range r.Upstream.ArtifactHosts {
		check(fmt.Sprintf("upstream.artifact_hosts[%d]", i), netguard.CheckHost(ctx, s.resolver, h))
	}
	for i, h := range r.Upstream.TokenRealmHosts {
		check(fmt.Sprintf("upstream.token_realm_hosts[%d]", i), netguard.CheckHost(ctx, s.resolver, h))
	}
	if r.Go != nil {
		check("go.sumdb.url", netguard.CheckURL(ctx, s.resolver, r.Go.SumDB.URL))
	}
	return errors.Join(errs...)
}

// apply applies a committed write of a kind ("repository" or "rule")
// locally. A failure is logged, not returned: the write stands, and the
// next poll applies it.
func (s *Service) apply(ctx context.Context, kind, action, name string) {
	if s.applier == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), applyTimeout)
	defer cancel()
	if err := s.applier.ApplyRuntimeRepositories(ctx); err != nil {
		s.log.LogAttrs(ctx, slog.LevelError, "admin: runtime "+kind+" written but not applied yet; the next poll retries",
			slog.String("action", action), slog.String(kind, name), slog.String("error", err.Error()))
	}
}

// alreadyApplied reports whether an update whose expected version lost
// to current (the store answered ErrConflict) asked for exactly the
// specification stored now. RFC 9110 (section 13.1.1) lets a server answer
// success to a state-changing request that appears to have been applied
// already, as when a client retries an update whose response it lost; the
// update then writes nothing and returns the object as it is. An update
// at the current version is never "already applied": it fails for another
// reason (a group member mismatch) or succeeds.
func alreadyApplied(version, current int64, stored, want []byte) bool {
	return current != version && bytes.Equal(stored, want)
}

// storeError maps the store's errors to this package's.
func storeError(err error, action, name string) error {
	switch {
	case errors.Is(err, meta.ErrNotFound):
		return fmt.Errorf("admin: %s %q: %w", action, name, ErrNotFound)
	case errors.Is(err, meta.ErrConflict):
		return fmt.Errorf("admin: %s %q: %w", action, name, ErrConflict)
	}
	return fmt.Errorf("admin: %s %q: %w", action, name, err)
}

// repositoryWriteError maps the store's errors for a create or update of
// the effective repository r. Runtime rules r names that were deleted
// after it was validated (a *meta.MissingRulesError) are reported as the
// validation would now report them: an error on each policy entry; so are
// a group's runtime members deleted meanwhile (a
// *meta.MissingMembersError), on each group.members entry. An update that
// runtime groups naming the repository cannot serve (a
// *meta.MemberMismatchError) is a *MemberMismatchError.
func repositoryWriteError(err error, action string, r config.Repository) error {
	var missing *meta.MissingRulesError
	var missingMembers *meta.MissingMembersError
	var mismatch *meta.MemberMismatchError
	var errs []error
	switch {
	case errors.As(err, &mismatch):
		return &MemberMismatchError{Repository: r.Name, Groups: slices.Clone(mismatch.Groups)}
	case errors.As(err, &missing):
		for i, name := range r.Policy {
			if slices.Contains(missing.Rules, name) {
				errs = append(errs, &config.FieldError{Path: fmt.Sprintf("policy[%d]", i),
					Msg: fmt.Sprintf("no rule named %q: it was deleted while this repository was being saved", name)})
			}
		}
	case errors.As(err, &missingMembers) && r.Group != nil:
		for i, name := range r.Group.Members {
			if slices.Contains(missingMembers.Members, name) {
				errs = append(errs, &config.FieldError{Path: fmt.Sprintf("group.members[%d]", i),
					Msg: fmt.Sprintf("no repository named %q: it was deleted while this group was being saved", name)})
			}
		}
	default:
		return storeError(err, action, r.Name)
	}
	if len(errs) == 0 {
		return storeError(err, action, r.Name)
	}
	return errors.Join(errs...)
}
