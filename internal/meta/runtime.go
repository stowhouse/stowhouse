package meta

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// RuntimeRepository is a repository created at runtime through the admin
// API (ADR 0014). The store keeps its specification as an opaque JSON
// object: internal/config owns the schema (the YAML field names) and
// internal/admin validates it, so the store neither knows nor checks what a
// repository is beyond its name.
//
// Invariants: Name is non-empty; Spec is a JSON object; Version is at least
// 1; the times are non-zero.
type RuntimeRepository struct {
	Name string
	// Spec is the repository's JSON form. Read back, it is the same JSON
	// value as written, though key order and white space may differ.
	Spec []byte
	// Version is the generation of the write that created or last
	// updated the repository. It grows with every update and, because the
	// generation only grows, never repeats for a name: after a delete and
	// a recreate, a writer still holding a version it read before the
	// delete gets a conflict rather than overwriting the new repository.
	// Updates and deletes name the version they expect.
	Version int64
	// RuleRefs are the runtime rules the repository names, as last
	// written; never nil. The file's rules are not listed.
	RuleRefs  []string
	CreatedBy string
	CreatedAt time.Time
	UpdatedBy string
	UpdatedAt time.Time
	// Replicated is the last write's (RuntimeRepositoryWrite.Replicated).
	Replicated bool
}

// RuntimeRepositoryWrite is one create, update or delete of a runtime
// repository.
//
// Invariants: Name and Actor are non-empty; Time is non-zero; Spec is a
// JSON object for a create or update (a delete ignores it); Version is at
// least 1 for an update or delete (a create ignores it); RuleRefs are
// non-empty storable names (a delete ignores them); RestoredFrom is not
// negative and is zero for a delete.
type RuntimeRepositoryWrite struct {
	Name string
	Spec []byte
	// Version is the version the writer read, which an update or delete
	// requires to still be current.
	Version int64
	// RuleRefs are the runtime rules Spec names (not the file's). A create
	// or update fails with an error wrapping ErrConflict (a
	// *MissingRulesError) when one of them is not a runtime rule as of the
	// write.
	RuleRefs []string
	// MemberRefs are the runtime repositories a group's Spec names as
	// members (not the file's). A create or update fails with an error
	// wrapping ErrConflict (a *MissingMembersError) when one of them is
	// not a runtime repository as of the write, so a group validated
	// against a member that a concurrent delete removes is never stored.
	MemberRefs []string
	// RestoredFrom, when not zero, is the ID of the change of this
	// repository whose spec the create or update writes back: the history
	// records the write as ChangeRestore with this ID instead of as a
	// create or update. The store does not check the ID; the caller passes
	// one it read.
	RestoredFrom int64
	// Replicated records that the create or update writes what a
	// replication source has (ADR 0125). Any other write makes the
	// repository this installation's own again.
	Replicated bool
	// Actor is who made the change: a session subject or a token name.
	Actor string
	Time  time.Time
}

// Runtime change actions. ChangeRestore is a create or update that wrote
// back the spec of an earlier change (RuntimeChange.RestoredFrom).
const (
	ChangeCreate  = "create"
	ChangeUpdate  = "update"
	ChangeDelete  = "delete"
	ChangeRestore = "restore"
)

// Runtime change kinds: what a RuntimeChange is a change of.
const (
	ChangeKindRepository = "repository"
	ChangeKindRule       = "rule"
)

// RuntimeChange is one entry of a runtime repository's or runtime rule's
// history. Each kind numbers its changes from its own sequence, so a change
// is identified by its Kind and ID together.
type RuntimeChange struct {
	// Kind is ChangeKindRepository or ChangeKindRule.
	Kind string
	// ID is assigned from the kind's sequence and grows with every change
	// of that kind.
	ID     int64
	Name   string
	Action string
	// Spec is the object after a create, update or restore, and the
	// removed object for a delete.
	Spec []byte
	// RestoredFrom is the ID of the change (of the same kind) a restore
	// wrote back, and zero for any other action.
	RestoredFrom int64
	Actor        string
	Time         time.Time
}

// RuntimeRepositoryChange is the RuntimeChange of a runtime repository,
// kept as a name for the repository history's existing callers.
type RuntimeRepositoryChange = RuntimeChange

// DefaultChangeLimit is the page size the change listings use when their
// limit is not positive.
const DefaultChangeLimit = 100

// RuntimeRule is a policy rule created at runtime through the admin API.
// The store keeps its specification as an opaque JSON object, as for
// RuntimeRepository: internal/config owns the schema and internal/admin
// validates it.
//
// Invariants: as for RuntimeRepository. Its Version comes from the same
// generation, so versions never repeat across both kinds.
type RuntimeRule struct {
	Name      string
	Spec      []byte
	Version   int64
	CreatedBy string
	CreatedAt time.Time
	UpdatedBy string
	UpdatedAt time.Time
	// Replicated is RuntimeRepository's.
	Replicated bool
}

// RuntimeRuleWrite is one create, update or delete of a runtime rule, with
// the invariants and meaning of RuntimeRepositoryWrite's fields of the same
// names.
type RuntimeRuleWrite struct {
	Name         string
	Spec         []byte
	Version      int64
	RestoredFrom int64
	Replicated   bool
	Actor        string
	Time         time.Time
}

// RuntimeState is every runtime repository and rule, each ordered by name,
// and the generation they are current as of, read in one snapshot.
type RuntimeState struct {
	Repositories []RuntimeRepository
	Rules        []RuntimeRule
	Generation   int64
}

// RuntimeChangeCursor is a position in the global changes log, which is
// ordered newest first by Time, then Kind, then ID (each descending). The
// zero cursor is the start of the log.
type RuntimeChangeCursor struct {
	Time time.Time
	Kind string
	ID   int64
}

// Cursor returns the position of c, from which the next page of the
// global changes log continues.
func (c RuntimeChange) Cursor() RuntimeChangeCursor {
	return RuntimeChangeCursor{Time: c.Time, Kind: c.Kind, ID: c.ID}
}

// RuntimeChangeFilter selects a page of the global changes log.
type RuntimeChangeFilter struct {
	// Kind returns only changes of this kind; empty returns both.
	Kind string
	// Before returns only changes after this position (older ones); the
	// zero cursor starts at the newest change.
	Before RuntimeChangeCursor
	// Limit caps the number of changes returned. Zero or negative means
	// DefaultChangeLimit.
	Limit int
}

// RuleInUseError is the error, wrapping ErrConflict, for deleting a
// runtime rule that runtime repositories name.
type RuleInUseError struct {
	Rule string
	// Repositories are the runtime repositories naming Rule, by name.
	Repositories []string
}

func (e *RuleInUseError) Error() string {
	return fmt.Sprintf("runtime rule %q is used by runtime repositories %s", e.Rule, quoteList(e.Repositories))
}

// Unwrap makes the error match ErrConflict.
func (e *RuleInUseError) Unwrap() error { return ErrConflict }

// RepositoryInUseError is the error, wrapping ErrConflict, for deleting a
// runtime repository that runtime groups name as a member.
type RepositoryInUseError struct {
	Repository string
	// Groups are the runtime groups naming Repository, by name.
	Groups []string
}

func (e *RepositoryInUseError) Error() string {
	return fmt.Sprintf("runtime repository %q is a member of runtime groups %s", e.Repository, quoteList(e.Groups))
}

// Unwrap makes the error match ErrConflict.
func (e *RepositoryInUseError) Unwrap() error { return ErrConflict }

// GroupMembers returns the members a stored repository specification
// lists in its group block ({"group": {"members": [...]}}, the
// configuration's JSON encoding), or nil when it has none or does not
// decode. The store reads specifications only through it, to refuse
// deleting a member.
func GroupMembers(spec []byte) []string {
	var v struct {
		Group *struct {
			Members []string `json:"members"`
		} `json:"group"`
	}
	if json.Unmarshal(spec, &v) != nil || v.Group == nil {
		return nil
	}
	return v.Group.Members
}

// MemberMismatchError is the error, wrapping ErrConflict, for updating a
// runtime repository that runtime groups name as a member to a
// specification those groups cannot serve (see GroupAccepts).
type MemberMismatchError struct {
	Repository string
	// Groups are the runtime groups that would no longer accept
	// Repository, by name.
	Groups []string
}

func (e *MemberMismatchError) Error() string {
	return fmt.Sprintf("runtime repository %q is a member of runtime groups %s, which cannot serve it with that format or type", e.Repository, quoteList(e.Groups))
}

// Unwrap makes the error match ErrConflict.
func (e *MemberMismatchError) Unwrap() error { return ErrConflict }

// GroupAccepts reports whether the stored group specification group can
// have the repository name, stored as member, as a member: member is a
// proxy or hosted repository of the group's format, and a hosted one when
// the group routes its writes to name (group.writable_member). Both are in
// the configuration's JSON encoding; the store reads specifications only
// through it and GroupMembers, to refuse an update a group cannot follow.
// A specification that does not decode is not accepted.
func GroupAccepts(group []byte, name string, member []byte) bool {
	var g struct {
		Format string `json:"format"`
		Group  *struct {
			WritableMember string `json:"writable_member"`
		} `json:"group"`
	}
	var m struct {
		Format string `json:"format"`
		Type   string `json:"type"`
	}
	if json.Unmarshal(group, &g) != nil || json.Unmarshal(member, &m) != nil {
		return false
	}
	switch {
	case m.Format != g.Format:
		return false
	case g.Group != nil && g.Group.WritableMember == name:
		return m.Type == "hosted"
	}
	return m.Type == "proxy" || m.Type == "hosted"
}

// MissingRulesError is the error, wrapping ErrConflict, for creating or
// updating a runtime repository whose RuleRefs name runtime rules that do
// not exist (deleted since the writer validated it).
type MissingRulesError struct {
	Repository string
	// Rules are the missing rules, in RuleRefs order.
	Rules []string
}

func (e *MissingRulesError) Error() string {
	return fmt.Sprintf("runtime repository %q names runtime rules that do not exist: %s", e.Repository, quoteList(e.Rules))
}

// Unwrap makes the error match ErrConflict.
func (e *MissingRulesError) Unwrap() error { return ErrConflict }

// MissingMembersError is the error, wrapping ErrConflict, for creating or
// updating a runtime group whose MemberRefs name runtime repositories that
// do not exist (deleted since the writer validated it).
type MissingMembersError struct {
	Repository string
	// Members are the missing members, in MemberRefs order.
	Members []string
}

func (e *MissingMembersError) Error() string {
	return fmt.Sprintf("runtime group %q names member repositories that do not exist: %s", e.Repository, quoteList(e.Members))
}

// Unwrap makes the error match ErrConflict.
func (e *MissingMembersError) Unwrap() error { return ErrConflict }

func quoteList(names []string) string {
	q := make([]string, len(names))
	for i, n := range names {
		q[i] = strconv.Quote(n)
	}
	return strings.Join(q, ", ")
}

// RuntimeRules stores runtime policy rules. Writes behave as the runtime
// repository writes do: each appends a RuntimeChange of kind ChangeKindRule
// and increments the shared generation in the same transaction.
type RuntimeRules interface {
	// ListRuntimeRules returns every runtime rule ordered by name, and the
	// generation they are current as of, read in one snapshot.
	ListRuntimeRules(ctx context.Context) ([]RuntimeRule, int64, error)
	// GetRuntimeRule returns the rule, or an error wrapping ErrNotFound.
	GetRuntimeRule(ctx context.Context, name string) (RuntimeRule, error)
	// CreateRuntimeRule stores a new rule, its version the generation of
	// the create. A rule of that name already existing fails with
	// ErrConflict.
	CreateRuntimeRule(ctx context.Context, w RuntimeRuleWrite) (RuntimeRule, error)
	// UpdateRuntimeRule replaces the spec of the rule at w.Version and sets
	// its version to the generation of the update. A missing rule fails
	// with ErrNotFound, a different current version with ErrConflict.
	UpdateRuntimeRule(ctx context.Context, w RuntimeRuleWrite) (RuntimeRule, error)
	// DeleteRuntimeRule removes the rule at w.Version, with the same errors
	// as UpdateRuntimeRule. A rule some runtime repository names (in its
	// RuleRefs) is not deleted: the error wraps ErrConflict and is a
	// *RuleInUseError naming the repositories.
	DeleteRuntimeRule(ctx context.Context, w RuntimeRuleWrite) error
	// ListRuntimeRuleChanges returns up to limit changes of the named
	// rule, newest first, as ListRuntimeRepositoryChanges does.
	ListRuntimeRuleChanges(ctx context.Context, name string, limit int) ([]RuntimeChange, error)
}

// RuntimeRepositories stores the runtime state: runtime repositories and,
// through RuntimeRules, runtime policy rules. Every write appends a
// RuntimeChange and increments the generation in the same transaction, so
// a replica that sees the generation unchanged knows the state is
// unchanged. The generation's row lock serialises all writers of both
// kinds, so the checks between repositories and the rules they name hold
// across replicas.
type RuntimeRepositories interface {
	RuntimeRules
	// RuntimeGeneration returns the generation: 0 before any write, then
	// one more after every successful write.
	RuntimeGeneration(ctx context.Context) (int64, error)
	// RuntimeSnapshot returns every runtime repository and rule and the
	// generation, read in one snapshot.
	RuntimeSnapshot(ctx context.Context) (RuntimeState, error)
	// GetRuntimeChange returns the change of kind with id, and the change
	// before it of the same object (same kind and name), whose ID is zero
	// when change is the object's first. An unknown kind fails with
	// ErrInvalid, an unknown id with ErrNotFound.
	GetRuntimeChange(ctx context.Context, kind string, id int64) (change, previous RuntimeChange, err error)
	// ListRuntimeChanges returns a page of the changes of both kinds (or
	// of f.Kind), newest first: ordered by Time, Kind, ID, descending.
	// The last change's Cursor continues with the next page. An unknown
	// kind fails with ErrInvalid.
	ListRuntimeChanges(ctx context.Context, f RuntimeChangeFilter) ([]RuntimeChange, error)
	// ListRuntimeRepositories returns every runtime repository ordered by
	// name, and the generation they are current as of, read in one
	// snapshot.
	ListRuntimeRepositories(ctx context.Context) ([]RuntimeRepository, int64, error)
	// GetRuntimeRepository returns the repository, or an error wrapping
	// ErrNotFound.
	GetRuntimeRepository(ctx context.Context, name string) (RuntimeRepository, error)
	// CreateRuntimeRepository stores a new repository, its version the
	// generation of the create (1 on an empty store). A repository of
	// that name already existing fails with ErrConflict, as does a rule in
	// w.RuleRefs that is not a runtime rule (a *MissingRulesError).
	CreateRuntimeRepository(ctx context.Context, w RuntimeRepositoryWrite) (RuntimeRepository, error)
	// UpdateRuntimeRepository replaces the spec of the repository at
	// w.Version and sets its version to the generation of the update. A
	// missing repository fails with ErrNotFound, a different current
	// version with ErrConflict, a rule in w.RuleRefs that is not a runtime
	// rule as CreateRuntimeRepository does, and a spec that a runtime group
	// naming the repository as a member does not accept (GroupAccepts)
	// with a *MemberMismatchError (wrapping ErrConflict): checked under
	// the write lock, as the delete's group check is.
	UpdateRuntimeRepository(ctx context.Context, w RuntimeRepositoryWrite) (RuntimeRepository, error)
	// DeleteRuntimeRepository removes the repository at w.Version, with
	// the same errors as UpdateRuntimeRepository, and a
	// *RepositoryInUseError (wrapping ErrConflict) when a runtime group
	// names it as a member (see GroupMembers): checked under the same
	// write lock as the delete, so a group stored before it commits is
	// never left naming a deleted repository.
	DeleteRuntimeRepository(ctx context.Context, w RuntimeRepositoryWrite) error
	// ListRuntimeRepositoryChanges returns up to limit changes of the
	// named repository, newest first. A limit that is not positive means
	// DefaultChangeLimit. A name with no changes returns an empty slice.
	ListRuntimeRepositoryChanges(ctx context.Context, name string, limit int) ([]RuntimeRepositoryChange, error)
}

// jsonObject reports whether b is one JSON object in valid UTF-8 (jsonb,
// like text, holds nothing else).
func jsonObject(b []byte) bool {
	return utf8.Valid(b) && json.Valid(b) && bytes.HasPrefix(bytes.TrimLeft(b, " \t\r\n"), []byte("{"))
}

// validate checks w for a create or update (spec) or a delete.
func (w RuntimeRepositoryWrite) validate(action string) error {
	if err := validateRuntimeWrite("runtime repository", action, w.Name, w.Actor, w.Time, w.Spec, w.Version, w.RestoredFrom); err != nil {
		return err
	}
	if action == ChangeDelete {
		return nil
	}
	for _, ref := range w.RuleRefs {
		if ref == "" {
			return invalid("runtime repository %s %q: empty rule reference", action, w.Name)
		}
		if err := checkStorable("runtime repository "+action, "rule reference", ref); err != nil {
			return err
		}
	}
	for _, ref := range w.MemberRefs {
		if ref == "" {
			return invalid("runtime repository %s %q: empty member reference", action, w.Name)
		}
		if err := checkStorable("runtime repository "+action, "member reference", ref); err != nil {
			return err
		}
	}
	return nil
}

// validate checks w for a create or update (spec) or a delete.
func (w RuntimeRuleWrite) validate(action string) error {
	return validateRuntimeWrite("runtime rule", action, w.Name, w.Actor, w.Time, w.Spec, w.Version, w.RestoredFrom)
}

// validateRuntimeWrite checks the fields both kinds of runtime write share;
// what names the kind in errors.
func validateRuntimeWrite(what, action, name, actor string, at time.Time, spec []byte, version, restoredFrom int64) error {
	switch {
	case name == "" || actor == "":
		return invalid("%s %s: name and actor are required", what, action)
	case at.IsZero():
		return invalid("%s %s %q: time is required", what, action, name)
	case action != ChangeDelete && !jsonObject(spec):
		return invalid("%s %s %q: spec is not a JSON object", what, action, name)
	case action != ChangeCreate && version < 1:
		return invalid("%s %s %q: expected version must be at least 1", what, action, name)
	case restoredFrom < 0 || (action == ChangeDelete && restoredFrom != 0):
		return invalid("%s %s %q: restored-from change must be positive, and only on a create or update", what, action, name)
	}
	if err := checkStorable(what+" "+action, "name", name, "actor", actor); err != nil {
		return err
	}
	if action != ChangeDelete && bytes.Contains(spec, []byte(`\u0000`)) {
		// jsonb, like text, cannot hold NUL.
		return invalid("%s %s %q: spec contains NUL", what, action, name)
	}
	return nil
}

// historyAction is the action a write's change records: ChangeRestore for
// a create or update that writes back an earlier change.
func historyAction(action string, restoredFrom int64) string {
	if restoredFrom != 0 {
		return ChangeRestore
	}
	return action
}

// validChangeKind reports whether kind is a RuntimeChange kind.
func validChangeKind(kind string) bool {
	return kind == ChangeKindRepository || kind == ChangeKindRule
}
