package meta

import (
	"context"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

// More webhook event types (ADR 0146). Each has its own data type below,
// which is the event's "data" as JSON. None holds a credential: a token's
// event names the token and never its value or digest, a user's event
// names the user and never a password, a secret or a session.
const (
	EventRepositoryCreated = "repository.created"
	EventRepositoryChanged = "repository.changed"
	EventRepositoryDeleted = "repository.deleted"
	EventPolicyRuleChanged = "policy.rule_changed"
	EventApprovalGranted   = "approval.granted"
	EventApprovalRevoked   = "approval.revoked"
	EventApprovalExpired   = "approval.expired"
	EventPropertiesChanged = "package.properties_changed"
	EventTrashMoved        = "trash.moved"
	EventTrashRestored     = "trash.restored"
	EventTrashPurged       = "trash.purged"
	EventBuildRecorded     = "build.recorded"
	EventReleaseCreated    = "release.created"
	EventTokenCreated      = "token.created"
	EventTokenRotated      = "token.rotated"
	EventTokenRevoked      = "token.revoked"
	EventTokenExpiring     = "token.expiring" //nolint:gosec // An event type, not a credential.
	EventUserCreated       = "user.created"
	EventUserDisabled      = "user.disabled"
	EventUserEnabled       = "user.enabled"
	EventUserDeleted       = "user.deleted"
	EventUserLockedOut     = "user.locked_out"
	EventGroupMembers      = "group.members_changed"
	EventRoleBinding       = "role_binding.changed"
	EventRetentionFinished = "retention.finished"
	EventInspectionDone    = "inspection.finished"
	EventBreakerOpened     = "upstream.breaker_opened"
	EventBreakerClosed     = "upstream.breaker_closed"
	EventQuotaThreshold    = "quota.threshold_crossed"
)

// What a "change" field says.
const (
	EventChangeCreated = "created"
	EventChangeUpdated = "updated"
	EventChangeDeleted = "deleted"
	EventChangeAdded   = "added"
	EventChangeRemoved = "removed"
)

// ConfigEventData is the data of repository.* and policy.rule_changed: a
// change of a repository or policy rule made at runtime (ADR 0017). The
// definition itself is not in it: ask the admin API for it.
type ConfigEventData struct {
	Name string `json:"name"`
	// Change is "created", "updated" or "deleted".
	Change string `json:"change"`
	// ConfigVersion is the definition's version after the change; 0 for a
	// deletion. RestoredFrom is the history entry a restore took it from.
	ConfigVersion int64 `json:"config_version"`
	RestoredFrom  int64 `json:"restored_from,omitempty"`
	// Replicated is set for a change the replication follower applied.
	Replicated bool `json:"replicated,omitempty"`
}

// ApprovalEventData is the data of approval.*: a policy approval, or a
// waiver of an advisory when Advisory is set.
type ApprovalEventData struct {
	ID        string   `json:"id"`
	Kind      string   `json:"kind"`
	Ecosystem string   `json:"ecosystem"`
	Package   string   `json:"package"`
	Versions  []string `json:"versions"`
	Rules     []string `json:"rules"`
	Advisory  string   `json:"advisory,omitempty"`
	Reason    string   `json:"reason"`
	// Expires is absent for an approval without an end.
	Expires *time.Time `json:"expires,omitempty"`
	// Note is a revocation's note.
	Note string `json:"note,omitempty"`
}

// PropertiesEventData is the data of package.properties_changed. Values
// are not in it, only the keys: a property can hold what its author did
// not mean for a receiver.
type PropertiesEventData struct {
	Name    string   `json:"name"`
	Version string   `json:"version"`
	Set     []string `json:"set"`
	Removed []string `json:"removed"`
}

// TrashEventData is the data of trash.*.
type TrashEventData struct {
	// Entry is the trash entry's id.
	Entry   int64  `json:"entry"`
	Kind    string `json:"kind"`
	Name    string `json:"name"`
	Version string `json:"version"`
	// Cause is why the content was deleted, DeletedBy who did.
	Cause     string    `json:"cause"`
	DeletedBy string    `json:"deleted_by"`
	DeletedAt time.Time `json:"deleted_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Files     int       `json:"files"`
	Size      int64     `json:"size"`
}

// BuildEventData is the data of build.recorded.
type BuildEventData struct {
	Name      string `json:"name"`
	Number    string `json:"number"`
	Revision  string `json:"revision,omitempty"`
	Artifacts int    `json:"artifacts"`
	// Replaced is set when the record replaced one of the same number.
	Replaced bool `json:"replaced,omitempty"`
}

// ReleaseEventData is the data of release.created.
type ReleaseEventData struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Units   int    `json:"units"`
}

// TokenEventData is the data of token.*. It never holds the token or its
// digest.
type TokenEventData struct {
	Name string `json:"name"`
	// Owner is the id of the user the token belongs to; 0 for a service
	// token.
	Owner        int64    `json:"owner_user_id,omitempty"`
	Repositories []string `json:"repositories"`
	Scopes       []string `json:"scopes"`
	// Expires is absent for a token that does not expire.
	Expires *time.Time `json:"expires,omitempty"`
	// PreviousExpires is when the token a rotation replaced stops working.
	PreviousExpires *time.Time `json:"previous_expires,omitempty"`
	// Reason is "owner" for a token revoked because its owner was disabled
	// or deleted.
	Reason string `json:"reason,omitempty"`
}

// UserEventData is the data of user.*.
type UserEventData struct {
	ID       int64  `json:"id"`
	Username string `json:"username"`
	// Source is "local", "sso" or "scim".
	Source string `json:"source"`
	Role   string `json:"role,omitempty"`
	// LockedUntil is set by user.locked_out, FailedAttempts too.
	LockedUntil    *time.Time `json:"locked_until,omitempty"`
	FailedAttempts int        `json:"failed_attempts,omitempty"`
}

// GroupEventData is the data of group.members_changed. Users are ids.
type GroupEventData struct {
	Group   int64   `json:"group_id"`
	Added   []int64 `json:"added"`
	Removed []int64 `json:"removed"`
	// Source is "scim" for a change an identity provider made.
	Source string `json:"source,omitempty"`
}

// RoleBindingEventData is the data of role_binding.changed.
type RoleBindingEventData struct {
	ID     int64  `json:"id"`
	Change string `json:"change"`
	// SubjectKind and Subject say who the role is for.
	SubjectKind string `json:"subject_kind"`
	Subject     string `json:"subject"`
	Repository  string `json:"repository"`
	Role        string `json:"role"`
	// PreviousRole is set for an update.
	PreviousRole string `json:"previous_role,omitempty"`
}

// RetentionEventData is the data of retention.finished: the counts of the
// run over all its repositories, and per repository for at most 100.
type RetentionEventData struct {
	Run     int64  `json:"run"`
	Mode    string `json:"mode"`
	Trigger string `json:"trigger"`
	State   string `json:"state"`
	Error   string `json:"error,omitempty"`
	// Refused says why a delete run ran as a dry run.
	Refused         string `json:"refused,omitempty"`
	RepositoryCount int    `json:"repository_count"`
	Considered      int64  `json:"considered"`
	Nominated       int64  `json:"nominated"`
	Protected       int64  `json:"protected"`
	Deleted         int64  `json:"deleted"`
	// Repositories has the same counts by repository.
	Repositories []RetentionEventRepo `json:"repositories"`
}

// RetentionEventRepo is one repository of a RetentionEventData.
type RetentionEventRepo struct {
	Repository string `json:"repository"`
	DryRun     bool   `json:"dry_run"`
	Considered int64  `json:"considered"`
	Nominated  int64  `json:"nominated"`
	Protected  int64  `json:"protected"`
	Deleted    int64  `json:"deleted"`
}

func retentionEvent(r RetentionRun) RetentionEventData {
	d := RetentionEventData{Run: r.ID, Mode: r.Mode, Trigger: r.Trigger, State: r.State, Error: r.Error, Refused: r.Summary.Refused,
		RepositoryCount: len(r.Summary.Repos), Repositories: []RetentionEventRepo{}}
	for _, s := range r.Summary.Repos {
		e := RetentionEventRepo{Repository: s.Repo, DryRun: s.DryRun, Considered: s.Considered, Nominated: s.Delete,
			Protected: s.Protected, Deleted: s.Deleted}
		d.Considered, d.Nominated, d.Protected, d.Deleted = d.Considered+e.Considered, d.Nominated+e.Nominated, d.Protected+e.Protected, d.Deleted+e.Deleted
		if len(d.Repositories) < 100 {
			d.Repositories = append(d.Repositories, e)
		}
	}
	return d
}

// InspectionEventData is the data of inspection.finished.
type InspectionEventData struct {
	Ecosystem  string `json:"ecosystem"`
	Name       string `json:"name"`
	Version    string `json:"version"`
	SHA256     string `json:"sha256"`
	State      string `json:"state"`
	Detail     string `json:"detail,omitempty"`
	Components int    `json:"components"`
	Secrets    int    `json:"secrets"`
	// SecretFound is Secrets > 0.
	SecretFound bool `json:"secret_found"`
}

// BreakerEventData is the data of upstream.breaker_*. A breaker is one
// replica's, so every replica sends its own.
type BreakerEventData struct {
	Repository string `json:"repository"`
	Replica    string `json:"replica"`
	From       string `json:"from"`
	To         string `json:"to"`
}

// QuotaEventData is the data of quota.threshold_crossed.
type QuotaEventData struct {
	Repository string `json:"repository"`
	// Threshold is 80 or 100: the percentage of MaxBytes that Bytes
	// reached.
	Threshold int   `json:"threshold_percent"`
	Bytes     int64 `json:"bytes"`
	MaxBytes  int64 `json:"max_bytes"`
}

// emitData writes the event of type t about repos with data, as emit does.
func (s *Postgres) emitData(ctx context.Context, tx pgx.Tx, t string, repos []string, actor string, data any) error {
	if s.webhooks == nil || !s.webhooks.WantsEvent(t) {
		return nil
	}
	return s.emit(ctx, tx, StoreEvent{Type: t, Repos: repos, Actor: actor, Data: data})
}

func eventTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	u := t.UTC()
	return &u
}

func strs(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func approvalEvent(a PolicyApproval, note string) ([]string, ApprovalEventData) {
	kind := "approval"
	if a.Advisory != "" {
		kind = "waiver"
	}
	var repos []string
	if a.Repo != "*" && a.Repo != "" {
		repos = []string{a.Repo}
	}
	return repos, ApprovalEventData{ID: a.ID, Kind: kind, Ecosystem: a.Ecosystem, Package: a.Package, Versions: strs(a.Versions),
		Rules: strs(a.Rules), Advisory: a.Advisory, Reason: a.Reason, Expires: eventTime(a.Expires), Note: note}
}

func trashEvent(e TrashEntry) TrashEventData {
	return TrashEventData{Entry: e.ID, Kind: e.Kind, Name: e.Name, Version: e.Version, Cause: e.Cause, DeletedBy: e.DeletedBy,
		DeletedAt: e.DeletedAt.UTC(), ExpiresAt: e.ExpiresAt.UTC(), Files: e.Files, Size: e.Size}
}

func tokenEvent(t RobotToken, reason string) TokenEventData {
	repos, scopes := t.Repositories, t.Scopes
	for _, g := range t.Grants {
		repos, scopes = append(repos, g.Repositories...), append(scopes, g.Scopes...)
	}
	d := TokenEventData{Name: t.Name, Owner: t.OwnerUserID, Repositories: uniqueSorted(repos), Scopes: uniqueSorted(scopes),
		Expires: eventTime(t.ExpiresAt), Reason: reason}
	return d
}

func uniqueSorted(in []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, v := range in {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	slices.Sort(out)
	return out
}

func userEvent(u User, source string) UserEventData {
	if source == "" {
		source = "local"
		if u.Issuer != "" {
			source = "sso"
		}
	}
	return UserEventData{ID: u.ID, Username: u.Username, Source: source, Role: u.Role}
}

// emitConfig writes the event of a runtime repository's or rule's change.
func (s *Postgres) emitConfig(ctx context.Context, tx pgx.Tx, t runtimeTable, action, name, actor string, gen, restoredFrom int64) error {
	d := ConfigEventData{Name: name, ConfigVersion: gen, RestoredFrom: restoredFrom, Change: EventChangeUpdated}
	typ, repos := EventPolicyRuleChanged, []string(nil)
	if t.objects == repoTable.objects {
		typ, repos = EventRepositoryChanged, []string{name}
	}
	switch action {
	case ChangeCreate:
		d.Change = EventChangeCreated
		if repos != nil {
			typ = EventRepositoryCreated
		}
	case ChangeDelete:
		d.Change, d.ConfigVersion = EventChangeDeleted, 0
		if repos != nil {
			typ = EventRepositoryDeleted
		}
	}
	return s.emitData(ctx, tx, typ, repos, actor, d)
}

func (s *Postgres) emitToken(ctx context.Context, tx pgx.Tx, typ string, t RobotToken, reason string) error {
	if s.webhooks == nil || !s.webhooks.WantsEvent(typ) {
		return nil
	}
	// A token is about no repository: its event goes to webhooks for all.
	d := tokenEvent(t, reason)
	if typ == EventTokenRotated {
		d.PreviousExpires = eventTime(t.PreviousExpiresAt)
	}
	return s.emitData(ctx, tx, typ, nil, "", d)
}

// emitTokensRevoked writes token.revoked for the tokens that went with
// their owner.
func (s *Postgres) emitTokensRevoked(ctx context.Context, tx pgx.Tx, ts []RobotToken) error {
	for _, t := range ts {
		if err := s.emitToken(ctx, tx, EventTokenRevoked, t, "owner"); err != nil {
			return err
		}
	}
	return nil
}

func ids64(s []int64) []int64 {
	if s == nil {
		return []int64{}
	}
	return s
}

func (s *Postgres) emitUser(ctx context.Context, tx pgx.Tx, typ string, u User) error {
	if s.webhooks == nil || !s.webhooks.WantsEvent(typ) {
		return nil
	}
	return s.emitData(ctx, tx, typ, nil, "", userEvent(u, ""))
}

// emitDisabled writes user.disabled for u unless it was disabled before at.
func (s *Postgres) emitDisabled(ctx context.Context, tx pgx.Tx, u User, at time.Time) error {
	if !u.DisabledAt.Equal(toDB(at)) {
		return nil
	}
	return s.emitUser(ctx, tx, EventUserDisabled, u)
}

func (s *Postgres) emitRoleBinding(ctx context.Context, tx pgx.Tx, change string, b RoleBinding, was RepositoryRole, actor string) error {
	if s.webhooks == nil || !s.webhooks.WantsEvent(EventRoleBinding) {
		return nil
	}
	d := RoleBindingEventData{ID: b.ID, Change: change, Repository: b.Repository, Role: string(b.Role), PreviousRole: string(was)}
	switch {
	case b.Subject.UserID != 0:
		d.SubjectKind, d.Subject = "user", strconv.FormatInt(b.Subject.UserID, 10)
	case b.Subject.GroupID != 0:
		d.SubjectKind, d.Subject = "group", strconv.FormatInt(b.Subject.GroupID, 10)
	default:
		d.SubjectKind, d.Subject = "claim", b.Subject.ClaimValue
	}
	// A binding on patterns is about no one repository.
	var repos []string
	if b.Scope == nil && b.Repository != "" {
		repos = []string{b.Repository}
	}
	return s.emitData(ctx, tx, EventRoleBinding, repos, actor, d)
}

// propertiesEvent names the keys a change set and removed.
func propertiesEvent(name, version string, before, after Properties) PropertiesEventData {
	d := PropertiesEventData{Name: name, Version: version, Set: []string{}, Removed: []string{}}
	for k, v := range after {
		if old, ok := before[k]; !ok || old != v {
			d.Set = append(d.Set, k)
		}
	}
	for k := range before {
		if _, ok := after[k]; !ok {
			d.Removed = append(d.Removed, k)
		}
	}
	slices.Sort(d.Set)
	slices.Sort(d.Removed)
	return d
}

// artifactRepos are the repositories of as, sorted.
func artifactRepos(as []BuildArtifact) []string {
	var repos []string
	for _, a := range as {
		repos = append(repos, a.Repo)
	}
	return uniqueSorted(repos)
}
