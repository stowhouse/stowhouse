// Package agentrun makes, lists and revokes the tokens of agent runs
// (ADR 0134): a token for one run of an agent, made from the caller's own,
// which may do no more than that one, ends soon, and whose requests the audit
// log and the access log label with the agent and the run. internal/auth
// decides what such a token may do each time it is used.
package agentrun

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

const (
	// maxCreatedPerHour bounds the runs one principal makes in an hour, ended
	// or not, and so the rows it leaves behind.
	maxCreatedPerHour = 1000
	// maxListed bounds the repositories and the paths of a request, each.
	maxListed = 100
	// DefaultListLimit is how many runs a page has when the caller does not say.
	DefaultListLimit = 50
	// MaxListLimit is the most they may ask for.
	MaxListLimit = 200
)

// Error is a refusal with the HTTP status it is answered with. Msg is safe to
// show; Field is the request field it is about, or empty.
type Error struct {
	Status     int
	Field, Msg string
}

func (e *Error) Error() string { return "agentrun: " + e.Msg }

func invalid(field, format string, args ...any) error {
	return &Error{Status: http.StatusBadRequest, Field: field, Msg: fmt.Sprintf(format, args...)}
}

func forbidden(format string, args ...any) error {
	return &Error{Status: http.StatusForbidden, Msg: fmt.Sprintf(format, args...)}
}

var errNotFound = &Error{Status: http.StatusNotFound, Msg: "no such agent run"}

// Options configure a Service. All but Now are required.
type Options struct {
	Config *config.Config
	Store  meta.AgentRuns
	Auth   *auth.Authenticator
	Audit  *audit.Recorder
	Logger *slog.Logger
	Now    func() time.Time
}

// Service makes, lists and revokes agent runs.
type Service struct{ o Options }

// New returns a Service.
func New(o Options) *Service {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	return &Service{o: o}
}

// Request is the body of a request for a run.
type Request struct {
	AgentName string `json:"agent_name"`
	RunID     string `json:"run_id"`
	// Repositories left out are all the caller's token has, Scopes [read]
	// and Paths all of its paths.
	Repositories []string `json:"repositories"`
	Scopes       []string `json:"scopes"`
	Paths        []string `json:"paths"`
	// ExpiresIn is a duration in the configuration's syntax ("30m").
	ExpiresIn string `json:"expires_in"`
}

// Caller is who lists and revokes runs, and what they may see and do.
type Caller struct {
	Principal, ClientIP string
	// Token is set for a caller with a token, who sees and revokes the runs
	// made with it; OwnerUserID is the user who owns it.
	Token       bool
	OwnerUserID int64
	// SeesAll and SeesOwner, a user, are the runs the caller sees beside
	// those; RevokesAll and RevokesOwner those they revoke.
	SeesAll, RevokesAll     bool
	SeesOwner, RevokesOwner int64
}

// made reports whether r was made with the caller's own token.
func (c Caller) made(r meta.AgentRun) bool {
	return c.Token && r.Principal == c.Principal && r.OwnerUserID == c.OwnerUserID
}

func (c Caller) sees(r meta.AgentRun) bool {
	return c.SeesAll || c.SeesOwner != 0 && r.OwnerUserID == c.SeesOwner || c.made(r)
}

// Revokes reports whether the caller may revoke r.
func (c Caller) Revokes(r meta.AgentRun) bool {
	return c.RevokesAll || c.RevokesOwner != 0 && r.OwnerUserID == c.RevokesOwner || c.made(r)
}

// lifetime returns when a run that is asked for at now ends: never after its
// parent, nor after auth.max_token_lifetime.
func (s *Service) lifetime(in string, now, parentEnds time.Time) (time.Time, error) {
	c := s.o.Config.Auth
	limit, d := c.AgentRuns.MaxLifetime.Std(), c.AgentRuns.DefaultLifetime.Std()
	if l := c.MaxTokenLifetime.Std(); l > 0 {
		limit = min(limit, l)
	}
	if in == "" {
		d = min(d, limit)
	} else {
		asked, err := config.ParseDuration(in)
		if d = asked.Std(); err != nil || d < config.MinAgentRunLifetime || d > limit {
			return time.Time{}, invalid("expires_in", "must be a duration from %s to %s, such as \"30m\"", config.Duration(config.MinAgentRunLifetime), config.Duration(limit))
		}
	}
	ends := now.Add(d)
	if !parentEnds.IsZero() && parentEnds.Before(ends) {
		ends = parentEnds
	}
	return ends, nil
}

// check validates req for parent, with its defaults set.
func (s *Service) check(parent auth.RunParent, req *Request) error {
	if !meta.ValidAgentLabel(req.AgentName, meta.MaxAgentName) {
		return invalid("agent_name", `must be 1 to %d letters, digits and "._:/-", the first a letter or digit`, meta.MaxAgentName)
	}
	if !meta.ValidAgentLabel(req.RunID, meta.MaxAgentRunID) {
		return invalid("run_id", `must be 1 to %d letters, digits and "._:/-", the first a letter or digit`, meta.MaxAgentRunID)
	}
	if req.Repositories == nil {
		req.Repositories = []string{config.WildcardRepositories}
	}
	if req.Scopes == nil {
		req.Scopes = []string{config.ScopeRead}
	}
	for _, l := range []struct {
		field string
		n     int
	}{{"repositories", len(req.Repositories)}, {"paths", len(req.Paths)}} {
		if l.n > maxListed {
			return invalid(l.field, "at most %d", maxListed)
		}
	}
	for i, sc := range req.Scopes {
		if !slices.Contains(auth.RunScopes, sc) {
			return invalid(fmt.Sprintf("scopes[%d]", i), "must be one of %s", strings.Join(auth.RunScopes, ", "))
		}
	}
	// Before anything else about the repositories: whether one exists is not
	// for a caller who may not use it.
	if more := parent.Beyond(req.Repositories, req.Scopes); len(more) > 0 {
		return forbidden("your token does not allow %s", strings.Join(more, ", "))
	}
	err := s.o.Config.ValidateRuntimeToken(config.Token{Name: "agent-run", SHA256: parent.Key,
		Repositories: req.Repositories, Scopes: req.Scopes, Paths: req.Paths})
	for _, fe := range fieldErrors(err) {
		if fe.Path != "name" { // Which a run has not.
			return invalid(fe.Path, "%s", fe.Msg)
		}
	}
	return nil
}

func fieldErrors(err error) []*config.FieldError {
	if joined, ok := err.(interface{ Unwrap() []error }); ok { //nolint:errorlint // The joined error itself, not one it wraps.
		var out []*config.FieldError
		for _, e := range joined.Unwrap() {
			out = append(out, fieldErrors(e)...)
		}
		return out
	}
	if fe := (*config.FieldError)(nil); errors.As(err, &fe) {
		return []*config.FieldError{fe}
	}
	return nil
}

// Create makes a run for req with the credential id, and returns it with its
// token, which is shown once and stored nowhere.
func (s *Service) Create(ctx context.Context, id auth.Identity, clientIP string, req Request) (_ meta.AgentRun, token string, _ error) {
	none := meta.AgentRun{}
	parent, err := s.o.Auth.RunParent(id)
	if err != nil {
		return none, "", forbidden("%s", strings.TrimPrefix(err.Error(), "auth: "))
	}
	if err := s.check(parent, &req); err != nil {
		return none, "", err
	}
	now := s.o.Now()
	ends, err := s.lifetime(req.ExpiresIn, now, parent.ExpiresAt)
	if err != nil {
		return none, "", err
	}
	if token, err = auth.NewRunToken(); err != nil {
		return none, "", err
	}
	limits := meta.AgentRunLimits{Active: s.o.Config.Auth.AgentRuns.MaxActive, Created: maxCreatedPerHour, Window: time.Hour}
	r, err := s.o.Store.CreateAgentRun(ctx, meta.AgentRun{SHA256: auth.Hash(token), Principal: parent.Principal, ParentKey: parent.Key,
		ParentRule: parent.Rule, OwnerUserID: parent.OwnerUserID, AgentName: req.AgentName, RunID: req.RunID,
		Repositories: req.Repositories, Scopes: req.Scopes, Paths: req.Paths, CreatedAt: now, ExpiresAt: ends}, limits)
	switch {
	case errors.Is(err, meta.ErrAgentRunsActive):
		return none, "", &Error{Status: http.StatusTooManyRequests, Msg: fmt.Sprintf("%d agent runs of this token are active, the most auth.agent_runs.max_active allows: revoke those that are done", limits.Active)}
	case errors.Is(err, meta.ErrAgentRunsCreated):
		return none, "", &Error{Status: http.StatusTooManyRequests, Msg: fmt.Sprintf("this token made %d agent runs within an hour, the most it may", limits.Created)}
	case err != nil:
		return none, "", fmt.Errorf("agentrun: create: %w", err)
	}
	s.record(audit.WithOwner(ctx, parent.Principal, parent.OwnerUserID), meta.ActionAgentRunCreate, parent.Principal, clientIP, r)
	return r, token, nil
}

// record writes the audit event of a run made or revoked. It is the event of
// who did that, so it has the labels in its reason and not in its fields,
// which say whose token was used.
func (s *Service) record(ctx context.Context, action, principal, clientIP string, r meta.AgentRun) {
	reason := fmt.Sprintf("agent_name=%s run_id=%s for=%s repositories=%s scopes=%s paths=%s expires_at=%s", r.AgentName, r.RunID, r.Principal,
		strings.Join(r.Repositories, ","), strings.Join(r.Scopes, ","), strings.Join(r.Paths, ","), r.ExpiresAt.UTC().Format(time.RFC3339))
	err := s.o.Audit.Activity(ctx, audit.Request{Principal: principal, ClientIP: clientIP}, audit.Activity{Action: action, Reason: reason,
		Coordinates: coord.Coordinates{Ecosystem: meta.AuditEcosystemAgentRun, Name: strconv.FormatInt(r.ID, 10)}})
	if err != nil {
		s.o.Logger.LogAttrs(ctx, slog.LevelError, "agentrun: audit", slog.String("action", action), slog.String("error", err.Error()))
	}
}

// Page is a page of runs, newest first; Next is the BeforeID of the next one,
// 0 at the end.
type Page struct {
	Runs []meta.AgentRun
	Next int64
}

// List returns the runs f selects of those c sees.
func (s *Service) List(ctx context.Context, c Caller, f meta.AgentRunFilter) (Page, error) {
	switch {
	case c.SeesAll:
	case c.SeesOwner != 0:
		f.OwnerUserID = c.SeesOwner
	default:
		f.Principal, f.OwnerUserID = c.Principal, c.OwnerUserID
	}
	limit := f.Limit
	f.Limit++
	runs, err := s.o.Store.ListAgentRuns(ctx, f)
	if err != nil {
		return Page{}, fmt.Errorf("agentrun: list: %w", err)
	}
	var p Page
	if len(runs) > limit {
		runs = runs[:limit]
		p.Next = runs[limit-1].ID
	}
	p.Runs = slices.DeleteFunc(runs, func(r meta.AgentRun) bool { return !c.sees(r) })
	return p, nil
}

// Get returns a run. One that c does not see is not found.
func (s *Service) Get(ctx context.Context, c Caller, id int64) (meta.AgentRun, error) {
	r, err := s.o.Store.GetAgentRun(ctx, id)
	switch {
	case errors.Is(err, meta.ErrNotFound), err == nil && !c.sees(r) && !c.Revokes(r):
		return meta.AgentRun{}, errNotFound
	case err != nil:
		return meta.AgentRun{}, fmt.Errorf("agentrun: get: %w", err)
	}
	return r, nil
}

// Revoke ends a run at once on this replica, and on the others at their next
// poll. One that is revoked already stays as it is.
func (s *Service) Revoke(ctx context.Context, c Caller, id int64) (meta.AgentRun, error) {
	before, err := s.Get(ctx, c, id)
	if err != nil {
		return meta.AgentRun{}, err
	}
	if !c.Revokes(before) {
		return meta.AgentRun{}, forbidden("you may see this agent run but not revoke it")
	}
	r, err := s.o.Store.RevokeAgentRun(ctx, id, c.Principal, s.o.Now())
	switch {
	case errors.Is(err, meta.ErrNotFound):
		return meta.AgentRun{}, errNotFound
	case err != nil:
		return meta.AgentRun{}, fmt.Errorf("agentrun: revoke: %w", err)
	}
	s.o.Auth.ForgetAgentRun(r)
	if before.RevokedAt.IsZero() {
		s.record(audit.WithOwner(ctx, c.Principal, c.OwnerUserID), meta.ActionAgentRunRevoke, c.Principal, c.ClientIP, r)
	}
	return r, nil
}
