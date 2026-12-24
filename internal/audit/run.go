package audit

import (
	"context"
	"log/slog"
	"sync/atomic"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// Run is the agent run whose token a request presented (ADR 0134): its ID,
// and the labels its caller chose. The zero Run is none.
type Run struct {
	ID              int64
	AgentName, Name string // Name is the run ID the caller gave.
}

// Attrs are the fields that name r in the audit log and the access log, none
// for the zero Run.
func (r Run) Attrs() []slog.Attr {
	if r.ID == 0 {
		return nil
	}
	return []slog.Attr{slog.Int64("agent_run", r.ID), slog.String("agent_name", r.AgentName), slog.String("run_id", r.Name)}
}

type runKey struct{}

// runSlot holds the run of a request once it is authenticated, which happens
// in many places, some of which make no context of their own.
type runSlot struct{ v atomic.Pointer[principalRun] }

type principalRun struct {
	principal string
	run       Run
}

// TrackRun returns ctx, a request's, with room for the agent run that
// NoteRun finds out later; ctx itself when it has. The server's outermost
// handler calls it.
func TrackRun(ctx context.Context) context.Context {
	if _, ok := ctx.Value(runKey{}).(*runSlot); ok {
		return ctx
	}
	return context.WithValue(ctx, runKey{}, &runSlot{})
}

// NoteRun records that principal's credential in the request of ctx is the
// token of run. Every event recorded with ctx, or a context made from it,
// whose principal is principal then carries the run. It does nothing for the
// zero Run, or when ctx did not come through TrackRun.
func NoteRun(ctx context.Context, principal string, run Run) {
	if s, ok := ctx.Value(runKey{}).(*runSlot); ok && run.ID != 0 {
		s.v.Store(&principalRun{principal, run})
	}
}

// WithRun is NoteRun for a context that may not have come through TrackRun.
func WithRun(ctx context.Context, principal string, run Run) context.Context {
	if run.ID != 0 {
		ctx = TrackRun(ctx)
	}
	NoteRun(ctx, principal, run)
	return ctx
}

// NotedRun returns the run NoteRun recorded in ctx, and the principal it runs
// for.
func NotedRun(ctx context.Context) (principal string, run Run) {
	if s, ok := ctx.Value(runKey{}).(*runSlot); ok {
		if p := s.v.Load(); p != nil {
			return p.principal, p.run
		}
	}
	return "", Run{}
}

// setRun puts the run of ctx into e, unless e is another principal's (what
// stowhouse itself does as "system", say).
func setRun(ctx context.Context, e *meta.AuditEvent) {
	if principal, run := NotedRun(ctx); principal == e.Principal {
		e.AgentRun, e.AgentName, e.RunID = run.ID, run.AgentName, run.Name
	}
}
