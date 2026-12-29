package jobs

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/meta"
)

var (
	// ErrUnknown is returned for an ID that is no job's.
	ErrUnknown = errors.New("no such job")
	// ErrDisabled is wrapped by Run's error for a job the configuration
	// turns off.
	ErrDisabled = errors.New("the job is disabled")
	// ErrNotRunnable is wrapped by Run's error for a job that cannot be
	// started by hand.
	ErrNotRunnable = errors.New("the job cannot be started by hand")
	// ErrBusy is returned by Run while a replica is running the job, or
	// something else holds its lock.
	ErrBusy = errors.New("the job is running, or its lock is held")
	// ErrStopping is returned by Run on a server that is not serving.
	ErrStopping = errors.New("the server is stopping")
)

// Caller is who starts a job.
type Caller struct {
	Principal string
	// OwnerUserID is the user who owns the token Principal names; 0 for
	// none.
	OwnerUserID int64
}

// Last is what is on record of a job's last run and its schedule.
type Last struct {
	// Run is the last run. Error is shown as it is.
	Run meta.JobRun
	// Next is when the next run is due, for a job whose schedule is stored.
	// Zero leaves it to the interval.
	Next time.Time
	// InProgress says that the job is in the middle of work that a replica
	// takes up again within a minute, though none may hold the lock now.
	InProgress bool
}

// Job is a background job as the server registers it.
type Job struct {
	ID string
	// Description says what a run does, in a sentence.
	Description string
	// Setting is the configuration key of the schedule, empty for a fixed
	// one, and Interval the time between runs, 0 for a job that has none.
	Setting  string
	Interval time.Duration
	// Disabled says why the job does not run, naming the setting. Empty for
	// a job that does.
	Disabled string
	// Mode is the configured mode of a job with a dry-run mode.
	Mode string
	// Deletes says that a run may delete, by a rule of the job's own, what
	// somebody could still want. Replication is not such a job: it repeats
	// what its source did, as its next run would anyway.
	Deletes bool
	// Lock is the cluster lock a run holds, empty for a job without one.
	Lock string
	// Last reads the job's own record; recorded is what the Recorder has of
	// it. Nil means that alone.
	Last func(ctx context.Context, recorded meta.JobRun) (Last, error)
	// Start starts a run in the background and returns, or refuses with an
	// error that wraps ErrBusy or ErrNotRunnable.
	// Run is one whole run; it does nothing while another holds the lock. A
	// job with neither cannot be started by hand, and Manual says why.
	Start  func(c Caller) error
	Run    func(ctx context.Context) error
	Manual string
}

// Status is a job as it stands in the cluster.
type Status struct {
	Job
	// Running says that a session of some replica holds the job's lock.
	Running bool
	// Runnable says that Run would start it, were it not running.
	Runnable bool
	// Last is the last run; its StartedAt and FinishedAt are zero when none
	// is on record.
	Last meta.JobRun
	// Interrupted says that the last run never finished and no replica is
	// running the job.
	Interrupted bool
	// NextBy is the time by which the next run is due, zero when unknown.
	NextBy time.Time
}

// The outcomes of a last run.
const (
	OutcomeRunning     = "running"
	OutcomeSucceeded   = "succeeded"
	OutcomeFailed      = "failed"
	OutcomeInterrupted = "interrupted"
)

// Outcome is how the last run ended, empty when none is on record.
func (s Status) Outcome() string {
	switch {
	case s.Last.StartedAt.IsZero():
		return ""
	case s.Interrupted:
		return OutcomeInterrupted
	case s.Last.FinishedAt.IsZero():
		return OutcomeRunning
	case s.Last.Failed:
		return OutcomeFailed
	}
	return OutcomeSucceeded
}

// Why is why the job cannot be started by hand, empty when it can.
func (s Status) Why() string {
	switch {
	case s.Runnable:
		return ""
	case s.Disabled != "":
		return s.Disabled
	}
	return s.Manual
}

// Options configure a Service.
type Options struct {
	Store meta.JobRuns // Required.
	// Jobs returns the jobs, in the order to list them: a new slice at each
	// call, for repositories come and go. Required.
	Jobs func() []Job
	// Audit records that c started the job id. Nil records nothing. It is a
	// function because the audit log's own packages report to a Recorder.
	Audit  func(ctx context.Context, c Caller, id string) error
	Logger *slog.Logger
}

// Service lists the jobs and starts them. It is safe for concurrent use.
type Service struct {
	o  Options
	wg sync.WaitGroup

	mu sync.Mutex
	bg context.Context
	// started are the jobs this replica runs because somebody asked.
	started map[string]bool
}

// New returns a Service.
func New(o Options) (*Service, error) {
	if o.Store == nil || o.Jobs == nil {
		return nil, errors.New("jobs: Options.Store and Options.Jobs are required")
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	return &Service{o: o, started: map[string]bool{}}, nil
}

// Bind sets the context runs start under: the server's background context,
// canceled at shutdown. Before it none starts.
func (s *Service) Bind(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bg = ctx
}

// Shutdown waits for the runs Run started, after Bind's context has ended.
func (s *Service) Shutdown() { s.wg.Wait() }

// List returns every job as it stands.
func (s *Service) List(ctx context.Context) ([]Status, error) { return s.status(ctx, s.o.Jobs()) }

// Get returns one job, or ErrUnknown.
func (s *Service) Get(ctx context.Context, id string) (Status, error) {
	j, err := s.find(id)
	if err != nil {
		return Status{}, err
	}
	out, err := s.status(ctx, []Job{j})
	if err != nil {
		return Status{}, err
	}
	return out[0], nil
}

func (s *Service) find(id string) (Job, error) {
	for _, j := range s.o.Jobs() {
		if j.ID == id {
			return j, nil
		}
	}
	return Job{}, ErrUnknown
}

func (s *Service) status(ctx context.Context, js []Job) ([]Status, error) {
	var locks []string
	for _, j := range js {
		if j.Lock != "" {
			locks = append(locks, j.Lock)
		}
	}
	held, err := s.o.Store.HeldLocks(ctx, locks)
	if err != nil {
		return nil, fmt.Errorf("jobs: %w", err)
	}
	runs, err := s.o.Store.ListJobRuns(ctx)
	if err != nil {
		return nil, fmt.Errorf("jobs: %w", err)
	}
	out := make([]Status, 0, len(js))
	for _, j := range js {
		l := Last{Run: runs[j.ID]}
		if j.Last != nil {
			if l, err = j.Last(ctx, l.Run); err != nil {
				return nil, fmt.Errorf("jobs: %s: %w", j.ID, err)
			}
		}
		st := Status{Job: j, Last: l.Run, Running: j.Lock != "" && held[j.Lock]}
		st.Runnable = j.Disabled == "" && (j.Start != nil || j.Run != nil)
		// A job with a history of its own has a run without an end while it
		// runs, and after a replica died in the middle of one.
		unfinished := !l.Run.StartedAt.IsZero() && l.Run.FinishedAt.IsZero()
		st.Interrupted = unfinished && !st.Running && !l.InProgress
		if j.Disabled == "" && !st.Running && !l.InProgress {
			st.NextBy = nextBy(j, l)
		}
		out = append(out, st)
	}
	return out, nil
}

// nextBy is the time by which j runs again. Each replica runs a job at its
// own interval since its start, so with one that ran without a break since
// the last run, a run follows within an interval of it, whichever replica's
// it is. A cluster restarted since then may take up to an interval longer.
func nextBy(j Job, l Last) time.Time {
	switch {
	case !l.Next.IsZero():
		return l.Next
	case j.Interval <= 0 || l.Run.StartedAt.IsZero():
		return time.Time{}
	}
	return l.Run.StartedAt.Add(j.Interval)
}

// Run starts the job id now, on this replica, in the background: the same
// run its schedule starts, with the configured mode and limits. It returns
// ErrUnknown, ErrStopping, ErrBusy, or an error that wraps ErrDisabled or
// ErrNotRunnable, without having started anything. The start is audited.
func (s *Service) Run(ctx context.Context, id string, c Caller) error {
	j, err := s.find(id)
	switch {
	case err != nil:
		return err
	case j.Disabled != "":
		return fmt.Errorf("%w: %s", ErrDisabled, j.Disabled)
	case j.Start == nil && j.Run == nil:
		return fmt.Errorf("%w: %s", ErrNotRunnable, j.Manual)
	}
	if j.Lock != "" {
		// The run takes the lock itself and does nothing without it; this
		// look is for the answer.
		held, err := s.o.Store.HeldLocks(ctx, []string{j.Lock})
		if err != nil {
			return fmt.Errorf("jobs: %s: %w", id, err)
		}
		if held[j.Lock] {
			return ErrBusy
		}
	}
	bg, err := s.begin(id)
	if err != nil {
		return err
	}
	if j.Start != nil {
		defer s.end(id)
		switch err := j.Start(c); {
		case errors.Is(err, ErrBusy), errors.Is(err, ErrNotRunnable):
			return err
		case err != nil:
			return fmt.Errorf("jobs: %s: %w", id, err)
		}
		s.audited(ctx, id, c)
		return nil
	}
	s.audited(ctx, id, c)
	go func() {
		defer s.end(id)
		if err := j.Run(WithTrigger(bg, TriggerAPI)); err != nil && bg.Err() == nil {
			s.o.Logger.LogAttrs(bg, slog.LevelWarn, "jobs: a run started by hand failed", slog.String("job", id), slog.String("error", err.Error()))
		}
	}()
	return nil
}

// begin notes that this replica starts id, so that Shutdown waits for it.
func (s *Service) begin(id string) (context.Context, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.bg == nil || s.bg.Err() != nil:
		return nil, ErrStopping
	case s.started[id]:
		return nil, ErrBusy
	}
	s.started[id] = true
	s.wg.Add(1)
	return s.bg, nil
}

func (s *Service) end(id string) {
	s.mu.Lock()
	delete(s.started, id)
	s.mu.Unlock()
	s.wg.Done()
}

func (s *Service) audited(ctx context.Context, id string, c Caller) {
	if s.o.Audit == nil {
		return
	}
	// The run goes on without the client, and so must its record.
	ctx = context.WithoutCancel(ctx)
	if err := s.o.Audit(ctx, c, id); err != nil {
		s.o.Logger.LogAttrs(ctx, slog.LevelError, "jobs: audit", slog.String("job", id), slog.String("error", err.Error()))
	}
}
