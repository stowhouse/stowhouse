// Package loglevel changes the level of the operational log while the
// server runs (ADR 0155).
//
// A Controller owns the level. Its Handler wraps the log's real handler
// and drops the records below the level in force: log.level of the
// configuration file, unless an override was set through the admin API
// and has not expired. The override lives in the metadata store, one row,
// and every replica reads it each poll interval, so a change made through
// one replica applies on all of them; the replica that takes the change
// applies it at once. An expiry needs no write: each replica compares it
// with its own clock.
//
// A component is the text before the first colon of a record's message
// ("oidc: key set refresh failed" is of component "oidc"), or its first
// word when it has no colon ("upstream request" is of "upstream"), in
// lower case. An override may give single components a level of their
// own, which replaces the general level for their records.
package loglevel

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// MaxTTL bounds how far ahead an override may expire.
const MaxTTL = 7 * 24 * time.Hour

// DefaultPollInterval is how often a replica reads the store when
// Options.PollInterval is zero, and the most it may be.
const DefaultPollInterval = 30 * time.Second

// ErrNoStore is Set's error on a Controller that has no store: nothing
// would carry the change to the other replicas or over a restart.
var ErrNoStore = errors.New("loglevel: the metadata store cannot hold a log level")

// InvalidError is a change the caller must correct. Field names the part
// of the request at fault.
type InvalidError struct{ Field, Message string }

func (e *InvalidError) Error() string { return e.Field + ": " + e.Message }

var levels = map[string]slog.Level{"debug": slog.LevelDebug, "info": slog.LevelInfo, "warn": slog.LevelWarn, "error": slog.LevelError}

// LevelName returns the configuration's name of l.
func LevelName(l slog.Level) string {
	switch {
	case l < slog.LevelInfo:
		return "debug"
	case l < slog.LevelWarn:
		return "info"
	case l < slog.LevelError:
		return "warn"
	}
	return "error"
}

// Change is a request to Set. The zero Change removes the override.
type Change struct {
	// Level is debug, info, warn or error; empty keeps the file's level
	// (useful with Components).
	Level string
	// Components maps components to levels.
	Components map[string]string
	// TTL, when positive, is how long the override applies; zero means
	// until the next change.
	TTL time.Duration
}

// Status is what a replica logs at and why.
type Status struct {
	// Default is log.level of the configuration file.
	Default string
	// Effective is the general level in force on this replica now.
	Effective string
	// Components are the component levels in force now.
	Components map[string]string
	// Override is whether an override is in force. Level, ExpiresAt,
	// UpdatedBy and UpdatedAt describe the last one set, in force or not;
	// Expired says that it ran out.
	Override  bool
	Expired   bool
	Level     string
	ExpiresAt time.Time
	UpdatedBy string
	UpdatedAt time.Time
	// Generation counts the changes; 0 when none was ever made.
	Generation int64
}

// Auditor records a change; *audit.Recorder is one.
type Auditor interface {
	Activity(ctx context.Context, req audit.Request, a audit.Activity) error
}

// Options configure New.
type Options struct {
	// Default is the level of the configuration file.
	Default slog.Level
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

// Controller holds the level in force. Its methods are safe for
// concurrent use.
type Controller struct {
	def slog.Level
	now func() time.Time
	cur atomic.Pointer[applied]

	// mu serialises loads and sets; the fields below belong to it.
	mu       sync.Mutex
	store    meta.RuntimeLogLevels
	audit    Auditor
	log      *slog.Logger
	interval time.Duration
	lastErr  string
}

// applied is an immutable override as a replica applies it.
type applied struct {
	rec meta.RuntimeLogLevel
	// set is whether rec changes anything; level, components and floor
	// (the least level any record can pass at) are its parsed form.
	set        bool
	level      slog.Level
	components map[string]slog.Level
	floor      slog.Level
	// noted is whether the expiry was logged.
	noted atomic.Bool
}

// New returns a Controller that logs at o.Default until told otherwise.
func New(o Options) *Controller {
	c := &Controller{def: o.Default, now: o.Now, log: slog.New(slog.DiscardHandler), interval: DefaultPollInterval}
	if c.now == nil {
		c.now = time.Now
	}
	c.cur.Store(c.apply(meta.RuntimeLogLevel{}))
	return c
}

// Attach gives the controller the store the override lives in, the audit
// log its changes go to (nil records none), the logger for its own lines
// and the poll interval (capped at DefaultPollInterval; zero means that).
// Call it once, before Run and Set.
func (c *Controller) Attach(store meta.RuntimeLogLevels, rec Auditor, log *slog.Logger, interval time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.store, c.audit = store, rec
	if log != nil {
		c.log = log
	}
	if interval > 0 && interval < DefaultPollInterval {
		c.interval = interval
	}
}

func (c *Controller) apply(rec meta.RuntimeLogLevel) *applied {
	a := &applied{rec: rec, level: c.def, floor: c.def}
	if l, ok := levels[rec.Level]; ok {
		a.level, a.floor, a.set = l, l, true
	}
	for name, level := range rec.Components {
		l, ok := levels[level]
		if !ok {
			continue
		}
		if a.components == nil {
			a.components = map[string]slog.Level{}
		}
		a.components[name], a.set = l, true
		a.floor = min(a.floor, l)
	}
	return a
}

// live returns a when it is in force at now.
func (a *applied) live(now time.Time) bool {
	return a.set && (a.rec.ExpiresAt.IsZero() || now.Before(a.rec.ExpiresAt))
}

// Handler returns a handler that passes to next the records the level in
// force lets through. next must itself let every level through.
func (c *Controller) Handler(next slog.Handler) slog.Handler { return &handler{c: c, next: next} }

type handler struct {
	c    *Controller
	next slog.Handler
}

func (h *handler) Enabled(_ context.Context, l slog.Level) bool {
	a := h.c.cur.Load()
	if !a.live(h.c.now()) {
		return l >= h.c.def
	}
	return l >= a.floor
}

func (h *handler) Handle(ctx context.Context, r slog.Record) error {
	a := h.c.cur.Load()
	if a.live(h.c.now()) {
		want := a.level
		if len(a.components) > 0 {
			if l, ok := a.components[Component(r.Message)]; ok {
				want = l
			}
		}
		if r.Level < want {
			return nil
		}
	} else if r.Level < h.c.def {
		return nil
	}
	return h.next.Handle(ctx, r)
}

func (h *handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &handler{c: h.c, next: h.next.WithAttrs(attrs)}
}

func (h *handler) WithGroup(name string) slog.Handler {
	return &handler{c: h.c, next: h.next.WithGroup(name)}
}

// Component returns the component of a log message: the text before its
// first colon, or its first word, in lower case; "" when that cannot name
// a component.
func Component(msg string) string {
	head, _, colon := strings.Cut(msg, ":")
	if !colon {
		head, _, _ = strings.Cut(msg, " ")
	}
	if len(head) > meta.MaxLogLevelComponent {
		return ""
	}
	return strings.ToLower(head)
}

// Status returns what this replica logs at.
func (c *Controller) Status() Status {
	a := c.cur.Load()
	s := Status{Default: LevelName(c.def), Effective: LevelName(c.def), Components: map[string]string{},
		Level: a.rec.Level, ExpiresAt: a.rec.ExpiresAt, UpdatedBy: a.rec.UpdatedBy, UpdatedAt: a.rec.UpdatedAt, Generation: a.rec.Generation}
	switch {
	case a.live(c.now()):
		s.Override, s.Effective = true, LevelName(a.level)
		for name, l := range a.components {
			s.Components[name] = LevelName(l)
		}
	case a.set:
		s.Expired = true
	}
	return s
}

// Enabled reports whether changes can be made: a store is attached.
func (c *Controller) Enabled() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.store != nil
}

// Set replaces the override for principal, stores it for the other
// replicas, applies it here and audits it. It returns an *InvalidError for
// a change that cannot be made.
func (c *Controller) Set(ctx context.Context, principal string, ch Change) (Status, error) {
	if ch.Level != "" && !meta.ValidLogLevel(ch.Level) {
		return Status{}, &InvalidError{Field: "level", Message: fmt.Sprintf("must be debug, info, warn or error, got %q", ch.Level)}
	}
	if len(ch.Components) > meta.MaxLogLevelComponents {
		return Status{}, &InvalidError{Field: "components", Message: fmt.Sprintf("at most %d components", meta.MaxLogLevelComponents)}
	}
	for _, name := range slices.Sorted(maps.Keys(ch.Components)) {
		if !meta.ValidLogComponent(name) {
			return Status{}, &InvalidError{Field: "components", Message: fmt.Sprintf("%q cannot name a component: use lower-case letters, digits, spaces, '.', '_' and '-', at most %d characters", name, meta.MaxLogLevelComponent)}
		}
		if !meta.ValidLogLevel(ch.Components[name]) {
			return Status{}, &InvalidError{Field: "components", Message: fmt.Sprintf("component %q: must be debug, info, warn or error, got %q", name, ch.Components[name])}
		}
	}
	override := ch.Level != "" || len(ch.Components) > 0
	switch {
	case ch.TTL < 0 || ch.TTL > MaxTTL:
		return Status{}, &InvalidError{Field: "expires_in_seconds", Message: fmt.Sprintf("must be between 0 and %d", int64(MaxTTL/time.Second))}
	case ch.TTL > 0 && ch.TTL < time.Second:
		return Status{}, &InvalidError{Field: "expires_in_seconds", Message: "must be at least one second"}
	case ch.TTL > 0 && !override:
		return Status{}, &InvalidError{Field: "expires_in_seconds", Message: "nothing is set that could expire"}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.store == nil {
		return Status{}, ErrNoStore
	}
	now := c.now()
	rec := meta.RuntimeLogLevel{Level: ch.Level, Components: maps.Clone(ch.Components), UpdatedBy: principal, UpdatedAt: now}
	if ch.TTL > 0 {
		rec.ExpiresAt = now.Add(ch.TTL)
	}
	stored, err := c.store.SetRuntimeLogLevel(ctx, rec)
	if err != nil {
		return Status{}, err
	}
	if stored.Generation > c.cur.Load().rec.Generation {
		c.cur.Store(c.apply(stored))
	}
	reason := describe(stored)
	// At warn, so the line shows at every level but error; the audit log
	// has the change whatever the level.
	c.log.LogAttrs(ctx, slog.LevelWarn, "log level: changed at runtime", slog.String("by", principal), slog.String("change", reason))
	if c.audit != nil {
		if err := c.audit.Activity(ctx, audit.Request{Principal: principal}, audit.Activity{Action: meta.ActionLogLevelSet,
			Coordinates: coord.Coordinates{Ecosystem: meta.AuditEcosystemLogLevel, Name: "log.level"}, Reason: reason}); err != nil {
			c.log.LogAttrs(ctx, slog.LevelError, "log level: audit failed", slog.String("error", err.Error()))
		}
	}
	return c.Status(), nil
}

// describe says what rec sets, for the audit log.
func describe(rec meta.RuntimeLogLevel) string {
	if rec.Level == "" && len(rec.Components) == 0 {
		return "override removed: the configuration file's level applies"
	}
	var parts []string
	if rec.Level != "" {
		parts = append(parts, "level "+rec.Level)
	}
	for _, name := range slices.Sorted(maps.Keys(rec.Components)) {
		parts = append(parts, fmt.Sprintf("component %q %s", name, rec.Components[name]))
	}
	out := strings.Join(parts, ", ")
	if rec.ExpiresAt.IsZero() {
		return out + ", until changed"
	}
	return out + ", until " + rec.ExpiresAt.UTC().Format(time.RFC3339)
}

// Load reads the store and applies what it holds when that is newer than
// what this replica has. A failure keeps the level in force and is logged
// once per distinct error.
func (c *Controller) Load(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.store == nil {
		return nil
	}
	rec, err := c.store.GetRuntimeLogLevel(ctx)
	if err != nil {
		if msg := err.Error(); msg != c.lastErr && ctx.Err() == nil {
			c.lastErr = msg
			c.log.LogAttrs(ctx, slog.LevelError, "log level: load failed; keeping the level in force", slog.String("error", msg))
		}
		return err
	}
	c.lastErr = ""
	if cur := c.cur.Load(); rec.Generation != cur.rec.Generation {
		c.cur.Store(c.apply(rec))
		c.log.LogAttrs(ctx, slog.LevelWarn, "log level: changed at runtime", slog.String("by", rec.UpdatedBy), slog.String("change", describe(rec)))
	}
	return nil
}

// noteExpiry logs once that the override in force ran out.
func (c *Controller) noteExpiry(ctx context.Context) {
	a := c.cur.Load()
	if a.set && !a.live(c.now()) && a.noted.CompareAndSwap(false, true) {
		c.log.LogAttrs(ctx, slog.LevelWarn, "log level: the runtime override expired; the configuration file's level applies",
			slog.String("level", LevelName(c.def)))
	}
}

// Run loads the store every poll interval until ctx is done.
func (c *Controller) Run(ctx context.Context) {
	c.mu.Lock()
	interval := c.interval
	c.mu.Unlock()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_ = c.Load(ctx)
			c.noteExpiry(ctx)
		}
	}
}
