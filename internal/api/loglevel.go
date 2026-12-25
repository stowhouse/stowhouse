package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/stowhouse/stowhouse/internal/loglevel"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/session"
)

// LogLevel is what the admin API does with the level of the operational
// log (ADR 0155); *loglevel.Controller is one.
type LogLevel interface {
	Enabled() bool
	Status() loglevel.Status
	Set(ctx context.Context, principal string, c loglevel.Change) (loglevel.Status, error)
}

// SetLogLevel enables the log level routes. Without it they answer 404.
func (h *Handler) SetLogLevel(l LogLevel) { h.logLevel = l }

// logLevelRequestJSON is the body of a change.
type logLevelRequestJSON struct {
	Level      string            `json:"level"`
	Components map[string]string `json:"components"`
	// ExpiresInSeconds is how long the change applies; 0 means until the
	// next one.
	ExpiresInSeconds int64 `json:"expires_in_seconds"`
}

type logLevelJSON struct {
	Default    string            `json:"default"`
	Effective  string            `json:"effective"`
	Components map[string]string `json:"components"`
	Override   bool              `json:"override"`
	Expired    bool              `json:"expired"`
	Level      string            `json:"level"`
	ExpiresAt  *time.Time        `json:"expires_at"`
	UpdatedBy  string            `json:"updated_by"`
	UpdatedAt  *time.Time        `json:"updated_at"`
	Generation int64             `json:"generation"`
}

func toLogLevelJSON(s loglevel.Status) logLevelJSON {
	out := logLevelJSON{Default: s.Default, Effective: s.Effective, Components: s.Components, Override: s.Override, Expired: s.Expired,
		Level: s.Level, ExpiresAt: timePtr(s.ExpiresAt), UpdatedBy: s.UpdatedBy, UpdatedAt: timePtr(s.UpdatedAt), Generation: s.Generation}
	if out.Components == nil {
		out.Components = map[string]string{}
	}
	return out
}

// logLevelRoute wraps a handler that needs the log level and action a.
func (h *Handler) logLevelRoute(a Action, fn func(w http.ResponseWriter, r *http.Request, id session.Identity)) func(http.ResponseWriter, *http.Request, session.Identity) {
	return func(w http.ResponseWriter, r *http.Request, id session.Identity) {
		if err := Authorize(id, a); err != nil {
			h.fail(w, r, err)
			return
		}
		if h.logLevel == nil || !h.logLevel.Enabled() {
			writeError(w, Problem{Status: http.StatusNotFound, Message: "the log level cannot be changed at runtime on this server"})
			return
		}
		fn(w, r, id)
	}
}

func (h *Handler) getLogLevel(w http.ResponseWriter, _ *http.Request, _ session.Identity) {
	writeJSON(w, http.StatusOK, toLogLevelJSON(h.logLevel.Status()))
}

// LogLevelProblem describes an error of LogLevel.Set to its caller; ok is
// false for one that is not the caller's doing.
func LogLevelProblem(err error) (p Problem, ok bool) {
	var inv *loglevel.InvalidError
	switch {
	case errors.As(err, &inv):
		return Problem{Status: http.StatusBadRequest, Message: inv.Error(), Field: inv.Field}, true
	case errors.Is(err, meta.ErrInvalid):
		return Problem{Status: http.StatusBadRequest, Message: "the log level cannot be stored as it is"}, true
	}
	return Problem{}, false
}

func (h *Handler) changeLogLevel(w http.ResponseWriter, r *http.Request, id session.Identity, c loglevel.Change) {
	st, err := h.logLevel.Set(r.Context(), id.Principal, c)
	if err != nil {
		if p, ok := LogLevelProblem(err); ok {
			writeError(w, p)
			return
		}
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toLogLevelJSON(st))
}

func (h *Handler) setLogLevel(w http.ResponseWriter, r *http.Request, id session.Identity) {
	b, err := readJSONBody(w, r)
	if err != nil {
		h.failBody(w, r, err)
		return
	}
	var req logLevelRequestJSON
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || dec.More() {
		writeError(w, Problem{Status: http.StatusBadRequest, Message: "the body is not a valid JSON log level"})
		return
	}
	// Bounded before it becomes a duration: a large number must not wrap.
	maxSeconds := int64(loglevel.MaxTTL / time.Second)
	if req.ExpiresInSeconds < 0 || req.ExpiresInSeconds > maxSeconds {
		writeError(w, Problem{Status: http.StatusBadRequest, Field: "expires_in_seconds",
			Message: "expires_in_seconds: must be between 0 and 604800"})
		return
	}
	h.changeLogLevel(w, r, id, loglevel.Change{Level: req.Level, Components: req.Components,
		TTL: time.Duration(req.ExpiresInSeconds) * time.Second})
}

func (h *Handler) resetLogLevel(w http.ResponseWriter, r *http.Request, id session.Identity) {
	h.changeLogLevel(w, r, id, loglevel.Change{})
}
