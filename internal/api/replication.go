package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/stowhouse/stowhouse/internal/session"
)

// Replication is what the API reads and does of replication between
// installations (ADR 0045, ADR 0143). The server implements it.
type Replication interface {
	// Status returns the state of every replicated repository of this
	// installation and the targets it notifies, as of now.
	Status(ctx context.Context, now time.Time) (ReplicationStatus, error)
	// Push tells the targets of repos (every notified repository when
	// empty) where their feeds are and returns their answers; with wait
	// above zero it waits that long, at most, for them to catch up. Its
	// error wraps ErrNoReplicationTarget for a repository, or an
	// installation, with no target to tell.
	Push(ctx context.Context, repos []string, wait time.Duration) ([]ReplicationPush, error)
}

// ErrNoReplicationTarget is wrapped by Replication.Push's error when
// replication.notify names no target for what was asked.
var ErrNoReplicationTarget = errors.New("no replication target is notified")

// MaxReplicationPushWait bounds wait_seconds of a push: below the write
// deadline of the built-in endpoints. A caller that wants longer asks
// again.
const MaxReplicationPushWait = 20 * time.Second

// ReplicationStatus is the body of GET replication/status.
type ReplicationStatus struct {
	// Targets are this installation's replicated repositories.
	Targets []ReplicationTarget `json:"targets"`
	// Notify are the installations this one tells of changes.
	Notify []ReplicationNotified `json:"notify"`
}

// ReplicationTarget is a replicated repository's state.
type ReplicationTarget struct {
	Repository string `json:"repository"`
	SourceURL  string `json:"source_url"`
	SourceRepo string `json:"source_repo"`
	// Started is false until a first page has been read.
	Started bool  `json:"started"`
	Cursor  int64 `json:"cursor"`
	// SourceHead is the source feed's position when the target last
	// asked, and Behind how far the cursor was from it.
	SourceHead int64 `json:"source_head"`
	Behind     int64 `json:"behind"`
	// CaughtUpAt is when the target last held everything its source's
	// feed had, and LagSeconds the time since; both absent for never.
	CaughtUpAt  time.Time `json:"caught_up_at,omitzero"`
	LagSeconds  *float64  `json:"lag_seconds,omitempty"`
	LastSuccess time.Time `json:"last_success,omitzero"`
	Failing     bool      `json:"failing"`
	// LastError is for those who may change something: it can name
	// addresses and files.
	LastError string `json:"last_error,omitempty"`
	// Notified says whether the repository takes change notifications.
	Notified bool `json:"notified"`
	// Interval is the time between two pulls without a notification.
	IntervalSeconds float64 `json:"interval_seconds"`
}

// ReplicationNotified is a target of replication.notify. Its URL is not
// shown.
type ReplicationNotified struct {
	Name         string   `json:"name"`
	Repositories []string `json:"repositories"`
}

// ReplicationPush is one target's answer for one repository.
type ReplicationPush struct {
	Target     string `json:"target"`
	Repository string `json:"repository"`
	// Head is the repository's feed position the target was told of.
	Head int64 `json:"head"`
	// Caught says whether every repository of the target that replicates
	// this one had applied the feed up to Head when it last answered.
	Caught       bool                    `json:"caught"`
	Repositories []ReplicationPushedRepo `json:"repositories"`
	// Error is why the target could not be told; absent when it was.
	Error string `json:"error,omitempty"`
}

// ReplicationPushedRepo is a repository of a target, as it answered.
type ReplicationPushedRepo struct {
	Repository string `json:"repository"`
	Cursor     int64  `json:"cursor"`
	// State is pulling, current or ignored.
	State string `json:"state"`
}

// SetReplication enables the replication status and push routes. Without
// it they answer 404.
func (h *Handler) SetReplication(r Replication) { h.replication = r }

func (h *Handler) noReplication(w http.ResponseWriter) bool {
	if h.replication == nil {
		writeError(w, Problem{Status: http.StatusNotFound, Message: "replication is not available on this server"})
		return true
	}
	return false
}

// replicationStatus returns how replication goes: each replicated
// repository's cursor and lag, and the targets this installation notifies.
func (h *Handler) replicationStatus(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.noReplication(w) {
		return
	}
	if err := Authorize(id, ActionRead); err != nil {
		h.fail(w, r, err)
		return
	}
	st, err := h.replication.Status(r.Context(), time.Now())
	if err != nil {
		h.fail(w, r, err)
		return
	}
	if Authorize(id, ActionWrite) != nil {
		for i := range st.Targets {
			st.Targets[i].LastError = ""
		}
	}
	if st.Targets == nil {
		st.Targets = []ReplicationTarget{}
	}
	if st.Notify == nil {
		st.Notify = []ReplicationNotified{}
	}
	writeJSON(w, http.StatusOK, st)
}

// replicationPush tells this source's targets to pull now ("replicate
// now", ADR 0143) and returns where each is.
func (h *Handler) replicationPush(w http.ResponseWriter, r *http.Request, id session.Identity) {
	if h.noReplication(w) {
		return
	}
	if err := Authorize(id, ActionJobs); err != nil {
		h.fail(w, r, err)
		return
	}
	b, err := readJSONBody(w, r)
	if err != nil {
		h.failBody(w, r, err)
		return
	}
	var spec struct {
		Repositories []string `json:"repositories"`
		WaitSeconds  float64  `json:"wait_seconds"`
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&spec); err != nil {
		writeError(w, Problem{Status: http.StatusBadRequest, Message: "the body must be a JSON object with repositories and wait_seconds: " + err.Error()})
		return
	}
	if spec.WaitSeconds < 0 || spec.WaitSeconds > MaxReplicationPushWait.Seconds() || len(spec.Repositories) > 1000 {
		writeError(w, Problem{Status: http.StatusBadRequest, Message: "wait_seconds must be from 0 to 20, and repositories at most 1000 names"})
		return
	}
	out, err := h.replication.Push(r.Context(), spec.Repositories, time.Duration(spec.WaitSeconds*float64(time.Second)))
	switch {
	case errors.Is(err, ErrNoReplicationTarget):
		writeError(w, Problem{Status: http.StatusNotFound, Message: err.Error()})
	case err != nil:
		h.fail(w, r, err)
	default:
		if out == nil {
			out = []ReplicationPush{}
		}
		h.log.InfoContext(r.Context(), "api: replication push", "principal", id.Principal, "repositories", spec.Repositories, "targets", len(out))
		writeJSON(w, http.StatusOK, struct {
			Results []ReplicationPush `json:"results"`
		}{out})
	}
}
