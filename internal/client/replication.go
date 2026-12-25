package client

import (
	"context"
	"net/http"
	"time"
)

const replicationPath = "/api/v1/replication"

// MaxReplicationWait is the longest one call to PushReplication waits; the
// server refuses more.
const MaxReplicationWait = 20 * time.Second

// ReplicationStatus is how replication goes on an installation (ADR 0143).
type ReplicationStatus struct {
	// Targets are its replicated repositories.
	Targets []ReplicationTarget `json:"targets"`
	// Notify are the installations it tells of changes.
	Notify []ReplicationNotified `json:"notify"`
}

// ReplicationTarget is a replicated repository's state.
type ReplicationTarget struct {
	Repository  string    `json:"repository"`
	SourceURL   string    `json:"source_url"`
	SourceRepo  string    `json:"source_repo"`
	Started     bool      `json:"started"`
	Cursor      int64     `json:"cursor"`
	SourceHead  int64     `json:"source_head"`
	Behind      int64     `json:"behind"`
	CaughtUpAt  time.Time `json:"caught_up_at,omitzero"`
	LagSeconds  *float64  `json:"lag_seconds,omitempty"`
	LastSuccess time.Time `json:"last_success,omitzero"`
	Failing     bool      `json:"failing"`
	LastError   string    `json:"last_error,omitempty"`
	Notified    bool      `json:"notified"`
	Interval    float64   `json:"interval_seconds"`
}

// ReplicationNotified is an installation a source tells of changes.
type ReplicationNotified struct {
	Name         string   `json:"name"`
	Repositories []string `json:"repositories"`
}

// ReplicationPush is what one target answered for one repository.
type ReplicationPush struct {
	Target     string `json:"target"`
	Repository string `json:"repository"`
	// Head is the feed position the target was told of.
	Head int64 `json:"head"`
	// Caught says whether the target had applied the feed up to Head.
	Caught       bool                    `json:"caught"`
	Repositories []ReplicationPushedRepo `json:"repositories"`
	// Error is why the target could not be told.
	Error string `json:"error,omitempty"`
}

// ReplicationPushedRepo is a repository of a target, as it answered.
type ReplicationPushedRepo struct {
	Repository string `json:"repository"`
	Cursor     int64  `json:"cursor"`
	State      string `json:"state"`
}

// ReplicationStatus asks the server how its replication goes.
func (c *Client) ReplicationStatus(ctx context.Context) (ReplicationStatus, error) {
	var out ReplicationStatus
	err := c.Do(ctx, Call{Method: http.MethodGet, Path: replicationPath + "/status", MaxBytes: maxPage}, &out)
	return out, err
}

// PushReplication has a source tell its targets where the feeds of repos
// are (of every notified repository when repos is empty), wait at most
// wait for them to catch up, and returns what each answered. Telling twice
// does what telling once does.
func (c *Client) PushReplication(ctx context.Context, repos []string, wait time.Duration) ([]ReplicationPush, error) {
	body := struct {
		Repositories []string `json:"repositories,omitempty"`
		WaitSeconds  float64  `json:"wait_seconds,omitempty"`
	}{repos, wait.Seconds()}
	var out struct {
		Results []ReplicationPush `json:"results"`
	}
	err := c.Do(ctx, Call{Method: http.MethodPost, Path: replicationPath + "/push", Body: body, Repeat: true, MaxBytes: maxPage}, &out)
	return out.Results, err
}
