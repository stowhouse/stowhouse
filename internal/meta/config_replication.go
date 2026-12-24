package meta

import (
	"context"
	"time"
)

// LockConfigReplication is the lock a target holds while it takes over its
// source's runtime configuration (ADR 0125).
const LockConfigReplication = "replication-config"

// ConfigRefusal is a runtime object of the source the target did not take.
//
// Invariants: Kind is a change kind (ChangeKindRepository, ChangeKindRule);
// Name and Reason are non-empty; every text is storable; Since is non-zero.
type ConfigRefusal struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
	// Reason is a short code (internal/admin's Refused constants), Message
	// what is wrong, for people.
	Reason  string `json:"reason"`
	Message string `json:"message"`
	// Since is when it was first refused for this Reason.
	Since time.Time `json:"since"`
}

// ConfigReplicationState is a target's state of taking over the runtime
// configuration of a source.
//
// Invariants: SourceURL is non-empty; SourceInstallID is empty only when no
// round has succeeded (Generation 0, no LastSuccess, no Refusals);
// Generation is not negative; UpdatedAt is non-zero.
type ConfigReplicationState struct {
	SourceURL string
	// SourceInstallID is the installation the objects taken over are from.
	SourceInstallID string
	// Generation is the newest generation of the source's runtime
	// configuration the target has read.
	Generation int64
	// LastSuccess is when a round last completed, refusals or not; zero
	// for never. LastError is the last round's error, "" after a success.
	LastSuccess time.Time
	LastError   string
	// Refusals are the objects refused by the last completed round.
	Refusals  []ConfigRefusal
	UpdatedAt time.Time
}

// Validate checks s's invariants, as PutConfigReplicationState does.
func (s ConfigReplicationState) Validate() error {
	switch {
	case s.SourceURL == "":
		return invalid("configuration replication state needs a source URL")
	case s.SourceInstallID == "" && (s.Generation != 0 || !s.LastSuccess.IsZero() || len(s.Refusals) > 0):
		return invalid("configuration replication state has a generation, a success or refusals but no source install id")
	case s.Generation < 0:
		return invalid("configuration replication state has a negative generation")
	case s.UpdatedAt.IsZero():
		return invalid("configuration replication state has no update time")
	}
	if err := checkStorable("configuration replication state", "source URL", s.SourceURL, "source install id", s.SourceInstallID,
		"last error", s.LastError); err != nil {
		return err
	}
	for _, r := range s.Refusals {
		if !validChangeKind(r.Kind) || r.Name == "" || r.Reason == "" || r.Since.IsZero() {
			return invalid("configuration replication refusal needs a kind, a name, a reason and a time")
		}
		if err := checkStorable("configuration replication refusal", "name", r.Name, "reason", r.Reason, "message", r.Message); err != nil {
			return err
		}
	}
	return nil
}

// ConfigReplication stores a target's ConfigReplicationState.
type ConfigReplication interface {
	// GetConfigReplicationState returns the state, or an error wrapping
	// ErrNotFound when none was written.
	GetConfigReplicationState(ctx context.Context) (ConfigReplicationState, error)
	// PutConfigReplicationState writes s, replacing the state.
	PutConfigReplicationState(ctx context.Context, s ConfigReplicationState) error
}
