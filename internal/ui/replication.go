package ui

import (
	"context"
	"errors"
	"log/slog"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/replication"
)

// Replication is what a repository page reads of replication (ADR 0045):
// a replica's state and refusals, and a source repository's re-seed
// horizon. The metadata store implements it.
type Replication interface {
	GetReplicationState(ctx context.Context, repo string) (meta.ReplicationState, error)
	GetReplicationRefusals(ctx context.Context, repo string) ([]meta.ReplicationRefusal, error)
	ReplicationHorizon(ctx context.Context, repo string) (meta.RepoHorizon, error)
	// GetConfigReplicationState is the state of replication.config.
	GetConfigReplicationState(ctx context.Context) (meta.ConfigReplicationState, error)
}

// replicationView is a repository's replication section: Target for a
// replica, Source for a hosted repository of a replication source.
type replicationView struct {
	Target *replicaView
	Source *feedView
}

// replicaView is a replica's state as its puller last stored it.
type replicaView struct {
	Config config.Replication
	// SourceRepo is the repository's name on the source.
	SourceRepo string
	// Found says whether a state is stored; State is it.
	Found bool
	State meta.ReplicationState
	// Reason is why the last round failed, one of the reasons of
	// stowhouse_replication_errors_total that never clear by themselves
	// ("reseed_required", "not_empty", "source_changed"), "error" for any
	// other failure, or "" when the last round succeeded.
	Reason string
	// Refusals is how many of the source's records the target's policy
	// or quota refuses and the puller retries.
	Refusals int
}

// feedView is a source repository's change feed.
type feedView struct {
	// Retention is replication.tombstone_retention; 0 keeps tombstones.
	Retention config.Duration
	Horizon   meta.RepoHorizon
}

// replicationView returns repo's replication section, or nil when it is
// neither a replica nor a repository a source serves. A store failure
// leaves the section out, as the Storage row is, rather than failing the
// page.
func (h *Handler) replicationView(ctx context.Context, repo config.Repository) *replicationView {
	if h.repl == nil || repo.Type != config.TypeHosted {
		return nil
	}
	warn := func(err error) *replicationView {
		h.log.LogAttrs(ctx, slog.LevelWarn, "ui: reading replication state", slog.String("repo", repo.Name), slog.String("error", err.Error()))
		return nil
	}
	if rp := repo.Replication; rp != nil {
		v := &replicaView{Config: *rp, SourceRepo: rp.Source(repo.Name)}
		st, err := h.repl.GetReplicationState(ctx, repo.Name)
		switch {
		case errors.Is(err, meta.ErrNotFound):
			return &replicationView{Target: v}
		case err != nil:
			return warn(err)
		}
		v.Found, v.State = true, st
		if st.LastError != "" {
			v.Reason = replication.ErrorReason(st.LastError)
		}
		refusals, err := h.repl.GetReplicationRefusals(ctx, repo.Name)
		if err != nil {
			return warn(err)
		}
		v.Refusals = len(refusals)
		return &replicationView{Target: v}
	}
	if !h.cfg.Replication.Source {
		return nil
	}
	hz, err := h.repl.ReplicationHorizon(ctx, repo.Name)
	if err != nil {
		return warn(err)
	}
	return &replicationView{Source: &feedView{Retention: h.cfg.Replication.TombstoneRetention, Horizon: hz}}
}
