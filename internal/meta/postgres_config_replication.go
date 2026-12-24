package meta

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
)

// GetConfigReplicationState implements ConfigReplication.
func (s *Postgres) GetConfigReplicationState(ctx context.Context) (ConfigReplicationState, error) {
	var st ConfigReplicationState
	var last pgtype.Timestamptz
	var updated time.Time
	var refusals []byte
	err := s.pool.QueryRow(ctx, `SELECT source_url, source_install_id, generation, last_success, last_error, refusals, updated_at
		FROM config_replication`).Scan(&st.SourceURL, &st.SourceInstallID, &st.Generation, &last, &st.LastError, &refusals, &updated)
	if err != nil {
		return ConfigReplicationState{}, wrapRead(err, "configuration replication state")
	}
	if err := json.Unmarshal(refusals, &st.Refusals); err != nil {
		return ConfigReplicationState{}, fmt.Errorf("meta: configuration replication refusals: %w", err)
	}
	st.LastSuccess, st.UpdatedAt = fromNullDB(last), fromDB(updated)
	return st, nil
}

// PutConfigReplicationState implements ConfigReplication.
func (s *Postgres) PutConfigReplicationState(ctx context.Context, st ConfigReplicationState) error {
	if err := st.Validate(); err != nil {
		return err
	}
	refusals := append([]ConfigRefusal{}, st.Refusals...)
	for i := range refusals {
		refusals[i].Since = toDB(refusals[i].Since)
	}
	b, err := json.Marshal(refusals)
	if err != nil {
		return fmt.Errorf("meta: configuration replication refusals: %w", err)
	}
	_, err = s.pool.Exec(ctx, `INSERT INTO config_replication
		(source_url, source_install_id, generation, last_success, last_error, refusals, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (singleton) DO UPDATE SET source_url = $1, source_install_id = $2, generation = $3,
			last_success = $4, last_error = $5, refusals = $6, updated_at = $7`,
		st.SourceURL, st.SourceInstallID, st.Generation, nullTime(st.LastSuccess), st.LastError, b, toDB(st.UpdatedAt))
	if err != nil {
		return fmt.Errorf("meta: put configuration replication state: %w", err)
	}
	return nil
}
