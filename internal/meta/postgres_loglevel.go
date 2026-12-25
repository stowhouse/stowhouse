package meta

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

var _ RuntimeLogLevels = (*Postgres)(nil)

const runtimeLogLevelColumns = `level, components, expires_at, generation, updated_by, updated_at`

func scanRuntimeLogLevel(row pgx.Row) (RuntimeLogLevel, error) {
	var (
		l          RuntimeLogLevel
		components []byte
		expires    *time.Time
		updated    *time.Time
	)
	if err := row.Scan(&l.Level, &components, &expires, &l.Generation, &l.UpdatedBy, &updated); err != nil {
		return RuntimeLogLevel{}, err
	}
	if err := json.Unmarshal(components, &l.Components); err != nil {
		return RuntimeLogLevel{}, fmt.Errorf("components: %w", err)
	}
	if len(l.Components) == 0 {
		l.Components = nil
	}
	if expires != nil {
		l.ExpiresAt = fromDB(*expires)
	}
	if updated != nil {
		l.UpdatedAt = fromDB(*updated)
	}
	return l, nil
}

// GetRuntimeLogLevel implements RuntimeLogLevels.
func (s *Postgres) GetRuntimeLogLevel(ctx context.Context) (RuntimeLogLevel, error) {
	l, err := scanRuntimeLogLevel(s.pool.QueryRow(ctx, `SELECT `+runtimeLogLevelColumns+` FROM runtime_log_level`))
	if err != nil {
		return RuntimeLogLevel{}, fmt.Errorf("meta: runtime log level: %w", err)
	}
	return l, nil
}

// SetRuntimeLogLevel implements RuntimeLogLevels.
func (s *Postgres) SetRuntimeLogLevel(ctx context.Context, l RuntimeLogLevel) (RuntimeLogLevel, error) {
	if err := l.Validate(); err != nil {
		return RuntimeLogLevel{}, err
	}
	components := l.Components
	if components == nil {
		components = map[string]string{}
	}
	raw, err := json.Marshal(components)
	if err != nil {
		return RuntimeLogLevel{}, fmt.Errorf("meta: set runtime log level: %w", err)
	}
	var expires *time.Time
	if !l.ExpiresAt.IsZero() {
		t := toDB(l.ExpiresAt)
		expires = &t
	}
	out, err := scanRuntimeLogLevel(s.pool.QueryRow(ctx, `UPDATE runtime_log_level
		SET level = $1, components = $2, expires_at = $3, generation = generation + 1, updated_by = $4, updated_at = $5
		RETURNING `+runtimeLogLevelColumns, l.Level, raw, expires, l.UpdatedBy, toDB(l.UpdatedAt)))
	if err != nil {
		return RuntimeLogLevel{}, fmt.Errorf("meta: set runtime log level: %w", err)
	}
	return out, nil
}
