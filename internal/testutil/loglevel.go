package testutil

import (
	"context"
	"maps"
	"sync"

	"github.com/stowhouse/stowhouse/internal/meta"
)

var _ meta.RuntimeLogLevels = (*Store)(nil)

// logLevelMem is the log level set at runtime (ADR 0155).
type logLevelMem struct {
	mu sync.Mutex
	l  meta.RuntimeLogLevel
}

// GetRuntimeLogLevel implements meta.RuntimeLogLevels.
func (s *Store) GetRuntimeLogLevel(context.Context) (meta.RuntimeLogLevel, error) {
	s.logLevel.mu.Lock()
	defer s.logLevel.mu.Unlock()
	out := s.logLevel.l
	out.Components = maps.Clone(out.Components)
	return out, nil
}

// SetRuntimeLogLevel implements meta.RuntimeLogLevels.
func (s *Store) SetRuntimeLogLevel(_ context.Context, l meta.RuntimeLogLevel) (meta.RuntimeLogLevel, error) {
	if err := l.Validate(); err != nil {
		return meta.RuntimeLogLevel{}, err
	}
	s.logLevel.mu.Lock()
	defer s.logLevel.mu.Unlock()
	l.Generation = s.logLevel.l.Generation + 1
	l.Components = maps.Clone(l.Components)
	if len(l.Components) == 0 {
		l.Components = nil
	}
	l.ExpiresAt, l.UpdatedAt = l.ExpiresAt.UTC(), l.UpdatedAt.UTC()
	s.logLevel.l = l
	out := l
	out.Components = maps.Clone(l.Components)
	return out, nil
}
