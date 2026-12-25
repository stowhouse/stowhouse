package meta

import (
	"context"
	"time"
)

// Audit action of a change to the log level at runtime (ADR 0155). Its
// Coordinates are {Ecosystem: AuditEcosystemLogLevel, Name: "log.level"}.
const (
	ActionLogLevelSet      = "log_level_set"
	AuditEcosystemLogLevel = "setting"
)

// MaxLogLevelComponents bounds the components of a RuntimeLogLevel, and
// MaxLogLevelComponent the length of one's name.
const (
	MaxLogLevelComponents = 16
	MaxLogLevelComponent  = 40
)

// RuntimeLogLevel is the log level set through the admin API (ADR 0155).
// The zero value is "nothing set": every replica logs at its file's level.
type RuntimeLogLevel struct {
	// Level is debug, info, warn or error; empty keeps the file's level.
	Level string
	// Components gives single components a level of their own.
	Components map[string]string
	// ExpiresAt, when not zero, is when the override stops applying.
	ExpiresAt time.Time
	// Generation counts the writes; 0 before the first.
	Generation int64
	UpdatedBy  string
	UpdatedAt  time.Time
}

// ValidLogLevel reports whether s names a level.
func ValidLogLevel(s string) bool {
	switch s {
	case "debug", "info", "warn", "error":
		return true
	}
	return false
}

// ValidLogComponent reports whether s can name a component: 1 to
// MaxLogLevelComponent of a-z, 0-9, space, '.', '_' and '-', starting with
// a letter or digit.
func ValidLogComponent(s string) bool {
	if s == "" || len(s) > MaxLogLevelComponent {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case i > 0 && (c == ' ' || c == '.' || c == '_' || c == '-'):
		default:
			return false
		}
	}
	return s[len(s)-1] != ' '
}

// Validate checks l as a write.
func (l RuntimeLogLevel) Validate() error {
	switch {
	case l.UpdatedBy == "" || l.UpdatedAt.IsZero():
		return invalid("runtime log level: an actor and a time are required")
	case l.Level != "" && !ValidLogLevel(l.Level):
		return invalid("runtime log level: level %q is not debug, info, warn or error", l.Level)
	case len(l.Components) > MaxLogLevelComponents:
		return invalid("runtime log level: %d components, at most %d", len(l.Components), MaxLogLevelComponents)
	case !l.ExpiresAt.IsZero() && !l.ExpiresAt.After(l.UpdatedAt):
		return invalid("runtime log level: it expires before it is set")
	}
	for name, level := range l.Components {
		if !ValidLogComponent(name) {
			return invalid("runtime log level: %q cannot name a component", name)
		}
		if !ValidLogLevel(level) {
			return invalid("runtime log level: component %q: level %q is not debug, info, warn or error", name, level)
		}
	}
	return checkStorable("runtime log level", "actor", l.UpdatedBy)
}

// RuntimeLogLevels stores the log level set at runtime. A store that
// several replicas share implements it, so that a change reaches all.
type RuntimeLogLevels interface {
	// GetRuntimeLogLevel returns what was last set: the zero value before
	// any write.
	GetRuntimeLogLevel(ctx context.Context) (RuntimeLogLevel, error)
	// SetRuntimeLogLevel replaces it and returns it with its new
	// Generation. An invalid one wraps ErrInvalid.
	SetRuntimeLogLevel(ctx context.Context, l RuntimeLogLevel) (RuntimeLogLevel, error)
}
