package config

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Duration is a time.Duration written in the configuration as a Go duration
// string ("90s", "1h30m") optionally preceded by a whole number of days
// ("7d", "1d12h"), because release-age rules are naturally stated in days.
// A bare "0" is also accepted. The zero value is a zero duration.
type Duration time.Duration

// Std returns d as a time.Duration.
func (d Duration) Std() time.Duration { return time.Duration(d) }

// String formats d the way time.Duration does; ParseDuration accepts it.
func (d Duration) String() string { return time.Duration(d).String() }

// UnmarshalYAML implements yaml.Unmarshaler.
func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.ScalarNode {
		return fmt.Errorf("line %d: duration must be a string such as \"30s\" or \"7d\"", n.Line)
	}
	v, err := ParseDuration(n.Value)
	if err != nil {
		return fmt.Errorf("line %d: %w", n.Line, err)
	}
	*d = v
	return nil
}

// MarshalYAML implements yaml.Marshaler.
func (d Duration) MarshalYAML() (any, error) { return d.String(), nil }

// ParseDuration parses the syntax documented on Duration.
func ParseDuration(s string) (Duration, error) {
	if s == "0" {
		return 0, nil
	}
	daysText, rest, hasDays := strings.Cut(s, "d")
	if !hasDays {
		v, err := time.ParseDuration(s)
		if err != nil {
			return 0, fmt.Errorf("invalid duration %q: %w", s, err)
		}
		return Duration(v), nil
	}

	days, err := strconv.ParseUint(daysText, 10, 63)
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q: days must be a whole number before 'd'", s)
	}
	const day = 24 * time.Hour
	if days > uint64(math.MaxInt64/int64(day)) {
		return 0, fmt.Errorf("invalid duration %q: out of range", s)
	}
	total := time.Duration(days) * day
	if rest == "" {
		return Duration(total), nil
	}
	if rest[0] == '-' || rest[0] == '+' {
		return 0, fmt.Errorf("invalid duration %q: sign after days", s)
	}
	v, err := time.ParseDuration(rest)
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q: %w", s, err)
	}
	if v > math.MaxInt64-total {
		return 0, fmt.Errorf("invalid duration %q: out of range", s)
	}
	return Duration(total + v), nil
}
