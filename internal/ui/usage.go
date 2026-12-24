package ui

import (
	"context"

	"github.com/stowhouse/stowhouse/internal/usage"
)

// UsageReader is what a repository page reads of storage usage (ADR 0044).
type UsageReader interface {
	// Get returns one repository's usage with its limit.
	Get(ctx context.Context, repo string) (usage.Entry, error)
}
