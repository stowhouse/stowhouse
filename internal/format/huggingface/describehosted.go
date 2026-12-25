package huggingface

import (
	"context"

	"github.com/stowhouse/stowhouse/internal/format"
)

var _ format.HostedDescriber = Format{}

// DescribeHosted implements format.HostedDescriber: a model or dataset is
// found by its name. Its revisions are names that move, so the entry has
// none.
func (Format) DescribeHosted(_ context.Context, p format.HostedPackage) (format.Description, bool, error) {
	return format.Description{Name: p.Name}, true, nil
}
