package generic

import (
	"context"

	"github.com/stowhouse/stowhouse/internal/format"
)

var _ format.HostedDescriber = Format{}

// DescribeHosted implements format.HostedDescriber: a file is found by its
// path.
func (Format) DescribeHosted(_ context.Context, p format.HostedPackage) (format.Description, bool, error) {
	return format.Description{Name: p.Name}, true, nil
}
