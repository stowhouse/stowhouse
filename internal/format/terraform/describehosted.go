package terraform

import (
	"context"

	"github.com/stowhouse/stowhouse/internal/format"
)

var _ format.HostedDescriber = Format{}

// DescribeHosted implements format.HostedDescriber: the name and the version
// published last, all that a publish indexes.
func (Format) DescribeHosted(_ context.Context, p format.HostedPackage) (format.Description, bool, error) {
	return format.Description{Name: p.Name, Version: p.Newest()}, true, nil
}
