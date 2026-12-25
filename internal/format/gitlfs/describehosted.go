package gitlfs

import (
	"context"

	"github.com/stowhouse/stowhouse/internal/format"
)

var _ format.HostedDescriber = Format{}

// DescribeHosted implements format.HostedDescriber: a project is found by
// its name. Its versions are the OIDs of its objects, which say nothing.
func (Format) DescribeHosted(_ context.Context, p format.HostedPackage) (format.Description, bool, error) {
	return format.Description{Name: p.Name}, true, nil
}
