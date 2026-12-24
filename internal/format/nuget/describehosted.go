package nuget

import (
	"context"

	"github.com/stowhouse/stowhouse/internal/format"
)

var _ format.HostedDescriber = Format{}

// DescribeHosted implements format.HostedDescriber: the newest listed
// version, as after every push. A package without one is not indexed.
func (Format) DescribeHosted(ctx context.Context, p format.HostedPackage) (format.Description, bool, error) {
	return describeStored(ctx, p.Store, p.Repo, p.Name)
}
