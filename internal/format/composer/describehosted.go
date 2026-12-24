package composer

import (
	"context"
	"encoding/json"

	"github.com/stowhouse/stowhouse/internal/format"
)

var _ format.HostedDescriber = Format{}

// DescribeHosted implements format.HostedDescriber: the version published
// last, with the description and keywords of its composer.json.
func (Format) DescribeHosted(ctx context.Context, p format.HostedPackage) (format.Description, bool, error) {
	v, err := p.NewestVersion(ctx)
	if err != nil {
		return format.Description{}, false, err
	}
	var m members
	err = json.Unmarshal(v.Metadata, &m)
	return m.describe(p.Name, v.Version), true, err
}
