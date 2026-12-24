package rubygems

import (
	"cmp"
	"context"

	"github.com/stowhouse/stowhouse/internal/format"
)

var _ format.HostedDescriber = Format{}

// DescribeHosted implements format.HostedDescriber: the gem published last,
// with its summary.
func (Format) DescribeHosted(ctx context.Context, p format.HostedPackage) (format.Description, bool, error) {
	v, err := p.NewestVersion(ctx)
	if err != nil {
		return format.Description{}, false, err
	}
	d := format.Description{Name: p.Name, Version: v.Version}
	g, err := storedGemspec(v.Metadata)
	if err == nil {
		d.Description = cmp.Or(g.Summary, g.Description)
	}
	return d, true, err
}
