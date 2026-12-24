package helm

import (
	"context"
	"encoding/json"

	"github.com/stowhouse/stowhouse/internal/format"
)

var _ format.HostedDescriber = Format{}

// DescribeHosted implements format.HostedDescriber: the chart published last,
// with its description and keywords.
func (Format) DescribeHosted(ctx context.Context, p format.HostedPackage) (format.Description, bool, error) {
	v, err := p.NewestVersion(ctx)
	if err != nil {
		return format.Description{}, false, err
	}
	d := format.Description{Name: p.Name, Version: v.Version}
	var m chartMeta
	err = json.Unmarshal(v.Metadata, &m)
	d.Description, d.Keywords = m.Description, m.Keywords
	return d, true, err
}
