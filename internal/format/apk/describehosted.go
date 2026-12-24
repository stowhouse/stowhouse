package apk

import (
	"context"
	"encoding/json"

	"github.com/stowhouse/stowhouse/internal/format"
)

var _ format.HostedDescriber = Format{}

// DescribeHosted implements format.HostedDescriber: the version published
// last, with its description.
func (Format) DescribeHosted(ctx context.Context, p format.HostedPackage) (format.Description, bool, error) {
	v, err := p.NewestVersion(ctx)
	if err != nil {
		return format.Description{}, false, err
	}
	d := format.Description{Name: p.Name, Version: v.Version}
	var info packageInfo
	err = json.Unmarshal(v.Metadata, &info)
	d.Description = info.Description
	return d, true, err
}
