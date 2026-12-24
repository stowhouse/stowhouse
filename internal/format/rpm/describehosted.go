package rpm

import (
	"context"
	"encoding/json"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
)

var _ format.HostedDescriber = Format{}

// DescribeHosted implements format.HostedDescriber: the package published
// last, with its summary. An uploaded updateinfo, comps or modules document
// is no package.
func (Format) DescribeHosted(ctx context.Context, p format.HostedPackage) (format.Description, bool, error) {
	if config.IsRPMMetadataVersion(config.FormatRPM, p.Name, p.Newest()) {
		return format.Description{}, false, nil
	}
	v, err := p.NewestVersion(ctx)
	if err != nil {
		return format.Description{}, false, err
	}
	var md struct {
		Summary string `json:"summary"`
	}
	err = json.Unmarshal(v.Metadata, &md)
	return format.Description{Name: p.Name, Version: v.Version, Description: md.Summary}, true, err
}
