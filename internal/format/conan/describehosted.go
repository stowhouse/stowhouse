package conan

import (
	"context"
	"strings"

	"github.com/stowhouse/stowhouse/internal/format"
)

var _ format.HostedDescriber = Format{}

// DescribeHosted implements format.HostedDescriber: the recipe revision
// published last, with its description and topics.
func (Format) DescribeHosted(ctx context.Context, p format.HostedPackage) (format.Description, bool, error) {
	v, err := p.NewestVersion(ctx)
	if err != nil {
		return format.Description{}, false, err
	}
	md := readMetadata(v.Metadata)
	vers, _, _ := strings.Cut(v.Version, "#")
	return format.Description{Name: p.Name, Version: vers, Description: md.Description, Keywords: md.Topics}, true, nil
}
