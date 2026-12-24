package npm

import (
	"context"
	"errors"

	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
)

var _ format.HostedDescriber = Format{}

// DescribeHosted implements format.HostedDescriber: the version tagged
// "latest", as a publish leaves the package described. A promotion or an
// import may bring versions without that tag; then it is the version
// published last.
func (Format) DescribeHosted(ctx context.Context, p format.HostedPackage) (format.Description, bool, error) {
	tags, err := p.Store.GetHostedDistTags(ctx, p.Repo, p.Name)
	if err != nil {
		return format.Description{}, false, err
	}
	var v meta.HostedVersion
	err = meta.ErrNotFound
	if latest := tags["latest"]; latest != "" {
		v, err = p.Version(ctx, latest)
	}
	if errors.Is(err, meta.ErrNotFound) {
		v, err = p.NewestVersion(ctx)
	}
	if err != nil {
		return format.Description{}, false, err
	}
	return describeManifest(p.Name, v.Version, v.Metadata), true, nil
}
