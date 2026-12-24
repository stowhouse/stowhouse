package cargo

import (
	"context"
	"fmt"

	"github.com/stowhouse/stowhouse/internal/format"
)

var _ format.HostedDescriber = Format{}

// DescribeHosted implements format.HostedDescriber: the crate published
// last. Its description is not stored with the version, whose metadata is
// its index line, so it is read from the crate's Cargo.toml, where cargo
// takes the one it publishes from.
func (Format) DescribeHosted(ctx context.Context, p format.HostedPackage) (format.Description, bool, error) {
	d := format.Description{Name: p.Name, Version: p.Newest()}
	f, err := p.Store.GetHostedFile(ctx, p.Repo, cratePath(d.Name, d.Version))
	if err != nil {
		return d, true, err
	}
	rc, _, err := p.Blobs.Get(ctx, f.Digest)
	if err != nil {
		return d, true, err
	}
	defer rc.Close()
	doc, err := crateManifest(rc, d.Name+"-"+d.Version)
	if err == nil {
		d.Description, err = manifestString(doc, "description")
	}
	if err != nil {
		return d, true, fmt.Errorf("cargo: describe %s %s: %w", d.Name, d.Version, err)
	}
	return d, true, nil
}
