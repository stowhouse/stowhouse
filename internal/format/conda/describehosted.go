package conda

import (
	"context"
	"errors"
	"fmt"

	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
)

var _ format.HostedDescriber = Format{}

// DescribeHosted implements format.HostedDescriber: the build published
// last. Its summary and keywords are not in the record stored with the
// version, so they are read from the package's info/about.json.
func (Format) DescribeHosted(ctx context.Context, p format.HostedPackage) (format.Description, bool, error) {
	d := format.Description{Name: p.Name, Version: p.Newest()}
	vers, subdir, _ := cutLast(d.Version, '.')
	stem := d.Name + "-" + vers
	ext := ExtConda
	f, err := p.Store.GetHostedFile(ctx, p.Repo, subdir+"/"+stem+ext)
	if errors.Is(err, meta.ErrNotFound) {
		ext = ExtTarBz2
		f, err = p.Store.GetHostedFile(ctx, p.Repo, subdir+"/"+stem+ext)
	}
	if err != nil {
		return d, true, err
	}
	about, err := readAbout(ctx, p.Blobs, f.Digest, f.Size, ext, stem)
	if err != nil {
		return d, true, fmt.Errorf("conda: describe %s %s: %w", d.Name, d.Version, err)
	}
	var info packageInfo
	info.describe(about)
	d.Description, d.Keywords = info.summary, info.keywords
	return d, true, nil
}
