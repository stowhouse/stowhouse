package apt

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
)

var _ format.HostedDescriber = Format{}

// DescribeHosted implements format.HostedDescriber: the version published
// last that has a .deb, with its synopsis. A source package alone has no
// synopsis; it is found by its name and version, as in a proxy.
func (Format) DescribeHosted(ctx context.Context, p format.HostedPackage) (format.Description, bool, error) {
	debs := map[string]meta.HostedFile{} // By version, the first of each.
	for after := ""; ; {
		files, err := p.Store.ListHostedFiles(ctx, meta.HostedFileFilter{Repo: p.Repo, Name: p.Name, After: after, Limit: meta.DefaultArtifactLimit})
		if err != nil {
			return format.Description{}, false, err
		}
		for _, f := range files {
			if _, ok := debs[f.Version]; !ok && strings.HasSuffix(f.Path, ".deb") {
				debs[f.Version] = f
			}
		}
		if len(files) < meta.DefaultArtifactLimit {
			break
		}
		after = files[len(files)-1].Path
	}
	d := format.Description{Name: p.Name, Version: p.Newest()}
	var deb meta.HostedFile
	for _, v := range slices.Backward(p.Versions) {
		f, ok := debs[v.Version]
		if ok {
			d.Version, deb = f.Version, f
			break
		}
	}
	if deb.Path == "" {
		return d, true, nil
	}
	v, err := p.Version(ctx, d.Version)
	if err != nil {
		return format.Description{}, false, err
	}
	var md struct {
		Control string `json:"control"`
	}
	_ = json.Unmarshal(v.Metadata, &md)
	text := []byte(md.Control)
	if len(text) == 0 {
		// The version's source package came first, and its .dsc is what is
		// stored.
		text, err = storedControl(ctx, p.Blobs, deb.Digest)
	}
	var ctl control
	if err == nil {
		ctl, err = parseControl(text)
	}
	if err != nil {
		return d, true, fmt.Errorf("apt: describe %s %s: %w", d.Name, d.Version, err)
	}
	d.Description = ctl.Description
	return d, true, nil
}

// storedControl returns the control file of the stored .deb d.
func storedControl(ctx context.Context, blobs blob.Store, d blob.Digest) ([]byte, error) {
	rc, _, err := blobs.Get(ctx, d)
	if err != nil {
		return nil, fmt.Errorf("apt: reading %s: %w", d, err)
	}
	defer rc.Close()
	return readControlFile(rc)
}
