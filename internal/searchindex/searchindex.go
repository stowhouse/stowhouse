// Package searchindex keeps the package search index (ADR 0026) of hosted
// repositories in step with what they hold when a version arrives or leaves
// without a client's publish or delete: a promotion, replication, a bundle
// import, or a release that did not index them.
package searchindex

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/format/ansible"
	"github.com/stowhouse/stowhouse/internal/format/apk"
	"github.com/stowhouse/stowhouse/internal/format/apt"
	"github.com/stowhouse/stowhouse/internal/format/cargo"
	"github.com/stowhouse/stowhouse/internal/format/composer"
	"github.com/stowhouse/stowhouse/internal/format/conan"
	"github.com/stowhouse/stowhouse/internal/format/conda"
	"github.com/stowhouse/stowhouse/internal/format/cran"
	"github.com/stowhouse/stowhouse/internal/format/generic"
	"github.com/stowhouse/stowhouse/internal/format/gitlfs"
	"github.com/stowhouse/stowhouse/internal/format/goproxy"
	"github.com/stowhouse/stowhouse/internal/format/helm"
	"github.com/stowhouse/stowhouse/internal/format/hex"
	"github.com/stowhouse/stowhouse/internal/format/huggingface"
	"github.com/stowhouse/stowhouse/internal/format/maven"
	"github.com/stowhouse/stowhouse/internal/format/npm"
	"github.com/stowhouse/stowhouse/internal/format/nuget"
	"github.com/stowhouse/stowhouse/internal/format/pub"
	"github.com/stowhouse/stowhouse/internal/format/pypi"
	"github.com/stowhouse/stowhouse/internal/format/rpm"
	"github.com/stowhouse/stowhouse/internal/format/rubygems"
	"github.com/stowhouse/stowhouse/internal/format/swift"
	"github.com/stowhouse/stowhouse/internal/format/terraform"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// describeTimeout bounds the reading of one package, which for some formats
// opens its newest file.
const describeTimeout = 10 * time.Second

// describers are the formats whose publishes are indexed: every one with
// hosted repositories but oci, whose pushes are not (docs/operations.md).
var describers = map[string]format.HostedDescriber{
	config.FormatAPK:         apk.Format{},
	config.FormatApt:         apt.Format{},
	config.FormatCargo:       cargo.Format{},
	config.FormatComposer:    composer.Format{},
	config.FormatAnsible:     ansible.Format{},
	config.FormatCRAN:        cran.Format{},
	config.FormatHex:         hex.Format{},
	config.FormatConan:       conan.Format{},
	config.FormatConda:       conda.Format{},
	config.FormatGeneric:     generic.Format{},
	config.FormatGitLFS:      gitlfs.Format{},
	config.FormatHuggingFace: huggingface.Format{},
	config.FormatGo:          goproxy.Format{},
	config.FormatHelm:        helm.Format{},
	config.FormatMaven:       maven.Format{},
	config.FormatNPM:         npm.Format{},
	config.FormatNuGet:       nuget.Format{},
	config.FormatPyPI:        pypi.Format{},
	config.FormatRPM:         rpm.Format{},
	config.FormatRubyGems:    rubygems.Format{},
	config.FormatTerraform:   terraform.Format{},
	config.FormatPub:         pub.Format{},
	config.FormatSwift:       swift.Format{},
}

// Indexes reports whether packages of hosted repositories of format are
// indexed.
func Indexes(format string) bool { return describers[format] != nil }

// Store is what the index is made from and written to.
type Store interface {
	meta.Hosted
	meta.Search
}

// Hosted makes the entry of package name in the hosted repository repo of
// format describe what repo holds of it now, and removes it when nothing is
// left. It reads the versions, not what arrived, so the entry does not
// depend on the order versions arrive in, and one call serves any number of
// them. It reports whether it wrote an entry.
//
// The entry is dated by the newest version's publish, not by now: a version
// published later than that is one the entry does not know, which is how
// meta.Search.ListUnindexedHosted finds it.
//
// An error may come with an entry written: a file that could not be read
// costs the description. Callers log it and never fail for it.
func Hosted(ctx context.Context, store Store, blobs blob.Store, ecosystem, repo, name string) (wrote bool, err error) {
	desc := describers[ecosystem]
	if desc == nil {
		return false, nil
	}
	fail := func(err error) error { return fmt.Errorf("search index: %s %q: %w", repo, name, err) }
	p := format.HostedPackage{Repo: repo, Name: name, Store: store, Blobs: blobs}
	if ecosystem == config.FormatGeneric {
		// A file without versions, named by its path.
		f, err := store.GetHostedFile(ctx, repo, name)
		switch {
		case err == nil:
			p.Versions = []meta.HostedVersionSummary{{CreatedAt: f.CreatedAt}}
		case !errors.Is(err, meta.ErrNotFound):
			return false, fail(err)
		}
	} else if p.Versions, err = store.ListHostedVersionSummaries(ctx, repo, name); err != nil {
		return false, fail(err)
	}
	if len(p.Versions) == 0 {
		if err := meta.PruneSearchEntry(ctx, store, store, repo, name); err != nil {
			return false, fail(err)
		}
		return false, nil
	}
	dctx, cancel := context.WithTimeout(ctx, describeTimeout)
	defer cancel()
	d, ok, derr := desc.DescribeHosted(dctx, p)
	if derr != nil {
		derr = fail(derr)
	}
	if !ok {
		return false, derr
	}
	if err := store.PutSearchEntry(ctx, d.Entry(repo, ecosystem, p.Versions[len(p.Versions)-1].CreatedAt)); err != nil {
		return false, errors.Join(derr, fail(err))
	}
	return true, derr
}
