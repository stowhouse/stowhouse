package bundle

import (
	"cmp"
	"context"
	"maps"
	"slices"

	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/searchindex"
)

// maxArrived is how many packages an import keeps to index before it does:
// what bounds its memory, while a package of many versions is indexed once
// or a few times and not once for each.
const maxArrived = 1000

type arrivedPackage struct{ repo, name string }

// noteArrived notes the package of rec, which was written, for
// indexArrived.
func (im *importer) noteArrived(rec record.Record) {
	switch r := rec.(type) {
	case *record.HostedVersion:
		im.noteArrivedName(r.Repo, r.Name)
	case *record.HostedFile:
		im.noteArrivedName(r.Repo, r.Path)
	case *record.HostedDistTag:
		im.noteArrivedName(r.Repo, r.Name)
	}
}

func (im *importer) noteArrivedName(repo, name string) {
	if im.merge {
		return // A migration describes what it copied itself.
	}
	if im.arrived == nil {
		im.arrived = map[arrivedPackage]bool{}
	}
	im.arrived[arrivedPackage{repo, name}] = true
}

// indexArrived brings the package search index (ADR 0026) in step with what
// the target now holds of the packages noted. A failure is logged and never
// fails the import. What a cancelled one leaves, the server's search
// backfill finds.
func (im *importer) indexArrived(ctx context.Context) {
	names := slices.SortedFunc(maps.Keys(im.arrived), func(a, b arrivedPackage) int {
		return cmp.Or(cmp.Compare(a.repo, b.repo), cmp.Compare(a.name, b.name))
	})
	im.arrived = nil
	for _, p := range names {
		if ctx.Err() != nil {
			return
		}
		if _, err := searchindex.Hosted(ctx, im.opts.Store, im.opts.Blobs, im.repos[p.repo].Format, p.repo, p.name); err != nil {
			im.opts.Logger.ErrorContext(ctx, "bundle: search index", "repo", p.repo, "name", p.name, "err", err)
		}
	}
}
