package bundle

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// TestImportReleasesRefusedReservation: a unit the plan admitted and the
// write's transaction then refused (a client filled the repository, or
// the namespace, in between) holds none of the batch's pending bytes any
// more. A later unit of the batch that the plan refused only for those
// bytes, and that fits without them, is therefore written.
func TestImportReleasesRefusedReservation(t *testing.T) {
	for name, quota := range map[string]string{
		"quota.max_bytes":  "quota: {max_bytes: 10}",
		"quota.namespaces": "quota: {namespaces: {team: 10}}",
	} {
		t.Run(name, func(t *testing.T) {
			s := newSource(t)
			s.generic("team/a", "12345678")
			s.generic("team/b", "123")
			b, _ := s.export(s.opts())
			tg := newTarget(t, importConfig(t, nil, map[string]string{"files": quota}))
			opts := tg.opts(s.pub)
			opts.OnConflict = ConflictSkip
			// Planned with nothing stored: team/a fits, team/b does not
			// fit beside it. Then a client stores four bytes.
			opts.beforeWrite = func(kind string, _ int) error {
				if kind == record.KindHostedFile {
					tg.put("team/c", "cccc")
				}
				return nil
			}
			rep, err := tg.importBytes(b, opts)
			if err != nil {
				t.Fatal(err)
			}
			if tg.held("team/a") || !tg.held("team/b") {
				t.Errorf("team/a held %v, team/b held %v; want only team/b, which fits once team/a is refused", tg.held("team/a"), tg.held("team/b"))
			}
			if len(rep.Refusals) != 1 || rep.Refusals[0].Rule != name || !strings.Contains(rep.Refusals[0].String(), "team/a") {
				t.Errorf("refusals %+v, want team/a alone by %s", rep.Refusals, name)
			}
			if c := rep.Counts[record.KindHostedFile]; c.Written != 1 || c.Refused != 1 {
				t.Errorf("files %+v, want one written and one refused", c)
			}
			if u, err := tg.store.GetUsage(t.Context(), "files"); err != nil || u.Bytes != 7 {
				t.Errorf("usage %+v, %v; want the client's 4 bytes and team/b's 3", u, err)
			}
		})
	}
}

// TestImportWriteRefusedChildRefusesItsIndex: a child manifest the plan
// admitted and the write's transaction refused (the repository, or the
// namespace, filled in between) takes the index of its batch that lists
// it with it as a dependency refusal, where the store would answer
// ErrOCIRefUnknown and fail a ConflictSkip import; the referrer of the
// child and the tag of the index follow.
func TestImportWriteRefusedChildRefusesItsIndex(t *testing.T) {
	// The image: links of 6 and 5 bytes, the child manifest of 13, its
	// index of 10. The limit holds them exactly.
	const limit = "34"
	for name, quota := range map[string]string{
		"quota.max_bytes":  "quota: {max_bytes: " + limit + "}",
		"quota.namespaces": "quota: {namespaces: {app: " + limit + "}}",
	} {
		t.Run(name, func(t *testing.T) {
			s := importableSource(t)
			b := fullExport(s)
			tg := newTarget(t, importConfig(t, nil, map[string]string{"images": quota}))
			opts := tg.opts(s.pub)
			opts.OnConflict, opts.SkipPublishPolicy = ConflictSkip, true
			filled := false
			// A client's 12 bytes leave room for the index (10) and not
			// for the child (13).
			opts.beforeWrite = func(kind string, _ int) error {
				if kind != record.KindOCIManifest || filled {
					return nil
				}
				filled = true
				const content = "twelve bytes"
				info, err := tg.blobs.Put(t.Context(), strings.NewReader(content), blob.Sum([]byte(content)))
				if err != nil {
					return err
				}
				return tg.store.LinkOCIBlob(t.Context(), meta.OCIBlobLink{Repo: "images", Name: "app/client", Digest: info.Digest,
					Size: info.Size, CreatedAt: t0, CreatedBy: "client", Pin: info.Pin})
			}
			rep, err := tg.importBytes(b, opts)
			if err != nil {
				t.Fatalf("a child refused by its write failed the import: %v", err)
			}
			if !filled {
				t.Fatal("the client never wrote")
			}
			child, index, referrer := blob.Sum([]byte("manifest-body")), blob.Sum([]byte("index-body")), blob.Sum([]byte("referrer-body"))
			stages := map[blob.Digest]string{}
			for _, i := range rep.Refusals {
				if i.Kind == record.KindOCIManifest {
					for _, d := range []blob.Digest{child, index, referrer} {
						if strings.Contains(i.String(), d.String()) && stages[d] == "" {
							stages[d] = i.Stage + " " + i.Rule
						}
					}
				}
			}
			if stages[child] != "quota "+name || stages[index] != "dependency -" || stages[referrer] != "dependency -" {
				t.Errorf("refusals of child, index, referrer = %q, %q, %q; want quota %s and two dependency refusals (%+v)",
					stages[child], stages[index], stages[referrer], name, rep.Refusals)
			}
			for _, d := range []blob.Digest{child, index, referrer} {
				if _, err := tg.store.GetOCIManifest(t.Context(), "images", "app", d); !errors.Is(err, meta.ErrNotFound) {
					t.Errorf("manifest %s: %v, want not found", d, err)
				}
			}
			if c := rep.Counts[record.KindOCITag]; c.Refused != 1 {
				t.Errorf("tags %+v, want the index's tag refused with it", c)
			}
		})
	}
}

// fixedUsage is a store whose repositories all hold bytes.
type fixedUsage struct {
	meta.Usage
	bytes int64
}

func (u fixedUsage) GetUsage(_ context.Context, repo string) (meta.RepoUsage, error) {
	return meta.RepoUsage{Repo: repo, Bytes: u.bytes}, nil
}

// TestUsageQuotaChecksGrowthAfterAShrink: the repository's early check
// holds every unit that adds bytes to the limit, as its write does and as
// the namespace check does, also when the batch's earlier units shrank
// the repository by more than it adds: a repository over a lowered quota
// refuses growth until it is below it.
func TestUsageQuotaChecksGrowthAfterAShrink(t *testing.T) {
	repo := func(limit string) config.Repository {
		cfg := importConfig(t, nil, map[string]string{"files": "quota: {max_bytes: " + limit + "}"})
		r, _ := cfg.Repository("files")
		return r
	}
	q := UsageQuota{Usage: fixedUsage{bytes: 100}}
	for _, tc := range []struct {
		name         string
		limit        string
		pending, add int64
		refused      bool
	}{
		{"growth after a larger shrink, still over the limit", "85", -10, 5, true},
		{"growth after a larger shrink, below the limit", "96", -10, 5, false},
		{"growth after a shrink that makes room", "100", -10, 10, false},
		{"growth past the limit", "100", 0, 1, true},
		{"growth beside pending bytes", "110", 6, 5, true},
		{"a shrink over the limit", "85", 0, -10, false},
		{"nothing added over the limit", "85", 0, 0, false},
	} {
		err := q.CheckImport(t.Context(), repo(tc.limit), tc.pending, tc.add)
		if got := errors.Is(err, ErrOverQuota); got != tc.refused || (err != nil && !got) {
			t.Errorf("%s: CheckImport(limit %s, pending %d, add %d) = %v, want refused %v", tc.name, tc.limit, tc.pending, tc.add, err, tc.refused)
		}
		var qe *meta.QuotaError
		if tc.refused && (!errors.As(err, &qe) || qe.Used != 100+tc.pending || qe.Adding != tc.add) {
			t.Errorf("%s: the refusal %v does not name what the repository holds after the batch's earlier units and what the unit adds", tc.name, err)
		}
	}
	if err := q.CheckImport(t.Context(), config.Repository{Name: "files"}, 0, 1<<40); err != nil {
		t.Errorf("a repository without a quota: %v", err)
	}
}
