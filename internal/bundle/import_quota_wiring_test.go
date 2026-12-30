package bundle

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// noQuota is the QuotaChecker of a target without quotas.
type noQuota struct{}

// CheckImport implements QuotaChecker.
func (noQuota) CheckImport(context.Context, config.Repository, int64, int64) error { return nil }

// quotaRefusals returns the refusals of rep whose stage is quota, by repo.
func quotaRefusals(rep *ImportReport) map[string]int {
	out := map[string]int{}
	for _, i := range rep.Refusals {
		if i.Stage == "quota" {
			out[i.Repo]++
		}
	}
	return out
}

// TestImportQuotaFromUsage: without a QuotaChecker the import checks each
// target's quota.max_bytes against its usage (meta.CheckQuota) before
// writing; -ignore-quota lifts it.
func TestImportQuotaFromUsage(t *testing.T) {
	s := importableSource(t)
	b := fullExport(s)
	for _, ignore := range []bool{false, true} {
		tg := newTarget(t, importConfig(t, nil, map[string]string{"npm-internal": "quota: {max_bytes: 1}"}))
		opts := tg.opts(s.pub)
		opts.OnConflict, opts.SkipPublishPolicy, opts.IgnoreQuota = ConflictSkip, true, ignore
		rep, err := tg.importBytes(b, opts)
		if err != nil {
			t.Fatal(err)
		}
		vs, err := tg.store.ListHostedVersions(t.Context(), "npm-internal", "pkg")
		if err != nil {
			t.Fatal(err)
		}
		switch q := quotaRefusals(rep); {
		case ignore && (len(q) != 0 || len(vs) == 0):
			t.Errorf("ignore-quota: refusals %v, versions %d", q, len(vs))
		case !ignore && (q["npm-internal"] == 0 || len(vs) != 0 || len(q) != 1):
			t.Errorf("refusals %v, versions written %d", q, len(vs))
		}
	}
}

// TestImportQuotaBindingInWrite: the early check passing, the write
// still carries quota.max_bytes, so a repository filled meanwhile refuses
// it in its transaction; the unit and its dependents are refused, nothing
// of it is written, and the import goes on.
func TestImportQuotaBindingInWrite(t *testing.T) {
	s := importableSource(t)
	b := fullExport(s)
	tg := newTarget(t, importConfig(t, nil, map[string]string{"npm-internal": "quota: {max_bytes: 1}", "images": "quota: {max_bytes: 1}"}))
	opts := tg.opts(s.pub)
	opts.OnConflict, opts.SkipPublishPolicy, opts.Quota = ConflictSkip, true, noQuota{}
	rep, err := tg.importBytes(b, opts)
	if err != nil {
		t.Fatal(err)
	}
	if q := quotaRefusals(rep); q["npm-internal"] == 0 || q["images"] == 0 {
		t.Errorf("quota refusals %v", q)
	}
	for _, repo := range []string{"npm-internal", "images"} {
		if u, err := tg.store.GetUsage(t.Context(), repo); err != nil || u.Bytes != 0 {
			t.Errorf("%s usage %+v, %v", repo, u, err)
		}
	}
	if c := rep.Counts[record.KindOCIManifest]; c == nil || c.Refused == 0 || c.Written != 0 {
		t.Errorf("manifests over refused blob links: %+v", c)
	}
}

// TestImportBlobLinkSize: a blob link is written with the size of the
// blob the bundle streamed, so the repository's usage counts it.
func TestImportBlobLinkSize(t *testing.T) {
	s := importableSource(t)
	b := fullExport(s)
	tg := newTarget(t, importConfig(t, nil, nil))
	opts := tg.opts(s.pub)
	opts.SkipPublishPolicy = true
	if _, err := tg.importBytes(b, opts); err != nil {
		t.Fatal(err)
	}
	links := decodeAll(t, b)[record.KindOCIBlobLink]
	if len(links) == 0 {
		t.Fatal("no blob links in the bundle")
	}
	for _, r := range links {
		l := r.(*record.OCIBlobLink)
		info, err := tg.blobs.Stat(t.Context(), l.Digest)
		if err != nil {
			t.Fatal(err)
		}
		got, err := tg.store.GetOCIBlobLink(t.Context(), l.Repo, l.Name, l.Digest)
		if err != nil || got.Size != info.Size || got.Size == 0 {
			t.Errorf("link %s %s: size %d, blob %d, %v", l.Name, l.Digest, got.Size, info.Size, err)
		}
	}
}

// TestUsageQuota: what adds nothing net is never refused; the rest is
// meta.CheckQuota over usage + pending + add, wrapped in ErrOverQuota.
func TestUsageQuota(t *testing.T) {
	tg := newTarget(t, importConfig(t, nil, map[string]string{"npm-internal": "quota: {max_bytes: 10}"}))
	q := UsageQuota{Usage: tg.store}
	repo := tg.cfg.Repositories[0]
	for _, c := range []struct {
		pending, add int64
		over         bool
	}{{0, 10, false}, {5, 6, true}, {-20, 15, false}, {5, -3, false}, {0, 11, true}} {
		err := q.CheckImport(t.Context(), repo, c.pending, c.add)
		if over := errors.Is(err, ErrOverQuota); over != c.over || (err != nil && !over) {
			t.Errorf("pending %d add %d: %v", c.pending, c.add, err)
		}
	}
}

// TestImportNamespaceQuotaBindingInWrite: import writes carry the
// target's quota.namespaces, so a unit over its namespace's limit is a
// quota refusal in its transaction and nothing of that namespace is
// written; -ignore-quota lifts it (ADR 0044, amendment).
func TestImportNamespaceQuotaBindingInWrite(t *testing.T) {
	s := importableSource(t)
	b := fullExport(s)
	limits := map[string]bool{}
	for _, r := range decodeAll(t, b)[record.KindOCIBlobLink] {
		if l := r.(*record.OCIBlobLink); l.Repo == "images" {
			limits[fmt.Sprintf("%q: 1", meta.OCINamespace(l.Name))] = true
		}
	}
	if len(limits) == 0 {
		t.Fatal("no blob links of images in the bundle")
	}
	extra := "quota: {namespaces: {" + strings.Join(slices.Sorted(maps.Keys(limits)), ", ") + "}}"
	for _, ignore := range []bool{false, true} {
		tg := newTarget(t, importConfig(t, nil, map[string]string{"images": extra}))
		opts := tg.opts(s.pub)
		opts.OnConflict, opts.SkipPublishPolicy, opts.IgnoreQuota = ConflictSkip, true, ignore
		rep, err := tg.importBytes(b, opts)
		if err != nil {
			t.Fatal(err)
		}
		u, err := tg.store.GetUsage(t.Context(), "images")
		if err != nil {
			t.Fatal(err)
		}
		for _, i := range rep.Refusals {
			if i.Stage == "quota" && i.Rule != "quota.namespaces" {
				t.Errorf("a namespace refusal names the rule %q: %+v", i.Rule, i)
			}
		}
		switch q := quotaRefusals(rep); {
		case ignore && (len(q) != 0 || u.Bytes == 0):
			t.Errorf("ignore-quota: refusals %v, usage %+v", q, u)
		case !ignore && (q["images"] == 0 || len(q) != 1 || u.Bytes != 0):
			t.Errorf("refusals %v, usage %+v", q, u)
		}
	}
}
