package bundle

import (
	"context"
	"fmt"
	"testing"

	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/config"
)

// roomForOne is a quota with room for one unit of repo per batch (its
// usage, as the store shows it, stays zero until the batch writes): it
// refuses whatever comes while another unit is pending.
type roomForOne struct {
	repo  string
	calls *[][2]int64
}

func (q roomForOne) CheckImport(_ context.Context, repo config.Repository, pending, add int64) error {
	if repo.Name != q.repo {
		return nil
	}
	*q.calls = append(*q.calls, [2]int64{pending, add})
	if pending > 0 {
		return fmt.Errorf("%s: %d bytes pending in the batch: %w", q.repo, pending, ErrOverQuota)
	}
	return nil
}

// TestImportQuotaSeesPendingBytes (S5): a quota is checked against what
// the batch already admitted, not only the store's usage, so one batch
// cannot take a repository past its quota unit by unit.
func TestImportQuotaSeesPendingBytes(t *testing.T) {
	s := importableSource(t)
	b := fullExport(s)
	tg := newTarget(t, importConfig(t, nil, nil))
	var calls [][2]int64
	opts := tg.opts(s.pub)
	opts.OnConflict, opts.SkipPublishPolicy, opts.Quota = ConflictSkip, true, roomForOne{repo: "npm-internal", calls: &calls}
	rep, err := tg.importBytes(b, opts)
	if err != nil {
		t.Fatal(err)
	}
	if c := rep.Counts[record.KindHostedVersion]; c.Refused != 1 {
		t.Errorf("versions %+v: want one of npm-internal's two refused for the bytes pending", c)
	}
	if len(calls) != 2 || calls[0][0] != 0 || calls[1][0] != calls[0][1] || calls[0][1] <= 0 {
		t.Errorf("quota calls (pending, add) = %v", calls)
	}
}
