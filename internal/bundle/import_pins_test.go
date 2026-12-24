package bundle

import (
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// TestImportReleasesPins checks import releases its pins (ImportPinOwner)
// once a batch has committed, so no batch holds an earlier one's, and
// when the run ends, whether it finished or stopped: what it wrote is
// held by its references, not by pins left to expire.
func TestImportReleasesPins(t *testing.T) {
	s := importableSource(t)
	b := fullExport(s)
	tg := newTarget(t, importConfig(t, nil, nil))
	opts := tg.opts(s.pub)
	opts.OnConflict, opts.BatchSize = ConflictSkip, 1
	// Each batch of one record pins at most the blobs of that record.
	most := int64(0)
	opts.beforeWrite = func(string, int) error {
		n, err := tg.store.LivePinCount(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		most = max(most, n)
		return nil
	}
	if _, err := tg.importBytes(b, opts); err != nil {
		t.Fatal(err)
	}
	if most == 0 || most > 4 {
		t.Errorf("a batch saw %d live pins; want its own few", most)
	}
	if n, err := tg.store.LivePinCount(t.Context()); err != nil || n != 0 {
		t.Errorf("after the import: %d live pins, %v; want none", n, err)
	}

	// A run that stops mid-way releases its pins too.
	tg = newTarget(t, importConfig(t, nil, nil))
	opts = tg.opts(s.pub)
	crash := errors.New("crash")
	opts.beforeWrite = func(kind string, _ int) error {
		if kind == record.KindOCITag {
			return crash
		}
		return nil
	}
	if _, err := tg.importBytes(b, opts); !errors.Is(err, crash) {
		t.Fatalf("stopped run = %v", err)
	}
	if n, err := tg.store.LivePinCount(t.Context()); err != nil || n != 0 {
		t.Errorf("after a stopped import: %d live pins, %v; want none", n, err)
	}
}

// TestImportPinOwnerBounded checks a bundle id too long for a pin owner
// is cut to fit, as valid UTF-8.
func TestImportPinOwnerBounded(t *testing.T) {
	if got := ImportPinOwner("abc"); got != "import:abc" {
		t.Errorf("owner = %q", got)
	}
	long := ImportPinOwner(strings.Repeat("é", meta.MaxPinOwner))
	if len(long) > meta.MaxPinOwner || !strings.HasPrefix(long, "import:é") || !utf8.ValidString(long) {
		t.Errorf("owner of a long id = %d bytes, %q", len(long), long[:16])
	}
}
