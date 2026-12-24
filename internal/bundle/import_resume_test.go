package bundle

import (
	"errors"
	"testing"

	"github.com/stowhouse/stowhouse/internal/bundle/record"
)

// TestImportResumeWithPolicy (S1): a run that crashed after the target's
// policy refused the images resumes with every record planned again, so
// the tag naming a refused image is refused again instead of failing on
// the manifest that is not there; a run with other options does not
// resume but starts over.
func TestImportResumeWithPolicy(t *testing.T) {
	s := importableSource(t)
	b := fullExport(s)
	tg := newTarget(t, importConfig(t, map[string]string{"mit": "type: licence, licence: {allow: [MIT], on_unknown: deny}"},
		map[string]string{"images": "policy: [mit]"}))
	opts := tg.opts(s.pub)
	opts.OnConflict, opts.BatchSize = ConflictSkip, 1
	crash := errors.New("crash")
	crashAtTags := func(kind string, _ int) error {
		if kind == record.KindOCITag {
			return crash
		}
		return nil
	}
	opts.beforeWrite = crashAtTags
	if _, err := tg.importBytes(b, opts); !errors.Is(err, crash) {
		t.Fatalf("first run = %v", err)
	}
	opts.beforeWrite = nil
	rep, err := tg.importBytes(b, opts)
	if err != nil {
		t.Fatalf("resumed run = %v", err)
	}
	if !rep.Resumed || rep.Counts[record.KindOCITag].Refused != 1 || rep.Counts[record.KindOCIManifest].Refused != 3 {
		t.Errorf("resumed %v, tags %+v, manifests %+v", rep.Resumed, rep.Counts[record.KindOCITag], rep.Counts[record.KindOCIManifest])
	}

	// Other options: a new run from the start.
	opts.beforeWrite = crashAtTags
	if _, err := tg.importBytes(b, opts); !errors.Is(err, crash) {
		t.Fatalf("third run = %v", err)
	}
	opts.beforeWrite, opts.OnConflict = nil, ConflictReplace
	if rep, err = tg.importBytes(b, opts); err != nil || rep.Resumed {
		t.Errorf("run with other options: %v", err)
	}
}
