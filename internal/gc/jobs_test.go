package gc

import (
	"errors"
	"fmt"
	"io"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/jobs"
	"github.com/stowhouse/stowhouse/internal/meta"
)

func (e *scrubEnv) jobRun(id string) meta.JobRun {
	e.t.Helper()
	m, err := e.store.ListJobRuns(e.t.Context())
	if err != nil {
		e.t.Fatal(err)
	}
	return m[id]
}

// TestScrubNow: a cycle that is not due starts when it is asked for, not
// while another replica scrubs, and the recorder has how it ended.
func TestScrubNow(t *testing.T) {
	e := newScrubEnv(t)
	e.gc.jobs = jobs.NewRecorder(e.store, nil)
	for i := range 2 * maxUnreadable {
		e.used(fmt.Sprint("p", i), fmt.Sprint("content ", i))
	}
	reads := 0
	e.blobs.onGet = func(blob.Digest) (io.ReadCloser, error) { reads++; return nil, nil }
	if err := e.gc.scrubPass(t.Context()); err != nil || reads == 0 {
		t.Fatalf("the first cycle: %v, %d reads", err, reads)
	}
	first := e.jobRun(jobs.BlobScrub)
	if first.StartedAt.IsZero() || first.Failed {
		t.Errorf("recorded %+v", first)
	}
	reads = 0
	if err := e.gc.scrubPass(t.Context()); err != nil || reads != 0 {
		t.Errorf("a cycle that is not due: %v, %d reads", err, reads)
	}
	release, ok, err := e.locks.TryLock(t.Context(), meta.LockBlobScrub)
	if !ok || err != nil {
		t.Fatal(ok, err)
	}
	if err := e.gc.ScrubNow(t.Context()); err != nil || reads != 0 {
		t.Errorf("with the lock held elsewhere: %v, %d reads", err, reads)
	}
	release()
	if err := e.gc.ScrubNow(t.Context()); err != nil || reads != 2*maxUnreadable {
		t.Errorf("ScrubNow: %v, %d reads", err, reads)
	}
	e.blobs.onGet = func(blob.Digest) (io.ReadCloser, error) { return nil, errors.New("dial tcp 10.1.2.3: refused") }
	if err := e.gc.ScrubNow(t.Context()); !errors.Is(err, ErrStoreFailing) {
		t.Fatalf("ScrubNow with the store down = %v", err)
	}
	if r := e.jobRun(jobs.BlobScrub); !r.Failed || r.Error != jobs.ReasonOther || r.LastSuccessAt.IsZero() {
		t.Errorf("recorded %+v", r)
	}
}
