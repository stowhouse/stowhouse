package upstream

import (
	"testing"

	"github.com/stowhouse/stowhouse/internal/inquiry"
)

// TestInquiryRecordsNoLicences asks about a version cached before its
// licences were recorded: the next download records them, not the question.
func TestInquiryRecordsNoLicences(t *testing.T) {
	f := newFixture(t, nil)
	f.handle(serve(tarball))
	req := artReq(t)
	a, err := f.client.Artifact(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	_ = a.Body.Close()
	req.Licences = Declares([]string{"MIT"})
	ctx, _ := inquiry.With(t.Context(), inquiry.Options{})
	if a, err = f.client.Artifact(ctx, req); err != nil {
		t.Fatal(err)
	}
	_ = a.Body.Close()
	key := req.Key
	key.Repo = "npm"
	got, err := f.meta.GetArtifact(t.Context(), key)
	if err != nil {
		t.Fatal(err)
	}
	if got.Licences != nil {
		t.Errorf("an inquiry recorded %q", got.Licences)
	}
}
