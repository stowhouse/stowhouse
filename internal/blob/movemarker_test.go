package blob

import (
	"errors"
	"testing"
)

// TestMoveMarker checks the marker of a move in every store: apart from the
// garbage collector's, and never listed as a blob.
func TestMoveMarker(t *testing.T) {
	fs, err := NewFS(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s3, _ := newTestS3(t, true, nil)
	az, _ := newTestAzure(t, nil)
	gcs, _ := newTestGCS(t, nil)
	for name, s := range map[string]FullStore{"fs": fs, "s3": s3, "azure": az, "gcs": gcs} {
		t.Run(name, func(t *testing.T) {
			if _, err := s.ReadMoveMarker(t.Context()); !errors.Is(err, ErrNotFound) {
				t.Errorf("without a marker: %v", err)
			}
			if err := s.WriteMarker(t.Context(), []byte("gc")); err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{"one", "two"} {
				if err := s.WriteMoveMarker(t.Context(), []byte(want)); err != nil {
					t.Fatal(err)
				}
				if b, err := s.ReadMoveMarker(t.Context()); err != nil || string(b) != want {
					t.Errorf("ReadMoveMarker = %q, %v; want %q", b, err, want)
				}
			}
			if b, err := s.ReadMarker(t.Context()); err != nil || string(b) != "gc" {
				t.Errorf("ReadMarker = %q, %v", b, err)
			}
			if page, err := s.List(t.Context(), Digest{}, 10); err != nil || len(page) != 0 {
				t.Errorf("List = %v, %v", page, err)
			}
		})
	}
}
