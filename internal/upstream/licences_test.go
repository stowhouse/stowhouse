package upstream

import (
	"context"
	"errors"
	"io"
	"slices"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// TestArtifactLicences: what a package declares is recorded with its
// artifact, once, also with one cached before without it, and whatever
// goes wrong with it the artifact is served.
func TestArtifactLicences(t *testing.T) {
	f := newFixture(t, nil)
	f.handle(serve(tarball))
	req := artReq(t)
	key := req.Key
	key.Repo = "npm"
	asked := 0
	get := func(read ReadLicences) []string {
		t.Helper()
		req.Licences = read
		a, err := f.client.Artifact(t.Context(), req)
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(a.Body)
		if err != nil || string(b) != tarball {
			t.Fatalf("served %q, %v", b, err)
		}
		_ = a.Body.Close()
		got, err := f.meta.GetArtifact(t.Context(), key)
		if err != nil {
			t.Fatal(err)
		}
		return got.Licences
	}
	fails := func(context.Context, blob.Store, meta.Artifact) ([]string, error) {
		asked++
		return nil, errors.New("boom")
	}
	if got := get(nil); got != nil {
		t.Errorf("a format that tells nothing: %q", got)
	}
	if got := get(fails); got != nil || asked != 1 {
		t.Errorf("a failure on a hit: %q, asked %d times", got, asked)
	}
	// Read from the stored bytes.
	got := get(func(ctx context.Context, blobs blob.Store, a meta.Artifact) ([]string, error) {
		rc, _, err := blobs.Get(ctx, a.Digest)
		if err != nil {
			return nil, err
		}
		defer rc.Close()
		b, err := io.ReadAll(rc)
		return []string{string(b), a.Filename}, err
	})
	want := []string{tarball, key.Filename}
	if !slices.Equal(got, want) {
		t.Errorf("recorded on a hit: %q, want %q", got, want)
	}
	if got := get(fails); !slices.Equal(got, want) || asked != 1 {
		t.Errorf("asked again: %q, %d times", got, asked)
	}

	for _, tt := range []struct {
		name string
		read ReadLicences
		want []string
	}{{"declared", Declares([]string{"MIT"}), []string{"MIT"}}, {"none", Declares(nil), []string{}}, {"failure", fails, nil}} {
		f = newFixture(t, nil)
		f.handle(serve(tarball))
		if got := get(tt.read); !slices.Equal(got, tt.want) || (got == nil) != (tt.want == nil) {
			t.Errorf("%s with the fetch: %#v, want %#v", tt.name, got, tt.want)
		}
	}
}
