package provenance_test

import (
	"testing"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/provenance"
)

func TestReleaseCoordinates(t *testing.T) {
	for in, want := range map[coord.Coordinates]string{
		{Ecosystem: config.FormatPyPI, Name: "acme-lib", Version: "1.0.0"}:   "1",
		{Ecosystem: config.FormatPyPI, Name: "acme-lib", Version: "2.0rc1"}:  "2rc1",
		{Ecosystem: config.FormatPyPI, Name: "acme-lib", Version: "1.0.1"}:   "1.0.1",
		{Ecosystem: config.FormatPyPI, Name: "acme-lib", Version: "not-440"}: "not-440",
		{Ecosystem: config.FormatNPM, Name: "@acme/lib", Version: "1.0.0"}:   "1.0.0",
	} {
		if got := provenance.ReleaseCoordinates(in); got.Version != want || got.Name != in.Name || got.Ecosystem != in.Ecosystem {
			t.Errorf("ReleaseCoordinates(%s) = %s, want version %q", in, got, want)
		}
	}
}

// An attestation uploaded through the API for a PyPI release with a
// trailing zero, the version spelt either way, is filed under the release
// key the hosted release has, and a download of the file, judged at its
// PEP 440 version, finds it.
func TestUploadPyPITrailingZero(t *testing.T) {
	for _, spelt := range []string{"1.0.0", "1"} {
		t.Run(spelt, func(t *testing.T) {
			w := newWorld(t)
			w.publish(t, "pypi-internal", "acme-lib", hostedFile("acme-lib/1.0.0/"+pypiFile, wheel))
			u := &provenance.Uploader{Store: w.store, Blobs: w.blobs, Roots: w.roots()}
			res, err := u.Upload(t.Context(), provenance.Upload{Repo: "pypi-internal", Ecosystem: config.FormatPyPI, Name: "Acme_Lib",
				Version: spelt, Bundle: pypiPublish(t, release)})
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Attestations) != 1 || res.Attestations[0].Coordinates.Version != "1" {
				t.Errorf("uploaded = %+v; want one attestation filed under release 1", res)
			}
			e := engine(t, w.facts, 0, releaseRule(t, ""))
			wantVerdict(t, evaluateFile(t, e, pypiLib, pypiDigest(wheel), pypiFile), policy.Allow, "verified")
			// The recorder's reads (the Integrity API) find it too.
			if got, err := w.recorder().Bundles(t.Context(), pypiLib, pypiDigest(wheel)); err != nil || len(got) != 1 {
				t.Errorf("Bundles(%s) = %d, %v; want the uploaded bundle", pypiLib, len(got), err)
			}
		})
	}
}
