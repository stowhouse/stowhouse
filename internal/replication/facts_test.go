package replication

import (
	"errors"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/config"
)

// pypiTarget replicates the source's hosted PyPI "pypi" into "mirror".
func pypiTarget(t *testing.T, s *source) *target {
	t.Helper()
	return newTarget(t, s, func(o *PullerOptions) {
		o.Repo.Format = config.FormatPyPI
		o.Repo.Replication.SourceRepo = "pypi"
	})
}

// TestCheckFactsPyPIReleaseKey checks a PyPI fact is held by the version
// of its release: hosted version "1" holds a fact under "1" or "1.0.0",
// not one of another release, and no other ecosystem compares that way.
func TestCheckFactsPyPIReleaseKey(t *testing.T) {
	s := newSource(t)
	page := func(eco, factVersion string) []record.Line {
		return []record.Line{
			{Kind: record.KindHostedVersion, Op: record.OpPut, Rec: &record.HostedVersion{Repo: "mirror", Name: "lib", Version: "1"}},
			{Kind: record.KindAttestation, Op: record.OpPut, Rec: &record.Attestation{Ecosystem: eco, Name: "lib", Version: factVersion,
				ArtifactDigest: "sha512:" + strings.Repeat("ab", 64), BundleDigest: blob.Sum([]byte("b"))}},
		}
	}
	py := pypiTarget(t, s).p
	for _, v := range []string{"1", "1.0", "1.0.0"} {
		if err := py.checkFacts(page(config.FormatPyPI, v)); err != nil {
			t.Errorf("pypi fact under %s: %v", v, err)
		}
	}
	for _, v := range []string{"1.0.1", "2", "1.0.0.post1"} {
		if err := py.checkFacts(page(config.FormatPyPI, v)); !errors.Is(err, record.ErrInvalid) {
			t.Errorf("pypi fact under %s: %v, want ErrInvalid", v, err)
		}
	}
	if err := newTarget(t, s, nil).p.checkFacts(page(config.FormatNPM, "1.0.0")); !errors.Is(err, record.ErrInvalid) {
		t.Errorf("npm fact under 1.0.0 of version 1: %v, want ErrInvalid", err)
	}
}

// TestReplicatesPyPIReleaseFacts checks a hosted PyPI release's
// attestation, stored under the release key as hosted_versions keys the
// release ("1" for an upload of 1.0.0), reaches the target with its
// version under the key it was stored under.
func TestReplicatesPyPIReleaseFacts(t *testing.T) {
	s := newSource(t)
	s.publish("pypi", "lib", "1", nil)
	att := s.attest("pypi:lib@1", "pypi bundle")
	tg := pypiTarget(t, s)
	for tg.round(t) {
	}
	if st := tg.state(t); st.LastError != "" {
		t.Fatalf("state %+v", st)
	}
	if !tg.applier.has(record.KindHostedVersion, "mirror", "lib", "1") {
		t.Fatalf("mirror rows %v", tg.applier.rows)
	}
	var got []string
	for _, l := range tg.applier.rows {
		if a, ok := l.Rec.(*record.Attestation); ok {
			got = append(got, a.Ecosystem+":"+a.Name+"@"+a.Version+" "+a.BundleDigest.String())
		}
	}
	if want := "pypi:lib@1 " + att.String(); len(got) != 1 || got[0] != want {
		t.Fatalf("attestations %q, want %q", got, want)
	}
}
