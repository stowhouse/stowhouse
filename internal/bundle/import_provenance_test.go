package bundle

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/provenance"
	"github.com/stowhouse/stowhouse/internal/sigstore"
	"github.com/stowhouse/stowhouse/internal/testutil/fakesigstore"
)

// TestImportProvenanceSeesAttestations (S6): with the target's real
// provenance rule on (policy not skipped), a version whose bundle
// carries its signed provenance is imported, because attestations are
// applied before the versions they describe and the rule verifies them
// against the target's trusted root; the same version from a bundle
// without the attestation is refused.
func TestImportProvenanceSeesAttestations(t *testing.T) {
	fs, err := fakesigstore.New()
	if err != nil {
		t.Fatal(err)
	}
	rootJSON, err := fs.TrustedRootJSON()
	if err != nil {
		t.Fatal(err)
	}
	root, err := sigstore.ParseTrustedRoot(rootJSON)
	if err != nil {
		t.Fatal(err)
	}
	release := fakesigstore.GitHubWorkflow("acme/app", ".github/workflows/release.yml", "refs/heads/main")

	source := func(withAttestation bool) *source {
		s := newSource(t)
		s.publish("npm-internal", "pkg", "1.0.0")
		if !withAttestation {
			return s
		}
		tarball := []byte("npm-internal" + "pkg" + "1.0.0")
		sum := sha512.Sum512(tarball)
		statement := fakesigstore.Statement(provenance.PredicateSLSAProvenanceV1, map[string]any{"buildDefinition": map[string]any{}},
			fakesigstore.Subject{Name: "pkg:npm/pkg@1.0.0", Digest: map[string]string{"sha512": hex.EncodeToString(sum[:])}})
		bundle, err := fs.Attest(release, statement, fakesigstore.Options{})
		if err != nil {
			t.Fatal(err)
		}
		d := blob.Digest(sha256.Sum256(bundle))
		info, err := s.blobs.Put(t.Context(), bytes.NewReader(bundle), d)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.store.PutAttestation(t.Context(), meta.Attestation{Coordinates: coord.Coordinates{Ecosystem: "npm", Name: "pkg", Version: "1.0.0"},
			ArtifactDigest: "sha512:" + hex.EncodeToString(sum[:]), PredicateType: provenance.PredicateSLSAProvenanceV1,
			BundleDigest: d, BundleSize: int64(len(bundle)), Pin: info.Pin, Source: "upload", Result: json.RawMessage(`{}`),
			CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
		return s
	}
	rule := fmt.Sprintf(`type: provenance, on_error: fail-closed, provenance: {identities: [{issuer: %q, subject: %q}]}`, release.Issuer, release.Subject)
	for _, withAttestation := range []bool{true, false} {
		t.Run(fmt.Sprintf("attestation %v", withAttestation), func(t *testing.T) {
			s := source(withAttestation)
			opts := s.opts()
			opts.Repos = []string{"npm-internal"}
			b, _ := s.export(opts)
			tg := newTarget(t, importConfig(t, map[string]string{"prov": rule}, map[string]string{"npm-internal": "policy: [prov]"}))
			io := tg.opts(s.pub)
			io.OnConflict, io.Engines = ConflictSkip, PolicyEngines(tg.store, provenance.NewFacts(tg.store, tg.blobs, root))
			rep, err := tg.importBytes(b, io)
			if err != nil {
				t.Fatal(err)
			}
			_, err = tg.store.GetHostedVersion(t.Context(), "npm-internal", "pkg", "1.0.0")
			c := rep.Counts[record.KindHostedVersion]
			switch {
			case withAttestation && (err != nil || c.Written != 1):
				t.Errorf("with its provenance: %+v, %v, refusals %v", c, err, rep.Refusals)
			case !withAttestation && (!errors.Is(err, meta.ErrNotFound) || c.Refused != 1 || rep.Refusals[0].Rule != "prov"):
				t.Errorf("without it: %+v, %v, refusals %v", c, err, rep.Refusals)
			}
		})
	}
}

// TestImportPyPIProvenanceFileName: an imported PyPI file is judged with
// its file name, as PEP 740 binds a publish attestation to it (ADR 0034):
// the file's own attestation lets it in, one naming another release's
// file does not. A release with a trailing zero (1.0.0, release key "1")
// carries its attestation through export whether it is filed under the
// release key, as a hosted upload files it, or under the file's PEP 440
// version.
func TestImportPyPIProvenanceFileName(t *testing.T) {
	fs, err := fakesigstore.New()
	if err != nil {
		t.Fatal(err)
	}
	rootJSON, err := fs.TrustedRootJSON()
	if err != nil {
		t.Fatal(err)
	}
	root, err := sigstore.ParseTrustedRoot(rootJSON)
	if err != nil {
		t.Fatal(err)
	}
	release := fakesigstore.GitHubWorkflow("acme/app", ".github/workflows/release.yml", "refs/tags/v1")
	rule := fmt.Sprintf(`type: provenance, on_error: fail-closed, provenance: {identities: [{issuer: %q, subject: %q}]}`, release.Issuer, release.Subject)
	for name, tc := range map[string]struct {
		version, key, filedUnder string
		ownName                  bool
	}{
		"names the file":                       {"1.0.1", "1.0.1", "1.0.1", true},
		"names another release's":              {"1.0.1", "1.0.1", "1.0.1", false},
		"trailing zero, under the release key": {"1.0.0", "1", "1", true},
		"trailing zero, under its version":     {"1.0.0", "1", "1.0.0", true},
		"trailing zero, another release's":     {"1.0.0", "1", "1", false},
	} {
		t.Run(name, func(t *testing.T) {
			file := "acme_lib-" + tc.version + "-py3-none-any.whl"
			subject := file
			if !tc.ownName {
				subject = "acme_lib-0.9.1-py3-none-any.whl"
			}
			s := newSource(t)
			s.repos = append(s.repos, config.Repository{Name: "pypi-internal", Format: config.FormatPyPI, Type: config.TypeHosted})
			content := "the acme-lib " + tc.version + " wheel"
			f := s.file("acme-lib/"+tc.version+"/"+file, content)
			if _, err := s.store.PutHosted(t.Context(), meta.HostedPublish{Repo: "pypi-internal", Name: "acme-lib",
				Version: &meta.HostedVersion{Version: tc.key, Metadata: []byte(`{}`)}, Files: []meta.HostedFile{f},
				Claim: true, Actor: "alice", Time: t0}); err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256([]byte(content))
			statement := fakesigstore.Statement(provenance.PredicatePyPIPublish, nil,
				fakesigstore.Subject{Name: subject, Digest: map[string]string{"sha256": hex.EncodeToString(sum[:])}})
			bundle, err := fs.Attest(release, statement, fakesigstore.Options{})
			if err != nil {
				t.Fatal(err)
			}
			d := blob.Digest(sha256.Sum256(bundle))
			info, err := s.blobs.Put(t.Context(), bytes.NewReader(bundle), d)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.store.PutAttestation(t.Context(), meta.Attestation{Coordinates: coord.Coordinates{Ecosystem: "pypi", Name: "acme-lib", Version: tc.filedUnder},
				ArtifactDigest: "sha256:" + hex.EncodeToString(sum[:]), PredicateType: provenance.PredicatePyPIPublish,
				BundleDigest: d, BundleSize: int64(len(bundle)), Pin: info.Pin, Source: provenance.SourcePyPIUpload, Result: json.RawMessage(`{}`),
				CreatedAt: time.Now()}); err != nil {
				t.Fatal(err)
			}
			opts := s.opts()
			opts.Repos = []string{"pypi-internal"}
			b, _ := s.export(opts)
			tg := newTarget(t, importConfig(t, map[string]string{"prov": rule}, map[string]string{"pypi-internal": "policy: [prov]"}))
			io := tg.opts(s.pub)
			io.OnConflict, io.Engines = ConflictSkip, PolicyEngines(tg.store, provenance.NewFacts(tg.store, tg.blobs, root))
			rep, err := tg.importBytes(b, io)
			if err != nil {
				t.Fatal(err)
			}
			_, err = tg.store.GetHostedVersion(t.Context(), "pypi-internal", "acme-lib", tc.key)
			c := rep.Counts[record.KindHostedVersion]
			switch {
			case tc.ownName && (err != nil || c.Written != 1 || rep.Counts[record.KindAttestation].Written != 1):
				t.Errorf("with its own attestation: %+v, %v, refusals %v", rep.Counts, err, rep.Refusals)
			case !tc.ownName && (!errors.Is(err, meta.ErrNotFound) || c.Refused != 1 || rep.Refusals[0].Rule != "prov"):
				t.Errorf("with another file's attestation: %+v, %v, refusals %v", c, err, rep.Refusals)
			}
		})
	}
}
