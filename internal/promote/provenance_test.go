package promote

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/provenance"
	"github.com/stowhouse/stowhouse/internal/sigstore"
	"github.com/stowhouse/stowhouse/internal/testutil/fakesigstore"
)

// A provenance rule on the target judges a promoted PyPI file by its
// stored publish attestation, which must name the file: promotion passes
// the file's name with its digest, so an attestation for the file is
// accepted and one naming another file is not. Version 1.0.0 is release
// "1": the attestation is found filed under either key (ADR 0034).
func TestPromotePyPIProvenance(t *testing.T) {
	fs, err := fakesigstore.New()
	if err != nil {
		t.Fatal(err)
	}
	rootJSON, err := fs.TrustedRootJSON()
	if err != nil {
		t.Fatal(err)
	}
	tr, err := sigstore.ParseTrustedRoot(rootJSON)
	if err != nil {
		t.Fatal(err)
	}
	release := fakesigstore.GitHubWorkflow("acme/app", ".github/workflows/release.yml", "refs/tags/v1")
	cfg, err := config.Parse(strings.NewReader(`version: 1
file_definitions_enabled: true
auth: {anonymous_read: true}
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
repositories:
  - {name: x, format: pypi, type: hosted}
policy:
  rules:
    - name: prod-provenance
      type: provenance
      on_error: fail-closed
      provenance:
        identities: [{issuer: "` + release.Issuer + `", subject: "` + release.Subject + `"}]
        source_repositories: ["https://github.com/acme/app"]
`))
	if err != nil {
		t.Fatal(err)
	}
	const file = "acme_lib-1.0.0-py3-none-any.whl"
	for name, tc := range map[string]struct {
		subject, filedUnder string
		verdict             policy.Verdict
	}{
		"names the file":                       {file, "1.0.0", policy.Allow},
		"names the file, under the release":    {file, "1", policy.Allow},
		"names another release's":              {"acme_lib-0.9.0-py3-none-any.whl", "1.0.0", policy.Deny},
		"another release's, under the release": {"acme_lib-0.9.0-py3-none-any.whl", "1", policy.Deny},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			eng, err := policy.New(policy.Options{Repo: "pypi-prov", Rules: cfg.Policy.Rules, Store: e.store,
				Facts: provenance.NewFacts(e.store, e.blobs, tr), Now: func() time.Time { return t0.Add(time.Hour) }})
			if err != nil {
				t.Fatal(err)
			}
			e.repos["pypi-prov"] = Repository{Config: config.Repository{Name: "pypi-prov", Format: config.FormatPyPI, Type: config.TypeHosted,
				Hosted: &config.Hosted{Deployment: config.DeployDisableRedeploy}}, Policy: eng}
			files := e.publish("pypi-stage", "acme-lib", "1", "acme-lib/1.0.0/"+file)
			content := []byte(files[0].Path) // publish stores the path as the content.
			sum := sha256.Sum256(content)
			bundle, err := fs.Attest(release, fakesigstore.Statement(provenance.PredicatePyPIPublish, nil,
				fakesigstore.Subject{Name: tc.subject, Digest: map[string]string{"sha256": hex.EncodeToString(sum[:])}}), fakesigstore.Options{})
			if err != nil {
				t.Fatal(err)
			}
			bsum := blob.Digest(sha256.Sum256(bundle))
			info, err := e.blobs.Put(t.Context(), bytes.NewReader(bundle), bsum)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := e.store.PutAttestation(t.Context(), meta.Attestation{
				Coordinates:    coord.Coordinates{Ecosystem: config.FormatPyPI, Name: "acme-lib", Version: tc.filedUnder},
				ArtifactDigest: files[0].Digest.String(), BundleDigest: bsum, BundleSize: int64(len(bundle)),
				Source: provenance.SourcePyPIUpload, Result: json.RawMessage("{}"), CreatedAt: t0, Pin: info.Pin,
			}); err != nil {
				t.Fatal(err)
			}
			res, err := e.svc.Promote(t.Context(), admin, Request{From: "pypi-stage", To: "pypi-prov", Package: "acme-lib", Version: "1.0.0"})
			switch {
			case tc.verdict == policy.Allow && err != nil:
				t.Errorf("promote = %v, want allowed", err)
			case tc.verdict == policy.Deny && (err == nil || !strings.Contains(err.Error(), "does not name")):
				t.Errorf("promote = %+v, %v; want refused for naming another file", res, err)
			}
		})
	}
}
