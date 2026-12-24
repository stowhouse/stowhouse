package builds

import (
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
)

func testRelease() meta.Release {
	return meta.Release{Name: "acme/app", Version: "1.0", CreatedAt: time.Date(2026, 12, 24, 10, 0, 0, 123456000, time.UTC), CreatedBy: "ci <a&b>", Entries: []meta.BuildArtifact{
		{Repo: "files", Ecosystem: "generic", Name: "dist/a.txt", Files: []meta.PromotedFile{{Path: "dist/a.txt", Digest: blob.Sum([]byte("a")), Size: 1}}},
		{Repo: "images", Ecosystem: "oci", Name: "app", Version: "sha256:" + strings.Repeat("0", 64), Tag: "v1"},
		{Repo: "npm", Ecosystem: "npm", Name: "@acme/lib", Version: "1.0.0", Files: []meta.PromotedFile{{Path: "@acme/lib/-/lib-1.0.0.tgz", Digest: blob.Sum([]byte("b")), Size: 2}}},
	}}
}

// goldenManifest is what every version of the server must write for
// testRelease: manifests are signed, stored, and written again to compare at
// every promotion. Never change it; a new schema_version is the way.
const goldenManifest = `{
  "kind": "stowhouse.release",
  "schema_version": 1,
  "installation_id": "inst",
  "name": "acme/app",
  "version": "1.0",
  "created_at": "2026-12-24T10:00:00.123456Z",
  "created_by": "ci \u003ca\u0026b\u003e",
  "entries": [
    {
      "repository": "files",
      "format": "generic",
      "path": "dist/a.txt",
      "files": [
        {
          "path": "dist/a.txt",
          "sha256": "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb",
          "size": 1
        }
      ]
    },
    {
      "repository": "images",
      "format": "oci",
      "package": "app",
      "version": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
      "tag": "v1",
      "files": []
    },
    {
      "repository": "npm",
      "format": "npm",
      "package": "@acme/lib",
      "version": "1.0.0",
      "files": [
        {
          "path": "@acme/lib/-/lib-1.0.0.tgz",
          "sha256": "3e23e8160039594a33894f6564e1b1348bbd7a0088d42c4acb73eeaed59c009d",
          "size": 2
        }
      ]
    }
  ]
}
`

func TestReleaseManifest(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	r := testRelease()
	if r.Manifest, r.Signatures, err = (&Releases{keys: []ed25519.PrivateKey{key}}).seal(r, "inst"); err != nil || string(r.Manifest) != goldenManifest {
		t.Fatalf("manifest = %s, %v", r.Manifest, err)
	}
	if m, _, err := VerifyRelease(r.Manifest, r.Signatures, []ed25519.PublicKey{pub}); err != nil || m.CreatedBy != r.CreatedBy || len(m.Entries) != 3 {
		t.Errorf("verified %+v, %v", m, err)
	}
	if err := sealed(r); err != nil {
		t.Errorf("sealed = %v", err)
	}
	// Rows that say something else than what was signed.
	for what, change := range map[string]func(*meta.Release){
		"digest":  func(r *meta.Release) { r.Entries[2].Files[0].Digest = blob.Sum([]byte("evil")) },
		"entry":   func(r *meta.Release) { r.Entries = r.Entries[:2] },
		"version": func(r *meta.Release) { r.Version = "2.0" },
	} {
		other := testRelease()
		other.Manifest = r.Manifest
		if change(&other); !errors.Is(sealed(other), ErrConflict) {
			t.Errorf("a changed %s = %v", what, sealed(other))
		}
	}
	if _, sigs, err := (&Releases{}).seal(r, "inst"); err != nil || sigs != nil {
		t.Errorf("without keys = %q, %v", sigs, err)
	}
	for _, bad := range []string{"", "{}", strings.Replace(goldenManifest, `"schema_version": 1`, `"schema_version": 2`, 1), goldenManifest + "{}", strings.Replace(goldenManifest, `"tag"`, `"label"`, 1)} {
		if _, err := ParseReleaseManifest([]byte(bad)); !errors.Is(err, ErrInvalid) {
			t.Errorf("parsed %.40q: %v", bad, err)
		}
	}
}
