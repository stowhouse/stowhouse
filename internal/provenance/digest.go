package provenance

import (
	"encoding/hex"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// DigestAlgorithm is the digest algorithm an ecosystem's attestations name
// their artifacts by, and so the algorithm of the artifact digest a format
// handler gives the rules (policy.VersionInfo.ArtifactDigest) and under
// which attestations are stored: sha512 for npm, whose provenance and
// publish attestations are over the tarball's SHA-512 (its integrity
// value), sha256 for everything else (PyPI, OCI, generic).
func DigestAlgorithm(ecosystem string) string {
	if ecosystem == config.FormatNPM {
		return "sha512"
	}
	return "sha256"
}

// ArtifactDigest is the artifact digest of a stored hosted file in the
// ecosystem's algorithm (DigestAlgorithm), as "<algorithm>:<hex>": the
// file's SHA-512 for npm, its SHA-256 otherwise. An npm file stored without
// a SHA-512 has none: "".
func ArtifactDigest(ecosystem string, f meta.HostedFile) string {
	if DigestAlgorithm(ecosystem) == "sha512" {
		if len(f.SHA512) == 0 {
			return ""
		}
		return "sha512:" + hex.EncodeToString(f.SHA512)
	}
	return f.Digest.String()
}
