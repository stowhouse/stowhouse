package npm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/provenance"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// withSignatures returns ctx with the registry's signatures of version c,
// whose tarball has digest and whose manifest gave facts, for a signature
// rule with an npm_registry block (ADR 0115). Nothing is fetched until such
// a rule asks for the registry's keys.
func (h *Handler) withSignatures(ctx context.Context, c coord.Coordinates, digest string, facts versionFacts) context.Context {
	sigs, ok := facts.dist.registrySignatures()
	return provenance.WithNPMSignatures(ctx, c, digest, provenance.NPMSignatures{
		Integrity: facts.dist.Integrity, Signatures: sigs, Malformed: !ok, Published: facts.published, Stale: facts.stale,
		Keys: func(ctx context.Context) ([]provenance.NPMRegistryKey, error) {
			return registryKeys(ctx, h.deps.Upstream)
		},
	})
}

// registrySignatures is dist.signatures; ok is false when it is there and is
// not a list of signatures.
func (d dist) registrySignatures() (sigs []provenance.NPMSignature, ok bool) {
	if len(d.Signatures) == 0 {
		return nil, true
	}
	if err := json.Unmarshal(d.Signatures, &sigs); err != nil {
		return nil, false
	}
	return sigs, true
}

// registryKeys are the signing keys the upstream lists (upstreamKeys), none
// when it has no such document. An entry of another shape is left out: a
// signature by it is then by an unknown key. The error wraps
// provenance.ErrEvidenceStale beside the keys of a stale document.
func registryKeys(ctx context.Context, up *upstream.Client) ([]provenance.NPMRegistryKey, error) {
	raw, stale, err := upstreamKeys(ctx, up)
	switch {
	case errors.Is(err, upstream.ErrNotFound):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("npm: signing keys from upstream: %w", err)
	}
	keys := make([]provenance.NPMRegistryKey, 0, len(raw))
	for _, r := range raw {
		var k provenance.NPMRegistryKey
		if json.Unmarshal(r, &k) == nil {
			keys = append(keys, k)
		}
	}
	if stale {
		return keys, fmt.Errorf("npm: signing keys: %w", provenance.ErrEvidenceStale)
	}
	return keys, nil
}
